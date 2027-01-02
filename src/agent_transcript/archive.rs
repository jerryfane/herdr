//! The older entries of a session omp has archived.
//!
//! When a session file grows large, omp moves everything before the newest
//! compaction to `<session>/archive/part-NNNN.jsonl` and rewrites the session
//! file. A `session-archive-segment` entry in it names the part and, for each
//! kept entry whose parent moved, that original parent (`reparentedLinks`).
//! The text of a part never changes once written, but omp may replace the file
//! by a compressed one, `part-NNNN.jsonl.zst` (see `seekable_zst`): it renames
//! that into place first and removes the plain file then. While both are there
//! the plain one counts.
//!
//! An [`Archive`] indexes the parts somebody paged into, newest first and each
//! once, beside the live index: reading a part never holds a lock the newest
//! page or a live poll needs. Following the original parents from the oldest
//! kept entry gives the branch the conversation had in one file.

use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use super::index::{read_line, Kind, Record, SessionIndex, NO_PARENT, READ_BUFFER};
use super::seekable_zst::{self, SeekableFile};

/// Marks a branch number as an [`Archive`]'s record, not the live index's.
pub(super) const ARCHIVED: u32 = 1 << 31;
/// Archives kept indexed; each takes some 200 bytes per archived entry.
const CACHED_ARCHIVES: usize = 4;
/// What the name of a compressed part has after the plain one.
const COMPRESSED: &str = ".zst";

/// What identifies a part's content: a replaced or changed file differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    #[cfg(unix)]
    identity: super::file_identity::FileIdentity,
    len: u64,
    modified: Option<SystemTime>,
    compressed: bool,
}

impl Stamp {
    fn of(meta: &Metadata, compressed: bool) -> Self {
        Self {
            #[cfg(unix)]
            identity: super::file_identity::FileIdentity::from_metadata(meta),
            len: meta.len(),
            modified: meta.modified().ok(),
            compressed,
        }
    }
}

/// Part `number` of `session`: a regular file directly in the session's own
/// archive folder. Links are refused all the way from the session's folder.
fn part_file(session: &Path, number: u32) -> Option<(PathBuf, Stamp)> {
    if session.extension()? != "jsonl" {
        return None;
    }
    let own = session.with_extension("");
    let folder = own.join("archive");
    let is_folder = |path: &Path| path.symlink_metadata().is_ok_and(|meta| meta.is_dir());
    if !is_folder(&own) || !is_folder(&folder) {
        return None;
    }
    let regular = |name: &str, compressed| {
        let path = folder.join(name);
        let meta = path.symlink_metadata().ok()?;
        meta.is_file().then(|| (path, Stamp::of(&meta, compressed)))
    };
    // In this order a part is never missed while omp replaces it.
    let plain = format!("part-{number:04}.jsonl");
    regular(&plain, false).or_else(|| regular(&(plain + COMPRESSED), true))
}

/// Whether part `number` of `session` is there to be read.
pub(super) fn has_part(session: &Path, number: u32) -> bool {
    part_file(session, number).is_some()
}

/// Metadata digest of all parts in `session`'s archive folder, each by the file
/// that counts, or `None` when no archive folder exists. Used to key caches
/// without reading archive bytes when nothing changed.
pub(super) fn archive_parts_digest(session: &Path) -> Option<[u8; 32]> {
    if session.extension()? != "jsonl" {
        return None;
    }
    let own = session.with_extension("");
    let folder = own.join("archive");
    let is_folder = |path: &Path| path.symlink_metadata().is_ok_and(|meta| meta.is_dir());
    if !is_folder(&own) || !is_folder(&folder) {
        return None;
    }
    let entries = std::fs::read_dir(&folder).ok()?;
    let mut parts: Vec<(String, Stamp)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let plain = name_str.strip_suffix(COMPRESSED);
        if !name_str.starts_with("part-") || !plain.unwrap_or(name_str).ends_with(".jsonl") {
            continue;
        }
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if meta.is_file() {
            parts.push((name_str.to_owned(), Stamp::of(&meta, plain.is_some())));
        }
    }
    parts.sort_by(|a, b| a.0.cmp(&b.0));
    parts.dedup_by(|next, kept| next.0.strip_suffix(COMPRESSED) == Some(&*kept.0));

    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"herdr-omp-archive-stamp-v1\0");
    for (name, stamp) in parts {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(stamp.len.to_le_bytes());
        if let Some(modified) = stamp.modified {
            if let Ok(since) = modified.duration_since(std::time::UNIX_EPOCH) {
                hasher.update(since.as_secs().to_le_bytes());
                hasher.update(since.subsec_nanos().to_le_bytes());
            }
        }
        #[cfg(unix)]
        stamp.identity.update_sha256(&mut hasher);
    }
    Some(hasher.finalize().into())
}

/// An open part. Offsets are offsets in the text, the same in both forms.
enum PartFile {
    Plain(File),
    Compressed(SeekableFile),
}

impl PartFile {
    /// Indexes the whole part, for `session`.
    fn index(self, session: &Path) -> io::Result<SessionIndex> {
        match self {
            Self::Plain(file) => {
                let reader = BufReader::with_capacity(READ_BUFFER, file);
                SessionIndex::of_part(session, reader, u64::MAX)
            }
            Self::Compressed(file) => SessionIndex::of_part(session, file, seekable_zst::MAX_LINE),
        }
    }

    fn read_line(&mut self, record: &Record) -> io::Result<Vec<u8>> {
        match self {
            Self::Plain(file) => read_line(file, record),
            Self::Compressed(file) => file.read_at(record.offset, record.len),
        }
    }
}

/// Opens part `number` if it is still the file `expected` describes.
fn open_part(session: &Path, number: u32, expected: Option<Stamp>) -> io::Result<PartFile> {
    // Never `NotFound`: that would read as a session omp has not written yet.
    let changed = || io::Error::other(format!("archive part {number} is missing or changed"));
    let (path, stamp) = part_file(session, number)
        .filter(|(_, stamp)| Some(*stamp) == expected)
        .ok_or_else(changed)?;
    let file = File::open(path).map_err(io::Error::other)?;
    // What was opened is what was checked, not a link put there since.
    if Stamp::of(&file.metadata()?, stamp.compressed) != stamp {
        return Err(changed());
    }
    Ok(if stamp.compressed {
        PartFile::Compressed(SeekableFile::open(file)?)
    } else {
        PartFile::Plain(file)
    })
}

struct Part {
    number: u32,
    /// `None` when there was no such file.
    stamp: Option<Stamp>,
    /// Empty for a part that could not be read.
    index: SessionIndex,
    /// Whether reading the same file again gives the same.
    settled: bool,
    /// The archive's number of the part's first record.
    base: u32,
}

/// The indexed parts of one session, oldest first.
pub(super) struct Archive {
    session: PathBuf,
    parts: Vec<Part>,
    /// Copies of older entries omp carried along into a later part, by the
    /// number of the original.
    copies: HashMap<u32, u32>,
}

/// The branch before the oldest entry the session file kept, root first, as
/// far as the indexed parts reach.
#[derive(Default)]
pub(super) struct History {
    pub(super) branch: Vec<u32>,
    /// The part that continues it, when it is not indexed yet.
    pub(super) next: Option<u32>,
}

/// An entry's original parent, and the part it was archived to.
type Link<'a> = (u32, Option<&'a str>);

/// The oldest entry in `parts` that `record` is a copy of.
fn original_in(parts: &[Part], record: &Record) -> Option<u32> {
    parts.iter().find_map(|part| {
        let found = part.index.find(&record.id)?;
        let same = record.is_copy_of(part.index.record(found));
        same.then_some(ARCHIVED | (part.base + found))
    })
}

impl Archive {
    fn new(session: &Path) -> Self {
        Self {
            session: session.to_path_buf(),
            parts: Vec::new(),
            copies: HashMap::new(),
        }
    }

    /// Forgets the parts when one of them is not the file it was, and one that
    /// could not be read: that may have been for a moment only.
    fn revalidate(&mut self) {
        // It holds no records, so the numbers of the other parts stay.
        self.parts.retain(|part| part.settled);
        let changed = self.parts.iter().any(|part| {
            part_file(&self.session, part.number).map(|(_, stamp)| stamp) != part.stamp
        });
        if changed {
            *self = Self::new(&self.session);
        }
    }

    /// Indexes part `number`. One that cannot be read counts as empty: the
    /// conversation starts after it.
    pub(super) fn load(&mut self, number: u32) {
        let at = match self.parts.binary_search_by_key(&number, |part| part.number) {
            Ok(_) => return,
            Err(at) => at,
        };
        let current = || part_file(&self.session, number).map(|(_, stamp)| stamp);
        let index = |stamp| {
            open_part(&self.session, number, stamp).and_then(|file| file.index(&self.session))
        };
        let mut stamp = current();
        let mut read = index(stamp);
        if read.is_err() {
            // omp may have replaced it by the compressed file just now.
            let now = current();
            if now != stamp {
                stamp = now;
                read = index(stamp);
            }
        }
        // Damaged content stays damaged, anything else may have passed.
        let settled = read
            .as_ref()
            .map_or_else(|error| error.kind() == io::ErrorKind::InvalidData, |_| true);
        let index = read.unwrap_or_else(|error| {
            tracing::warn!(part = number, error = %error, "agent transcript: archive part unreadable");
            SessionIndex::new(&self.session)
        });
        self.parts.insert(
            at,
            Part {
                number,
                stamp,
                index,
                settled,
                base: 0,
            },
        );
        let mut base = 0;
        for part in &mut self.parts {
            part.base = base;
            base += part.index.records.len() as u32;
        }
        self.copies.clear();
        for (at, part) in self.parts.iter().enumerate().skip(1) {
            for (number, record) in (part.base..).zip(&part.index.records) {
                if let Some(original) = original_in(&self.parts[..at], record) {
                    self.copies.insert(ARCHIVED | number, original);
                }
            }
        }
    }

    /// Whether reading every part indexed so far again gives the same.
    pub(super) fn all_settled(&self) -> bool {
        self.parts.iter().all(|part| part.settled)
    }

    /// The part holding the archived record `number`, and its number there.
    fn locate(&self, number: u32) -> (&Part, u32) {
        let number = number & !ARCHIVED;
        let at = self.parts.partition_point(|part| part.base <= number);
        let part = &self.parts[at - 1];
        (part, number - part.base)
    }

    pub(super) fn record(&self, number: u32) -> &Record {
        let (part, record) = self.locate(number);
        part.index.record(record)
    }

    /// The part's index and the record's number in it, for its caches.
    pub(super) fn index_of(&self, number: u32) -> (&SessionIndex, u32) {
        let (part, record) = self.locate(number);
        (&part.index, record)
    }

    pub(super) fn may_show_image(&self, number: u32) -> bool {
        let (part, record) = self.locate(number);
        part.index.image_replies.binary_search(&record).is_ok()
    }

    /// The entries with `id`, newest first, a copy as its original. There can
    /// be different ones: see [`Record::stamp`].
    pub(super) fn entries<'a>(&'a self, id: &'a str) -> impl Iterator<Item = u32> + 'a {
        self.parts.iter().rev().filter_map(move |part| {
            let number = ARCHIVED | (part.base + part.index.find(id)?);
            Some(self.copies.get(&number).copied().unwrap_or(number))
        })
    }

    /// The entry that had `id` in the session file when `home` was archived,
    /// if it went to a later part.
    fn find_later(&self, main: &SessionIndex, home: u32, id: &str) -> Option<u32> {
        let later = self.parts.partition_point(|part| part.number <= home);
        self.parts[later..].iter().find_map(|part| {
            let found = part.index.find(id)?;
            main.kept_at(home, part.index.record(found))
                .then_some(ARCHIVED | (part.base + found))
        })
    }

    pub(super) fn result_for(&self, tool_call_id: &str) -> Option<u32> {
        self.parts
            .iter()
            .rev()
            .find_map(|part| Some(ARCHIVED | (part.base + part.index.result_for(tool_call_id)?)))
    }

    /// The `topic-suggestion` record of suggestion `id`.
    pub(super) fn suggestion(&self, id: &str) -> Option<u32> {
        self.parts
            .iter()
            .find_map(|part| Some(ARCHIVED | (part.base + part.index.suggestion(id)?)))
    }

    /// The state records of suggestion `id`, newest first.
    pub(super) fn suggestion_states<'a>(&'a self, id: &'a str) -> impl Iterator<Item = u32> + 'a {
        self.parts.iter().rev().flat_map(move |part| {
            part.index
                .suggestion_states(id)
                .iter()
                .rev()
                .map(|record| ARCHIVED | (part.base + record))
        })
    }

    /// The branch before `entry`, a record of the live index `main` whose
    /// parent was archived.
    pub(super) fn history(&self, main: &SessionIndex, entry: u32) -> History {
        // The entry's true parent is the one its first archiving replaced.
        let original = |number: u32| {
            if number & ARCHIVED != 0 {
                self.copies.get(&number).copied()
            } else {
                original_in(&self.parts, main.record(number))
            }
            .unwrap_or(number)
        };
        let mut links: HashMap<u32, Link<'_>> = HashMap::new();
        for segment in &main.segments {
            for (id, parent) in &segment.links {
                let Some(kept) = self
                    .find_later(main, segment.part, id)
                    .or_else(|| main.find_kept(segment.part, id))
                else {
                    continue;
                };
                let link = (segment.part, parent.as_deref());
                links
                    .entry(original(kept))
                    .and_modify(|known| {
                        if link.0 < known.0 {
                            *known = link;
                        }
                    })
                    .or_insert(link);
            }
        }
        let Some(&first) = links.get(&original(entry)) else {
            return History::default();
        };

        let known = main.records.len()
            + self
                .parts
                .iter()
                .map(|p| p.index.records.len())
                .sum::<usize>();
        let mut history = History::default();
        let mut current = self.linked(first, main, &mut history.next);
        while let Some(number) = current {
            let number = self.copies.get(&number).copied().unwrap_or(number);
            let archived = number & ARCHIVED != 0;
            let record = if archived {
                self.record(number)
            } else {
                main.record(number)
            };
            if record.kind == Kind::ResetBoundary || (!archived && main.is_segment(number)) {
                break;
            }
            if history.branch.len() >= known {
                // Damaged parents that go round in circles lead nowhere.
                return History::default();
            }
            history.branch.push(number);
            current = match links.get(&number) {
                Some(&link) => self.linked(link, main, &mut history.next),
                None if archived => self.parent(number, main, &mut history.next),
                None => (record.parent != NO_PARENT).then_some(record.parent),
            };
        }
        history.branch.reverse();
        history
    }

    /// The original parent `link` names: it was archived to the link's part.
    fn linked(
        &self,
        (number, parent): Link<'_>,
        main: &SessionIndex,
        next: &mut Option<u32>,
    ) -> Option<u32> {
        let parent = parent?;
        let Ok(at) = self.parts.binary_search_by_key(&number, |part| part.number) else {
            *next = self.unread(main, move |unread| unread == number).next();
            return None;
        };
        let part = &self.parts[at];
        Some(ARCHIVED | (part.base + part.index.find(parent)?))
    }

    fn parent(&self, number: u32, main: &SessionIndex, next: &mut Option<u32>) -> Option<u32> {
        let (part, record) = self.locate(number);
        let home = part.number;
        let parent = part.index.record(record).parent;
        if parent != NO_PARENT {
            return Some(ARCHIVED | (part.base + parent));
        }
        let parent = part.index.orphans.get(&record)?;
        let in_main = main.find(parent);
        if in_main.is_some_and(|record| main.is_segment(record)) {
            // omp hangs what starts a rewritten file under the segment entry:
            // a true root, or the first copy of entries an older part has.
            *next = self.unread(main, move |number| number < home).max();
            return None;
        }
        // omp keeps the ancestors of a side branch in the session file, so an
        // archived entry's parent can be archived later, or still be there.
        self.find_later(main, home, parent).or_else(|| {
            *next = self.unread(main, move |number| number > home).min();
            main.find_kept(home, parent).filter(|_| next.is_none())
        })
    }

    /// The parts `main` names that match `wanted` and can still be indexed.
    fn unread<'a>(
        &'a self,
        main: &'a SessionIndex,
        wanted: impl Fn(u32) -> bool + 'a,
    ) -> impl Iterator<Item = u32> + 'a {
        main.segments
            .iter()
            .map(|segment| segment.part)
            .filter(move |&number| {
                wanted(number)
                    && self.parts.iter().all(|part| part.number != number)
                    && has_part(&self.session, number)
            })
    }
}

/// Reads archived records for one page, opening each part at most once.
pub(super) struct Reader<'a> {
    pub(super) archive: &'a Archive,
    files: Mutex<HashMap<u32, PartFile>>,
}

impl<'a> Reader<'a> {
    pub(super) fn new(archive: &'a Archive) -> Self {
        Self {
            archive,
            files: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn read(&self, number: u32) -> io::Result<Vec<u8>> {
        let (part, record) = self.archive.locate(number);
        let mut files = self
            .files
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let file = match files.entry(part.number) {
            std::collections::hash_map::Entry::Occupied(open) => open.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(open_part(&self.archive.session, part.number, part.stamp)?)
            }
        };
        file.read_line(part.index.record(record))
    }
}

type Slot = (PathBuf, Arc<Mutex<Archive>>);

static ARCHIVES: LazyLock<Mutex<Vec<Slot>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Runs `read` with `session`'s archive. Only other readers of the same
/// archive wait for it.
pub(super) fn with_archive<T>(session: &Path, read: impl FnOnce(&mut Archive) -> T) -> T {
    let archive = {
        let mut archives = ARCHIVES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = match archives.iter().position(|(path, _)| path == session) {
            Some(position) => archives.remove(position),
            None => (
                session.to_path_buf(),
                Arc::new(Mutex::new(Archive::new(session))),
            ),
        };
        let archive = slot.1.clone();
        archives.push(slot);
        if archives.len() > CACHED_ARCHIVES {
            archives.remove(0);
        }
        archive
    };
    let mut archive = archive
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    archive.revalidate();
    read(&mut archive)
}
