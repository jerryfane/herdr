//! Reading a text stored in the zstd seekable format: independent zstd frames
//! one after the other, then a skippable frame with the sizes of each of them
//! (the seek table). Offsets are offsets in the text.
//!
//! The file is not trusted: every number in it is checked before it is used.
//! What does not fit is `InvalidData`, and so is a frame whose text does not
//! have the checksum the table gives for it.

use std::fs::File;
use std::io::{self, BufRead, Read, Seek, SeekFrom};

use ruzstd::decoding::FrameDecoder;
use twox_hash::XxHash64;

/// The most text one frame may hold. Writers put 1 MiB in each.
const MAX_FRAME_TEXT: u32 = 4 * 1024 * 1024;
/// The most bytes such a frame takes up: a little more than its text when that
/// does not compress.
const MAX_FRAME_PACKED: u32 = MAX_FRAME_TEXT + 64 * 1024;
/// The furthest back a frame may refer: what the zstd format recommends that
/// decoders support and encoders stay within.
const MAX_WINDOW: u64 = 8 * 1024 * 1024;
/// Keeps the seek table below 1 MiB; enough for [`MAX_TEXT`] in frames of 64 KiB.
const MAX_FRAMES: u32 = 64 * 1024;
/// The most text in one file: a few kilobytes can claim to unpack to far more
/// than any writer stored.
const MAX_TEXT: u64 = 4 * 1024 * 1024 * 1024;
/// The longest line a reader should collect, for the same reason.
pub(super) const MAX_LINE: u64 = 256 * 1024 * 1024;

const TABLE_MAGIC: u32 = 0x184D_2A5E;
const SEEKABLE_MAGIC: u32 = 0x8F92_EAB1;
/// Magic number and size of the skippable frame.
const HEADER_LEN: usize = 8;
/// Frame count, descriptor and magic number at the end of the file.
const FOOTER_LEN: usize = 9;
/// Descriptor bit: each entry ends with a checksum, the lower half of the XXH64
/// of the frame's text.
const HAS_CHECKSUMS: u8 = 1 << 7;
/// Descriptor bits that must be zero.
const RESERVED: u8 = 0b0111_1100;

#[cfg(test)]
thread_local! {
    /// Frames unpacked on this thread.
    pub(super) static UNPACKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where a frame starts.
#[derive(Clone, Copy, Default)]
struct Start {
    packed: u64,
    text: u64,
}

/// An open file with its seek table and the text of one frame. Reads its text
/// from the start as a [`BufRead`], or any piece with [`Self::read_at`].
pub(super) struct SeekableFile {
    file: File,
    /// Each frame's start, then the end of the last one. Never empty.
    starts: Vec<Start>,
    /// Each frame's checksum, or empty when the table has none.
    checksums: Vec<u32>,
    /// The frame whose text `text` is.
    held: Option<usize>,
    text: Vec<u8>,
    /// The buffer frames are read into.
    packed: Vec<u8>,
    /// How far the sequential read has come.
    position: u64,
}

fn damaged(what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("seekable zstd: {what}"))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

impl SeekableFile {
    pub(super) fn open(mut file: File) -> io::Result<Self> {
        let file_len = file.metadata()?.len();
        let footer_at = file_len
            .checked_sub(FOOTER_LEN as u64)
            .ok_or_else(|| damaged("no seek table"))?;
        let mut footer = [0; FOOTER_LEN];
        file.seek(SeekFrom::Start(footer_at))?;
        file.read_exact(&mut footer)?;
        let (count, descriptor) = (u32_at(&footer, 0), footer[4]);
        if u32_at(&footer, 5) != SEEKABLE_MAGIC {
            return Err(damaged("no seek table"));
        }
        if descriptor & RESERVED != 0 || count > MAX_FRAMES {
            return Err(damaged("unsupported seek table"));
        }

        let entry_len = if descriptor & HAS_CHECKSUMS != 0 {
            12
        } else {
            8
        };
        // At most 64 Ki entries of 12 bytes.
        let entries_len = count as usize * entry_len;
        let table_at = footer_at
            .checked_sub((HEADER_LEN + entries_len) as u64)
            .ok_or_else(|| damaged("seek table larger than the file"))?;
        let mut table = vec![0; HEADER_LEN + entries_len];
        file.seek(SeekFrom::Start(table_at))?;
        file.read_exact(&mut table)?;
        if u32_at(&table, 0) != TABLE_MAGIC
            || u32_at(&table, 4) as usize != entries_len + FOOTER_LEN
        {
            return Err(damaged("seek table without its header"));
        }

        let mut checksums = Vec::new();
        let mut starts = Vec::with_capacity(count as usize + 1);
        let mut end = Start::default();
        starts.push(end);
        for entry in table[HEADER_LEN..].chunks_exact(entry_len) {
            let (packed, text) = (u32_at(entry, 0), u32_at(entry, 4));
            if packed > MAX_FRAME_PACKED || text > MAX_FRAME_TEXT {
                return Err(damaged("frame too large"));
            }
            // The limits above keep both sums far below overflow.
            end.packed += u64::from(packed);
            end.text += u64::from(text);
            starts.push(end);
            if entry.len() == 12 {
                checksums.push(u32_at(entry, 8));
            }
        }
        if end.packed != table_at {
            return Err(damaged("frame sizes do not add up to the file"));
        }
        if end.text > MAX_TEXT {
            return Err(damaged("text too large"));
        }
        Ok(Self {
            file,
            starts,
            checksums,
            held: None,
            text: Vec::new(),
            packed: Vec::new(),
            position: 0,
        })
    }

    fn text_len(&self) -> u64 {
        self.starts.last().map_or(0, |end| end.text)
    }

    /// The frame holding the text at `offset`, which lies before the end.
    fn frame_at(&self, offset: u64) -> usize {
        self.starts.partition_point(|start| start.text <= offset) - 1
    }

    /// Makes `text` the text of `frame`.
    fn hold(&mut self, frame: usize) -> io::Result<()> {
        if self.held == Some(frame) {
            return Ok(());
        }
        #[cfg(test)]
        UNPACKED.set(UNPACKED.get() + 1);
        let (start, end) = (self.starts[frame], self.starts[frame + 1]);
        self.held = None;
        self.packed.resize((end.packed - start.packed) as usize, 0);
        self.file.seek(SeekFrom::Start(start.packed))?;
        self.file.read_exact(&mut self.packed)?;
        self.text.resize((end.text - start.text) as usize, 0);
        let (packed, text) = (&self.packed, &mut self.text);
        // The decoder has assertions; one that fails must not end the thread
        // that watches the files of every agent.
        let unpacked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // A new decoder each time: a used one keeps its window allocated.
            let mut decoder = FrameDecoder::new();
            decoder.set_max_window_size(MAX_WINDOW);
            // Stops as soon as there is more than `text` takes.
            decoder.decode_all(packed, text)
        }))
        .map_err(|_| damaged(format_args!("frame {frame}: the decoder gave up")))?
        .map_err(|error| damaged(format_args!("frame {frame}: {error}")))?;
        if unpacked != self.text.len() {
            return Err(damaged(format_args!("frame {frame} is too short")));
        }
        if let Some(&checksum) = self.checksums.get(frame) {
            if XxHash64::oneshot(0, &self.text) as u32 != checksum {
                return Err(damaged(format_args!("frame {frame} has another checksum")));
            }
        }
        self.held = Some(frame);
        Ok(())
    }

    /// The `len` bytes of text at `offset`. Reading pieces in order, forwards
    /// or backwards, unpacks each frame once.
    pub(super) fn read_at(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>> {
        let end = offset
            .checked_add(u64::from(len))
            .filter(|&end| end <= self.text_len())
            .ok_or_else(|| damaged("read past the end"))?;
        let mut piece = vec![0; len as usize];
        if piece.is_empty() {
            return Ok(piece);
        }
        let (first, last) = (self.frame_at(offset), self.frame_at(end - 1));
        // Starts at the side the held frame is on and ends at the other.
        let backwards = self.held.is_some_and(|held| held >= last);
        for step in 0..=last - first {
            let frame = if backwards { last - step } else { first + step };
            let start = self.starts[frame].text;
            let from = start.max(offset);
            let to = self.starts[frame + 1].text.min(end);
            if from == to {
                continue; // a frame without text
            }
            self.hold(frame)?;
            piece[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&self.text[(from - start) as usize..(to - start) as usize]);
        }
        Ok(piece)
    }
}

impl BufRead for SeekableFile {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.position >= self.text_len() {
            return Ok(&[]);
        }
        let frame = self.frame_at(self.position);
        self.hold(frame)?;
        let start = self.starts[frame].text;
        Ok(&self.text[(self.position - start) as usize..])
    }

    fn consume(&mut self, amount: usize) {
        self.position += amount as u64;
    }
}

impl Read for SeekableFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.fill_buf()?.read(buffer)?;
        self.consume(read);
        Ok(read)
    }
}
