//! Inline reply image extraction and bounded, transcript-scoped image serving
//! for `agent.transcript.image`.
//!
//! Only local raster image paths explicitly referenced inside an assistant
//! `reply` entry (Markdown `![alt](/path)` or HTML `<img src="/path">`) may be
//! fetched, and only after verifying the target is a regular file within the
//! byte cap whose magic bytes match PNG, JPEG, GIF, or WebP. Code blocks,
//! inline code spans, HTML comments, `..` traversals, non-local schemes, and
//! non-image files are always rejected. An `https://` address is referenced in
//! the same way; [`super::web_images`] gets its image.

use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::LazyLock;

use base64::Engine as _;
use regex::bytes::Regex;
use sha2::{Digest, Sha256};

use crate::api::schema::{ErrorBody, GramThumbnailParams, ResponseResult};

/// Maximum inline image file size read from disk (25 MiB).
pub(crate) const MAX_INLINE_IMAGE_BYTES: u64 = 25 * 1024 * 1024;

/// Maximum decoded bytes returned per `agent.transcript.image` chunk (512 KiB).
/// Base64-encoded (~683 KiB) plus JSON envelope fits comfortably inside
/// `FEDERATION_MAX_RESPONSE_BYTES` (1 MiB) over SSH/federation bridges.
pub(crate) const IMAGE_CHUNK_BYTES: usize = 512 * 1024;

/// Maximum accepted raw path string length in bytes.
const MAX_PATH_LEN: usize = 4096;

const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG_MAGIC: &[u8] = &[0xFF, 0xD8, 0xFF];
const GIF87A_MAGIC: &[u8] = b"GIF87a";
const GIF89A_MAGIC: &[u8] = b"GIF89a";

/// A validated image read from disk or from the web.
pub(crate) struct VerifiedImage<B = Vec<u8>> {
    pub(crate) name: String,
    pub(crate) mime: &'static str,
    pub(crate) sha256: String,
    pub(crate) bytes: B,
}

/// An image that a client asks for, as it stands in a reply.
pub(crate) enum ReplyImage {
    /// A path from [`normalize_local_image_path`].
    Local(PathBuf),
    /// An `https://` address, not checked any further.
    Web(String),
}

impl ReplyImage {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        if Self::is_web(raw) {
            return Some(Self::Web(raw.trim().to_owned()));
        }
        normalize_local_image_path(raw).map(Self::Local)
    }

    /// Whether [`Self::parse`] makes `raw` a [`Self::Web`].
    pub(crate) fn is_web(raw: &str) -> bool {
        starts_with_ascii_case_insensitive(raw.trim(), "https://")
    }

    /// Whether `reply` shows this image. A web address has to be the same to
    /// the letter, once its entities and escapes are decoded.
    pub(super) fn is_shown_in(&self, reply: &str) -> bool {
        match self {
            Self::Local(path) => any_image_dest(reply, false, |dest| {
                normalize_local_image_path(dest).is_some_and(|shown| shown == *path)
            }),
            Self::Web(address) => any_image_dest(reply, true, |dest| dest.trim() == address),
        }
    }
}

/// A validated chunk of a local image streamed from a single open descriptor.
pub(crate) struct VerifiedImageChunk {
    pub(crate) name: String,
    pub(crate) mime: &'static str,
    pub(crate) size: u64,
    pub(crate) sha256: String,
    pub(crate) offset: u64,
    pub(crate) chunk: Vec<u8>,
}

/// Monotonic forward byte-class cursor that guarantees O(1) rejection when
/// the next matching terminator is past a bounded window (e.g. `MAX_PATH_LEN`),
/// while staying exact if nested brackets backtrack to a smaller `from`.
#[derive(Default)]
struct ForwardCursor {
    valid_from: usize,
    next: Option<usize>,
    initialized: bool,
}

impl ForwardCursor {
    fn next_at_or_after(
        &mut self,
        bytes: &[u8],
        from: usize,
        pred: impl Fn(u8) -> bool,
    ) -> Option<usize> {
        if self.initialized {
            if from >= self.valid_from {
                match self.next {
                    None => return None,
                    Some(pos) if pos >= from => return Some(pos),
                    Some(_) => {}
                }
            } else {
                if let Some(rel) = bytes[from..self.valid_from].iter().position(|&b| pred(b)) {
                    return Some(from + rel);
                }
                return self.next;
            }
        }
        let found = bytes
            .get(from..)
            .and_then(|s| s.iter().position(|&b| pred(b)))
            .map(|rel| from + rel);
        self.valid_from = from;
        self.next = found;
        self.initialized = true;
        found
    }
}

#[derive(Default)]
struct ScanCursors {
    next_close_bracket: ForwardCursor,
    next_bare_term: ForwardCursor,
    next_gt: ForwardCursor,
}

/// Quick prefilter before running the full extractor on an assistant reply.
pub(crate) fn reply_may_contain_image(text: &str) -> bool {
    text.contains("![") || contains_ascii_case_insensitive(text.as_bytes(), b"<img")
}

/// The same over a whole raw session line, before it is parsed.
pub(super) fn line_may_contain_image(line: &[u8]) -> bool {
    find_subslice(line, b"![").is_some() || contains_ascii_case_insensitive(line, b"<img")
}

/// Whether `found` holds for any image destination referenced by Markdown
/// `![alt](dest)` or HTML `<img src="dest">` in an assistant reply, ignoring
/// fenced code blocks, indented code blocks, inline code spans, and HTML
/// comments. Without `web`, Markdown destinations that cannot be local paths are
/// left out, and entities in the others are not decoded. Backticks are the
/// one part that is not linear in `markdown.len()`: a paragraph is searched once
/// for each length of backtick run without a partner in it. `n` bytes hold at
/// most `sqrt(2n)` different lengths, so that is `O(n * sqrt(n))` at worst.
fn any_image_dest(markdown: &str, web: bool, mut found: impl FnMut(&str) -> bool) -> bool {
    if !reply_may_contain_image(markdown) {
        return false;
    }
    let bytes = markdown.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    let mut blocks = Blocks::default();
    // Where the block of text that is being read ends: a paragraph, a heading or
    // an HTML block. Inline Markdown lookahead never leaves that block.
    let mut text_end = 0;
    // An HTML block holds tags and comments, but no Markdown (CommonMark §4.6).
    let mut in_html = false;
    let mut spans = CodeSpans::default();
    let mut cursors = ScanCursors::default();

    while i < len {
        if i == text_end {
            let kind = blocks.enter(bytes, i, &mut text_end);
            if kind == BlockKind::NoText {
                i = text_end;
                continue;
            }
            in_html = kind == BlockKind::Html;
            spans.reset();
            cursors = ScanCursors::default();
        }

        let text = &markdown[..text_end];
        if let Some(next) = blocks.skip_html_text(bytes, text_end, i, in_html, false) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'`' if !in_html => {
                spans.advance(text.as_bytes(), &mut i);
            }
            b'!' if !in_html && bytes[i + 1..].starts_with(b"[") && !is_escaped(bytes, i) => {
                if let MdImageParse::Found { dest, next } =
                    parse_markdown_image(text, i, web, &mut cursors)
                {
                    if found(&dest) {
                        return true;
                    }
                    i = next;
                    continue;
                }
                i += 1;
            }
            b'<' if in_html || !is_escaped(bytes, i) => {
                if is_img_tag_start(&bytes[i..]) {
                    if let HtmlImgParse::Found { src, next } =
                        parse_html_img_tag(text, i, &mut cursors)
                    {
                        if src.is_some_and(|src| found(&src)) {
                            return true;
                        }
                        i = next;
                        continue;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    false
}

/// Normalize a raw Markdown/HTML image destination or RPC `path` argument into
/// a canonicalized-component local absolute `PathBuf`.
///
/// Rejects:
/// - empty or overly long strings, ASCII control characters (including NUL/CR/LF)
/// - non-local URI schemes (`http:`, `https:`, `data:`, `javascript:`, etc.)
/// - `file://` URIs with non-local authorities (anything other than empty or `localhost`)
/// - relative paths and any path containing `..` (`Component::ParentDir`)
/// - Windows UNC / device namespace prefixes (`\\server\share`, `\\.\pipe\...`)
/// - paths without a filename component (e.g. `/`)
pub(crate) fn normalize_local_image_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATH_LEN {
        return None;
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }

    let decoded_owned: String;
    let candidate: &str = if starts_with_ascii_case_insensitive(trimmed, "file://") {
        let rest = &trimmed[7..];
        let slash = rest.find('/')?;
        let authority = &rest[..slash];
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            return None;
        }
        let path_part = &rest[slash..];
        decoded_owned = percent_decode_utf8(path_part)?;
        if decoded_owned.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return None;
        }
        let mut slice = decoded_owned.as_str();
        // Handle `file:///C:/...` on Windows (or cross-platform tests).
        if cfg!(windows) && is_slash_windows_drive(slice) {
            slice = &slice[1..];
        }
        slice
    } else {
        trimmed
    };

    if candidate.is_empty() || candidate.len() > MAX_PATH_LEN {
        return None;
    }

    let path = Path::new(candidate);
    if !path.is_absolute() {
        return None;
    }

    let mut normalized = PathBuf::new();
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => normalized.push(component.as_os_str()),
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_) => return None,
            },
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(part) => {
                has_normal = true;
                normalized.push(part);
            }
        }
    }

    if !has_normal || !normalized.is_absolute() || normalized.file_name().is_none() {
        return None;
    }
    Some(normalized)
}

/// Sniff supported raster image MIME types from magic bytes. Never trusts
/// extensions and never allows SVG or arbitrary files.
pub(crate) fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(PNG_MAGIC) {
        Some("image/png")
    } else if bytes.starts_with(JPEG_MAGIC) {
        Some("image/jpeg")
    } else if bytes.starts_with(GIF87A_MAGIC) || bytes.starts_with(GIF89A_MAGIC) {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn invalid_image_error() -> ErrorBody {
    ErrorBody {
        code: "invalid_image".into(),
        message: "file is not a supported image (PNG, JPEG, GIF, or WebP)".into(),
    }
}

fn image_too_large_error() -> ErrorBody {
    ErrorBody {
        code: "image_too_large".into(),
        message: format!(
            "image exceeds maximum inline image size ({} MiB)",
            MAX_INLINE_IMAGE_BYTES / (1024 * 1024)
        ),
    }
}

fn image_file_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "image".into())
}

fn open_and_check_image_file(path: &Path) -> Result<(std::fs::File, u64), ErrorBody> {
    let file =
        crate::platform::open_regular_file_readonly(path).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => ErrorBody {
                code: "not_found".into(),
                message: "referenced image file was not found".into(),
            },
            std::io::ErrorKind::InvalidInput => ErrorBody {
                code: "invalid_image".into(),
                message: "referenced path is not a regular file".into(),
            },
            std::io::ErrorKind::PermissionDenied => ErrorBody {
                code: "image_read_error".into(),
                message: "permission denied reading image file".into(),
            },
            _ => ErrorBody {
                code: "image_read_error".into(),
                message: format!("failed to open image file: {err}"),
            },
        })?;

    let meta = file.metadata().map_err(|err| ErrorBody {
        code: "image_read_error".into(),
        message: format!("failed to inspect image file: {err}"),
    })?;
    if !meta.is_file() {
        return Err(ErrorBody {
            code: "invalid_image".into(),
            message: "referenced path is not a regular file".into(),
        });
    }
    if meta.len() == 0 {
        return Err(ErrorBody {
            code: "invalid_image".into(),
            message: "image file is empty".into(),
        });
    }
    if meta.len() > MAX_INLINE_IMAGE_BYTES {
        return Err(image_too_large_error());
    }
    Ok((file, meta.len()))
}

/// Safely open, bound-read, magic-sniff, and hash a referenced local image.
pub(crate) fn read_verified_image(path: &Path) -> Result<VerifiedImage, ErrorBody> {
    let (file, meta_len) = open_and_check_image_file(path)?;

    let cap = (meta_len as usize).min(MAX_INLINE_IMAGE_BYTES as usize);
    let mut bytes = Vec::with_capacity(cap);
    file.take(MAX_INLINE_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| ErrorBody {
            code: "image_read_error".into(),
            message: format!("failed to read image file: {err}"),
        })?;

    if bytes.is_empty() {
        return Err(ErrorBody {
            code: "invalid_image".into(),
            message: "image file is empty".into(),
        });
    }
    if bytes.len() as u64 > MAX_INLINE_IMAGE_BYTES {
        return Err(image_too_large_error());
    }

    let mime = sniff_image_mime(&bytes).ok_or_else(invalid_image_error)?;
    let name = image_file_name(path);
    let digest = Sha256::digest(&bytes);
    let sha256 = hex_lower(&digest);

    Ok(VerifiedImage {
        name,
        mime,
        sha256,
        bytes,
    })
}

/// Safely open a referenced local image once, sniff the first 16 bytes for
/// raster magic, and stream the open handle in 64 KiB blocks into SHA-256 while
/// copying only `[offset .. offset + IMAGE_CHUNK_BYTES]` into memory.
pub(crate) fn read_verified_image_chunk(
    path: &Path,
    offset: u64,
) -> Result<VerifiedImageChunk, ErrorBody> {
    let (mut file, _meta_len) = open_and_check_image_file(path)?;
    let mut buf = [0u8; 64 * 1024];
    let mut header = [0u8; 16];
    let mut header_len = 0usize;
    let mut mime: Option<&'static str> = None;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let chunk_end = offset.saturating_add(IMAGE_CHUNK_BYTES as u64);
    let mut chunk = Vec::new();

    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ErrorBody {
                    code: "image_read_error".into(),
                    message: format!("failed to read image file: {err}"),
                });
            }
        };
        let next_total = total.saturating_add(n as u64);
        if next_total > MAX_INLINE_IMAGE_BYTES {
            return Err(image_too_large_error());
        }
        if header_len < header.len() {
            let take = (header.len() - header_len).min(n);
            header[header_len..header_len + take].copy_from_slice(&buf[..take]);
            header_len += take;
            if header_len >= 12 && mime.is_none() {
                mime =
                    Some(sniff_image_mime(&header[..header_len]).ok_or_else(invalid_image_error)?);
            }
        }
        hasher.update(&buf[..n]);
        let copy_start = total.max(offset);
        let copy_end = next_total.min(chunk_end);
        if copy_start < copy_end {
            let s = (copy_start - total) as usize;
            let e = (copy_end - total) as usize;
            chunk.extend_from_slice(&buf[s..e]);
        }
        total = next_total;
    }

    if total == 0 {
        return Err(ErrorBody {
            code: "invalid_image".into(),
            message: "image file is empty".into(),
        });
    }
    let mime = match mime {
        Some(m) => m,
        None => sniff_image_mime(&header[..header_len]).ok_or_else(invalid_image_error)?,
    };
    if offset > total {
        return Err(ErrorBody {
            code: "invalid_params".into(),
            message: format!("offset {offset} exceeds image size {total}"),
        });
    }

    let sha256 = hex_lower(&hasher.finalize());
    Ok(VerifiedImageChunk {
        name: image_file_name(path),
        mime,
        size: total,
        sha256,
        offset,
        chunk,
    })
}

/// Build the `agent.transcript.image` thumbnail response from a verified image.
pub(crate) fn build_thumbnail_response<B: AsRef<[u8]>>(
    image: VerifiedImage<B>,
    thumb_params: GramThumbnailParams,
) -> Result<ResponseResult, ErrorBody> {
    let size = image.bytes.as_ref().len() as u64;
    let rendered = crate::gram_thumbnail::render_admitted(
        image.sha256.clone(),
        thumb_params.max_px,
        image.bytes,
    )?;
    Ok(ResponseResult::TranscriptImageThumbnail {
        name: image.name,
        mime: image.mime.to_owned(),
        size,
        sha256: image.sha256,
        width: rendered.width,
        height: rendered.height,
        thumbnail_size: rendered.jpeg.len() as u64,
        data_base64: base64::engine::general_purpose::STANDARD.encode(&rendered.jpeg),
    })
}

/// Build the `agent.transcript.image` chunk response from a streamed chunk.
pub(crate) fn build_chunk_response(chunk: VerifiedImageChunk) -> ResponseResult {
    ResponseResult::TranscriptImageChunk {
        name: chunk.name,
        mime: chunk.mime.to_owned(),
        size: chunk.size,
        sha256: chunk.sha256,
        offset: chunk.offset,
        data_base64: base64::engine::general_purpose::STANDARD.encode(&chunk.chunk),
    }
}

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(super) fn starts_with_ascii_case_insensitive(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn next_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn advance_past_newline(bytes: &[u8], line_end: usize) -> usize {
    match &bytes[line_end..] {
        [b'\r', b'\n', ..] => line_end + 2,
        [] => line_end,
        _ => line_end + 1,
    }
}

fn opening_fence(text: &[u8]) -> Option<(u8, usize)> {
    let ch = *text.first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let count = count_byte_run(text, 0, ch);
    if count < 3 {
        return None;
    }
    // CommonMark: backtick fence info strings cannot contain backticks.
    if ch == b'`' && text[count..].contains(&b'`') {
        return None;
    }
    Some((ch, count))
}

fn is_closing_fence(text: &[u8], fence_ch: u8, min_len: usize) -> bool {
    let count = count_byte_run(text, 0, fence_ch);
    count >= min_len && text[count..].iter().all(|&b| b == b' ' || b == b'\t')
}

fn count_byte_run(bytes: &[u8], start: usize, needle: u8) -> usize {
    let mut n = 0;
    while start + n < bytes.len() && bytes[start + n] == needle {
        n += 1;
    }
    n
}

fn skip_blanks(mut line: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = line {
        line = rest;
    }
    line
}

/// The column where the text of `line` starts when `line` itself starts at
/// column `col`.
fn text_column(line: &[u8], mut col: usize) -> usize {
    for &b in line {
        match b {
            b' ' => col += 1,
            b'\t' => col += 4 - (col % 4),
            _ => break,
        }
    }
    col
}

/// The length of the list marker (`-`, `1.`) that `text` starts with.
fn list_marker_len(text: &[u8]) -> Option<usize> {
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    let len = match (digits, text.get(digits)?) {
        (0, b'-' | b'+' | b'*') => 1,
        (1..=9, b'.' | b')') => digits + 1,
        _ => return None,
    };
    matches!(text.get(len), None | Some(b' ' | b'\t')).then_some(len)
}

/// An open list item.
#[derive(Clone)]
struct OpenItem {
    /// How many of the open quotes are around it.
    quotes: usize,
    /// How far its content is from the content of the block around it.
    width: usize,
}

/// The open quotes and list items, in the order in which they are nested.
#[derive(Clone, Default)]
struct Containers {
    quotes: usize,
    items: Vec<OpenItem>,
}

impl Containers {
    /// The number of open quotes and of open items.
    fn depth(&self) -> (usize, usize) {
        (self.quotes, self.items.len())
    }

    fn close_to(&mut self, (quotes, items): (usize, usize)) {
        self.quotes = quotes;
        self.items.truncate(items);
    }

    fn innermost_is_item(&self) -> bool {
        self.items
            .last()
            .is_some_and(|item| item.quotes == self.quotes)
    }
}

/// What the lines that [`Blocks::enter`] went over hold.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockKind {
    /// A paragraph or a heading.
    Markdown,
    /// Tags and comments, but no Markdown (CommonMark §4.6).
    Html,
    /// Code, a blank line or only markers.
    NoText,
}

/// The Markdown blocks around the current line, followed block by block.
#[derive(Default)]
pub(super) struct Blocks {
    /// The open fenced code block: its character and length.
    fence: Option<(u8, usize)>,
    /// Whether the previous line left a paragraph open. An indented line then
    /// goes on with it; otherwise it is indented code (CommonMark §4.4).
    in_paragraph: bool,
    /// The quotes and list items around the previous line. The paragraph and
    /// the fenced block are in the innermost one.
    open: Containers,
    /// Whether the innermost one is an item without any content so far. A blank
    /// line ends it (CommonMark §5.2).
    empty_item: bool,
    /// Raw HTML can outlive a blank line that ends a Markdown HTML block.
    html_text_end: usize,
    /// Where the HTML block that the closer of that raw HTML is in ends.
    html_block_end: usize,
    /// Where the last `<script>`, `<style>` or `<textarea>` block started.
    raw_block_start: Option<usize>,
    /// Whether all of the lines are inside such a block, where a tag starts no
    /// HTML block of its own.
    in_raw_block: bool,
    /// The first line outside the current quotes and list items, found lazily.
    container_end: Option<usize>,
    /// Don't rescan a paragraph or reply for a delimiter known to be absent.
    missing_through: [usize; HtmlText::COUNT],
}

impl Blocks {
    /// Moves on over the block of text whose first line starts at `start`, or
    /// over that one line if it holds no text. Sets `end` to where the next
    /// block starts.
    pub(super) fn enter(&mut self, bytes: &[u8], start: usize, end: &mut usize) -> BlockKind {
        // The text up to a confirmed closer is not Markdown. Only resume tag
        // parsing on the rest of the closing line and of the HTML block that it
        // is in, then start a fresh block.
        if start < self.html_text_end {
            *end = advance_past_newline(bytes, next_line_end(bytes, self.html_text_end))
                .max(self.html_block_end);
            return BlockKind::Html;
        }
        let line_end = next_line_end(bytes, start);
        *end = advance_past_newline(bytes, line_end);
        let line = &bytes[start..line_end];
        let (mut line, depth) = Line::enter(line, &self.open);
        let inside = depth == self.open.depth();
        let after_paragraph = std::mem::take(&mut self.in_paragraph) && inside;
        let after_empty_item = std::mem::take(&mut self.empty_item) && inside;
        // A fenced block ends with the quote or item around it.
        if !inside {
            self.open.close_to(depth);
            self.fence = None;
            self.container_end = None;
        }
        if line.text.is_empty() {
            if after_empty_item {
                self.open.items.pop();
                self.container_end = None;
            }
            return BlockKind::NoText;
        }
        if let Some((fch, flen)) = self.fence {
            if !line.is_code() && is_closing_fence(line.text, fch, flen) {
                self.fence = None;
            }
            return BlockKind::NoText;
        }
        if line.is_code() || after_paragraph && is_setext_underline(line.text) {
            return BlockKind::NoText;
        }
        let is_break = line.open_containers(&mut self.open);
        if self.open.depth() != depth {
            self.container_end = None;
        }
        if line.text.is_empty() {
            self.empty_item = self.open.innermost_is_item();
            return BlockKind::NoText;
        }
        if is_break || line.is_code() {
            return BlockKind::NoText;
        }
        self.fence = opening_fence(line.text);
        if self.fence.is_some() {
            return BlockKind::NoText;
        }
        let mut html = if self.in_raw_block {
            None
        } else {
            HtmlBlock::start(line.text)
        };
        if html.as_ref().is_some_and(HtmlBlock::is_raw_text) {
            self.raw_block_start = Some(line_end - line.text.len());
        }
        let kind = if html.is_some() {
            BlockKind::Html
        } else {
            BlockKind::Markdown
        };
        self.in_paragraph = html.is_none() && !is_heading_or_break(line.text);
        *end = find_text_end(bytes, line_end, |next| {
            // A blank line is inside every list item but no unmarked
            // quote. No list stack search is needed, even in a deep list.
            if let Some(html) = &mut html {
                if skip_blanks(next).is_empty() {
                    return self.open.quotes == 0 && html.goes_on(b"");
                }
            }
            let (next, depth) = Line::enter(next, &self.open);
            let inside = depth == self.open.depth();
            match &mut html {
                Some(html) => inside && html.goes_on(next.text),
                None => self.in_paragraph && next.continues_paragraph(inside),
            }
        });
        kind
    }

    fn skip_raw_text(
        &mut self,
        search: &[u8],
        block_end: usize,
        start: usize,
        open: HtmlText,
        in_html: bool,
    ) -> usize {
        // An opener cannot hide text in a sibling item or the next quote.
        // Bound the search itself, not just the subsequent skip: otherwise
        // each item can parse every later item looking for the same closer.
        let search = if block_end < search.len()
            && self.open.depth() != (0, 0)
            && self.missing_through[open.slot()] < search.len()
        {
            let end = *self.container_end.get_or_insert_with(|| {
                let mut pos = block_end;
                while pos < search.len() {
                    let end = next_line_end(search, pos);
                    if Line::enter(&search[pos..end], &self.open).1 != self.open.depth() {
                        break;
                    }
                    pos = advance_past_newline(search, end);
                }
                pos
            });
            &search[..end]
        } else {
            search
        };
        let missing = &mut self.missing_through[open.slot()];
        if *missing < search.len() {
            if let Some(closer) = open.end(&search[start..], block_end - start, &self.open) {
                self.html_text_end = start + closer.end;
                self.html_block_end = start + closer.html_block_end;
                return self.html_text_end.min(block_end);
            }
            *missing = search.len();
        }
        // An unmatched opener in prose is literal. Raw text in an HTML
        // block cannot extend past that block without a closing delimiter.
        if in_html {
            block_end
        } else {
            start
        }
    }

    /// Skip non-element HTML text in both picture and file extraction. Only
    /// raw HTML blocks can open a span that continues beyond this paragraph.
    pub(super) fn skip_html_text(
        &mut self,
        reply: &[u8],
        block_end: usize,
        i: usize,
        in_html: bool,
        include_links: bool,
    ) -> Option<usize> {
        if i < self.html_text_end {
            return Some(self.html_text_end.min(block_end));
        }
        let text = &reply[..block_end];
        if text[i] != b'<' || (!in_html && is_escaped(text, i)) {
            return None;
        }
        let rest = &text[i..];
        let search = if in_html { reply } else { text };
        if rest.starts_with(b"<!--") {
            // `<!-->` is a whole comment.
            return Some(self.skip_raw_text(search, block_end, i + 2, HtmlText::Comment, in_html));
        }
        if rest.starts_with(b"<?") {
            return Some(self.skip_raw_text(
                search,
                block_end,
                i + 2,
                HtmlText::Instruction,
                in_html,
            ));
        }
        if rest.starts_with(b"<![CDATA[") {
            return Some(self.skip_raw_text(search, block_end, i + 9, HtmlText::Cdata, in_html));
        }
        if !rest.get(1).is_some_and(u8::is_ascii_alphabetic) {
            return None;
        }
        // Only the file extractor needs the destination of a URI autolink.
        if let Some(len) = uri_autolink(rest) {
            return (!include_links).then_some(i + len);
        }
        let Some(len) = html_tag_len(rest) else {
            // In an HTML block a browser also accepts adjacent quoted attributes.
            // Outside one, comparison text like `i <img width` is not a tag.
            if in_html && !include_links && is_img_tag_start(rest) {
                return None;
            }
            return Some(i + 1);
        };
        let name_end = 1 + rest[1..len]
            .iter()
            .position(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))?;
        let name = &rest[1..name_end];
        if name.eq_ignore_ascii_case(b"img") || (include_links && name.eq_ignore_ascii_case(b"a")) {
            return None;
        }
        if !rest[..len].ends_with(b"/>") {
            if let Some(index) = raw_text_tags().position(|tag| name.eq_ignore_ascii_case(tag)) {
                let opener = if self.raw_block_start == Some(i) {
                    if starts_sentence(&rest[len..]) {
                        RawOpener::Sentence
                    } else {
                        RawOpener::Block
                    }
                } else if in_html
                    && RAW_BLOCK_TAGS
                        .iter()
                        .any(|tag| name.eq_ignore_ascii_case(tag))
                {
                    // A raw element inside another HTML block still owns its text.
                    RawOpener::Block
                } else {
                    RawOpener::Other
                };
                return Some(self.skip_raw_text(
                    search,
                    block_end,
                    i + len,
                    HtmlText::Element(index, opener),
                    in_html,
                ));
            }
        }
        Some(i + len)
    }
}

// Unlike <pre>, these elements hold text, not child tags. Only the first
// group also starts a CommonMark type 1 block.
const RAW_BLOCK_TAGS: &[&[u8]] = &[b"script", b"style", b"textarea"];
const OTHER_RAW_TEXT_TAGS: &[&[u8]] = &[b"title", b"iframe", b"xmp", b"noembed", b"noframes"];

fn raw_text_tags() -> impl Iterator<Item = &'static [u8]> {
    RAW_BLOCK_TAGS.iter().chain(OTHER_RAW_TEXT_TAGS).copied()
}

/// CommonMark URI autolinks can contain quotes, but not spaces or angle brackets.
pub(super) fn uri_autolink(rest: &[u8]) -> Option<usize> {
    static URI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?-u)^<[a-zA-Z][a-zA-Z0-9+.-]{1,31}:[^\x00-\x20<>]*>")
            .expect("static URI autolink regex is valid")
    });
    URI.find(rest).map(|link| link.end())
}

pub(super) fn html_tag_len(rest: &[u8]) -> Option<usize> {
    HTML_TAG_RE
        .find(&rest[..rest.len().min(MAX_HTML_TAG_BYTES)])
        .map(|tag| tag.end())
}

/// Whether the text after a tag looks like prose about that tag, as in
/// `<script> is set here.`.
fn starts_sentence(after_tag: &[u8]) -> bool {
    let text = skip_blanks(after_tag);
    text.len() < after_tag.len() && !matches!(text.first(), None | Some(b'\r' | b'\n'))
}

/// A fence directly after a sentence introduces an example only if it
/// closes in the same container. Otherwise it belongs to the raw text.
fn starts_with_unclosed_fence(bytes: &[u8], containers: &Containers) -> bool {
    let mut fence = None;
    let mut pos = 0;
    while pos < bytes.len() {
        let end = next_line_end(bytes, pos);
        let (line, _) = Line::enter(&bytes[pos..end], containers);
        pos = advance_past_newline(bytes, end);
        if line.text.is_empty() {
            continue;
        }
        if let Some((ch, len)) = fence {
            if !line.is_code() && is_closing_fence(line.text, ch, len) {
                return false;
            }
        } else {
            fence = opening_fence(line.text);
            if line.is_code() || fence.is_none() {
                return false;
            }
        }
    }
    fence.is_some()
}

/// What the opening tag of a raw text element is to the Markdown around it. That
/// decides which closing tags after its paragraph or HTML block are examples.
#[derive(Clone, Copy)]
enum RawOpener {
    /// It starts a `<script>`, `<style>` or `<textarea>` block. Only a closing
    /// tag ends that (CommonMark §4.6), so fences in there are raw text.
    Block,
    /// The same, but it reads like a sentence. The code after it is code.
    Sentence,
    /// Any other. A blank line ends the HTML block around it, if there is one,
    /// and what follows is Markdown.
    Other,
}

impl RawOpener {
    const COUNT: usize = 3;
}

enum HtmlText {
    Comment,
    Instruction,
    Cdata,
    Element(usize, RawOpener),
}

/// The delimiter that ends an [`HtmlText`].
struct HtmlCloser {
    end: usize,
    /// Where the HTML block that a closing tag in a later block is in ends, or
    /// just `end`.
    html_block_end: usize,
}

impl HtmlText {
    const COUNT: usize = 3 + (RAW_BLOCK_TAGS.len() + OTHER_RAW_TEXT_TAGS.len()) * RawOpener::COUNT;

    fn slot(&self) -> usize {
        match self {
            Self::Comment => 0,
            Self::Instruction => 1,
            Self::Cdata => 2,
            Self::Element(index, opener) => 3 + index * RawOpener::COUNT + *opener as usize,
        }
    }

    fn end(&self, bytes: &[u8], block_end: usize, containers: &Containers) -> Option<HtmlCloser> {
        let closer = |end| HtmlCloser {
            end,
            html_block_end: end,
        };
        let delimited = |end: &[u8]| find_subslice(bytes, end).map(|pos| closer(pos + end.len()));
        match self {
            Self::Comment => delimited(b"-->"),
            Self::Instruction => delimited(b"?>"),
            Self::Cdata => delimited(b"]]>"),
            Self::Element(index, opener) => {
                let name = raw_text_tags().nth(*index)?;
                let mut examples = None;
                let later = &bytes[block_end..];
                let mut offset = 0;
                while let Some(pos) = find_subslice(&bytes[offset..], b"</") {
                    offset += pos + 2;
                    let rest = &bytes[offset..];
                    if rest.len() > name.len()
                        && rest[..name.len()].eq_ignore_ascii_case(name)
                        && (rest[name.len()].is_ascii_whitespace()
                            || matches!(rest[name.len()], b'>' | b'/'))
                    {
                        if let Some(end) = tag_end(rest, name.len()) {
                            let start = offset - 2;
                            let mut closer = closer(offset + end);
                            if start >= block_end {
                                let examples = examples.get_or_insert_with(|| {
                                    let kind = if matches!(opener, RawOpener::Sentence)
                                        && starts_with_unclosed_fence(later, containers)
                                    {
                                        RawOpener::Block
                                    } else {
                                        *opener
                                    };
                                    CodeExamples::new(kind, containers)
                                });
                                if examples.contains(later, start - block_end) {
                                    continue;
                                }
                                if examples.kind == BlockKind::Html {
                                    closer.html_block_end = block_end + examples.end;
                                }
                            }
                            return Some(closer);
                        }
                    }
                }
                None
            }
        }
    }
}

/// Look ahead only when a possible raw-text terminator is in a later block.
/// A closing tag shown in code cannot turn intervening prose into raw HTML.
/// Candidates arrive in order, so scan each block once.
struct CodeExamples {
    opener: RawOpener,
    blocks: Blocks,
    /// The kind of the last block and where it ends.
    kind: BlockKind,
    end: usize,
    /// How far that block was searched for code spans, and where the last one
    /// ends.
    pos: usize,
    span_end: usize,
    spans: CodeSpans,
}

impl CodeExamples {
    fn new(opener: RawOpener, containers: &Containers) -> Self {
        Self {
            opener,
            blocks: Blocks {
                open: containers.clone(),
                in_raw_block: !matches!(opener, RawOpener::Other),
                ..Blocks::default()
            },
            kind: BlockKind::NoText,
            end: 0,
            pos: 0,
            span_end: 0,
            spans: CodeSpans::default(),
        }
    }

    /// Whether the closing tag at `at` is in code.
    fn contains(&mut self, bytes: &[u8], at: usize) -> bool {
        while self.end <= at {
            self.pos = self.end;
            self.spans.reset();
            self.kind = if matches!(self.opener, RawOpener::Block) {
                // Raw text has no Markdown blocks. Only a closing tag that is
                // quoted within its own line is an example.
                self.end = advance_past_newline(bytes, next_line_end(bytes, self.pos));
                BlockKind::Markdown
            } else {
                self.blocks.enter(bytes, self.pos, &mut self.end)
            };
        }
        match self.kind {
            BlockKind::NoText => return true,
            BlockKind::Html => return false,
            BlockKind::Markdown => {}
        }
        while self.pos < at {
            if bytes[self.pos] != b'`' {
                self.pos += 1;
            } else if self
                .spans
                .advance(&bytes[..self.end], &mut self.pos)
                .is_some()
            {
                self.span_end = self.pos;
            }
        }
        at < self.span_end
    }
}

/// Find the closing `>` without treating quoted attribute values as markup.
fn tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote = None;
    for (pos, &b) in bytes
        .iter()
        .take(MAX_HTML_TAG_BYTES)
        .enumerate()
        .skip(start)
    {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if matches!(b, b'\'' | b'"') => quote = Some(b),
            None if b == b'>' => return Some(pos + 1),
            None if b == b'<' => return None,
            None => {}
        }
    }
    None
}

/// What is left of a line inside of its quotes and list items.
struct Line<'a> {
    /// The column where the content of the innermost of them starts.
    col: usize,
    /// The text after the indentation in there, and its column.
    text: &'a [u8],
    text_col: usize,
}

impl<'a> Line<'a> {
    /// Goes into the `open` containers that `line` is in. Returns what is left
    /// of the line and how many quotes and items those are.
    fn enter(line: &'a [u8], open: &Containers) -> (Self, (usize, usize)) {
        let mut line = Self {
            col: 0,
            text: skip_blanks(line),
            text_col: text_column(line, 0),
        };
        let (mut quotes, mut items) = (0, 0);
        loop {
            match open.items.get(items) {
                Some(item) if item.quotes == quotes => {
                    if line.indent() < item.width {
                        break;
                    }
                    line.col += item.width;
                    items += 1;
                }
                _ if quotes < open.quotes && line.skip_quote_marker() => quotes += 1,
                _ => break,
            }
        }
        if line.text.is_empty() {
            // A blank line needs no indentation to be in an item.
            items = open.items.partition_point(|item| item.quotes <= quotes);
        }
        (line, (quotes, items))
    }

    fn indent(&self) -> usize {
        self.text_col - self.col
    }

    /// Whether the text is indented like code.
    fn is_code(&self) -> bool {
        self.indent() >= 4
    }

    /// Moves past the first `len` bytes of the text and the blanks after them.
    fn skip(&mut self, len: usize) {
        let rest = &self.text[len..];
        self.col = self.text_col + len;
        self.text_col = text_column(rest, self.col);
        self.text = skip_blanks(rest);
    }

    /// Moves past a `>` and the one blank that belongs to it.
    fn skip_quote_marker(&mut self) -> bool {
        let is_quote = !self.is_code() && self.text.first() == Some(&b'>');
        if is_quote {
            self.skip(1);
            self.col += self.indent().min(1);
        }
        is_quote
    }

    /// Moves past the markers of new quotes and list items and adds those to
    /// `open`. Returns whether the text in there is a thematic break.
    fn open_containers(&mut self, open: &mut Containers) -> bool {
        let mut last_marker = None;
        while !self.is_code() {
            if self.skip_quote_marker() {
                open.quotes += 1;
                last_marker = None;
                continue;
            }
            // After a list marker of its own kind it cannot be a break, as the
            // text before was none. Skipping it keeps this linear.
            let marker = self.text.first();
            if marker != last_marker && is_thematic_break(self.text) {
                return true;
            }
            let Some(marker_len) = list_marker_len(self.text) else {
                break;
            };
            last_marker = marker;
            let outer_col = self.col;
            self.skip(marker_len);
            let mut width = self.text_col - outer_col;
            if self.text.is_empty() || self.indent() > 4 {
                // An empty item, or one that starts with indented code.
                width = self.col + 1 - outer_col;
            }
            self.col = self.text_col.min(outer_col + width);
            open.items.push(OpenItem {
                quotes: open.quotes,
                width,
            });
        }
        false
    }

    /// Whether the line goes on with the open paragraph. `inside` tells whether
    /// it is in all of the containers around that paragraph.
    fn continues_paragraph(&self, inside: bool) -> bool {
        if self.text.is_empty() {
            return false;
        }
        if self.is_code() {
            return true;
        }
        if starts_block(self.text) {
            return false;
        }
        let marker_len = list_marker_len(self.text);
        if !inside {
            // Text left of an item or outside of a quote still goes on with the
            // paragraph in there (CommonMark §5.1, §5.2).
            return marker_len.is_none();
        }
        !is_setext_underline(self.text)
            && !marker_len.is_some_and(|len| item_interrupts_paragraph(self.text, len))
    }
}

/// Whether the list item in `text` can start right after paragraph text: it
/// must not be empty, and its number, if it has one, must be 1 (CommonMark §5.2).
fn item_interrupts_paragraph(text: &[u8], marker_len: usize) -> bool {
    let number = &text[..marker_len - 1];
    let from_one = number
        .strip_suffix(b"1")
        .is_some_and(|zeros| zeros.iter().all(|&b| b == b'0'));
    (number.is_empty() || from_one) && !skip_blanks(&text[marker_len..]).is_empty()
}

/// Whether `text`, right after paragraph text, makes a heading of it (`===`).
fn is_setext_underline(text: &[u8]) -> bool {
    let ch = text[0];
    let underline = text.trim_ascii_end();
    matches!(ch, b'=' | b'-') && underline.iter().all(|&b| b == ch)
}

/// Whether `text` is a thematic break (`---`, `* * *`).
fn is_thematic_break(text: &[u8]) -> bool {
    let Some(&ch @ (b'*' | b'-' | b'_')) = text.first() else {
        return false;
    };
    let mut count = 0;
    for &b in text {
        if b == ch {
            count += 1;
        } else if b != b' ' && b != b'\t' {
            return false;
        }
    }
    count >= 3
}

/// Whether `text` is a heading (`# Title`).
fn is_heading(text: &[u8]) -> bool {
    let level = count_byte_run(text, 0, b'#');
    (1..=6).contains(&level) && matches!(text.get(level), None | Some(b' ' | b'\t'))
}

/// Whether `text` is a heading or a thematic break. Those end a paragraph and do
/// not open one.
fn is_heading_or_break(text: &[u8]) -> bool {
    is_heading(text) || is_thematic_break(text)
}

/// Whether `text` starts a new block even right after paragraph text, other
/// than a list item, which depends on where the paragraph is.
fn starts_block(text: &[u8]) -> bool {
    text.first() == Some(&b'>')
        || is_heading_or_break(text)
        || opening_fence(text).is_some()
        || HtmlBlock::interrupts_paragraph(text)
}

/// The tags that start an HTML block wherever they start a line (CommonMark
/// §4.6, start condition 6).
static HTML_BLOCK_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?xi-u)^</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col
        |colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame
        |frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav
        |noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th
        |thead|title|tr|track|ul)(?:[\x20\t]|/?>|$)",
    )
    .expect("static HTML block tag regex is valid")
});

/// A complete tag, shared by inline parsing and HTML block start condition 7.
static HTML_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?xi-u)^<(?:
            /[a-z][a-z0-9-]*[\x20\t\r\n]*
            |[a-z][a-z0-9-]*
             (?:[\x20\t\r\n]+[a-z_:][a-z0-9_.:-]*
                (?:[\x20\t\r\n]*=[\x20\t\r\n]*(?:[^\x20\t\r\n"'=<>`]+|'[^']*'|"[^"]*"))?)*
             [\x20\t\r\n]*/?
        )>"#,
    )
    .expect("static HTML tag regex is valid")
});

/// An open HTML block.
enum HtmlBlock {
    /// Goes on up to a blank line.
    ToBlankLine,
    /// Goes on up to a line with one of `ends` in it, blank lines included.
    ToEnd {
        ends: &'static [&'static [u8]],
        ended: bool,
        stop_at_blank: bool,
    },
}

impl HtmlBlock {
    fn type_one_tags() -> impl Iterator<Item = &'static [u8]> {
        std::iter::once(b"pre".as_slice()).chain(RAW_BLOCK_TAGS.iter().copied())
    }

    /// The HTML block that `text` starts when no paragraph is open.
    fn start(text: &[u8]) -> Option<Self> {
        if text.first() != Some(&b'<') {
            return None;
        }
        if let Some(ends) = Self::ends(text) {
            // Raw text continues past a blank line only up to a real closing
            // tag. Let skip_raw_text distinguish that from an example in code.
            let stop_at_blank = RAW_BLOCK_TAGS.iter().any(|tag| {
                text.get(1..=tag.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(tag))
            }) && html_tag_len(text).is_some();
            let ended = contains_any(text, ends);
            return Some(Self::ToEnd {
                ends,
                ended,
                stop_at_blank,
            });
        }
        // Type 7 excludes these opening names even with an immediate
        // `/>` (the spelling that does not already match type 1).
        if Self::type_one_tags().any(|tag| {
            text.get(1 + tag.len()) == Some(&b'/') && text[1..=tag.len()].eq_ignore_ascii_case(tag)
        }) {
            return None;
        }
        (HTML_BLOCK_TAG_RE.is_match(text)
            || HTML_TAG_RE
                .find(text)
                .is_some_and(|tag| skip_blanks(&text[tag.end()..]).is_empty()))
        .then_some(Self::ToBlankLine)
    }

    /// Whether this is a `<script>`, `<style>` or `<textarea>` block.
    fn is_raw_text(&self) -> bool {
        matches!(
            self,
            Self::ToEnd {
                stop_at_blank: true,
                ..
            }
        )
    }

    fn interrupts_paragraph(text: &[u8]) -> bool {
        text.first() == Some(&b'<')
            && (Self::ends(text).is_some() || HTML_BLOCK_TAG_RE.is_match(text))
    }

    /// What ends the block that `text` starts, unless a blank line does (start
    /// conditions 1 to 5).
    fn ends(text: &[u8]) -> Option<&'static [&'static [u8]]> {
        if text.starts_with(b"<!--") {
            Some(&[b"-->"])
        } else if text.starts_with(b"<?") {
            Some(&[b"?>"])
        } else if text.starts_with(b"<![CDATA[") {
            Some(&[b"]]>"])
        } else if text.starts_with(b"<!") && text.get(2).is_some_and(u8::is_ascii_alphabetic) {
            Some(&[b">"])
        } else if Self::type_one_tags().any(|tag| {
            text.len() > tag.len()
                && text[1..=tag.len()].eq_ignore_ascii_case(tag)
                && matches!(text.get(1 + tag.len()), None | Some(b' ' | b'\t' | b'>'))
        }) {
            Some(&[b"</pre>", b"</script>", b"</style>", b"</textarea>"])
        } else {
            None
        }
    }

    /// Whether the next line in the same quotes and list items, `text`, is still
    /// in the block.
    fn goes_on(&mut self, text: &[u8]) -> bool {
        match self {
            Self::ToBlankLine => !text.is_empty(),
            Self::ToEnd { ended: true, .. } => false,
            Self::ToEnd {
                stop_at_blank: true,
                ..
            } if text.is_empty() => false,
            Self::ToEnd { ends, ended, .. } => {
                *ended = contains_any(text, ends);
                true
            }
        }
    }
}

fn contains_any(text: &[u8], needles: &[&[u8]]) -> bool {
    needles
        .iter()
        .any(|needle| contains_ascii_case_insensitive(text, needle))
}

/// The end of the last line of the block of text whose first line ends at `end`:
/// `goes_on` tells for each line after it whether it is still in there.
fn find_text_end(bytes: &[u8], mut end: usize, mut goes_on: impl FnMut(&[u8]) -> bool) -> usize {
    while end < bytes.len() {
        let start = advance_past_newline(bytes, end);
        let next_end = next_line_end(bytes, start);
        if !goes_on(&bytes[start..next_end]) {
            return start;
        }
        end = next_end;
    }
    end
}

/// Per-block cache of backtick run lengths with no matching closer.
#[derive(Default)]
pub(super) struct CodeSpans {
    missing: u64,
    long: Vec<usize>,
}

impl CodeSpans {
    pub(super) fn reset(&mut self) {
        self.missing = 0;
        self.long.clear();
    }

    /// Consume an escaped tick, a literal run or a complete span. Only a
    /// complete span has a content range, excluding both delimiters.
    pub(super) fn advance(
        &mut self,
        text: &[u8],
        pos: &mut usize,
    ) -> Option<std::ops::Range<usize>> {
        if is_escaped(text, *pos) {
            *pos += 1;
            return None;
        }
        let run = count_byte_run(text, *pos, b'`');
        *pos += run;
        let known_missing = if run < 64 {
            self.missing & (1 << run) != 0
        } else {
            self.long.contains(&run)
        };
        if known_missing {
            return None;
        }
        if let Some(end) = find_closing_backtick_run(text, *pos, run) {
            let content = *pos..end - run;
            *pos = end;
            return Some(content);
        }
        if run < 64 {
            self.missing |= 1 << run;
        } else {
            self.long.push(run);
        }
        None
    }
}

/// The end of the next run of exactly `target_len` backticks. `bytes` ends with
/// the paragraph.
fn find_closing_backtick_run(bytes: &[u8], mut i: usize, target_len: usize) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let run = count_byte_run(bytes, i, b'`');
        i += run;
        if run == target_len {
            return Some(i);
        }
    }
    None
}

pub(super) fn is_escaped(bytes: &[u8], pos: usize) -> bool {
    let mut backslashes = 0usize;
    let mut idx = pos;
    while idx > 0 && bytes[idx - 1] == b'\\' {
        backslashes += 1;
        idx -= 1;
    }
    backslashes % 2 == 1
}

enum MdImageParse {
    Found { dest: String, next: usize },
    NotImage,
}

const MAX_ALT_SCAN_BYTES: usize = 2048;
const MAX_BRACKET_DEPTH: usize = 8;
const MAX_PAREN_DEPTH: usize = 8;
const MAX_TITLE_SCAN_BYTES: usize = 1024;

fn has_plausible_local_path_prefix(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first == b'/' {
        return true;
    }
    if first == b'\\' && bytes.get(1) == Some(&b'/') {
        return true;
    }
    if first.is_ascii_alphabetic() {
        if bytes.get(1) == Some(&b':') && matches!(bytes.get(2), Some(b'/' | b'\\')) {
            return true;
        }
        if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"file://") {
            return true;
        }
    }
    false
}

/// Parses the picture at `bang_pos`. `markdown` ends with the paragraph. `web`
/// is that of [`any_image_dest`].
fn parse_markdown_image(
    markdown: &str,
    bang_pos: usize,
    web: bool,
    cursors: &mut ScanCursors,
) -> MdImageParse {
    let bytes = markdown.as_bytes();
    let len = bytes.len();
    debug_assert!(bang_pos + 1 < len && bytes[bang_pos] == b'!' && bytes[bang_pos + 1] == b'[');

    // 1. Scan balanced alt text `[...]`.
    let mut i = bang_pos + 2;
    let scan_limit = len.min(i.saturating_add(MAX_ALT_SCAN_BYTES));
    match cursors
        .next_close_bracket
        .next_at_or_after(bytes, i, |b| b == b']')
    {
        None => return MdImageParse::NotImage,
        Some(pos) if pos >= scan_limit => return MdImageParse::NotImage,
        Some(_) => {}
    }
    let mut bracket_depth = 1usize;
    while i < scan_limit {
        match bytes[i] {
            b'\\' if i + 1 < len => {
                i += 2;
            }
            b'[' => {
                bracket_depth += 1;
                if bracket_depth > MAX_BRACKET_DEPTH {
                    return MdImageParse::NotImage;
                }
                i += 1;
            }
            b']' => {
                bracket_depth -= 1;
                if bracket_depth == 0 {
                    break;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if bracket_depth != 0 {
        return MdImageParse::NotImage;
    }
    // `bytes[i] == b']'`; must be immediately followed by `(`.
    let open_paren = i + 1;
    if open_paren >= len || bytes[open_paren] != b'(' {
        return MdImageParse::NotImage;
    }

    // 2. Skip optional whitespace (at most one newline).
    let mut p = skip_spaces_and_one_newline(bytes, open_paren + 1);
    if p >= len {
        return MdImageParse::NotImage;
    }

    // 3. Parse destination (either `<...>` or bare destination with balanced parens).
    let (raw_dest, after_dest) = if bytes[p] == b'<' {
        let start = p + 1;
        if start >= len || !(web || has_plausible_local_path_prefix(&bytes[start..])) {
            return MdImageParse::NotImage;
        }
        let Some(gt_pos) = cursors
            .next_gt
            .next_at_or_after(bytes, start, |b| b == b'>')
        else {
            return MdImageParse::NotImage;
        };
        if gt_pos - start > MAX_PATH_LEN {
            return MdImageParse::NotImage;
        }
        let dest_limit = len.min(start.saturating_add(MAX_PATH_LEN));
        let mut j = start;
        let mut found_end = None;
        while j < len {
            match bytes[j] {
                b'\\' if j + 1 < len => {
                    if j + 2 > dest_limit {
                        return MdImageParse::NotImage;
                    }
                    j += 2;
                }
                b'>' => {
                    found_end = Some(j);
                    break;
                }
                b'\n' | b'\r' | b'<' => return MdImageParse::NotImage,
                _ => {
                    if j + 1 > dest_limit {
                        return MdImageParse::NotImage;
                    }
                    j += 1;
                }
            }
        }
        let Some(end) = found_end else {
            return MdImageParse::NotImage;
        };
        (&markdown[start..end], end + 1)
    } else {
        let start = p;
        if !(web || has_plausible_local_path_prefix(&bytes[start..])) {
            return MdImageParse::NotImage;
        }
        let Some(term_pos) = cursors.next_bare_term.next_at_or_after(bytes, start, |b| {
            matches!(b, b')' | b' ' | b'\t' | b'\n' | b'\r') || b < 0x20 || b == 0x7F
        }) else {
            return MdImageParse::NotImage;
        };
        if term_pos - start > MAX_PATH_LEN {
            return MdImageParse::NotImage;
        }
        let dest_limit = len.min(start.saturating_add(MAX_PATH_LEN));
        let mut j = start;
        let mut paren_depth = 0usize;
        while j < len {
            match bytes[j] {
                b'\\' if j + 1 < len && bytes[j + 1].is_ascii_punctuation() => {
                    if j + 2 > dest_limit {
                        return MdImageParse::NotImage;
                    }
                    j += 2;
                }
                b'(' => {
                    paren_depth += 1;
                    if paren_depth > MAX_PAREN_DEPTH || j + 1 > dest_limit {
                        return MdImageParse::NotImage;
                    }
                    j += 1;
                }
                b')' => {
                    if paren_depth == 0 {
                        break;
                    }
                    paren_depth -= 1;
                    if j + 1 > dest_limit {
                        return MdImageParse::NotImage;
                    }
                    j += 1;
                }
                b' ' | b'\t' | b'\n' | b'\r' => break,
                b if b < 0x20 || b == 0x7F => return MdImageParse::NotImage,
                _ => {
                    if j + 1 > dest_limit {
                        return MdImageParse::NotImage;
                    }
                    j += 1;
                }
            }
        }
        if paren_depth != 0 || j == start {
            return MdImageParse::NotImage;
        }
        (&markdown[start..j], j)
    };

    // 4. Optional whitespace + optional title (`"..."`, `'...'`, `(...)`) + `)`.
    p = skip_spaces_and_one_newline(bytes, after_dest);
    if p >= len {
        return MdImageParse::NotImage;
    }
    if bytes[p] != b')' {
        // Must have had whitespace separating destination from title.
        if p == after_dest {
            return MdImageParse::NotImage;
        }
        let close_delim = match bytes[p] {
            b'"' => b'"',
            b'\'' => b'\'',
            b'(' => b')',
            _ => return MdImageParse::NotImage,
        };
        p += 1;
        let title_limit = len.min(p.saturating_add(MAX_TITLE_SCAN_BYTES));
        let mut closed = false;
        while p < title_limit {
            if bytes[p] == b'\\' && p + 1 < title_limit {
                p += 2;
                continue;
            }
            if bytes[p] == close_delim {
                p += 1;
                closed = true;
                break;
            }
            p += 1;
        }
        if !closed {
            return MdImageParse::NotImage;
        }
        p = skip_spaces_and_one_newline(bytes, p);
        if p >= len || bytes[p] != b')' {
            return MdImageParse::NotImage;
        }
    }

    MdImageParse::Found {
        dest: unescape_markdown_dest(raw_dest, web),
        next: p + 1,
    }
}

fn skip_spaces_and_one_newline(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'\r' {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'\n' {
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
    }
    i
}

fn unescape_markdown_dest(raw: &str, entities: bool) -> String {
    if !raw.contains('\\') && !(entities && raw.contains('&')) {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_punctuation() {
            out.push(bytes[i + 1] as char);
            i += 2;
        } else if let Some((decoded, next)) = entity_at(raw, i).filter(|_| entities) {
            out.push(decoded);
            i = next;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_img_tag_start(slice: &[u8]) -> bool {
    if slice.len() < 5 || slice[0] != b'<' {
        return false;
    }
    if !slice[1..4].eq_ignore_ascii_case(b"img") {
        return false;
    }
    matches!(slice[4], b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>')
}

enum HtmlImgParse {
    Found { src: Option<String>, next: usize },
    NotTag,
}

const MAX_HTML_TAG_BYTES: usize = 8192;

/// Parses the `<img>` tag at `lt_pos`. `markdown` ends with the block it is in.
fn parse_html_img_tag(markdown: &str, lt_pos: usize, cursors: &mut ScanCursors) -> HtmlImgParse {
    let bytes = markdown.as_bytes();
    let len = bytes.len();
    let scan_limit = len.min(lt_pos.saturating_add(MAX_HTML_TAG_BYTES));
    let mut i = lt_pos + 4; // right after `<img`
    match cursors.next_gt.next_at_or_after(bytes, i, |b| b == b'>') {
        None => return HtmlImgParse::NotTag,
        Some(gt_pos) if gt_pos >= scan_limit => return HtmlImgParse::NotTag,
        Some(_) => {}
    }
    let mut src: Option<String> = None;

    while i < scan_limit {
        // Skip whitespace and self-closing `/`.
        while i < scan_limit && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'/') {
            i += 1;
        }
        if i >= scan_limit {
            break;
        }
        if bytes[i] == b'>' {
            return HtmlImgParse::Found { src, next: i + 1 };
        }
        if bytes[i] == b'<' {
            return HtmlImgParse::NotTag;
        }

        // Read attribute name.
        let name_start = i;
        while i < scan_limit
            && !matches!(
                bytes[i],
                b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'>' | b'<' | b'/' | b'"' | b'\''
            )
        {
            i += 1;
        }
        if i >= scan_limit {
            return HtmlImgParse::NotTag;
        }
        let attr_name = &markdown[name_start..i];
        if attr_name.is_empty() {
            if bytes[i] == b'<' {
                return HtmlImgParse::NotTag;
            }
            i += 1;
            continue;
        }

        // Skip whitespace before `=`.
        let mut j = i;
        while j < scan_limit && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r') {
            j += 1;
        }
        if j < scan_limit && bytes[j] == b'<' {
            return HtmlImgParse::NotTag;
        }
        if j >= scan_limit || bytes[j] != b'=' {
            i = j;
            continue;
        }
        // Consume `=` and whitespace after it.
        i = j + 1;
        while i < scan_limit && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= scan_limit {
            break;
        }
        if bytes[i] == b'<' {
            return HtmlImgParse::NotTag;
        }

        let raw_val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let val_start = i + 1;
            let mut k = val_start;
            while k < scan_limit && bytes[k] != quote {
                k += 1;
            }
            if k >= scan_limit {
                return HtmlImgParse::NotTag;
            }
            i = k + 1;
            &markdown[val_start..k]
        } else {
            let val_start = i;
            while i < scan_limit && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'<')
            {
                i += 1;
            }
            if i >= scan_limit || bytes[i] == b'<' {
                return HtmlImgParse::NotTag;
            }
            &markdown[val_start..i]
        };

        if src.is_none() && attr_name.eq_ignore_ascii_case("src") {
            src = Some(decode_html_entities(raw_val));
        }
    }

    HtmlImgParse::NotTag
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some((decoded, next)) = entity_at(input, i) {
            out.push(decoded);
            i = next;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// What the entity at `i` stands for, and where it ends.
fn entity_at(input: &str, i: usize) -> Option<(char, usize)> {
    let rest = input[i..].strip_prefix('&')?;
    let end = rest.bytes().take(12).position(|b| b == b';')?;
    Some((decode_one_entity(&rest[..end])?, i + end + 2))
}

fn decode_one_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            let code = u32::from_str_radix(&entity[2..], 16).ok()?;
            char::from_u32(code).filter(|&c| c != '\0')
        }
        _ if entity.starts_with('#') => {
            let code = entity[1..].parse::<u32>().ok()?;
            char::from_u32(code).filter(|&c| c != '\0')
        }
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_slash_windows_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':'
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The local paths that [`ReplyImage::is_shown_in`] finds in `markdown`.
    fn extract_local_image_paths(markdown: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        any_image_dest(markdown, false, |dest| {
            out.extend(normalize_local_image_path(dest));
            false
        });
        out
    }

    fn shows(reply: &str, image: &str) -> bool {
        ReplyImage::parse(image).unwrap().is_shown_in(reply)
    }

    #[test]
    fn a_web_image_is_shown_only_under_its_exact_address_and_outside_code() {
        let reply = r#"
![a](https://example.com/a.png) ![b](<https://example.com/b (1).png> "Title")
![query](https://example.com/c?x=1&amp;y=2) ![both](https://example.com/d?x=1&y=2)
![escaped](https://example.com/e\_f.png) ![twice](https://example.com/g?x&amp;amp;y)
[![badge](https://example.com/badge.svg?a=(b))](https://example.com/link)
<img alt="h" src=" https://example.com/h.png?x=1&#38;y=2 ">
![upper](HTTPS://Example.com/I.png) ![relative](j.png "![k](https://example.com/k.png)")

`![code](https://example.com/code.png)`
<!-- ![comment](https://example.com/comment.png) <img src="https://example.com/comment.png"> -->
\![not an image](https://example.com/bang.png)
```
![fence](https://example.com/fence.png)
<img src="https://example.com/fence.png">
```

    ![indented](https://example.com/indented.png)
"#;
        for shown in [
            "https://example.com/a.png",
            " https://example.com/a.png\n",
            "https://example.com/b (1).png",
            "https://example.com/c?x=1&y=2",
            "https://example.com/d?x=1&y=2",
            "https://example.com/e_f.png",
            "https://example.com/g?x&amp;y",
            "https://example.com/badge.svg?a=(b)",
            "https://example.com/h.png?x=1&y=2",
            "HTTPS://Example.com/I.png",
        ] {
            assert!(shows(reply, shown), "{shown}");
        }
        for other in [
            "https://example.com/",
            "https://example.com/a",
            "https://example.com/a.png?",
            "https://example.com/a.png#x",
            "https://example.com:443/a.png",
            "https://example.com/c?x=1&amp;y=2",
            "https://example.com/g?x&y",
            "https://example.com/i.png",
            "https://example.com/k.png",
            "https://example.com/link",
            "https://example.com/code.png",
            "https://example.com/comment.png",
            "https://example.com/bang.png",
            "https://example.com/fence.png",
            "https://example.com/indented.png",
        ] {
            assert!(!shows(reply, other), "{other}");
        }
    }

    #[test]
    fn a_path_and_an_address_never_stand_for_each_other() {
        let reply =
            "![a](/tmp/a.png) ![b](https://example.com/tmp/b.png) ![c](http://example.com/c.png)";
        assert!(shows(reply, "/tmp/a.png"));
        assert!(shows(reply, "https://example.com/tmp/b.png"));
        assert!(!shows(reply, "/tmp/b.png"));
        assert!(!shows(reply, "https://example.com/tmp/a.png"));
        assert!(!shows(reply, "https://example.com/c.png"));
        assert!(ReplyImage::parse("http://example.com/c.png").is_none());
    }

    #[test]
    fn extracts_markdown_and_html_images_while_skipping_code_and_comments() {
        let md = r#"
Here is the screenshot:
![Login screen](/tmp/shot-1.png)
![With title](/var/tmp/shot-2.jpg "Chart title")
![With spaces](</tmp/my folder/shot (3).webp>)
![Nested [v2] alt](file:///tmp/my%20file.png)
<img src="/tmp/html-shot.png" alt="HTML shot" width="400" />
<IMG alt="cap" SRC='/tmp/a&amp;b.gif'>

Must ignore everything below:
`![inline code](/tmp/ignore-inline.png)`
``<img src="/tmp/ignore-inline-html.png">``
<!-- <img src="/tmp/ignore-comment.png"> -->
\! [not escaped space](/tmp/ignore-space.png)
\![escaped bang](/tmp/ignore-escaped.png)
```markdown
![in fenced backticks](/tmp/ignore-fence-1.png)
<img src="/tmp/ignore-fence-2.png">
```
~~~html
<img src="/tmp/ignore-tilde.png">
~~~
> ```
> ![in quoted fence](/tmp/ignore-quoted-fence.png)
> ```
![remote](https://example.com/a.png)
![relative](relative/shot.png)
![traversal](/tmp/a/../etc/passwd)
![remote file](file://evil.example/share/shot.png)
"#;

        let got = extract_local_image_paths(md);
        let expected: Vec<PathBuf> = vec![
            PathBuf::from("/tmp/shot-1.png"),
            PathBuf::from("/var/tmp/shot-2.jpg"),
            PathBuf::from("/tmp/my folder/shot (3).webp"),
            PathBuf::from("/tmp/my file.png"),
            PathBuf::from("/tmp/html-shot.png"),
            PathBuf::from("/tmp/a&b.gif"),
        ];
        assert_eq!(got, expected);
    }

    #[test]
    fn escaped_backslash_before_bang_still_parses_image() {
        let got = extract_local_image_paths(r#"\\![ok](/tmp/ok.png) and \![no](/tmp/no.png)"#);
        assert_eq!(got, vec![PathBuf::from("/tmp/ok.png")]);
    }

    #[test]
    fn unclosed_prefix_does_not_suppress_later_valid_images() {
        let md = "![broken [bracket then ![ok1](/tmp/ok1.png)\n\n<img alt=\"unclosed\n\n<img src=\"/tmp/ok2.png\">";
        let got = extract_local_image_paths(md);
        assert_eq!(
            got,
            vec![PathBuf::from("/tmp/ok1.png"), PathBuf::from("/tmp/ok2.png")]
        );
    }

    #[test]
    fn indented_code_blocks_are_skipped_and_backtick_spans_stop_at_blank_lines() {
        // Indented code block (4 spaces or tab at start / after blank line) must NOT extract.
        assert!(extract_local_image_paths("    ![indented](/tmp/ind.png)").is_empty());
        assert!(extract_local_image_paths("\t![tabbed](/tmp/tab.png)").is_empty());
        assert!(extract_local_image_paths(
            "Intro:\n\n    ![indented](/tmp/ind.png)\n    <img src=\"/tmp/ind2.png\">"
        )
        .is_empty());

        // Stray unclosed backtick stops at blank line so real images in later paragraphs extract,
        // while inline code spans in later paragraphs still stay ignored.
        let got = extract_local_image_paths(
            "`unclosed\n\n![real](/tmp/real.png)\n\n`![still-code](/tmp/code.png)`\n\n`",
        );
        assert_eq!(got, vec![PathBuf::from("/tmp/real.png")]);

        // CRLF blank lines also break unclosed backtick spans.
        let got_crlf =
            extract_local_image_paths("`unclosed\r\n   \r\n![real2](/tmp/real2.png)\r\n\r\n`");
        assert_eq!(got_crlf, vec![PathBuf::from("/tmp/real2.png")]);
    }

    #[test]
    fn images_in_list_items_are_found_and_code_in_them_is_not() {
        let found = [
            "1. Step one:\n\n    ![shot](/tmp/a.png)",
            "- item\n\n    ![shot](/tmp/a.png)",
            "-\titem\r\n\r\n\t![shot](/tmp/a.png)\r\n",
            "- outer\n  - inner\n\n      ![shot](/tmp/a.png)",
            "1. Run:\n\n    ```\n    ![code](/tmp/b.png)\n    ```\n\n    ![shot](/tmp/a.png)",
            "- item\nmore text\n\n    ![shot](/tmp/a.png)",
            "text\n10. ten\n    -     ![shot](/tmp/a.png)",
            "> quote\n10. ten\n\n    text\n    20. more\n        -     ![shot](/tmp/a.png)",
            "text\n3. Done\n    ```\n![shot](/tmp/a.png)\n```",
            "text\n    ```\n![shot](/tmp/a.png)\n```",
            "> ```\n> ls\n\n![shot](/tmp/a.png)",
        ];
        for markdown in found {
            assert_eq!(
                extract_local_image_paths(markdown),
                vec![PathBuf::from("/tmp/a.png")],
                "{markdown:?}"
            );
        }
        let code = [
            "- item\n\n      ![code](/tmp/b.png)",
            "- outer\n  - inner\n\n  back\n\n      ![code](/tmp/b.png)",
            "- item\n\nafter the list\n\n    ![code](/tmp/b.png)",
            "- ```\n\n    ![code](/tmp/b.png)\n  ```",
            "* * *\n\n    ![code](/tmp/b.png)",
            "10.  ```\n     ls\n    ![code](/tmp/b.png)",
            "-     ![code](/tmp/b.png)",
            "Title\n===\n    ![code](/tmp/b.png)",
            "- item\n<!-- note -->\n    ![code](/tmp/b.png)",
            "text\n3. Done\n    ```\n```\n![code](/tmp/b.png)",
            "text\n    ```\n```\n![code](/tmp/b.png)",
            "# Use `\n`![code](/tmp/b.png)`",
            "- `one\n  ![code](/tmp/b.png)\ntwo`",
            "> `one\n> ![code](/tmp/b.png)`",
            // A blank line ends an item that is still empty.
            "-\n\n    ![code](/tmp/b.png)",
        ];
        for markdown in code {
            assert!(
                extract_local_image_paths(markdown).is_empty(),
                "{markdown:?}"
            );
        }
    }

    #[test]
    fn code_spans_in_quoted_lists_end_with_their_item() {
        let found = [
            "> 1. Press the ` key\n> 2. ![shot](/tmp/a.png)\n> 3. Press ` again",
            "> - Press the ` key\n> - ![shot](/tmp/a.png)\n> - Press ` again",
            "> > 1. Press the ` key\n> > 2. ![shot](/tmp/a.png)\n> > 3. Press ` again",
            "> - 1. Press the ` key\n>   2. ![shot](/tmp/a.png)\n>   3. Press ` again",
            "> - # Use the ` key\n> ![shot](/tmp/a.png)\n> Press ` again",
            "> 1. Step:\n>\n>    Press the ` key\n> 2. ![shot](/tmp/a.png)\n> 3. Press ` again",
        ];
        for markdown in found {
            assert_eq!(
                extract_local_image_paths(markdown),
                vec![PathBuf::from("/tmp/a.png")],
                "{markdown:?}"
            );
        }
        let code = [
            "> 1. Press the ` key\n> 2. Run `![code](/tmp/b.png)`",
            // A number other than 1 does not start a list right after text.
            "> Press the ` key\n> 2. ![code](/tmp/b.png)\n> 3. Press ` again",
            "> - Press the ` key\n>   2. ![code](/tmp/b.png)\n>   3. Press ` again",
            "> -\n> Press `x\n> 2. ![code](/tmp/b.png)`",
            "> 10.\n> `![code](/tmp/b.png)\n> 10. `",
            "> 1. Step:\n>\n>    Press the ` key\n> 2. Run `![code](/tmp/b.png)`",
            "> - > text ` text\n>   > 2. ![code](/tmp/b.png) `",
            // The marker is four columns into the outer quote, so it is text.
            "> > - text ` text\n>     - ![code](/tmp/b.png) `",
        ];
        for markdown in code {
            assert!(
                extract_local_image_paths(markdown).is_empty(),
                "{markdown:?}"
            );
        }
    }

    #[test]
    fn literal_openers_do_not_hide_pictures() {
        for prefix in [
            "<https://example.test/Rubik's_Cube> has ",
            "Runs when i <n, output ",
            "Runs when i <img width, output ",
            "<title> is now set from config.\n\nSee ",
            "Removed the <?php opener.\n\n",
            "Set the <title> from config.\n\n",
            "Removed the <script> tag. ",
            "Removed <![CDATA[ here. ",
            "Hide <title><img src='/tmp/no.png'></title> but show ",
        ] {
            let text =
                format!("{prefix}![plot](/tmp/plot.png) -> <https://example.test/Rubik's_Cube>");
            assert_eq!(
                extract_local_image_paths(&text),
                [PathBuf::from("/tmp/plot.png")],
                "{text}"
            );
        }
    }

    #[test]
    fn raw_tag_examples_do_not_hide_earlier_pictures() {
        for tag in ["title", "script", "textarea", "style"] {
            for example in [
                format!("Use `<{tag}>foo</{tag}>`."),
                format!("```html\n<{tag}>foo</{tag}>\n```"),
                format!("    <{tag}>foo</{tag}>"),
            ] {
                let text = format!("<{tag}> is set here.\n\n![plot](/tmp/plot.png)\n\n{example}");
                assert_eq!(
                    extract_local_image_paths(&text),
                    [PathBuf::from("/tmp/plot.png")],
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn raw_text_does_not_open_markdown_blocks() {
        for raw in [
            "<style>\nbody {}\n\n* { margin: 0 }\n\n<img src='/tmp/no.png'>\n</style>",
            "<script>\n\n> doc\n\n<img src='/tmp/no.png'>\n</script>",
            "<textarea>\n\n```\n</textarea>",
            "- step\n  - nested\n\n    <script>\n\n    x = \"<img src='/tmp/no.png'>\"\n    </script>",
            "<script> is configurable.\n\n```html\n</script>\n```",
        ] {
            let reply = format!("{raw}\n\n![p](/tmp/p.png)");
            assert_eq!(extract_local_image_paths(&reply), [PathBuf::from("/tmp/p.png")], "{raw}");
        }
    }

    #[test]
    fn lone_fences_in_raw_blocks_do_not_hide_later_pictures() {
        for reply in [
            "<textarea>\n\n```\n</textarea>\n\n![p](/tmp/p.png)\n\n```sh\nls\n```\n",
            "<textarea> note\n\n```\n</textarea>\n\n![p](/tmp/p.png)",
            "<div>\n<textarea>\n\n```\n</textarea>\n\n![p](/tmp/p.png)",
            "<script type=\"x\">let a;\n\n~~~\n</script>\n![p](/tmp/p.png)\n\n~~~\nls\n~~~\n",
            "> - <style>\n>\n>   ```\n>   </style>\n>\n>   ![p](/tmp/p.png)\n>\n>   ```\n>   ls\n>   ```\n",
            // An opener in prose does not use up the search for a real one.
            "<textarea> is raw.\n\n<textarea>\n\n```\n</textarea>\n\n![p](/tmp/p.png)\n\n```sh\nls\n```\n",
        ] {
            assert_eq!(
                extract_local_image_paths(reply),
                [PathBuf::from("/tmp/p.png")],
                "{reply}"
            );
        }
    }

    #[test]
    fn paired_fences_after_raw_tag_prose_are_examples_with_or_without_a_language() {
        for tag in ["script", "StYle", "textarea"] {
            for fence in ["```", "~~~", "````"] {
                for language in ["", "html"] {
                    let reply = format!(
                        "<{tag}> tags are deferred. Example:\n\n{fence}{language}\n<{tag}>x</{tag}>\n{fence}\n\n![p](/tmp/p.png)"
                    );
                    assert_eq!(
                        extract_local_image_paths(&reply),
                        [PathBuf::from("/tmp/p.png")],
                        "{reply}"
                    );
                }
            }
        }
    }

    #[test]
    fn unclosed_code_blocks_do_not_hide_earlier_pictures() {
        for tag in ["title", "iframe", "script"] {
            let reply = format!(
                "<{tag}> in prose\n\n![p](/tmp/p.png)\n\n```html\n<{tag}>x</{tag}>\n\n![x](/tmp/no.png)"
            );
            assert_eq!(
                extract_local_image_paths(&reply),
                [PathBuf::from("/tmp/p.png")],
                "{reply}"
            );
        }
    }

    #[test]
    fn only_closers_that_start_an_html_block_hide_the_text_below() {
        for hidden in [
            "<title>\n\n</title>\n![x](/tmp/no.png)",
            "<iframe>\n\n</iframe>\n![x](/tmp/no.png)\n![x](/tmp/no.png)",
            "> <title>\n>\n> </title>\n> ![x](/tmp/no.png)",
        ] {
            let reply = format!("{hidden}\n\n![p](/tmp/p.png)");
            assert_eq!(
                extract_local_image_paths(&reply),
                [PathBuf::from("/tmp/p.png")],
                "{reply}"
            );
        }
        for shown in [
            "<title>\n\ntext </title>\n![p](/tmp/p.png)",
            "<xmp>\n\ntext\n</xmp>\n![p](/tmp/p.png)",
            "<style>\n\n</style>\n![p](/tmp/p.png)",
            "<script> is raw.\n\n</script>\n![p](/tmp/p.png)",
        ] {
            assert_eq!(
                extract_local_image_paths(shown),
                [PathBuf::from("/tmp/p.png")],
                "{shown}"
            );
        }
    }

    #[test]
    fn escaped_ticks_do_not_hide_picture_links() {
        let reply = r"\` ![p](/tmp/p.png) `![x](/tmp/x.png)`";
        assert_eq!(
            extract_local_image_paths(reply),
            [PathBuf::from("/tmp/p.png")]
        );
    }

    #[test]
    fn adjacent_image_attributes_are_allowed_only_in_html_blocks() {
        for tag in [
            r#"<img src="/tmp/a.png"alt="x">"#,
            "<IMG alt='x'src='/tmp/a.png'>",
        ] {
            let block = format!("<div>{tag}</div>");
            assert_eq!(
                extract_local_image_paths(&block),
                [PathBuf::from("/tmp/a.png")]
            );
            let prose = format!("Example {tag} then ![next](/tmp/b.png)");
            assert_eq!(
                extract_local_image_paths(&prose),
                [PathBuf::from("/tmp/b.png")]
            );
        }
    }

    #[test]
    fn only_image_elements_in_html_reference_pictures() {
        for hidden in [
            "<script>const s = `<img src='/tmp/no.png'>`;</SCRIPT >",
            "<style>/* <img src='/tmp/no.png'> */</style>",
            "<TEXTAREA></textarea-x><img src='/tmp/no.png'></textarea>",
            "<![CDATA[<img src='/tmp/no.png'>]]>",
            "<?show <img src='/tmp/no.png'> ?>",
            "<div title=\"<img src='/tmp/no.png'>\"></div>",
            "<a href='#' title=\"<img src='/tmp/no.png'>\">link</a>",
            "<div>\n<!--\n\n<img src='/tmp/no.png'>\n-->",
            "<div>\n<script>\n\n<img src='/tmp/no.png'>\n</script>",
            "<script>\n\n`</script>`\n\n<img src='/tmp/no.png'>\n</script>",
        ] {
            let reply = format!("{hidden}<pre><img src='/tmp/yes.png'></pre>");
            assert_eq!(
                extract_local_image_paths(&reply),
                [PathBuf::from("/tmp/yes.png")],
                "{hidden}"
            );
        }
    }

    #[test]
    fn oversized_image_attributes_can_end_mid_character() {
        for attr in ["", "alt="] {
            let start = format!("<img a='>' {attr}");
            let fill = "x".repeat(MAX_HTML_TAG_BYTES - start.len() - 1);
            let reply = format!(
                "<pre>\n\n    {start}{fill}é src='/tmp/no.png'>\n<img src='/tmp/yes.png'></pre>"
            );
            assert_eq!(
                extract_local_image_paths(&reply),
                [PathBuf::from("/tmp/yes.png")]
            );
        }
    }

    #[test]
    fn pictures_near_html_blocks_are_judged_like_commonmark() {
        let found = [
            // An open comment does not leave its paragraph or its list item.
            "It starts with <!-- there.\n\n![shot](/tmp/a.png)\n\n<!-- end -->",
            "- <!-- note\n- ![shot](/tmp/a.png)\n- <!-- end -->",
            "<!--> <img src=\"/tmp/a.png\"> <!-- end -->",
            // An HTML block has no Markdown in it and ends a paragraph.
            "<div>\n```\n</div>\n\n![shot](/tmp/a.png)",
            "<script>let n = 0;</script>\n![shot](/tmp/a.png)",
            "<style>\nbody {}\n</style>\n![shot](/tmp/a.png)",
            "Press the ` key\n<div><img src=\"/tmp/a.png\"></div>\nPress ` again",
            "<pre>\n\n    <img src=\"/tmp/a.png\">\n</pre>",
            "<div>\rtext\r \t\r![shot](/tmp/a.png)",
            "<textarea/>\n![shot](/tmp/a.png)",
            "<PRE/>\r\n![shot](/tmp/a.png)",
            // The alt text of the first one ends with its list item.
            "- ![broken\n- ![shot](/tmp/a.png) more](/tmp/b.png)",
        ];
        for markdown in found {
            assert_eq!(
                extract_local_image_paths(markdown),
                vec![PathBuf::from("/tmp/a.png")],
                "{markdown:?}"
            );
        }
        let text = [
            "<div>\n![text](/tmp/b.png)\n</div>",
            "<div>\n\x0c\n![text](/tmp/b.png)",
            "</textarea>\n![text](/tmp/b.png)",
            "<!-- note\n\n![text](/tmp/b.png)",
            "<pre>\n\n![text](/tmp/b.png)\n</pre>",
            "<?php\n\n![text](/tmp/b.png)\n?>",
            "<span class=\"x\">\n![text](/tmp/b.png)\n</span>",
            "- ![one\n- two](/tmp/b.png)",
            "# ![one\ntwo](/tmp/b.png)",
        ];
        for markdown in text {
            assert!(
                extract_local_image_paths(markdown).is_empty(),
                "{markdown:?}"
            );
        }
    }

    #[test]
    fn adversarial_200kb_inputs_complete_in_linear_time() {
        let cases: &[(&str, String, Vec<PathBuf>)] = &[
            (
                "bare_non_local",
                format!("{})", "![a](".repeat(40_000)),
                vec![],
            ),
            (
                "bare_local_slash",
                format!("{})", "![a](/x".repeat(30_000)),
                vec![PathBuf::from("/x")],
            ),
            (
                "bare_local_parens",
                format!("{})", "![a](/x(".repeat(25_000)),
                vec![],
            ),
            (
                "nested_brackets",
                format!("{}](/tmp/a.png)", "![[".repeat(66_000)),
                vec![],
            ),
            (
                "html_img_unclosed",
                format!("{}>", "<img src=".repeat(22_500)),
                vec![],
            ),
            (
                "nested_list_markers",
                format!("{}![a](/tmp/a.png)", "- ".repeat(100_000)),
                vec![PathBuf::from("/tmp/a.png")],
            ),
            (
                "html_block_with_late_end",
                format!("{}--> <img src=\"/tmp/a.png\">", "<!--\n".repeat(40_000)),
                vec![PathBuf::from("/tmp/a.png")],
            ),
            (
                "raw_tags_in_separate_list_items",
                format!(
                    "{}</title>\n\n![p](/tmp/p.png)",
                    "- <title>\n".repeat(20_000)
                ),
                vec![PathBuf::from("/tmp/p.png")],
            ),
            (
                "raw_tags_in_separate_quotes",
                format!(
                    "{}</title>\n\n![p](/tmp/p.png)",
                    "> <title>\n\n".repeat(20_000)
                ),
                vec![PathBuf::from("/tmp/p.png")],
            ),
            (
                "raw_blocks_with_lone_fences",
                format!(
                    "{}![p](/tmp/p.png)",
                    "<textarea>\n\n```a\n</textarea>\n\n".repeat(6_700)
                ),
                vec![PathBuf::from("/tmp/p.png")],
            ),
            (
                "raw_sentences_with_open_comments",
                format!(
                    "{}\n![p](/tmp/p.png)",
                    "<script> x\n\n<!-- </script>\n".repeat(7_500)
                ),
                vec![PathBuf::from("/tmp/p.png")],
            ),
            (
                "html_blocks_without_end",
                format!("{}- ![a](/tmp/a.png)", "- <pre><!--\n".repeat(17_000)),
                vec![PathBuf::from("/tmp/a.png")],
            ),
            (
                "open_comments_in_paragraphs",
                format!("{}![a](/tmp/a.png)", "a <!-- ` ![\n\n".repeat(16_000)),
                vec![PathBuf::from("/tmp/a.png")],
            ),
        ];
        for (name, input, expected) in cases {
            assert!(input.len() >= 198_000, "{name} len={}", input.len());
            let started = std::time::Instant::now();
            let got = extract_local_image_paths(input);
            let elapsed = started.elapsed();
            eprintln!("adversarial {name}: {} bytes in {:?}", input.len(), elapsed);
            assert_eq!(&got, expected, "{name}");
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "adversarial case {name} ({} bytes) took {elapsed:?} (>= 500ms)",
                input.len()
            );
        }
    }

    #[test]
    fn read_verified_image_chunk_streams_exact_slices_and_hash() {
        let dir =
            std::env::temp_dir().join(format!("herdr-inline-image-chunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut big = make_1x1_png();
        big.extend((0..(IMAGE_CHUNK_BYTES + 12345)).map(|i| (i % 251) as u8));
        let big_path = dir.join("streamed.png");
        std::fs::write(&big_path, &big).unwrap();

        let full = read_verified_image(&big_path).unwrap();
        let c0 = read_verified_image_chunk(&big_path, 0).unwrap();
        assert_eq!(c0.name, "streamed.png");
        assert_eq!(c0.mime, "image/png");
        assert_eq!(c0.size, big.len() as u64);
        assert_eq!(c0.sha256, full.sha256);
        assert_eq!(c0.chunk.len(), IMAGE_CHUNK_BYTES);
        assert_eq!(c0.chunk, &big[..IMAGE_CHUNK_BYTES]);

        let c1 = read_verified_image_chunk(&big_path, IMAGE_CHUNK_BYTES as u64).unwrap();
        assert_eq!(c1.sha256, full.sha256);
        assert_eq!(c1.chunk, &big[IMAGE_CHUNK_BYTES..]);

        let eof = read_verified_image_chunk(&big_path, big.len() as u64).unwrap();
        assert!(eof.chunk.is_empty());

        let oob = read_verified_image_chunk(&big_path, big.len() as u64 + 1)
            .err()
            .expect("must reject offset past EOF");
        assert_eq!(oob.code, "invalid_params");

        let fake = dir.join("fake.png");
        std::fs::write(&fake, vec![b'A'; 128 * 1024]).unwrap();
        let err = read_verified_image_chunk(&fake, 0)
            .err()
            .expect("must reject non-raster");
        assert_eq!(err.code, "invalid_image");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_rejects_traversal_control_chars_and_remote_schemes() {
        assert_eq!(
            normalize_local_image_path("/tmp/./a//b.png"),
            Some(PathBuf::from("/tmp/a/b.png"))
        );
        assert_eq!(
            normalize_local_image_path("file://localhost/tmp/my%20shot.png"),
            Some(PathBuf::from("/tmp/my shot.png"))
        );
        assert_eq!(normalize_local_image_path("/tmp/../etc/passwd"), None);
        assert_eq!(
            normalize_local_image_path("file:///tmp/%2e%2e/secret.png"),
            None
        );
        assert_eq!(
            normalize_local_image_path("file://attacker.com/tmp/a.png"),
            None
        );
        assert_eq!(
            normalize_local_image_path("https://example.com/a.png"),
            None
        );
        assert_eq!(
            normalize_local_image_path("data:image/png;base64,AAAA"),
            None
        );
        assert_eq!(normalize_local_image_path("relative/a.png"), None);
        assert_eq!(normalize_local_image_path("/"), None);
        assert_eq!(normalize_local_image_path("/tmp/a\0b.png"), None);
        assert_eq!(normalize_local_image_path("file:///tmp/a%00b.png"), None);
        assert_eq!(normalize_local_image_path("file:///tmp/bad%ZZ.png"), None);
    }

    #[test]
    fn sniff_image_mime_accepts_only_raster_formats() {
        assert_eq!(
            sniff_image_mime(b"\x89PNG\r\n\x1a\nrest"),
            Some("image/png")
        );
        assert_eq!(
            sniff_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(sniff_image_mime(b"GIF89a..."), Some("image/gif"));
        assert_eq!(
            sniff_image_mime(b"RIFF\x12\x34\x56\x78WEBP"),
            Some("image/webp")
        );
        assert_eq!(
            sniff_image_mime(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            None
        );
        assert_eq!(sniff_image_mime(b"root:x:0:0:root:/root:/bin/bash\n"), None);
        assert_eq!(sniff_image_mime(b"RIFF\x12\x34\x56\x78WAVE"), None);
        assert_eq!(sniff_image_mime(b""), None);
    }

    #[test]
    fn read_verified_image_rejects_non_image_and_missing_files() {
        let dir =
            std::env::temp_dir().join(format!("herdr-inline-image-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let txt = dir.join("secret.png");
        std::fs::write(&txt, b"not actually a png").unwrap();
        let err = read_verified_image(&txt)
            .err()
            .expect("must reject fake png");
        assert_eq!(err.code, "invalid_image");

        let svg = dir.join("evil.svg");
        std::fs::write(&svg, b"<svg><script>alert(1)</script></svg>").unwrap();
        let err = read_verified_image(&svg).err().expect("must reject svg");
        assert_eq!(err.code, "invalid_image");

        let missing = dir.join("gone.png");
        let err = read_verified_image(&missing)
            .err()
            .expect("must reject missing");
        assert_eq!(err.code, "not_found");

        let dir_err = read_verified_image(&dir)
            .err()
            .expect("must reject directory");
        assert_eq!(dir_err.code, "invalid_image");

        // Valid tiny PNG
        let png_bytes = make_1x1_png();
        let png = dir.join("real.png");
        std::fs::write(&png, &png_bytes).unwrap();
        let verified = read_verified_image(&png).expect("real png must succeed");
        assert_eq!(verified.name, "real.png");
        assert_eq!(verified.mime, "image/png");
        assert_eq!(verified.bytes, png_bytes);
        assert_eq!(verified.sha256.len(), 64);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_verified_image_rejects_fifo_without_blocking() {
        let dir =
            std::env::temp_dir().join(format!("herdr-inline-image-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe.png");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");

        let err = read_verified_image(&fifo)
            .err()
            .expect("must reject fifo without hanging");
        assert_eq!(err.code, "invalid_image");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seeded deterministic property/fuzz test (owner rule 2026-11-28):
    /// 400 randomized boundary/nested Markdown+HTML inputs + adversarial
    /// linear-time cases asserting no panics, no unsafe/traversal outputs,
    /// and bounded runtime.
    #[test]
    fn seeded_fuzz_extractor_and_normalizer_invariants() {
        let mut seed: u64 = 0x5EED_C4A7_1A6E_2026;
        let mut next = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let tokens: &[&str] = &[
            "![",
            "]",
            "(",
            ")",
            "<",
            ">",
            "`",
            "``",
            "```",
            "~~~",
            "\\",
            "<img ",
            "src=",
            "\"",
            "'",
            "<!--",
            "-->",
            "\n",
            "\n\n",
            "> ",
            "/tmp/ok.png",
            "/tmp/../bad.png",
            "file:///tmp/a%20b.png",
            "file://evil.com/a.png",
            "https://x/a.png",
            "&amp;",
            "&#0;",
            "title",
            " ",
            "日本語",
            "![x](/tmp/valid.png)",
            "<img src=\"/tmp/h.webp\">",
        ];

        let started = std::time::Instant::now();
        for case in 0..400 {
            let count = (next() % 48) as usize + 1;
            let mut s = String::new();
            for _ in 0..count {
                let tok = tokens[(next() as usize) % tokens.len()];
                s.push_str(tok);
            }
            let extracted = extract_local_image_paths(&s);
            for path in extracted {
                assert!(path.is_absolute(), "case {case}: non-absolute {path:?}");
                assert!(
                    path.file_name().is_some(),
                    "case {case}: missing filename {path:?}"
                );
                assert!(
                    !path.components().any(|c| matches!(c, Component::ParentDir)),
                    "case {case}: traversal leaked {path:?}"
                );
                let text = path.to_string_lossy();
                assert!(
                    !text.bytes().any(|b| b < 0x20 || b == 0x7F),
                    "case {case}: control char leaked {path:?}"
                );
            }
        }

        // Adversarial quadratic-blowup inputs must complete in milliseconds.
        let unclosed_ticks = "`a".repeat(20_000);
        assert!(extract_local_image_paths(&unclosed_ticks).is_empty());
        let unclosed_imgs = "![x".repeat(20_000);
        assert!(extract_local_image_paths(&unclosed_imgs).is_empty());
        let unclosed_html = "<img src=".repeat(20_000);
        assert!(extract_local_image_paths(&unclosed_html).is_empty());
        let unclosed_comments = "<!--".repeat(20_000);
        assert!(extract_local_image_paths(&unclosed_comments).is_empty());

        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "extractor took too long: {:?}",
            started.elapsed()
        );
    }

    fn make_1x1_png() -> Vec<u8> {
        let mut buf = Vec::new();
        let mut encoder = png::Encoder::new(&mut buf, 1, 1);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&[255, 0, 0]).unwrap();
        drop(writer);
        buf
    }
}
