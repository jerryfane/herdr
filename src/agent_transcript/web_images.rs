//! Pictures on the web that an assistant `reply` shows, for
//! `agent.transcript.image`. The host the agent runs on fetches them, so that a
//! client which cannot (a browser, for want of CORS) gets them like local ones.
//!
//! The caller has checked that the address stands as an image in the reply.
//! curl does each request without the owner's configuration, credentials or
//! proxies and only ever connects to the addresses that were checked here; a
//! redirect is a new request under the same rules. Nothing is written to disk.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use super::inline_images::{
    self, hex_lower, sniff_image_mime, starts_with_ascii_case_insensitive, VerifiedImage,
    IMAGE_CHUNK_BYTES,
};
use crate::api::schema::{ErrorBody, GramThumbnailParams, ResponseResult};
use crate::gram_thumbnail::MAX_SOURCE_PIXELS;

/// Largest picture taken from the web (10 MiB).
const MAX_BYTES: usize = 10 * 1024 * 1024;
/// Longest address, also of a redirect.
const MAX_ADDRESS_LEN: usize = 4096;
const MAX_REDIRECTS: usize = 5;
const MAX_FETCHES: usize = 3;
/// A guest's request waits while this many run, so that one is left for the owner.
const MAX_FETCHES_FOR_GUESTS: usize = MAX_FETCHES - 1;
/// One picture, from the first lookup to the last byte, redirects included.
const TIMEOUT: Duration = Duration::from_secs(15);
/// What the finished pictures kept in memory may take together: six of the
/// largest, as a client reads the large ones of a page in chunks side by side.
const KEPT_BYTES: usize = 64 * 1024 * 1024;
/// How long a picture is kept, from its fetch. The site may have a new one then.
const KEPT_FOR: Duration = Duration::from_secs(5 * 60);
/// Room for what curl writes after the picture: a status and the next address.
const MAX_TRAILER: usize = 16 * 1024;

/// What curl connects to instead of the host in the address. It only knows the
/// checked addresses for it, and `.invalid` never resolves (RFC 2606).
const CHECKED_HOST: &str = "checked.invalid";

static FETCHER: Fetcher = Fetcher {
    resolve,
    is_public,
    timeout: TIMEOUT,
    state: Mutex::new(State {
        running: 0,
        flights: Vec::new(),
        kept: VecDeque::new(),
    }),
    changed: Condvar::new(),
    #[cfg(test)]
    ca: None,
};

/// Why there is no picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Address,
    TooLarge,
    NotAPicture,
    TimedOut,
    Failed,
    Busy,
}

impl From<Refusal> for ErrorBody {
    fn from(refusal: Refusal) -> Self {
        let (code, message) = match refusal {
            Refusal::Address => (
                "image_address_not_allowed",
                "images are not loaded from this address",
            ),
            Refusal::TooLarge => ("image_too_large", "the image is too large to show"),
            Refusal::NotAPicture => (
                "invalid_image",
                "the address does not lead to a PNG, JPEG, GIF, or WebP image",
            ),
            Refusal::TimedOut => ("image_timeout", "the site took too long to answer"),
            Refusal::Failed => ("image_fetch_failed", "the image could not be loaded"),
            Refusal::Busy => (
                "busy",
                "too many images are being loaded from the web; retry shortly",
            ),
        };
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Refuses an address that is wrong by itself, without any lookup.
pub(crate) fn check_address(address: &str) -> Result<(), ErrorBody> {
    parse_address(address)?;
    Ok(())
}

/// Answers `agent.transcript.image` for `address`. Takes up to twice
/// [`TIMEOUT`], and a guest's up to three times when the owner asks for the same
/// picture meanwhile: worker thread only.
pub(crate) fn respond(
    address: &str,
    thumbnail: Option<GramThumbnailParams>,
    offset: u64,
    guest: bool,
) -> Result<ResponseResult, ErrorBody> {
    let image = FETCHER.fetch(address, guest)?;
    if let Some(thumbnail) = thumbnail {
        return inline_images::build_thumbnail_response(&image, thumbnail);
    }
    let size = image.bytes.len();
    let Some(rest) = usize::try_from(offset)
        .ok()
        .and_then(|offset| image.bytes.get(offset..))
    else {
        return Err(ErrorBody {
            code: "invalid_params".into(),
            message: format!("offset {offset} exceeds image size {size}"),
        });
    };
    Ok(ResponseResult::TranscriptImageChunk {
        name: image.name.clone(),
        mime: image.mime.to_owned(),
        size: size as u64,
        sha256: image.sha256.clone(),
        offset,
        data_base64: base64::engine::general_purpose::STANDARD
            .encode(&rest[..rest.len().min(IMAGE_CHUNK_BYTES)]),
    })
}

type Outcome = Result<Arc<VerifiedImage>, Refusal>;

struct Fetcher {
    resolve: fn(&str) -> io::Result<Vec<IpAddr>>,
    is_public: fn(IpAddr) -> bool,
    timeout: Duration,
    state: Mutex<State>,
    /// Signalled when a fetch ends, or stops waiting as a guest's.
    changed: Condvar,
    /// The certificate of the test server.
    #[cfg(test)]
    ca: Option<std::path::PathBuf>,
}

struct State {
    running: usize,
    /// The addresses being fetched or waiting for their turn.
    flights: Vec<Asked>,
    /// Finished pictures, the one used last at the back.
    kept: VecDeque<Kept>,
}

struct Asked {
    address: String,
    result: Arc<OnceLock<Outcome>>,
    /// Only guests asked so far.
    guest: bool,
    /// Since when it waits for its turn.
    since: Instant,
}

struct Kept {
    address: String,
    image: Arc<VerifiedImage>,
    fetched: Instant,
}

impl Kept {
    /// The constant stands for what an entry takes besides these two.
    fn size(&self) -> usize {
        self.address.len() + self.image.bytes.len() + 512
    }
}

impl State {
    fn kept(&mut self, address: &str) -> Option<Arc<VerifiedImage>> {
        self.kept.retain(|kept| kept.fetched.elapsed() < KEPT_FOR);
        let at = self.kept.iter().position(|kept| kept.address == address)?;
        let entry = self.kept.remove(at)?;
        let image = Arc::clone(&entry.image);
        self.kept.push_back(entry);
        Some(image)
    }

    fn keep(&mut self, address: &str, image: Arc<VerifiedImage>) {
        self.kept.push_back(Kept {
            address: address.to_owned(),
            image,
            fetched: Instant::now(),
        });
        let mut total: usize = self.kept.iter().map(Kept::size).sum();
        while total > KEPT_BYTES {
            let Some(oldest) = self.kept.pop_front() else {
                break;
            };
            total -= oldest.size();
        }
    }
}

/// An entry in [`State::flights`], which ends when this is dropped, also when
/// the fetch panicked.
struct Flight<'a> {
    fetcher: &'a Fetcher,
    address: &'a str,
    result: Arc<OnceLock<Outcome>>,
    running: bool,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut state = self.fetcher.state();
        if self.running {
            state.running -= 1;
        }
        state
            .flights
            .retain(|asked| !Arc::ptr_eq(&asked.result, &self.result));
        if let Ok(image) = self.result.get_or_init(|| Err(Refusal::Failed)) {
            state.keep(self.address, Arc::clone(image));
        }
        drop(state);
        self.fetcher.changed.notify_all();
    }
}

/// What one request led to.
enum Reply {
    Body(Vec<u8>),
    Redirect(String),
}

impl Fetcher {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The picture at `address`: kept from before, from the fetch of it that is
    /// under way, or fetched now, once one of the [`MAX_FETCHES`] is free.
    fn fetch(&self, address: &str, guest: bool) -> Outcome {
        let mut state = self.state();
        if let Some(image) = state.kept(address) {
            return Ok(image);
        }
        let same = |asked: &&mut Asked| asked.address == address;
        if let Some(asked) = state.flights.iter_mut().find(same) {
            let flight = Arc::clone(&asked.result);
            if asked.guest && !guest {
                // It goes on as the owner's, who would wait behind the guests.
                (asked.guest, asked.since) = (false, Instant::now());
                self.changed.notify_all();
            }
            drop(
                self.changed
                    .wait_while(state, |_| flight.get().is_none())
                    .unwrap_or_else(PoisonError::into_inner),
            );
            return flight.get().cloned().unwrap_or(Err(Refusal::Failed));
        }
        let result = Arc::<OnceLock<Outcome>>::default();
        state.flights.push(Asked {
            address: address.to_owned(),
            result: Arc::clone(&result),
            guest,
            since: Instant::now(),
        });
        let running = loop {
            let mine = |asked: &&Asked| Arc::ptr_eq(&asked.result, &result);
            let (guest, since) = state
                .flights
                .iter()
                .find(mine)
                .map_or((guest, Instant::now()), |asked| (asked.guest, asked.since));
            let most = if guest {
                MAX_FETCHES_FOR_GUESTS
            } else {
                MAX_FETCHES
            };
            if state.running < most {
                state.running += 1;
                break true;
            }
            let left = self.timeout.saturating_sub(since.elapsed());
            if left.is_zero() {
                break false;
            }
            (state, _) = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner);
        };
        // Before the flight, which takes the lock when it ends.
        drop(state);
        let flight = Flight {
            fetcher: self,
            address,
            result,
            running,
        };
        flight
            .result
            .get_or_init(|| {
                if running {
                    self.fetch_now(address)
                } else {
                    Err(Refusal::Busy)
                }
            })
            .clone()
    }

    fn fetch_now(&self, address: &str) -> Outcome {
        let deadline = Instant::now() + self.timeout;
        let mut reply = self.request(address, deadline)?;
        for _ in 0..MAX_REDIRECTS {
            match reply {
                Reply::Body(bytes) => return verify(bytes).map(Arc::new),
                Reply::Redirect(next) => reply = self.request(&next, deadline)?,
            }
        }
        match reply {
            Reply::Body(bytes) => verify(bytes).map(Arc::new),
            Reply::Redirect(_) => Err(Refusal::Failed),
        }
    }

    /// Asks for `address` once, without following a redirect.
    fn request(&self, address: &str, deadline: Instant) -> Result<Reply, Refusal> {
        let (host, port) = parse_address(address)?;
        let checked = self.public_addresses(host, deadline)?;
        let mut resolved = format!("{CHECKED_HOST}:{port}:");
        for (index, ip) in checked.iter().enumerate() {
            if index > 0 {
                resolved.push(',');
            }
            match ip {
                IpAddr::V4(ip) => resolved.push_str(&ip.to_string()),
                IpAddr::V6(ip) => resolved.push_str(&format!("[{ip}]")),
            }
        }
        // curl takes 0 for no limit, and only newer ones take fractions. The
        // exact limit is the one on reading below.
        let seconds = time_left(deadline)?.as_secs() + 1;

        let mut command = crate::noninteractive_process::curl_command();
        command
            // `-q` has to come first: no ~/.curlrc.
            .args(["-q", "-s", "-g", "--proto", "=https", "--noproxy", "*"])
            .args(["--connect-to", &format!("::{CHECKED_HOST}:{port}")])
            .args(["--resolve", &resolved])
            .args(["--max-time", &seconds.to_string()])
            .args(["--max-filesize", &MAX_BYTES.to_string()])
            .args(["-A", "herdr"])
            .args(["-H", "Accept: image/png,image/jpeg,image/gif,image/webp"])
            .args(["-w", "\n%{http_code} %{redirect_url}", "-K", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(test)]
        if let Some(ca) = &self.ca {
            command.arg("--cacert").arg(ca);
        }
        let mut child = command.spawn().map_err(|err| {
            tracing::warn!(err = %err, "failed to start curl for a reply image");
            Refusal::Failed
        })?;
        let output = exchange(&mut child, &curl_config(address), deadline);
        if output.is_err() {
            let _ = child.kill();
        }
        let status = child.wait();
        let mut output = output?;
        let status = status.map_err(|_| Refusal::Failed)?;
        match status.code() {
            Some(0) => {}
            Some(28) => return Err(Refusal::TimedOut),
            Some(63) => return Err(Refusal::TooLarge),
            _ => return Err(Refusal::Failed),
        }

        // The body can hold line breaks, what follows it cannot.
        let end = output
            .iter()
            .rposition(|&b| b == b'\n')
            .ok_or(Refusal::Failed)?;
        let trailer = std::str::from_utf8(&output[end + 1..]).map_err(|_| Refusal::Failed)?;
        match trailer.split_once(' ') {
            Some(("200", _)) => {}
            Some(("301" | "302" | "303" | "307" | "308", next)) if !next.is_empty() => {
                return Ok(Reply::Redirect(next.to_owned()));
            }
            _ => return Err(Refusal::Failed),
        }
        if end > MAX_BYTES {
            return Err(Refusal::TooLarge);
        }
        output.truncate(end);
        Ok(Reply::Body(output))
    }

    /// The addresses of `host`, all of them public.
    fn public_addresses(&self, host: &str, deadline: Instant) -> Result<Vec<IpAddr>, Refusal> {
        // A lookup has no time limit of its own.
        let (sender, receiver) = mpsc::channel();
        let resolve = self.resolve;
        let name = host.to_owned();
        crate::thread_spawn::spawn_named("herdr-web-image-dns", move || {
            let _ = sender.send(resolve(&name));
        })
        .map_err(|_| Refusal::Failed)?;
        let addresses = match receiver.recv_timeout(time_left(deadline)?) {
            Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
            Err(RecvTimeoutError::Timeout) => return Err(Refusal::TimedOut),
            _ => return Err(Refusal::Failed),
        };
        if !addresses.iter().all(|&ip| (self.is_public)(ip)) {
            return Err(Refusal::Address);
        }
        Ok(addresses)
    }
}

fn time_left(deadline: Instant) -> Result<Duration, Refusal> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Refusal::TimedOut)
}

/// Hands curl its `config` and takes what it writes, up to the size limit and
/// the `deadline`. On an error curl may still run.
fn exchange(child: &mut Child, config: &str, deadline: Instant) -> Result<Vec<u8>, Refusal> {
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(Refusal::Failed);
    };
    stdin
        .write_all(config.as_bytes())
        .map_err(|_| Refusal::Failed)?;
    drop(stdin);

    const LIMIT: usize = MAX_BYTES + MAX_TRAILER;
    let (sender, receiver) = mpsc::channel();
    crate::thread_spawn::spawn_named("herdr-web-image-read", move || {
        let mut output = Vec::new();
        let read = stdout.take(LIMIT as u64).read_to_end(&mut output);
        let _ = sender.send(read.map(|_| output));
    })
    .map_err(|_| Refusal::Failed)?;
    match receiver.recv_timeout(time_left(deadline)?) {
        Ok(Ok(output)) if output.len() >= LIMIT => Err(Refusal::TooLarge),
        Ok(Ok(output)) => Ok(output),
        Err(RecvTimeoutError::Timeout) => Err(Refusal::TimedOut),
        _ => Err(Refusal::Failed),
    }
}

/// The address as a line of curl configuration: on the command line, every user
/// of the host could read it. Escaped as a browser does before it asks (path
/// and query of the URL standard).
fn curl_config(address: &str) -> String {
    let mut line = String::with_capacity(address.len() + 16);
    line.push_str("url = \"");
    let mut in_query = false;
    for byte in address.bytes() {
        match byte {
            b'\\' if !in_query => line.push('/'),
            b'\\' => line.push_str("\\\\"),
            b' ' | b'"' | b'<' | b'>' | 0x80.. => line.push_str(&format!("%{byte:02X}")),
            b'^' | b'`' | b'{' | b'}' if !in_query => line.push_str(&format!("%{byte:02X}")),
            b'\'' if in_query => line.push_str("%27"),
            _ => {
                in_query |= byte == b'?';
                line.push(byte as char);
            }
        }
    }
    line.push_str("\"\n");
    line
}

/// The host, without IPv6 brackets, and port of an address that may be asked
/// for. Names have to be in ASCII (`xn--`).
fn parse_address(address: &str) -> Result<(&str, u16), Refusal> {
    if address.len() > MAX_ADDRESS_LEN
        || address.chars().any(char::is_control)
        || !starts_with_ascii_case_insensitive(address, "https://")
    {
        return Err(Refusal::Address);
    }
    let rest = &address["https://".len()..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let (host, port) = literal.split_once(']').ok_or(Refusal::Address)?;
        host.parse::<Ipv6Addr>().map_err(|_| Refusal::Address)?;
        (host, port)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        let (host, port) = authority.split_at(end);
        // Also keeps out a user name, percent signs and backslashes.
        let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        let name = host.strip_suffix('.').unwrap_or(host);
        let last = name.rsplit('.').next().unwrap_or(name);
        if !name.bytes().all(allowed)
            || name.split('.').any(str::is_empty)
            || ["localhost", "local", "internal"]
                .iter()
                .any(|private| last.eq_ignore_ascii_case(private))
        {
            return Err(Refusal::Address);
        }
        (host, port)
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() => 443,
        Some("") => 443,
        Some(digits) if digits.bytes().all(|b| b.is_ascii_digit()) => digits
            .parse()
            .ok()
            .filter(|&port| port != 0)
            .ok_or(Refusal::Address)?,
        _ => return Err(Refusal::Address),
    };
    Ok((host, port))
}

fn resolve(host: &str) -> io::Result<Vec<IpAddr>> {
    Ok((host, 443)
        .to_socket_addrs()?
        .map(|address| address.ip())
        .collect())
}

/// Whether `ip` is on the public internet, by the IANA special-purpose
/// registries. An IPv4 address inside an IPv6 one counts as that address.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            let embedded = || Ipv4Addr::from((ip.to_bits() & u128::from(u32::MAX)) as u32);
            match segments {
                // Mapped (::ffff:0:0/96) and translated by NAT64 (64:ff9b::/96).
                [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => {
                    is_public_v4(embedded())
                }
                // IETF protocols (2001::/23), documentation (2001:db8::/32,
                // 3fff::/20) and 6to4 (2002::/16).
                [0x2001, 0..=0x01ff, ..] | [0x2001, 0xdb8, ..] | [0x2002, ..] => false,
                [0x3fff, 0..=0x0fff, ..] => false,
                // Global unicast (2000::/3).
                [first, ..] => first & 0xe000 == 0x2000,
            }
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [224..=255, ..]
    )
}

/// Takes `bytes` only as a picture of a bounded size, whatever the site says.
fn verify(bytes: Vec<u8>) -> Result<VerifiedImage, Refusal> {
    let mime = sniff_image_mime(&bytes).ok_or(Refusal::NotAPicture)?;
    let (width, height) = image_size(mime, &bytes).ok_or(Refusal::NotAPicture)?;
    if width == 0 || height == 0 {
        return Err(Refusal::NotAPicture);
    }
    if u64::from(width) * u64::from(height) > MAX_SOURCE_PIXELS {
        return Err(Refusal::TooLarge);
    }
    Ok(VerifiedImage {
        // The address can hold a secret, so its file name is not used.
        name: mime.replace('/', "."),
        mime,
        sha256: hex_lower(&Sha256::digest(&bytes)),
        bytes,
    })
}

/// The width and height a picture states in its header.
fn image_size(mime: &str, bytes: &[u8]) -> Option<(u32, u32)> {
    let le16 = |at: usize| Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?));
    let le24 = |at: usize| {
        let [a, b, c] = *bytes.get(at..)?.first_chunk()?;
        Some(u32::from_le_bytes([a, b, c, 0]))
    };
    match mime {
        "image/png" => {
            let be32 = |at: usize| Some(u32::from_be_bytes(*bytes.get(at..)?.first_chunk()?));
            (bytes.get(12..16)? == b"IHDR").then_some(())?;
            Some((be32(16)?, be32(20)?))
        }
        "image/jpeg" => crate::gram_thumbnail::jpeg_size(bytes),
        "image/gif" => Some((le16(6)?.into(), le16(8)?.into())),
        // RFC 9649: the first chunk is one of these three.
        "image/webp" => match bytes.get(12..16)? {
            b"VP8X" => Some((le24(24)? + 1, le24(27)? + 1)),
            b"VP8 " if bytes.get(23..26)? == [0x9d, 0x01, 0x2a] => {
                let size = |at| Some(u32::from(le16(at)? & 0x3fff));
                Some((size(26)?, size(28)?))
            }
            b"VP8L" if *bytes.get(20)? == 0x2f => {
                let bits = u32::from_le_bytes(*bytes.get(21..)?.first_chunk()?);
                Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
            }
            _ => None,
        },
        _ => None,
    }
}

/// As if `address` had been fetched and led to `bytes`.
#[cfg(test)]
pub(crate) fn keep_for_test(address: &str, bytes: Vec<u8>) {
    let image = verify(bytes).expect("a picture");
    FETCHER.state().keep(address, Arc::new(image));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_addresses_with_a_public_name_are_asked_for() {
        for (address, host, port) in [
            ("https://example.com/a.png", "example.com", 443),
            ("HTTPS://Example.com:8443?a=b@c", "Example.com", 8443),
            ("https://example.com.:/#x", "example.com.", 443),
            ("https://[2606:4700::1111]:444/a", "2606:4700::1111", 444),
            ("https://local.example.com/", "local.example.com", 443),
        ] {
            assert_eq!(parse_address(address), Ok((host, port)), "{address}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_ADDRESS_LEN));
        for address in [
            "http://example.com/a.png",
            "ftp://example.com/a.png",
            "//example.com/a.png",
            "https:///a.png",
            "https://",
            "https://:443/",
            "https://user@example.com/",
            "https://user:password@example.com/",
            "https://example.com\\@example.org/",
            "https://example.com:0/",
            "https://example.com:65536/",
            "https://example.com:+1/",
            "https://example.com:443:1/",
            "https://exa mple.com/",
            "https://ex%61mple.com/",
            "https://bücher.example/",
            "https://example..com/",
            "https://example.com/a\nb",
            "https://example.com/a\0",
            "https://example.com/a\u{85}",
            "https://localhost/",
            "https://LOCALHOST.:8080/",
            "https://a.localhost/",
            "https://printer.local/",
            "https://metadata.google.internal/",
            "https://metadata.google.Internal./",
            "https://[::1/",
            "https://[fe80::1%eth0]/",
            "https://[example.com]/",
            &long,
        ] {
            assert_eq!(parse_address(address), Err(Refusal::Address), "{address}");
        }
    }

    #[test]
    fn only_addresses_on_the_public_internet_are_connected_to() {
        for ip in [
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.32.0.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
            "64:ff9b::5db8:d822",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::1",
            "3fff::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn the_address_cannot_add_to_the_curl_configuration() {
        assert_eq!(
            curl_config("https://a.example/x y\"\\\u{fc}<&[1-9]{a}'|%20^?\"\\{b}'^?"),
            "url = \"https://a.example/x%20y%22/%C3%BC%3C&[1-9]%7Ba%7D'|%20%5E?%22\\\\{b}%27^?\"\n"
        );
    }

    /// A PNG header stating `width` x `height`: all that [`verify`] reads.
    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend(width.to_be_bytes());
        png.extend(height.to_be_bytes());
        png
    }

    #[test]
    fn pictures_are_known_by_their_bytes_and_bounded_in_pixels() {
        let webp = |chunk: &[u8]| [&b"RIFF\0\0\0\0WEBP"[..], chunk].concat();
        let vp8x = webp(b"VP8X\x0a\0\0\0\0\0\0\0\x3f\0\0\x2f\0\0");
        let vp8 = webp(b"VP8 \0\0\0\0\0\0\0\x9d\x01\x2a\x40\0\x30\0");
        let vp8l = webp(b"VP8L\0\0\0\0\x2f\x3f\xc0\x0b\0");
        let gif = b"GIF89a\x40\0\x30\0".to_vec();
        for bytes in [png(64, 48), gif, vp8x, vp8, vp8l] {
            let mime = sniff_image_mime(&bytes).unwrap();
            assert_eq!(image_size(mime, &bytes), Some((64, 48)), "{mime}");
            let image = verify(bytes).unwrap();
            assert_eq!(image.name, mime.replace('/', "."));
        }

        let refusal = |bytes: Vec<u8>| verify(bytes).err();
        assert_eq!(refusal(png(10_000, 5_001)), Some(Refusal::TooLarge));
        assert_eq!(
            refusal(webp(b"VP8X\x0a\0\0\0\0\0\0\0\xff\xff\xff\xff\xff\xff")),
            Some(Refusal::TooLarge)
        );
        for bytes in [
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
            b"<!doctype html><title>x</title>".to_vec(),
            Vec::new(),
            b"GIF89a".to_vec(),
            webp(b"junk"),
            vec![0xff, 0xd8, 0xff],
            png(0, 5),
        ] {
            assert_eq!(refusal(bytes), Some(Refusal::NotAPicture));
        }
    }

    #[test]
    fn kept_pictures_are_bounded_in_size_and_time_and_the_least_used_goes_first() {
        let mut state = State {
            running: 0,
            flights: Vec::new(),
            kept: VecDeque::new(),
        };
        let image = || {
            let mut bytes = png(1, 1);
            bytes.resize(MAX_BYTES, 0);
            Arc::new(verify(bytes).unwrap())
        };
        for address in ["a", "b", "c", "d", "e", "f"] {
            state.keep(address, image());
        }
        assert!(state.kept("a").is_some());
        state.keep("g", image());
        assert!(state.kept("b").is_none());
        for address in ["a", "c", "d", "e", "f", "g"] {
            assert!(state.kept(address).is_some(), "{address}");
        }

        // Reading it does not make a picture younger.
        for kept in &mut state.kept {
            if kept.address == "c" {
                kept.fetched = Instant::now().checked_sub(KEPT_FOR).unwrap();
            }
        }
        assert!(state.kept("c").is_none());
        assert!(state.kept("d").is_some());
    }

    /// Real requests by curl to an HTTPS server on 127.0.0.1.
    #[cfg(unix)]
    mod requests {
        use std::collections::HashMap;
        use std::io::{BufRead as _, BufReader};
        use std::net::TcpListener;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        use super::*;

        /// Self-signed for `pictures.test`, valid until 2126.
        const CERTIFICATE: &[u8] =
            include_bytes!("../../tests/fixtures/web-images/test-certificate.der");
        const KEY: &[u8] = include_bytes!("../../tests/fixtures/web-images/test-key.der");

        /// Every other name is that of the test server.
        fn resolve_test(host: &str) -> io::Result<Vec<IpAddr>> {
            Ok(match host {
                "private.test" => vec![[10, 0, 0, 1].into()],
                "mixed.test" => vec![[127, 0, 0, 1].into(), [10, 0, 0, 1].into()],
                "unknown.test" => return Err(io::ErrorKind::NotFound.into()),
                _ => vec![host.parse().unwrap_or([127, 0, 0, 1].into())],
            })
        }

        /// The real check, but for the address of the test server.
        fn is_public_or_test(ip: IpAddr) -> bool {
            ip == IpAddr::from([127, 0, 0, 1]) || is_public(ip)
        }

        struct Server {
            port: u16,
            /// The heads of all requests so far.
            requests: Arc<Mutex<Vec<String>>>,
            fetcher: Fetcher,
            ca: PathBuf,
        }

        impl Drop for Server {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.ca);
            }
        }

        impl Server {
            /// `respond` writes the whole answer to the request for a path.
            fn start(
                name: &str,
                respond: impl Fn(&str, u16, &mut dyn Write) -> io::Result<()> + Send + Sync + 'static,
            ) -> Self {
                let config = rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from(CERTIFICATE)],
                        PrivatePkcs8KeyDer::from(KEY).into(),
                    )
                    .unwrap();
                let config = Arc::new(config);
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                let requests = Arc::new(Mutex::new(Vec::new()));
                let seen = Arc::clone(&requests);
                let respond = Arc::new(respond);
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        let Ok(stream) = stream else { return };
                        let (config, seen, respond) =
                            (Arc::clone(&config), Arc::clone(&seen), Arc::clone(&respond));
                        std::thread::spawn(move || -> io::Result<()> {
                            let tls =
                                rustls::ServerConnection::new(config).map_err(io::Error::other)?;
                            let mut stream = BufReader::new(rustls::StreamOwned::new(tls, stream));
                            let mut head = String::new();
                            while !head.ends_with("\r\n\r\n") {
                                if stream.read_line(&mut head)? == 0 {
                                    return Ok(());
                                }
                            }
                            let path = head.split(' ').nth(1).unwrap().to_owned();
                            seen.lock().unwrap().push(head);
                            let stream = stream.get_mut();
                            respond(&path, port, stream)?;
                            stream.conn.send_close_notify();
                            stream.flush()
                        });
                    }
                });

                let ca = std::env::temp_dir().join(format!(
                    "herdr-web-images-{name}-{}.pem",
                    std::process::id()
                ));
                let pem = base64::engine::general_purpose::STANDARD.encode(CERTIFICATE);
                std::fs::write(
                    &ca,
                    format!("-----BEGIN CERTIFICATE-----\n{pem}\n-----END CERTIFICATE-----\n"),
                )
                .unwrap();
                Self {
                    port,
                    requests,
                    fetcher: Fetcher {
                        resolve: resolve_test,
                        is_public: is_public_or_test,
                        timeout: TIMEOUT,
                        state: Mutex::new(State {
                            running: 0,
                            flights: Vec::new(),
                            kept: VecDeque::new(),
                        }),
                        changed: Condvar::new(),
                        ca: Some(ca.clone()),
                    },
                    ca,
                }
            }

            fn address(&self, path: &str) -> String {
                format!("https://pictures.test:{}{path}", self.port)
            }

            fn refusal(&self, path: &str) -> Refusal {
                match self.fetcher.fetch(&self.address(path), false) {
                    Ok(_) => panic!("{path} was fetched"),
                    Err(refusal) => refusal,
                }
            }

            fn paths(&self) -> Vec<String> {
                let requests = self.requests.lock().unwrap();
                requests
                    .iter()
                    .map(|head| head.split(' ').nth(1).unwrap().to_owned())
                    .collect()
            }
        }

        fn ok(stream: &mut dyn Write, body: &[u8]) -> io::Result<()> {
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )?;
            stream.write_all(body)
        }

        fn redirect(stream: &mut dyn Write, to: &str) -> io::Result<()> {
            write!(
                stream,
                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n"
            )
        }

        #[test]
        fn a_picture_is_fetched_bare_and_once() {
            // The body holds what is written after it, which must not confuse.
            let mut body = png(3, 2);
            body.extend(b"\n302 https://example.com/\n");
            let expected = body.clone();
            let server = Server::start("bare", move |path, _, stream| match path {
                "/start" => redirect(stream, "../a/b%20c.png?x=[1-3]&y={a,b}"),
                "/a/b%20c.png?x=[1-3]&y={a,b}" => ok(stream, &body),
                _ => write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                ),
            });
            for _ in 0..2 {
                let address = server.address("/start");
                let image = server.fetcher.fetch(&address, false).unwrap();
                assert_eq!(image.bytes, expected);
                assert_eq!((image.mime, &*image.name), ("image/png", "image.png"));
            }
            assert_eq!(server.paths(), ["/start", "/a/b%20c.png?x=[1-3]&y={a,b}"]);
            for head in server.requests.lock().unwrap().iter() {
                let names: Vec<_> = head
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, _)| name.to_ascii_lowercase())
                    .collect();
                assert_eq!(names, ["host", "user-agent", "accept"], "{head}");
            }
            assert_eq!(server.refusal("/gone"), Refusal::Failed);
        }

        #[test]
        fn every_redirect_is_under_the_same_rules() {
            let server = Server::start("redirects", |path, port, stream| {
                let to = match path {
                    "/http" => format!("http://pictures.test:{port}/a.png"),
                    "/file" => "file:///etc/passwd".to_owned(),
                    "/private" => format!("https://10.0.0.1:{port}/a.png"),
                    "/metadata" => "https://169.254.169.254/latest".to_owned(),
                    "/name" => format!("https://private.test:{port}/a.png"),
                    "/localhost" => format!("https://localhost:{port}/a.png"),
                    "/user" => format!("https://user:pw@pictures.test:{port}/a.png"),
                    _ => match path[1..].parse::<u32>() {
                        Ok(0) => return ok(stream, &png(1, 1)),
                        Ok(left) => format!("/{}", left - 1),
                        Err(_) => return ok(stream, b"unexpected"),
                    },
                };
                redirect(stream, &to)
            });
            let refused = [
                "/http",
                "/private",
                "/metadata",
                "/name",
                "/localhost",
                "/user",
            ];
            for path in refused {
                assert_eq!(server.refusal(path), Refusal::Address, "{path}");
            }
            // curl may not name an address of another kind at all.
            server.refusal("/file");
            assert_eq!(server.paths().len(), refused.len() + 1, "no second request");

            assert!(server.fetcher.fetch(&server.address("/5"), false).is_ok());
            assert_eq!(server.refusal("/6"), Refusal::Failed);
        }

        #[test]
        fn a_name_with_a_private_address_is_never_connected_to() {
            let server = Server::start("private", |_, _, stream| ok(stream, &png(1, 1)));
            for host in ["private.test", "mixed.test"] {
                let address = format!("https://{host}:{}/a.png", server.port);
                assert_eq!(
                    server.fetcher.fetch(&address, false).err(),
                    Some(Refusal::Address),
                    "{host}"
                );
            }
            let address = format!("https://unknown.test:{}/a.png", server.port);
            assert_eq!(
                server.fetcher.fetch(&address, false).err(),
                Some(Refusal::Failed)
            );
            assert!(server.paths().is_empty());

            // What production uses refuses the test server itself, as a number
            // in any notation.
            for host in ["127.0.0.1", "127.1", "2130706433", "[::ffff:127.0.0.1]"] {
                let address = format!("https://{host}:{}/a.png", server.port);
                let refusal = FETCHER.fetch(&address, false).err();
                assert_eq!(refusal, Some(Refusal::Address), "{host}");
            }
            assert!(server.paths().is_empty());
        }

        #[test]
        fn a_picture_over_the_limit_is_not_read_to_its_end() {
            let written = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&written);
            let server = Server::start("large", move |path, _, stream| {
                match path {
                    "/stated" => write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        MAX_BYTES + 1
                    )?,
                    _ => write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")?,
                }
                stream.write_all(&png(1, 1))?;
                loop {
                    stream.write_all(&[0; 64 * 1024])?;
                    count.fetch_add(64 * 1024, Ordering::Relaxed);
                }
            });
            assert_eq!(server.refusal("/stated"), Refusal::TooLarge);
            assert_eq!(server.refusal("/endless"), Refusal::TooLarge);
            // The rest is what the sockets and pipes of both took in advance.
            assert!(written.load(Ordering::Relaxed) < 4 * MAX_BYTES);
        }

        #[test]
        fn pages_and_drawings_are_not_pictures() {
            let server = Server::start("other", |path, _, stream| match path {
                "/a.svg" => ok(stream, b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
                "/cut.png" => {
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")?;
                    stream.write_all(&png(1, 1))
                }
                _ => ok(stream, b"<!doctype html><title>Sign in</title>"),
            });
            assert_eq!(server.refusal("/a.svg"), Refusal::NotAPicture);
            assert_eq!(server.refusal("/a.png"), Refusal::NotAPicture);
            assert_eq!(server.refusal("/cut.png"), Refusal::Failed);
        }

        #[test]
        fn a_site_that_does_not_answer_ends_at_the_time_limit() {
            let mut server = Server::start("slow", |_, _, stream| {
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")?;
                stream.flush()?;
                std::thread::sleep(Duration::from_secs(20));
                Ok(())
            });
            server.fetcher.timeout = Duration::from_millis(1500);
            let started = Instant::now();
            assert_eq!(server.refusal("/a.png"), Refusal::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(10));
            assert_eq!(server.fetcher.state().running, 0);
        }

        #[test]
        fn guests_leave_one_fetch_for_the_owner() {
            let mut server = Server::start("guests", |_, _, stream| ok(stream, &png(1, 1)));
            server.fetcher.timeout = Duration::from_millis(1500);
            let address = server.address("/a.png");
            // As many slow ones run already as guests may have.
            server.fetcher.state().running = MAX_FETCHES_FOR_GUESTS;
            assert_eq!(
                server.fetcher.fetch(&address, true).err(),
                Some(Refusal::Busy)
            );
            assert!(server.paths().is_empty());
            server.fetcher.timeout = TIMEOUT;

            // The owner does not wait behind a guest for the same picture.
            std::thread::scope(|scope| {
                let (fetcher, address) = (&server.fetcher, &address);
                let guest = scope.spawn(move || fetcher.fetch(address, true));
                while fetcher.state().flights.is_empty() {
                    std::thread::yield_now();
                }
                let asked = Instant::now();
                assert!(fetcher.fetch(address, false).is_ok());
                assert!(asked.elapsed() < TIMEOUT / 2);
                assert!(guest.join().unwrap().is_ok());
            });
            assert_eq!(server.paths().len(), 1);
        }

        #[test]
        fn a_few_run_at_once_and_the_same_address_only_once() {
            let running = Arc::new(AtomicUsize::new(0));
            let most = Arc::new(AtomicUsize::new(0));
            let (now, peak) = (Arc::clone(&running), Arc::clone(&most));
            let server = Server::start("parallel", move |path, _, stream| {
                peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(200));
                now.fetch_sub(1, Ordering::SeqCst);
                match path {
                    "/0" => ok(stream, b"no picture"),
                    _ => ok(stream, &png(1, 1)),
                }
            });
            let start = std::sync::Barrier::new(15);
            std::thread::scope(|scope| {
                for caller in 0..15 {
                    let (server, start) = (&server, &start);
                    scope.spawn(move || {
                        let path = format!("/{}", caller % 5);
                        start.wait();
                        let fetched = server.fetcher.fetch(&server.address(&path), false);
                        assert_eq!(fetched.is_ok(), path != "/0");
                    });
                }
            });
            assert!(most.load(Ordering::SeqCst) <= MAX_FETCHES);
            let mut times = HashMap::new();
            for path in server.paths() {
                *times.entry(path).or_insert(0) += 1;
            }
            // A failure is not kept, so a caller that comes late asks again.
            times.remove("/0");
            assert_eq!(times.len(), 4);
            assert!(times.values().all(|&times| times == 1), "{times:?}");
        }
    }
}
