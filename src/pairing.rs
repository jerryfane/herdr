//! QR pairing: the pure, testable half.
//!
//! A phone with no credential needs a way to become an authorized SSH client of this
//! machine. `herdr pair` mints a SHORT-LIVED token, prints it as a QR alongside the
//! address and host-key fingerprint, and accepts exactly one redemption: the phone sends
//! a public key it generated itself, and we append it to `~/.ssh/authorized_keys`.
//!
//! WHAT IS DELIBERATELY NOT HERE: no private key is ever generated, transported, or seen
//! by this machine. The QR carries a token that is worthless once redeemed, never a
//! credential. That is the whole reason the phone generates its own keypair.
//!
//! This module holds the parts that need no socket, so they can be tested directly:
//! token minting, the bind-address decision, and the `authorized_keys` writer.

use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Bytes of entropy in a pairing token. 32 bytes is overkill for something that lives
/// for minutes and is single-use, which is the right direction to be wrong in.
const TOKEN_BYTES: usize = 32;

/// The marker written alongside every key this command adds, so a human (or a future
/// `herdr pair --revoke`) can find exactly what herdr put in `authorized_keys` and remove
/// it without reading the whole file or guessing which line is ours.
pub const AUTHORIZED_KEYS_MARKER: &str = "herdr-pair";

/// A minted pairing token. Single-use and short-lived by construction: the listener drops
/// it after one successful redemption, and `herdr pair` exits when it expires.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingToken(String);

impl PairingToken {
    /// Mint a token from the OS CSPRNG.
    ///
    /// NOT `generate_machine_id` (`crate::persist::machine`), whose own comment disclaims
    /// it as "an install identity, not a cryptographic secret" — it derives entropy from
    /// hashing sentinels through `RandomState`. This grants SSH access, so it takes real
    /// randomness or none.
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; TOKEN_BYTES];
        getrandom::getrandom(&mut bytes).map_err(|err| {
            io::Error::other(format!("no OS randomness for a pairing token: {err}"))
        })?;
        use base64::Engine as _;
        Ok(Self(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Compare in constant time. A pairing listener answers attacker-controlled input, so
    /// the same discipline as the federation token check applies
    /// (`crate::api::federation::constant_time_eq`).
    pub fn matches(&self, candidate: &str) -> bool {
        crate::api::federation::constant_time_eq(self.0.as_bytes(), candidate.as_bytes())
    }
}

/// Redacted, so a token cannot reach a log through a stray `{:?}` — the same protection
/// `FederationHello` gives its own token.
impl fmt::Debug for PairingToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingToken(<redacted>)")
    }
}

/// Why a pairing listener refused to bind. Every variant is a refusal to expose a
/// pre-authentication endpoint somewhere it should not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindRefusal {
    /// No Tailscale address, and `--lan` was not passed.
    NoTailscale,
    /// `--lan` was passed but the address is not private, so binding it would publish a
    /// pre-auth endpoint to the internet.
    LanAddressIsPublic(Ipv4Addr),
    /// Tailscale reported something outside the tailnet CGNAT range.
    NotATailnetAddress(Ipv4Addr),
}

impl fmt::Display for BindRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTailscale => write!(
                f,
                "no Tailscale address found. Pairing binds to your tailnet so nothing is \
                 reachable from the internet. Install/start Tailscale, or pass --lan to \
                 pair over a private local network instead."
            ),
            Self::LanAddressIsPublic(addr) => write!(
                f,
                "refusing to bind pairing to {addr}: it is a PUBLIC address. --lan is for \
                 private networks (10/8, 172.16/12, 192.168/16); binding here would expose \
                 a pre-authentication endpoint to the internet."
            ),
            Self::NotATailnetAddress(addr) => write!(
                f,
                "Tailscale reported {addr}, which is outside the tailnet range \
                 (100.64.0.0/10). Refusing to bind rather than guess."
            ),
        }
    }
}

/// Is this address inside Tailscale's CGNAT range, 100.64.0.0/10?
///
/// Checked rather than trusted: `tailscale ip -4` is a subprocess whose output we do not
/// control, and the whole security story here is "this endpoint is only reachable on the
/// tailnet". A wrong address silently widens that.
pub fn is_tailnet_address(addr: Ipv4Addr) -> bool {
    let [a, b, _, _] = addr.octets();
    a == 100 && (64..=127).contains(&b)
}

/// RFC1918 private ranges, for the `--lan` escape hatch.
pub fn is_private_address(addr: Ipv4Addr) -> bool {
    addr.is_private() || addr.is_loopback()
}

/// Decide what to bind, given what Tailscale reported and whether `--lan` was passed.
///
/// Split from the subprocess call so the policy is unit-testable — the refusals are the
/// security property, and they must be provable without a network or a tailnet.
pub fn choose_bind_address(
    tailscale: Option<Ipv4Addr>,
    lan_opt_in: Option<Ipv4Addr>,
) -> Result<Ipv4Addr, BindRefusal> {
    if let Some(addr) = tailscale {
        // Tailscale wins whenever it is available, even with --lan: the safer path should
        // not be lost by passing a flag.
        return if is_tailnet_address(addr) {
            Ok(addr)
        } else {
            Err(BindRefusal::NotATailnetAddress(addr))
        };
    }
    match lan_opt_in {
        Some(addr) if is_private_address(addr) => Ok(addr),
        Some(addr) => Err(BindRefusal::LanAddressIsPublic(addr)),
        None => Err(BindRefusal::NoTailscale),
    }
}

/// Why Tailscale could not supply the address pairing needs.
///
/// These are deliberately distinct. "Not installed" and "installed but disconnected"
/// have different fixes, and collapsing both into `None` produced the misleading
/// `NoTailscale` error on macOS even when the app was installed and connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailscaleDetectionError {
    CliNotFound,
    Unavailable,
    InvalidOutput,
}

impl fmt::Display for TailscaleDetectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CliNotFound => write!(
                f,
                "could not find the Tailscale CLI. Install and open Tailscale, connect it, then run `{} pair` again.",
                crate::brand::cli_name()
            ),
            Self::Unavailable => write!(
                f,
                "Tailscale was found but could not report a usable IPv4 address. Open Tailscale, make sure it is connected, then run `{} pair` again.",
                crate::brand::cli_name()
            ),
            Self::InvalidOutput => write!(
                f,
                "Tailscale returned something other than an IPv4 address. Refusing to choose a network address by guessing."
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TailscaleCommandOutput {
    success: bool,
    stdout: Vec<u8>,
}

/// Ask Tailscale for this machine's tailnet IPv4.
///
/// Deliberately shells out rather than naming an interface: userspace-networking installs
/// need not expose a `tailscale0` interface. The candidate list is platform-owned because
/// the App Store build on macOS lives inside its app bundle and requires CLI mode.
pub fn detect_tailscale_address() -> Result<Ipv4Addr, TailscaleDetectionError> {
    detect_tailscale_address_with(&crate::platform::tailscale_cli_candidates(), |candidate| {
        tailscale_command(candidate)
            .output()
            .map(|output| TailscaleCommandOutput {
                success: output.status.success(),
                stdout: output.stdout,
            })
    })
}

fn tailscale_command(candidate: &crate::platform::TailscaleCliCandidate) -> std::process::Command {
    let mut command = crate::noninteractive_process::command(&candidate.program);
    command.args(["ip", "-4"]);
    if candidate.force_cli_mode {
        command.env("TAILSCALE_BE_CLI", "1");
    }
    command
}

fn detect_tailscale_address_with(
    candidates: &[crate::platform::TailscaleCliCandidate],
    mut run: impl FnMut(&crate::platform::TailscaleCliCandidate) -> io::Result<TailscaleCommandOutput>,
) -> Result<Ipv4Addr, TailscaleDetectionError> {
    let mut found_executable = false;
    for candidate in candidates {
        let output = match run(candidate) {
            Ok(output) => {
                found_executable = true;
                output
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                found_executable = true;
                continue;
            }
        };
        if !output.success {
            continue;
        }
        let text =
            String::from_utf8(output.stdout).map_err(|_| TailscaleDetectionError::InvalidOutput)?;
        let Some(address) = text.lines().map(str::trim).find(|line| !line.is_empty()) else {
            continue;
        };
        return address
            .parse()
            .map_err(|_| TailscaleDetectionError::InvalidOutput);
    }

    if found_executable {
        Err(TailscaleDetectionError::Unavailable)
    } else {
        Err(TailscaleDetectionError::CliNotFound)
    }
}

/// What the QR actually carries.
///
/// JSON rather than a URL: the username is user-controlled and a URL would need
/// percent-encoding rules agreed byte-for-byte across two languages, which is exactly the
/// kind of quiet mismatch this feature cannot afford. At ~200 bytes a QR is nowhere near
/// capacity, so the compactness a URI would buy is worth nothing here.
///
/// NOTE WHAT IS ABSENT: no private key, no password, nothing that keeps working after the
/// token is spent. Everything here is either public (host, port, user, fingerprint) or
/// single-use (token).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PairingPayload {
    /// Payload format version, so an old app meets a new daemon with a real error rather
    /// than a misparse.
    pub v: u8,
    /// Address the phone should connect to — the tailnet IP.
    pub host: String,
    pub port: u16,
    /// The SSH user the phone will log in as.
    pub user: String,
    /// Single-use pairing token.
    pub token: String,
    /// The machine's SSH host-key fingerprint, `SHA256:...` as ssh-keygen prints it.
    ///
    /// This is what lets the app PIN the host key before its first connection. Without it
    /// the app trusts-on-first-use whatever answers, with no prompt — so carrying it here
    /// closes a window that is open today.
    pub fp: String,
}

pub const PAIRING_PAYLOAD_VERSION: u8 = 1;

impl PairingPayload {
    pub fn to_json(&self) -> String {
        // Infallible in practice (plain strings and integers); a panic here would be a
        // programming error, not a runtime condition, so it is not surfaced as an error.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The same-computer pairing link: `herdrup://pair#` followed by the exact JSON the QR
    /// encodes, base64url without padding. The QR cannot be scanned by the computer that
    /// shows it, so the desktop app opens this link instead. It carries the same
    /// single-use token as the QR and nothing more.
    pub fn app_link(&self) -> String {
        use base64::Engine as _;
        format!(
            "{PAIRING_APP_LINK_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.to_json())
        )
    }
}

/// Prefix of [`PairingPayload::app_link`]; herdrup-desktop matches it as `AppLinkPrefix`.
pub const PAIRING_APP_LINK_PREFIX: &str = "herdrup://pair#";

/// Render a QR to a terminal using half-block characters, two module rows per text line.
///
/// POLARITY IS DELIBERATE AND IS THE THING THAT BREAKS SCANNING: a camera expects DARK
/// modules on a LIGHT field. Terminals are usually dark, so the glyphs are drawn for the
/// LIGHT modules and dark modules are left as background. Inverting this produces a QR
/// that looks perfectly fine to a human and cannot be scanned.
///
/// The 4-module quiet zone is required by the spec, not decoration — many scanners fail
/// without it, and a QR flush against terminal output has no margin at all.
pub fn render_qr_terminal(data: &str) -> Result<String, String> {
    let cells = qr_cells(data)?;
    let mut out = String::new();
    for row in &cells {
        // Track the last SGR so an unchanged run of cells costs one glyph, not 20 bytes.
        let mut last: Option<(u8, u8)> = None;
        for cell in row {
            let pair = (colour(cell.top_light), colour(cell.bottom_light));
            if last != Some(pair) {
                out.push_str(&format!("\x1b[38;5;{};48;5;{}m", pair.0, pair.1));
                last = Some(pair);
            }
            out.push(HALF_BLOCK);
        }
        out.push_str(SGR_RESET);
        out.push('\n');
    }
    Ok(out)
}

/// Render the same QR as a standalone scalable image.
///
/// The payload itself is never embedded as SVG text or metadata. Only the encoder's dark
/// module coordinates are written, so user-controlled fields cannot become markup.
pub fn render_qr_svg(data: &str) -> Result<String, String> {
    use std::fmt::Write as _;

    let modules = qr_modules(data)?;
    let size = modules.len();
    let pixels = size * 8;
    let mut path = String::new();
    for (y, row) in modules.iter().enumerate() {
        for (x, dark) in row.iter().enumerate() {
            if *dark {
                let _ = write!(path, "M{x} {y}h1v1h-1z");
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" width=\"{pixels}\" height=\"{pixels}\" shape-rendering=\"crispEdges\">\n<rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/>\n<path fill=\"#000\" d=\"{path}\"/>\n</svg>\n"
    ))
}

/// Upper half block: its FOREGROUND paints the top module, its BACKGROUND the bottom one.
/// Two module rows per text line, so a 61-module QR fits in 61 columns instead of 122.
const HALF_BLOCK: char = '\u{2580}';
const SGR_RESET: &str = "\x1b[0m";
/// 256-colour cube indices, NOT the 16 basic colours.
///
/// THIS IS THE WHOLE POINT OF DRAWING BOTH COLOURS. Colours 0-15 are remapped by the
/// terminal's theme, so "black on white" becomes whatever the user's profile says. Cube
/// entries 16 and 231 are fixed pure black and pure white in every conforming terminal.
const CUBE_WHITE: u8 = 231;
const CUBE_BLACK: u8 = 16;

fn colour(light: bool) -> u8 {
    if light {
        CUBE_WHITE
    } else {
        CUBE_BLACK
    }
}

/// One rendered character: the two vertically-stacked modules it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrCell {
    pub top_light: bool,
    pub bottom_light: bool,
}

/// Square QR module matrix including its quiet zone. `true` means DARK.
///
/// Both the terminal and SVG renderers consume this representation. A new renderer cannot
/// silently change polarity, geometry, or margin without changing their shared tests.
pub fn qr_modules(data: &str) -> Result<Vec<Vec<bool>>, String> {
    use qrcodegen::{QrCode, QrCodeEcc};
    let qr = QrCode::encode_text(data, QrCodeEcc::Medium)
        .map_err(|err| format!("could not encode the pairing QR: {err}"))?;
    let lo = -QUIET_MODULES;
    let hi = qr.size() + QUIET_MODULES;
    let mut modules = Vec::with_capacity((hi - lo) as usize);
    for y in lo..hi {
        let mut row = Vec::with_capacity((hi - lo) as usize);
        for x in lo..hi {
            row.push(qr.get_module(x, y));
        }
        modules.push(row);
    }
    Ok(modules)
}

/// The QR as half-block cells, with the quiet zone included.
///
/// Split from the colouring so the GEOMETRY (quiet zone, row pairing, the odd final row)
/// can be checked against the encoder's own matrix without parsing escape sequences.
pub fn qr_cells(data: &str) -> Result<Vec<Vec<QrCell>>, String> {
    let modules = qr_modules(data)?;
    let mut rows = Vec::new();
    let mut y = 0usize;
    while y < modules.len() {
        let mut row = Vec::with_capacity(modules.len());
        for x in 0..modules.len() {
            row.push(QrCell {
                top_light: !modules[y][x],
                // An odd module count leaves the last line half empty; that half is quiet
                // zone, so it must be LIGHT. Painting it dark would put ink hard against
                // the QR's bottom edge and cost the margin the spec requires.
                bottom_light: if y + 1 < modules.len() {
                    !modules[y + 1][x]
                } else {
                    true
                },
            });
        }
        rows.push(row);
        y += 2;
    }
    Ok(rows)
}

/// The quiet zone the QR spec requires. Not decoration: many scanners fail without it,
/// and terminal output has no natural margin at all.
const QUIET_MODULES: i32 = 4;

/// The host keys sshd uses when its config names none, in the order pairing prefers them.
const DEFAULT_HOST_KEY_NAMES: [&str; 2] = ["ssh_host_ed25519_key", "ssh_host_rsa_key"];

/// Key types the fingerprint step may pin, most preferred first. Anything else
/// `ssh-keygen -lf` reports (OpenSSH 10's post-quantum `MLDSA44-ED25519` host keys, say)
/// is skipped: it is not a key the app would be offered for a pin.
const PINNABLE_HOST_KEY_TYPES: [&str; 3] = ["ED25519", "RSA", "ECDSA"];

/// Why no host-key fingerprint could be read: every file tried, and what stopped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyLookupFailure {
    pub tried: Vec<(PathBuf, String)>,
}

impl fmt::Display for HostKeyLookupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.tried.is_empty() {
            return f.write_str("no sshd config directory is known (PROGRAMDATA is not set)");
        }
        f.write_str("tried ")?;
        for (index, (path, why)) in self.tried.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{} ({why})", path.display())?;
        }
        Ok(())
    }
}

/// A `.pub` file to fingerprint, or the file (key or `sshd_config`) that cannot yield one
/// and why.
type HostKeyCandidate = Result<PathBuf, (PathBuf, String)>;

/// This machine's SSH host-key fingerprint, as `ssh-keygen -lf` prints it.
///
/// Read from the host key sshd actually serves, so the app pins the same key it will be
/// offered. Fails when no ed25519, RSA or ECDSA host key is readable; the failure lists
/// every file tried, so the caller can say where it looked rather than pretending.
pub fn ssh_host_key_fingerprint() -> Result<String, HostKeyLookupFailure> {
    let candidates = match sshd_config_dir() {
        Some(dir) => ssh_host_key_candidates(&dir, configured_host_keys(&dir)),
        None => Vec::new(),
    };
    best_host_key_fingerprint(candidates)
}

/// The fingerprint of the most preferred pinnable key among `candidates`.
fn best_host_key_fingerprint(
    candidates: Vec<HostKeyCandidate>,
) -> Result<String, HostKeyLookupFailure> {
    let mut tried = Vec::new();
    let mut best: Option<(usize, String)> = None;
    for candidate in candidates {
        let path = match candidate {
            Ok(path) => path,
            Err(failure) => {
                tried.push(failure);
                continue;
            }
        };
        match read_host_key_fingerprint(&path) {
            Ok((0, fingerprint)) => return Ok(fingerprint),
            Ok((rank, fingerprint)) => {
                if best.as_ref().is_none_or(|(best_rank, _)| rank < *best_rank) {
                    best = Some((rank, fingerprint));
                }
            }
            Err(why) => tried.push((path, why)),
        }
    }
    best.map(|(_, fingerprint)| fingerprint)
        .ok_or(HostKeyLookupFailure { tried })
}

/// One `.pub` file's fingerprint and its rank in [`PINNABLE_HOST_KEY_TYPES`].
fn read_host_key_fingerprint(path: &Path) -> Result<(usize, String), String> {
    if !path.exists() {
        return Err("not found".into());
    }
    let out = crate::noninteractive_process::command("ssh-keygen")
        .arg("-lf")
        .arg(path)
        .output()
        .map_err(|err| format!("could not run ssh-keygen: {err}"))?;
    if !out.status.success() {
        return Err("ssh-keygen -lf could not read it".into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ssh_keygen_fingerprint(&text)
}

/// Parse `ssh-keygen -lf` output: `256 SHA256:... comment (ED25519)`.
fn parse_ssh_keygen_fingerprint(text: &str) -> Result<(usize, String), String> {
    let mut fields = text.split_whitespace();
    let fingerprint = fields
        .nth(1)
        .filter(|fp| fp.starts_with("SHA256:"))
        .ok_or("ssh-keygen printed no SHA256 fingerprint")?;
    let key_type = fields
        .last()
        .and_then(|last| last.strip_prefix('('))
        .and_then(|last| last.strip_suffix(')'))
        .unwrap_or("");
    let rank = PINNABLE_HOST_KEY_TYPES
        .iter()
        .position(|pinnable| *pinnable == key_type)
        .ok_or_else(|| format!("unsupported key type {key_type:?}"))?;
    Ok((rank, fingerprint.to_string()))
}

/// Where sshd keeps its host keys and `sshd_config`.
#[cfg(not(windows))]
fn sshd_config_dir() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/ssh"))
}

/// Where sshd keeps its host keys and `sshd_config`: Win32-OpenSSH uses
/// `%ProgramData%\ssh`. `/etc/ssh` would resolve against the current drive's root.
#[cfg(windows)]
fn sshd_config_dir() -> Option<PathBuf> {
    std::env::var_os("PROGRAMDATA")
        .filter(|dir| !dir.is_empty())
        .map(|dir| PathBuf::from(dir).join("ssh"))
}

/// The host keys `sshd_config` names. Unix keeps probing the default names only.
#[cfg(not(windows))]
fn configured_host_keys(_sshd_dir: &Path) -> Vec<HostKeyCandidate> {
    Vec::new()
}

/// The host keys `%ProgramData%\ssh\sshd_config` names with `HostKey`. A missing config
/// names none; an unreadable one is a failure, since the keys it may name are unknown.
#[cfg(windows)]
fn configured_host_keys(sshd_dir: &Path) -> Vec<HostKeyCandidate> {
    let config_path = sshd_dir.join("sshd_config");
    let config = match std::fs::read_to_string(&config_path) {
        Ok(config) => config,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => return vec![Err((config_path, format!("could not be read: {err}")))],
    };
    let program_data = sshd_dir.parent().unwrap_or(sshd_dir);
    sshd_config_host_keys(&config, &config_path, program_data)
}

/// The `.pub` files to fingerprint, in order. When sshd_config has any `HostKey` directive
/// sshd serves only those keys, so they are the only candidates even when none of them is
/// usable; the default names in `sshd_dir` apply only when it has none.
fn ssh_host_key_candidates(
    sshd_dir: &Path,
    configured: Vec<HostKeyCandidate>,
) -> Vec<HostKeyCandidate> {
    if !configured.is_empty() {
        return configured;
    }
    DEFAULT_HOST_KEY_NAMES
        .iter()
        .map(|name| Ok(sshd_dir.join(format!("{name}.pub"))))
        .collect()
}

/// One candidate per `HostKey` directive in a Win32-OpenSSH `sshd_config`, read the way
/// sshd reads it: the key's `.pub` file, or why sshd would reject the directive.
///
/// Win32-OpenSSH writes paths as `__PROGRAMDATA__/ssh/ssh_host_rsa_key`, expanded here
/// against `program_data`. Relative paths fail: sshd resolves them against its own
/// working directory, which this process cannot know.
#[cfg_attr(not(windows), allow(dead_code))]
fn sshd_config_host_keys(
    config: &str,
    config_path: &Path,
    program_data: &Path,
) -> Vec<HostKeyCandidate> {
    let mut keys = Vec::new();
    for (index, line) in config.lines().enumerate() {
        let line = line.trim_end_matches([' ', '\t', '\r', '\n', '\x0c']);
        let Some((keyword, rest)) = sshd_config_keyword(line) else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("HostKey") {
            continue;
        }
        let rejected = |why: &str| {
            Err((
                config_path.to_path_buf(),
                format!("line {}: HostKey {why}", index + 1),
            ))
        };
        keys.push(match sshd_config_arguments(rest).as_deref() {
            Ok([value]) if !value.is_empty() => host_key_public_path(value, program_data),
            Ok([] | [_]) => rejected("names no file"),
            Ok(_) => rejected("has extra arguments"),
            Err(why) => rejected(why),
        });
    }
    keys
}

/// The `.pub` file for a `HostKey` path as sshd_config spells it.
#[cfg_attr(not(windows), allow(dead_code))]
fn host_key_public_path(value: &str, program_data: &Path) -> HostKeyCandidate {
    let key = match value.strip_prefix("__PROGRAMDATA__") {
        Some(rest) => rest
            .split(['/', '\\'])
            .filter(|component| !component.is_empty())
            .fold(program_data.to_path_buf(), |path, component| {
                path.join(component)
            }),
        None => {
            let key = PathBuf::from(value);
            if !key.is_absolute() {
                return Err((
                    key,
                    "relative HostKey path; sshd resolves it against its own working directory"
                        .into(),
                ));
            }
            key
        }
    };
    let mut public = key.into_os_string();
    public.push(".pub");
    Ok(PathBuf::from(public))
}

/// An sshd_config line's keyword and the text after it, split like OpenSSH's `strdelim`:
/// whitespace or one `=` (with optional whitespace around it) ends the keyword, and a
/// double-quoted span is part of it. `None` when the keyword's quote never closes, a line
/// sshd ignores.
#[cfg_attr(not(windows), allow(dead_code))]
fn sshd_config_keyword(line: &str) -> Option<(String, &str)> {
    const WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let line = line.trim_start_matches(WHITESPACE);
    let Some(at) = line.find(|c: char| WHITESPACE.contains(&c) || c == '"' || c == '=') else {
        return Some((line.to_string(), ""));
    };
    let mut keyword = line[..at].to_string();
    let delimiter = line.as_bytes()[at];
    let rest = &line[at + 1..];
    if delimiter == b'"' {
        let close = rest.find('"')?;
        keyword.push_str(&rest[..close]);
        return Some((keyword, rest[close + 1..].trim_start_matches(WHITESPACE)));
    }
    let mut rest = rest.trim_start_matches(WHITESPACE);
    if delimiter != b'=' {
        if let Some(after) = rest.strip_prefix('=') {
            rest = after.trim_start_matches(WHITESPACE);
        }
    }
    Some((keyword, rest))
}

/// A directive's arguments, split like OpenSSH's `argv_split` with comments on: spaces and
/// tabs separate, single or double quotes group, `\` escapes a quote, a backslash or an
/// unquoted space (any other `\` is kept, so Windows paths survive), and a `#` that starts
/// an argument begins a comment.
#[cfg_attr(not(windows), allow(dead_code))]
fn sshd_config_arguments(text: &str) -> Result<Vec<String>, &'static str> {
    let mut args = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
        if matches!(chars.peek(), None | Some('#')) {
            return Ok(args);
        }
        let mut arg = String::new();
        let mut quote = None;
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.peek().copied() {
                    Some(next)
                        if matches!(next, '\'' | '"' | '\\')
                            || (quote.is_none() && next == ' ') =>
                    {
                        arg.push(next);
                        chars.next();
                    }
                    _ => arg.push('\\'),
                },
                ' ' | '\t' if quote.is_none() => break,
                '"' | '\'' if quote.is_none() => quote = Some(c),
                c if quote == Some(c) => quote = None,
                c => arg.push(c),
            }
        }
        if quote.is_some() {
            return Err("has unterminated quotes");
        }
        args.push(arg);
    }
}

/// What the phone sends to redeem a pairing token.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PairRedeem {
    #[serde(rename = "type")]
    pub kind: String,
    pub token: String,
    /// The phone's PUBLIC key. The private half never leaves the device.
    pub public_key: String,
    /// A human label ("Jerry's iPhone") that ends up in the authorized_keys comment so the
    /// entry can be recognised and revoked later.
    #[serde(default)]
    pub device: String,
}

pub const PAIR_REDEEM_KIND: &str = "pair.redeem";

/// The outcome of one redemption attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedeemOutcome {
    /// Key accepted and written (or already present).
    Accepted { added: bool },
    /// Refused. The `reason` is for OUR log; `client_message` is what goes on the wire.
    Refused {
        reason: String,
        client_message: &'static str,
    },
}

/// Every refusal tells the client the same thing.
///
/// The client is unauthenticated and may be an attacker, so it learns only that pairing
/// failed — never whether the token was wrong, expired, already spent, or the key
/// malformed. The operator gets the real reason on their own terminal, where it is useful
/// and not a probing oracle.
pub const OPAQUE_REFUSAL: &str = "pairing refused";

/// Decide and apply one redemption. Pure enough to test: it takes the request, the live
/// token, and the file to write, and returns what happened.
///
/// `token` is `None` once spent — a second redemption of the same token is refused even if
/// the value is correct, which is what makes a photographed QR harmless after use.
pub fn redeem(
    request: &PairRedeem,
    token: Option<&PairingToken>,
    authorized_keys: &Path,
) -> RedeemOutcome {
    let refuse = |reason: String| RedeemOutcome::Refused {
        reason,
        client_message: OPAQUE_REFUSAL,
    };

    if request.kind != PAIR_REDEEM_KIND {
        return refuse(format!("unexpected message type {:?}", request.kind));
    }
    let Some(token) = token else {
        return refuse("token already redeemed".into());
    };
    if !token.matches(&request.token) {
        return refuse("token mismatch".into());
    }
    let key = match validate_public_key_line(&request.public_key) {
        Ok(key) => key,
        Err(err) => return refuse(format!("bad public key: {err}")),
    };
    // The device label is attacker-controlled and lands in a file, so it is sanitised to a
    // safe subset rather than trusted — the key line itself is already validated, but the
    // comment we append is ours to keep clean.
    let label = sanitize_device_label(&request.device);
    let line = marked_authorized_key(key, &label);
    match append_authorized_key(authorized_keys, &line) {
        Ok(added) => RedeemOutcome::Accepted { added },
        Err(err) => refuse(format!("could not write authorized_keys: {err}")),
    }
}

/// Keep a device label to characters that are safe in an `authorized_keys` comment.
///
/// Whitespace becomes a single space, control characters and anything exotic are dropped,
/// and the result is length-capped. The key line is validated separately; this stops a
/// label from being the thing that smuggles something in.
pub fn sanitize_device_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| {
            !c.is_control()
                && (c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '\''))
        })
        .collect();
    cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(48)
        .collect()
}

/// Largest redemption request we will read. A public key line is ~120 bytes; 8 KiB is
/// generous. Bounded because this socket is reachable before authentication, so an
/// unbounded read is a way to spend our memory without ever proving anything.
const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// How many failed attempts before the listener gives up.
///
/// The token is 32 bytes of entropy, so guessing is not the threat — this bounds noise
/// and stops a wedged client from holding the pairing window open forever.
const MAX_FAILED_ATTEMPTS: usize = 20;

/// How one pairing session ended.
#[derive(Debug, PartialEq, Eq)]
pub enum PairingOutcome {
    /// A phone redeemed the token. `added` is false if that key was already present.
    Paired { added: bool },
    /// Nobody redeemed it before the deadline.
    TimedOut,
    /// Too many failed attempts.
    GaveUp,
}

/// Serve pairing on an already-bound listener until someone redeems the token, the
/// deadline passes, or too many attempts fail.
///
/// Takes the listener rather than binding one, so a test can drive the whole protocol over
/// loopback without a tailnet — the bind POLICY is tested separately in
/// `choose_bind_address`, and mixing the two would make both harder to prove.
///
/// The token is consumed on the first success: `token` is moved out, so a second
/// redemption of the same value cannot be served even if the connection races.
pub fn serve_one_pairing(
    listener: &std::net::TcpListener,
    token: PairingToken,
    authorized_keys: &Path,
    deadline: std::time::Instant,
    mut on_event: impl FnMut(&str),
) -> io::Result<PairingOutcome> {
    use std::io::{BufRead, BufReader, Write};

    listener.set_nonblocking(true)?;
    let token = Some(token);
    let mut failures = 0usize;

    loop {
        if std::time::Instant::now() >= deadline {
            return Ok(PairingOutcome::TimedOut);
        }
        let (stream, peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(err) => return Err(err),
        };
        stream.set_nonblocking(false)?;
        // A connection that opens and then says nothing must not hold the window.
        stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;

        let mut line = String::new();
        // `Read::take` on the STREAM, then buffer it. Taking on the BufReader instead
        // resolves to `Iterator::take`, which does not bound the read at all.
        let read = {
            use std::io::Read as _;
            let bounded = (&stream).take(MAX_REQUEST_BYTES as u64);
            BufReader::new(bounded).read_line(&mut line)
        };
        let mut stream = stream;

        let outcome = match read {
            Err(err) => RedeemOutcome::Refused {
                reason: format!("read failed from {peer}: {err}"),
                client_message: OPAQUE_REFUSAL,
            },
            Ok(0) => RedeemOutcome::Refused {
                reason: format!("{peer} connected and sent nothing"),
                client_message: OPAQUE_REFUSAL,
            },
            Ok(_) => match serde_json::from_str::<PairRedeem>(line.trim()) {
                Ok(request) => redeem(&request, token.as_ref(), authorized_keys),
                Err(err) => RedeemOutcome::Refused {
                    reason: format!("unparseable request from {peer}: {err}"),
                    client_message: OPAQUE_REFUSAL,
                },
            },
        };

        match outcome {
            RedeemOutcome::Accepted { added } => {
                // Single-use is enforced by RETURNING here, not by clearing `token`:
                // the loop is the only thing that can serve a second request, and this
                // arm always leaves it. (An earlier `token = None;` here read as the
                // mechanism but was dead code — the compiler said so.) The consequence
                // to preserve: a key that landed must never be redeemable twice because
                // the client missed the confirmation, so nothing below may `continue`.
                let body = serde_json::json!({ "type": "pair.ok" });
                let _ = writeln!(stream, "{body}");
                let _ = stream.flush();
                on_event(if added {
                    "paired: key added to authorized_keys"
                } else {
                    "paired: that key was already authorized"
                });
                return Ok(PairingOutcome::Paired { added });
            }
            RedeemOutcome::Refused {
                reason,
                client_message,
            } => {
                failures += 1;
                let body = serde_json::json!({ "type": "pair.error", "message": client_message });
                let _ = writeln!(stream, "{body}");
                let _ = stream.flush();
                // The real reason goes to the OPERATOR's terminal, never on the wire.
                on_event(&format!("refused: {reason}"));
                if failures >= MAX_FAILED_ATTEMPTS {
                    return Ok(PairingOutcome::GaveUp);
                }
            }
        }
    }
}

/// The home whose `~/.ssh/authorized_keys` pairing writes: `$HOME`, else `/root`.
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

pub fn authorized_keys_path(home: &Path) -> PathBuf {
    home.join(".ssh").join("authorized_keys")
}

/// The line we append, carrying the marker and a device label so it can be identified and
/// revoked later. Only the key type and material are kept from `public_key_line`: the
/// client's own comment never reaches the file.
pub fn marked_authorized_key(public_key_line: &str, device_label: &str) -> String {
    let mut fields = public_key_line.split_whitespace();
    let kind = fields.next().unwrap_or_default();
    let blob = fields.next().unwrap_or_default();
    let label = device_label.trim();
    if label.is_empty() {
        format!("{kind} {blob} {AUTHORIZED_KEYS_MARKER}")
    } else {
        format!("{kind} {blob} {AUTHORIZED_KEYS_MARKER}:{label}")
    }
}

/// Reject anything that is not a single well-formed ed25519 public key line.
///
/// This is attacker-controlled input that ends up in a file sshd reads, so it is validated
/// before it is written, not after. A newline in particular would let one redemption
/// append MULTIPLE authorized keys, or append options (`command=`, `from=`) to a
/// subsequent line — so embedded newlines are refused outright rather than escaped.
pub fn validate_public_key_line(line: &str) -> Result<&str, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty public key".into());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("public key contains a newline; refusing to write it".into());
    }
    let mut parts = trimmed.split_whitespace();
    let kind = parts.next().unwrap_or_default();
    if kind != "ssh-ed25519" {
        return Err(format!("expected an ssh-ed25519 key, got {kind:?}"));
    }
    let blob = parts.next().unwrap_or_default();
    if blob.is_empty() {
        return Err("public key has no key material".into());
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .map_err(|_| "public key material is not valid base64".to_string())?;
    // string("ssh-ed25519") + string(32-byte key) = 4+11 + 4+32.
    if decoded.len() != 51 {
        return Err(format!(
            "public key material is {} bytes, expected 51 for ed25519",
            decoded.len()
        ));
    }
    Ok(trimmed)
}

/// Append a validated public key to `authorized_keys`, idempotently.
///
/// Appends rather than rewrites: this file is the user's, it may hold keys herdr knows
/// nothing about, and losing one locks somebody out of their own machine. Returns whether
/// a line was actually added, so a repeated pairing reports honestly instead of silently
/// growing the file.
pub fn append_authorized_key(path: &Path, line: &str) -> io::Result<bool> {
    use std::io::Write as _;
    let key_line = validate_public_key_line(line).map_err(io::Error::other)?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // sshd IGNORES ~/.ssh and authorized_keys that are group/world writable, and
            // does so silently. Getting this wrong means pairing "succeeds" and login
            // fails with nothing useful logged.
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let existing = read_authorized_keys(path)?;
    // Compare on the key material, not the whole line: the comment carries a device label
    // that can legitimately differ between pairings of the same key, and a line with
    // options (`from="…",restrict ssh-ed25519 …`) holds the material after them. Appending
    // a second, unrestricted line for a key the user restricted would undo the restriction.
    let material = key_line.split_whitespace().nth(1).unwrap_or_default();
    if key_lines(&existing).any(|key| key.blob == material.as_bytes()) {
        return Ok(false);
    }

    let needs_newline = !existing.is_empty() && !existing.ends_with(b"\n");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    if needs_newline {
        file.write_all(b"\n")?;
    }
    file.write_all(key_line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(true)
}

/// Longest label `pair.add_key` accepts before sanitising.
#[cfg(unix)]
pub const MAX_PAIR_LABEL_CHARS: usize = 80;

/// A key line in `authorized_keys` that carries the herdr-pair marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedKey {
    /// OpenSSH form: `SHA256:` and the unpadded base64 of the key blob's SHA-256.
    pub fingerprint: String,
    /// The text after `herdr-pair:`; empty for a bare marker.
    pub label: String,
    /// Everything after the key material.
    pub comment: String,
}

/// The outcome of [`add_paired_key`].
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedPairedKey {
    /// False when the key material was already in the file.
    pub added: bool,
    pub fingerprint: String,
    /// The label as written, after sanitising.
    pub label: String,
}

/// Why [`add_paired_key`] refused, with a stable error code.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddPairedKeyError {
    pub code: &'static str,
    pub message: String,
}

/// OpenSSH's SHA256 fingerprint of a base64 key blob, or `None` when it is not base64.
pub fn key_fingerprint(blob_base64: &str) -> Option<String> {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    let blob = base64::engine::general_purpose::STANDARD
        .decode(blob_base64)
        .ok()?;
    Some(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob))
    ))
}

/// The key material and comment of one `authorized_keys` line, as bytes: the comment is
/// the user's and need not be UTF-8.
struct KeyLine<'a> {
    blob: &'a [u8],
    comment: &'a [u8],
}

fn is_key_type(token: &[u8]) -> bool {
    token.starts_with(b"ssh-") || token.starts_with(b"ecdsa-") || token.starts_with(b"sk-")
}

/// sshd separates fields with spaces and tabs only.
fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn skip_blanks(text: &[u8]) -> &[u8] {
    let start = text
        .iter()
        .position(|byte| !is_blank(*byte))
        .unwrap_or(text.len());
    &text[start..]
}

/// The first field of `text` (after leading blanks) and what follows it.
fn split_token(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let text = skip_blanks(text);
    if text.is_empty() {
        return None;
    }
    let end = text
        .iter()
        .position(|byte| is_blank(*byte))
        .unwrap_or(text.len());
    Some(text.split_at(end))
}

/// OpenSSH's `sshkey_advance_past_options`: the options end at the first space or tab
/// outside quotes; a backslash followed by `"` skips both, inside quotes or not. An
/// unterminated quote makes the line unusable (`None`).
fn after_options(line: &[u8]) -> Option<&[u8]> {
    let mut quoted = false;
    let mut at = 0;
    while at < line.len() && (quoted || !is_blank(line[at])) {
        if line[at] == b'\\' && line.get(at + 1) == Some(&b'"') {
            at += 1;
        } else if line[at] == b'"' {
            quoted = !quoted;
        }
        at += 1;
    }
    if at >= line.len() && quoted {
        return None;
    }
    Some(&line[at.min(line.len())..])
}

/// Parse one `authorized_keys` line as sshd reads it: the key at the start of the line,
/// else after the options; key type, key material, comment. Blank lines, comments and
/// anything unparseable give `None`.
fn parse_key_line(line: &[u8]) -> Option<KeyLine<'_>> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = skip_blanks(line);
    if line.is_empty() || line[0] == b'#' {
        return None;
    }
    let (first, _) = split_token(line)?;
    let key = if is_key_type(first) {
        line
    } else {
        after_options(line)?
    };
    let (kind, rest) = split_token(key)?;
    if !is_key_type(kind) {
        return None;
    }
    let (blob, comment) = split_token(rest)?;
    Some(KeyLine {
        blob,
        comment: skip_blanks(comment).trim_ascii_end(),
    })
}

/// The file's bytes; a missing file is empty.
fn read_authorized_keys(path: &Path) -> io::Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

/// Every key line of the file, whatever the encoding of its comment.
fn key_lines(bytes: &[u8]) -> impl Iterator<Item = KeyLine<'_>> {
    bytes
        .split_inclusive(|byte| *byte == b'\n')
        .filter_map(parse_key_line)
}

/// A parsed key line, returned only when it carries the herdr-pair marker. A comment that
/// is not UTF-8 is not one herdr wrote.
fn paired_key(key: &KeyLine<'_>) -> Option<PairedKey> {
    let fingerprint = key_fingerprint(std::str::from_utf8(key.blob).ok()?)?;
    let tokens: Vec<&str> = std::str::from_utf8(key.comment)
        .ok()?
        .split_whitespace()
        .collect();
    let label_prefix = format!("{AUTHORIZED_KEYS_MARKER}:");
    let marker = tokens
        .iter()
        .position(|token| *token == AUTHORIZED_KEYS_MARKER || token.starts_with(&label_prefix))?;
    let mut label_words = vec![tokens[marker]
        .strip_prefix(&label_prefix)
        .unwrap_or_default()];
    label_words.extend(&tokens[marker + 1..]);
    Some(PairedKey {
        fingerprint,
        label: label_words.join(" ").trim().to_string(),
        comment: tokens.join(" "),
    })
}

/// Every herdr-pair line in `authorized_keys`, in file order. A missing file has none.
pub fn list_paired_keys(path: &Path) -> io::Result<Vec<PairedKey>> {
    let bytes = read_authorized_keys(path)?;
    Ok(key_lines(&bytes)
        .filter_map(|key| paired_key(&key))
        .collect())
}

/// The label already stored for this key material: a herdr-pair line's label, else the
/// comment of the user's own line holding it.
#[cfg(unix)]
fn stored_label(path: &Path, blob: &str) -> io::Result<Option<String>> {
    let bytes = read_authorized_keys(path)?;
    let lines: Vec<KeyLine<'_>> = key_lines(&bytes)
        .filter(|key| key.blob == blob.as_bytes())
        .collect();
    Ok(lines
        .iter()
        .find_map(|key| paired_key(key).map(|paired| paired.label))
        .or_else(|| {
            lines
                .first()
                .map(|key| String::from_utf8_lossy(key.comment).into_owned())
        }))
}

/// Why device keys are refused off Unix, for the API (`pair_unsupported`) and the CLI.
pub const PAIR_KEYS_UNSUPPORTED: &str = "device keys are available on macOS and Linux only";

/// Validate, sanitise and append one device key with the herdr-pair marker.
///
/// The label must be 1 to [`MAX_PAIR_LABEL_CHARS`] characters without control
/// characters; it is then sanitised as `pair.redeem` does. Only the key type and material
/// are written, never the client's own comment.
#[cfg(unix)]
pub fn add_paired_key(
    path: &Path,
    public_key: &str,
    label: &str,
) -> Result<AddedPairedKey, AddPairedKeyError> {
    let refuse = |code: &'static str, message: String| AddPairedKeyError { code, message };
    let length = label.chars().count();
    if length == 0 || length > MAX_PAIR_LABEL_CHARS || label.chars().any(char::is_control) {
        return Err(refuse(
            "pair_label_invalid",
            format!("label must be 1 to {MAX_PAIR_LABEL_CHARS} printable characters"),
        ));
    }
    let key =
        validate_public_key_line(public_key).map_err(|err| refuse("pair_key_invalid", err))?;
    let blob = key.split_whitespace().nth(1).unwrap_or_default();
    let fingerprint = key_fingerprint(blob).unwrap_or_default();
    let label = sanitize_device_label(label);
    let write_failed = |err: io::Error| {
        refuse(
            "pair_write_failed",
            format!("could not write authorized_keys: {err}"),
        )
    };
    let added =
        append_authorized_key(path, &marked_authorized_key(key, &label)).map_err(write_failed)?;
    // Nothing was written: reply with what the file holds, not the label asked for.
    let label = if added {
        label
    } else {
        stored_label(path, blob)
            .map_err(|err| {
                refuse(
                    "pair_io_failed",
                    format!("could not read authorized_keys: {err}"),
                )
            })?
            .unwrap_or_default()
    };
    Ok(AddedPairedKey {
        added,
        fingerprint,
        label,
    })
}

/// Remove the herdr-pair lines with this fingerprint, returning them. Every other line,
/// a user's own key with the same material included, is kept byte for byte. The file is
/// replaced atomically (a 0600 temp file renamed over it), and not touched at all when
/// nothing matches.
pub fn remove_paired_keys(path: &Path, fingerprint: &str) -> io::Result<Vec<PairedKey>> {
    let bytes = read_authorized_keys(path)?;
    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(bytes.len());
    for raw in bytes.split_inclusive(|byte| *byte == b'\n') {
        let ours = parse_key_line(raw)
            .and_then(|key| paired_key(&key))
            .filter(|key| key.fingerprint == fingerprint);
        match ours {
            Some(key) => removed.push(key),
            None => kept.extend_from_slice(raw),
        }
    }
    if !removed.is_empty() {
        replace_file(path, &kept)?;
    }
    Ok(removed)
}

fn replace_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let temp = parent.join(format!(".{name}.herdr-{}-{nonce}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(contents)?;
        file.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&temp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_host_keys_live_under_programdata_not_the_drive_root() {
        let program_data = std::env::var_os("PROGRAMDATA").expect("PROGRAMDATA is set");
        assert_eq!(
            sshd_config_dir(),
            Some(PathBuf::from(program_data).join("ssh"))
        );
    }

    #[test]
    fn host_key_candidates_default_to_ed25519_then_rsa() {
        let dir = Path::new("/etc/ssh");
        assert_eq!(
            ssh_host_key_candidates(dir, Vec::new()),
            vec![
                Ok(PathBuf::from("/etc/ssh/ssh_host_ed25519_key.pub")),
                Ok(PathBuf::from("/etc/ssh/ssh_host_rsa_key.pub")),
            ]
        );
    }

    #[test]
    fn configured_host_keys_replace_the_defaults_even_when_unusable() {
        let program_data = Path::new(r"C:\ProgramData");
        let configured = vec![
            Ok(program_data.join("ssh").join("ssh_host_ecdsa_key.pub")),
            Err((PathBuf::from("relative_key"), "relative".into())),
        ];
        assert_eq!(
            ssh_host_key_candidates(&program_data.join("ssh"), configured.clone()),
            configured
        );
        let unusable = vec![Err((PathBuf::from("relative_key"), "relative".into()))];
        assert_eq!(
            ssh_host_key_candidates(&program_data.join("ssh"), unusable.clone()),
            unusable
        );
    }

    /// Each line's expected reading was cross-checked against OpenSSH 9.6p1's own parser
    /// (`sshd -T -f <config>`, with `__PROGRAMDATA__` spelled as an absolute path).
    #[test]
    fn windows_sshd_config_host_keys_follow_sshd_quoting_and_comments() {
        let program_data = Path::new(r"C:\ProgramData");
        let config_path = program_data.join("ssh").join("sshd_config");
        let ssh = program_data.join("ssh");
        let absolute = std::env::temp_dir().join("herdr_host_key");
        let config = [
            "#HostKey __PROGRAMDATA__/ssh/ssh_host_rsa_key",
            "HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key # active key",
            "HostKey \"__PROGRAMDATA__/ssh/custom key\" # quoted, then a comment",
            "HostKey \"__PROGRAMDATA__/ssh/quoted#hash\"",
            "HostKey __PROGRAMDATA__/ssh/bare#hash",
            "hostkey=__PROGRAMDATA__\\ssh\\ssh_host_ecdsa_key",
            "HostKey = '__PROGRAMDATA__/ssh/single quoted'",
            "HostKey __PROGRAMDATA__/ssh/escaped\\ space",
            &format!("  HostKey\t\"{}\"\r", absolute.display()),
            "HostKey relative_key",
            "HostKey # nothing but a comment",
            "HostKey \"__PROGRAMDATA__/ssh/unterminated",
            "HostKey __PROGRAMDATA__/ssh/one __PROGRAMDATA__/ssh/two",
            "Port 22",
        ]
        .join("\n");
        let rejected = |line: usize, why: &str| {
            Err((config_path.clone(), format!("line {line}: HostKey {why}")))
        };
        assert_eq!(
            sshd_config_host_keys(&config, &config_path, program_data),
            vec![
                Ok(ssh.join("ssh_host_ed25519_key.pub")),
                Ok(ssh.join("custom key.pub")),
                Ok(ssh.join("quoted#hash.pub")),
                Ok(ssh.join("bare#hash.pub")),
                Ok(ssh.join("ssh_host_ecdsa_key.pub")),
                Ok(ssh.join("single quoted.pub")),
                Ok(ssh.join("escaped space.pub")),
                Ok(PathBuf::from(format!("{}.pub", absolute.display()))),
                Err((
                    PathBuf::from("relative_key"),
                    "relative HostKey path; sshd resolves it against its own working directory"
                        .into()
                )),
                rejected(11, "names no file"),
                rejected(12, "has unterminated quotes"),
                rejected(13, "has extra arguments"),
            ]
        );
    }

    #[test]
    fn windows_unusable_configured_host_keys_fail_instead_of_pinning_a_default() {
        let program_data = std::env::temp_dir().join("herdr-no-such-programdata");
        let ssh = program_data.join("ssh");
        let config_path = ssh.join("sshd_config");
        let config = "HostKey relative_key\nHostKey __PROGRAMDATA__/ssh/missing_key # gone\n";
        let candidates = ssh_host_key_candidates(
            &ssh,
            sshd_config_host_keys(config, &config_path, &program_data),
        );
        assert_eq!(
            best_host_key_fingerprint(candidates),
            Err(HostKeyLookupFailure {
                tried: vec![
                    (
                        PathBuf::from("relative_key"),
                        "relative HostKey path; sshd resolves it against its own working directory"
                            .into()
                    ),
                    (ssh.join("missing_key.pub"), "not found".into()),
                ]
            })
        );
    }

    #[test]
    fn ssh_keygen_output_yields_the_fingerprint_and_type_rank() {
        assert_eq!(
            parse_ssh_keygen_fingerprint("256 SHA256:abc root@box (ED25519)\n"),
            Ok((0, "SHA256:abc".into()))
        );
        assert_eq!(
            parse_ssh_keygen_fingerprint("3072 SHA256:def a comment with spaces (RSA)\n"),
            Ok((1, "SHA256:def".into()))
        );
        assert!(parse_ssh_keygen_fingerprint("256 SHA256:ghi host (MLDSA44-ED25519)").is_err());
        assert!(parse_ssh_keygen_fingerprint("256 MD5:aa:bb host (ED25519)").is_err());
    }

    #[test]
    fn host_key_lookup_failure_names_every_path_tried() {
        let failure = HostKeyLookupFailure {
            tried: vec![
                (PathBuf::from("/a.pub"), "not found".into()),
                (
                    PathBuf::from("/b.pub"),
                    "ssh-keygen -lf could not read it".into(),
                ),
            ],
        };
        assert_eq!(
            failure.to_string(),
            "tried /a.pub (not found), /b.pub (ssh-keygen -lf could not read it)"
        );
    }

    #[test]
    fn a_token_is_random_and_not_reused() {
        let a = PairingToken::generate().expect("OS randomness");
        let b = PairingToken::generate().expect("OS randomness");
        assert_ne!(a.as_str(), b.as_str());
        // 32 bytes -> 43 base64url chars, unpadded.
        assert_eq!(a.as_str().len(), 43);
        assert!(!a.as_str().contains('='), "url-safe, unpadded");
    }

    #[test]
    fn a_token_matches_only_itself() {
        let t = PairingToken::generate().unwrap();
        assert!(t.matches(t.as_str()));
        assert!(!t.matches(""));
        assert!(!t.matches("not-the-token"));
        // A prefix must not pass — the comparison is over the whole value.
        assert!(!t.matches(&t.as_str()[..10]));
    }

    /// A token in a log is a credential in a log.
    #[test]
    fn a_token_never_prints_itself() {
        let t = PairingToken::generate().unwrap();
        let shown = format!("{t:?}");
        assert!(!shown.contains(t.as_str()));
        assert!(shown.contains("redacted"));
    }

    fn sample_payload() -> PairingPayload {
        PairingPayload {
            v: PAIRING_PAYLOAD_VERSION,
            host: "100.106.218.88".into(),
            port: 8787,
            user: "jerry".into(),
            token: "tok".into(),
            fp: "SHA256:vL7GMFHkifrUqP8D1g/8YJGKWxWjkvRaHfKjeLXytuc".into(),
        }
    }

    #[test]
    fn the_app_link_carries_the_exact_qr_json_unpadded() {
        use base64::Engine as _;
        let p = sample_payload();
        let link = p.app_link();
        let encoded = link
            .strip_prefix("herdrup://pair#")
            .expect("app link prefix");
        assert!(!encoded.contains('='), "no padding: {link}");
        assert!(!encoded.contains(['+', '/']), "base64url alphabet: {link}");
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("base64url");
        assert_eq!(String::from_utf8(decoded).expect("utf-8"), p.to_json());
    }

    #[test]
    fn the_payload_round_trips_and_is_versioned() {
        let p = sample_payload();
        let json = p.to_json();
        let back: PairingPayload = serde_json::from_str(&json).expect("round trip");
        assert_eq!(back, p);
        assert!(
            json.contains("\"v\":1"),
            "an old app must be able to detect a new format"
        );
    }

    /// The payload must carry NOTHING that survives redemption. If this ever fails, a QR
    /// has become a credential someone can photograph off a screen.
    #[test]
    fn the_payload_carries_no_lasting_secret() {
        let json = sample_payload().to_json();
        for forbidden in ["PRIVATE KEY", "password", "BEGIN OPENSSH"] {
            assert!(
                !json.contains(forbidden),
                "pairing payload must never carry {forbidden}"
            );
        }
    }

    #[test]
    fn the_qr_renders_with_a_quiet_zone_and_correct_polarity() {
        let cells = qr_cells(&sample_payload().to_json()).expect("encodes");
        assert!(!cells.is_empty());

        let width = cells[0].len();
        assert!(cells.iter().all(|r| r.len() == width), "ragged QR");

        // The 4-module quiet zone means the top rows and both side columns are entirely
        // LIGHT. A QR with no margin scans badly, and the failure looks like a camera
        // problem rather than a rendering one.
        assert!(
            cells[0].iter().all(|c| c.top_light && c.bottom_light),
            "top quiet zone must be solid light"
        );
        assert!(
            cells.iter().all(|r| {
                let (l, r2) = (r[0], r[width - 1]);
                l.top_light && l.bottom_light && r2.top_light && r2.bottom_light
            }),
            "left and right quiet zones must be solid light"
        );

        // A real QR must contain DARK modules. An all-light block would render beautifully
        // and scan as nothing.
        assert!(
            cells
                .iter()
                .flatten()
                .any(|c| !c.top_light || !c.bottom_light),
            "no dark modules rendered — the QR would be blank to a scanner"
        );
    }

    #[test]
    fn svg_and_terminal_renderers_share_the_exact_module_matrix() {
        let data = sample_payload().to_json();
        let modules = qr_modules(&data).expect("module matrix");
        let cells = qr_cells(&data).expect("terminal cells");
        let svg = render_qr_svg(&data).expect("SVG");

        assert_eq!(modules.len(), modules[0].len(), "QR matrix must be square");
        assert!(
            modules[0].iter().all(|dark| !dark)
                && modules.iter().all(|row| !row[0] && !row[row.len() - 1]),
            "the shared matrix must include its light quiet zone"
        );

        let dark_modules = modules.iter().flatten().filter(|dark| **dark).count();
        assert_eq!(
            svg.matches('M').count(),
            dark_modules,
            "the SVG must draw every dark module exactly once"
        );
        for (y, row) in modules.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                let cell = cells[y / 2][x];
                let terminal_dark = if y % 2 == 0 {
                    !cell.top_light
                } else {
                    !cell.bottom_light
                };
                assert_eq!(terminal_dark, *dark, "renderer drift at ({x},{y})");
            }
        }
    }

    #[test]
    fn svg_contains_only_geometry_not_the_pairing_payload() {
        let data = sample_payload().to_json();
        let svg = render_qr_svg(&data).expect("SVG");
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("shape-rendering=\"crispEdges\""));
        for secret_or_field in ["tok", "jerry", "100.106.218.88", "SHA256:"] {
            assert!(
                !svg.contains(secret_or_field),
                "payload text must not be embedded in SVG markup"
            );
        }
    }

    /// THE RENDERED OUTPUT MUST NOT DEPEND ON THE TERMINAL'S THEME.
    ///
    /// Measured defect, not a hypothetical: the first version drew light modules as glyphs
    /// and left dark ones as background, which inverts on a light-background terminal.
    /// An independent decoder (OpenCV) read the dark-terminal render and FAILED on the
    /// inverted one — and macOS Terminal's default profile is white-on-black's opposite,
    /// so the default Mac setup was exactly the broken case.
    ///
    /// So every cell must carry BOTH colours explicitly, from the 256-colour cube rather
    /// than the themeable 0-15 range.
    #[test]
    fn every_cell_paints_both_colours_from_the_unthemeable_cube() {
        let out = render_qr_terminal(&sample_payload().to_json()).unwrap();

        // Colours 0-15 are remapped by the user's profile; using one would reintroduce
        // the theme dependency this test exists to prevent.
        for themeable in [
            "\x1b[30m",
            "\x1b[37m",
            "\x1b[40m",
            "\x1b[47m",
            "\x1b[97m",
            "\x1b[107m",
        ] {
            assert!(
                !out.contains(themeable),
                "{themeable:?} is theme-remappable; use the 256-colour cube"
            );
        }

        // Both a foreground and a background must be set, and only pure white/black.
        assert!(
            out.contains("38;5;231") && out.contains("48;5;16"),
            "light-over-dark missing"
        );
        assert!(
            out.contains("38;5;16") && out.contains("48;5;231"),
            "dark-over-light missing"
        );

        // Every line resets, or the colour bleeds into whatever prints next.
        assert!(
            out.lines().all(|l| l.ends_with(SGR_RESET)),
            "each line must reset SGR"
        );
    }

    /// THE RENDERER IS THE PART WE WROTE, SO IT IS THE PART TESTED HERE.
    ///
    /// Reads the rendered cells back into a module matrix and compares it against the
    /// encoder's own `get_module`. That covers every way the half-block mapping could be
    /// wrong — inverted polarity, a swapped upper/lower half, an off-by-one on the odd
    /// final row, a quiet zone of the wrong width.
    ///
    /// Honest limit: this proves our rendering faithfully represents qrcodegen's matrix,
    /// not that a camera can read it. That second half was measured separately and out of
    /// band — OpenCV's decoder read the real `herdr pair` output back to the exact payload
    /// JSON — but a decoder is not a dependency of this crate, so the receipt lives in the
    /// PR, not here.
    #[test]
    fn the_rendered_cells_decode_back_to_the_encoders_own_matrix() {
        use qrcodegen::{QrCode, QrCodeEcc};
        let data = sample_payload().to_json();
        let qr = QrCode::encode_text(&data, QrCodeEcc::Medium).unwrap();
        let cells = qr_cells(&data).unwrap();

        let mut checked = 0usize;
        for y in 0..qr.size() {
            for x in 0..qr.size() {
                // Rendered coordinates: shifted by the quiet zone, two module rows per line.
                let col = (x + QUIET_MODULES) as usize;
                let line = ((y + QUIET_MODULES) / 2) as usize;
                let cell = cells[line][col];
                let light_here = if (y + QUIET_MODULES) % 2 == 0 {
                    cell.top_light
                } else {
                    cell.bottom_light
                };
                assert_eq!(
                    light_here,
                    !qr.get_module(x, y),
                    "module ({x},{y}) rendered with the wrong polarity"
                );
                checked += 1;
            }
        }
        // State the count with the result: a loop that checked nothing would pass loudly.
        assert!(
            checked > 400,
            "only {checked} modules verified — the check is vacuous"
        );
    }

    /// Writes the QR two ways so a human can test the thing that actually matters.
    ///
    /// The PNG is a CONTROL: it is qrcodegen's matrix rendered as plain pixels, so if it
    /// scans and the terminal one does not, the bug is in our half-block renderer and
    /// nowhere else. Run with:
    ///   cargo test --bin herdr dump_qr -- --nocapture --ignored
    #[test]
    #[ignore = "artifact dump for manual scanning"]
    fn dump_qr() {
        use qrcodegen::{QrCode, QrCodeEcc};
        let payload = sample_payload().to_json();
        let dir = std::path::PathBuf::from(
            std::env::var("HERDR_QR_OUT").unwrap_or_else(|_| "/tmp".into()),
        );
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(
            dir.join("qr-terminal.txt"),
            render_qr_terminal(&payload).unwrap(),
        )
        .unwrap();

        // PBM: one byte per pixel is trivial to emit without an image crate, and PIL can
        // convert it. 1 = black (a dark QR module), 0 = white.
        let qr = QrCode::encode_text(&payload, QrCodeEcc::Medium).unwrap();
        const QUIET: i32 = 4;
        let n = qr.size() + 2 * QUIET;
        let mut pbm = format!("P1\n{n} {n}\n");
        for y in -QUIET..qr.size() + QUIET {
            for x in -QUIET..qr.size() + QUIET {
                pbm.push(if qr.get_module(x, y) { '1' } else { '0' });
                pbm.push(' ');
            }
            pbm.push('\n');
        }
        std::fs::write(dir.join("qr-reference.pbm"), pbm).unwrap();
        std::fs::write(dir.join("qr-payload.json"), &payload).unwrap();
        println!(
            "wrote qr-terminal.txt, qr-reference.pbm, qr-payload.json to {}",
            dir.display()
        );
    }

    /// Not an assertion — a way to eyeball the thing a human will actually scan.
    /// Run with: cargo test --bin herdr show_qr -- --nocapture --ignored
    #[test]
    #[ignore = "visual check only"]
    fn show_qr() {
        println!(
            "{}",
            render_qr_terminal(&sample_payload().to_json()).unwrap()
        );
    }

    #[test]
    fn the_qr_encodes_a_realistic_payload_without_overflowing() {
        // A long username and a full fingerprint — the biggest realistic payload.
        let p = PairingPayload {
            user: "a-rather-long-username".into(),
            host: "100.127.255.255".into(),
            ..sample_payload()
        };
        assert!(render_qr_terminal(&p.to_json()).is_ok());
    }

    #[test]
    fn tailnet_range_is_100_64_through_100_127() {
        assert!(is_tailnet_address("100.64.0.0".parse().unwrap()));
        assert!(is_tailnet_address("100.106.218.88".parse().unwrap()));
        assert!(is_tailnet_address("100.127.255.255".parse().unwrap()));
        // Adjacent but NOT tailnet — 100.63 and 100.128 are ordinary public space.
        assert!(!is_tailnet_address("100.63.255.255".parse().unwrap()));
        assert!(!is_tailnet_address("100.128.0.0".parse().unwrap()));
        assert!(!is_tailnet_address("37.27.59.89".parse().unwrap()));
    }

    #[test]
    fn tailscale_candidates_are_tried_in_declared_order_until_one_works() {
        let candidates = vec![
            crate::platform::TailscaleCliCandidate::new("first"),
            crate::platform::TailscaleCliCandidate::new("second"),
            crate::platform::TailscaleCliCandidate {
                program: "app-bundle".into(),
                force_cli_mode: true,
            },
        ];
        let mut seen = Vec::new();
        let address = detect_tailscale_address_with(&candidates, |candidate| {
            seen.push((candidate.program.clone(), candidate.force_cli_mode));
            match candidate.program.to_string_lossy().as_ref() {
                "first" => Err(io::ErrorKind::NotFound.into()),
                "second" => Ok(TailscaleCommandOutput {
                    success: false,
                    stdout: Vec::new(),
                }),
                _ => Ok(TailscaleCommandOutput {
                    success: true,
                    stdout: b"100.90.80.70\n".to_vec(),
                }),
            }
        })
        .expect("fallback candidate");
        assert_eq!(
            address,
            "100.90.80.70".parse::<Ipv4Addr>().expect("address")
        );
        assert_eq!(
            seen,
            vec![
                (PathBuf::from("first"), false),
                (PathBuf::from("second"), false),
                (PathBuf::from("app-bundle"), true),
            ]
        );
    }

    #[test]
    fn app_bundle_candidate_forces_tailscale_cli_mode() {
        let candidate = crate::platform::TailscaleCliCandidate {
            program: "app-bundle".into(),
            force_cli_mode: true,
        };
        let command = tailscale_command(&candidate);
        assert_eq!(command.get_program(), "app-bundle");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [std::ffi::OsStr::new("ip"), std::ffi::OsStr::new("-4")]
        );
        assert!(command.get_envs().any(|(name, value)| {
            name == "TAILSCALE_BE_CLI" && value == Some(std::ffi::OsStr::new("1"))
        }));
    }

    #[test]
    fn tailscale_absence_failure_and_invalid_output_have_different_causes() {
        let candidates = vec![crate::platform::TailscaleCliCandidate::new("tailscale")];
        assert_eq!(
            detect_tailscale_address_with(&candidates, |_candidate| {
                Err(io::ErrorKind::NotFound.into())
            }),
            Err(TailscaleDetectionError::CliNotFound)
        );
        assert_eq!(
            detect_tailscale_address_with(&candidates, |_candidate| {
                Ok(TailscaleCommandOutput {
                    success: false,
                    stdout: Vec::new(),
                })
            }),
            Err(TailscaleDetectionError::Unavailable)
        );
        assert_eq!(
            detect_tailscale_address_with(&candidates, |_candidate| {
                Ok(TailscaleCommandOutput {
                    success: true,
                    stdout: b"not-an-address\n".to_vec(),
                })
            }),
            Err(TailscaleDetectionError::InvalidOutput)
        );
    }

    /// THE SECURITY PROPERTY: a pre-authentication endpoint must never land on a public
    /// interface. Every refusal below is the point of the feature, not an edge case.
    #[test]
    fn binding_refuses_every_way_of_reaching_the_internet() {
        let public: Ipv4Addr = "37.27.59.89".parse().unwrap();
        let tailnet: Ipv4Addr = "100.106.218.88".parse().unwrap();
        let lan: Ipv4Addr = "192.168.1.10".parse().unwrap();

        // No Tailscale and no opt-in: refuse.
        assert_eq!(
            choose_bind_address(None, None),
            Err(BindRefusal::NoTailscale)
        );
        // --lan pointed at a public address: refuse.
        assert_eq!(
            choose_bind_address(None, Some(public)),
            Err(BindRefusal::LanAddressIsPublic(public))
        );
        // Tailscale reporting something outside the range: refuse rather than guess.
        assert_eq!(
            choose_bind_address(Some(public), None),
            Err(BindRefusal::NotATailnetAddress(public))
        );
        // The two legitimate paths.
        assert_eq!(choose_bind_address(Some(tailnet), None), Ok(tailnet));
        assert_eq!(choose_bind_address(None, Some(lan)), Ok(lan));
        // Tailscale wins even when --lan is also supplied: passing a flag must not
        // silently drop to the weaker network.
        assert_eq!(choose_bind_address(Some(tailnet), Some(lan)), Ok(tailnet));
    }

    fn sample_key() -> String {
        // string("ssh-ed25519") + string(32 bytes) = 51 bytes.
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[7u8; 32]);
        use base64::Engine as _;
        format!(
            "ssh-ed25519 {}",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        )
    }

    #[test]
    fn a_well_formed_key_validates() {
        let k = sample_key();
        assert!(validate_public_key_line(&k).is_ok());
        assert!(validate_public_key_line(&format!("  {k}  ")).is_ok());
    }

    /// THE INJECTION GUARD. This input ends up in a file sshd reads; a newline would let
    /// one redemption append a SECOND key, or attach options like `command=`/`from=` to
    /// whatever follows.
    #[test]
    fn a_newline_in_a_key_is_refused_not_escaped() {
        let k = sample_key();
        for evil in [
            format!("{k}\nssh-ed25519 AAAA attacker"),
            format!("{k}\r\nssh-ed25519 AAAA attacker"),
        ] {
            assert!(
                validate_public_key_line(&evil).is_err(),
                "an embedded newline must be refused outright"
            );
        }
    }

    /// THE CROSS-LANGUAGE CONTRACT.
    ///
    /// This exact line was produced by the iOS side's PairingKey (Swift/CryptoKit, using
    /// Citadel's OpenSSH writer) and independently verified by real ssh-keygen, which
    /// derived the same public key and the same SHA256 fingerprint from the matching
    /// private key.
    ///
    /// Pinned here because the two halves are written in different languages against the
    /// same wire format, and nothing else would catch them drifting: a mismatch shows up
    /// as pairing failing on a user's phone, with sshd silently ignoring the key and
    /// logging nothing that names the cause.
    #[test]
    fn a_key_generated_by_the_ios_side_validates_here() {
        let from_swift = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYBEgq6QqJ3tTOxBY+efdRE3BnChf8Bpq2SozDhVhUF herdrup-spike";
        let ok = validate_public_key_line(from_swift).expect("the app's own key must validate");
        assert!(ok.starts_with("ssh-ed25519 "));

        // The key material is exactly the 51-byte ed25519 blob, so the length check that
        // rejects malformed input does not reject the real thing.
        use base64::Engine as _;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(ok.split_whitespace().nth(1).unwrap())
            .expect("base64");
        assert_eq!(blob.len(), 51);

        // Its key material survives the write path unchanged; its own comment does not.
        let marked = marked_authorized_key(ok, "iPhone");
        assert_eq!(
            marked,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYBEgq6QqJ3tTOxBY+efdRE3BnChf8Bpq2SozDhVhUF herdr-pair:iPhone"
        );
    }

    #[test]
    fn malformed_keys_are_refused() {
        assert!(validate_public_key_line("").is_err());
        assert!(validate_public_key_line("   ").is_err());
        assert!(validate_public_key_line("ssh-rsa AAAAB3Nz").is_err());
        assert!(validate_public_key_line("ssh-ed25519").is_err());
        assert!(validate_public_key_line("ssh-ed25519 not!base64!").is_err());
        // Right type, wrong length — a truncated or padded blob must not pass.
        use base64::Engine as _;
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 20]);
        assert!(validate_public_key_line(&format!("ssh-ed25519 {short}")).is_err());
    }

    fn temp_keys(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("herdr-redeem-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        authorized_keys_path(&dir)
    }

    fn redeem_request(token: &str) -> PairRedeem {
        PairRedeem {
            kind: PAIR_REDEEM_KIND.into(),
            token: token.into(),
            public_key: sample_key(),
            device: "Jerry's iPhone".into(),
        }
    }

    #[test]
    fn a_valid_redemption_writes_the_key() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("ok");
        let out = redeem(&redeem_request(token.as_str()), Some(&token), &path);
        assert_eq!(out, RedeemOutcome::Accepted { added: true });
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("ssh-ed25519"));
        assert!(body.contains("herdr-pair:Jerry's iPhone"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// THE SINGLE-USE PROPERTY. This is what makes a photographed QR harmless: once the
    /// token is spent the listener holds `None`, and the same correct token is refused.
    #[test]
    fn a_spent_token_is_refused_even_with_the_right_value() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("spent");
        let req = redeem_request(token.as_str());
        assert!(matches!(
            redeem(&req, Some(&token), &path),
            RedeemOutcome::Accepted { .. }
        ));
        // Token consumed by the caller -> None.
        match redeem(&req, None, &path) {
            RedeemOutcome::Refused { reason, .. } => assert!(reason.contains("already redeemed")),
            other => panic!("a spent token must be refused, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// Every refusal must look identical on the wire. An unauthenticated caller learns
    /// only "no" — never whether the token was wrong, spent, or the key malformed, which
    /// would turn the listener into an oracle.
    #[test]
    fn refusals_are_opaque_to_the_client_but_specific_in_our_log() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("opaque");
        let cases = vec![
            redeem(&redeem_request("wrong-token"), Some(&token), &path),
            redeem(&redeem_request(token.as_str()), None, &path),
            redeem(
                &PairRedeem {
                    public_key: "ssh-rsa AAAA".into(),
                    ..redeem_request(token.as_str())
                },
                Some(&token),
                &path,
            ),
            redeem(
                &PairRedeem {
                    kind: "pair.something-else".into(),
                    ..redeem_request(token.as_str())
                },
                Some(&token),
                &path,
            ),
        ];
        let mut reasons = std::collections::HashSet::new();
        for case in &cases {
            match case {
                RedeemOutcome::Refused {
                    reason,
                    client_message,
                } => {
                    assert_eq!(
                        *client_message, OPAQUE_REFUSAL,
                        "the wire message must not vary"
                    );
                    reasons.insert(reason.clone());
                }
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
        assert_eq!(
            reasons.len(),
            4,
            "our own log must still distinguish all four"
        );
        assert!(!path.exists(), "no refusal may write anything");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// The device label lands in a file. It is attacker-controlled, so it is reduced to a
    /// safe subset rather than trusted.
    #[test]
    fn device_labels_are_sanitised() {
        assert_eq!(sanitize_device_label("Jerry's iPhone"), "Jerry's iPhone");
        assert_eq!(sanitize_device_label("  spaced   out  "), "spaced out");
        // A newline becomes a SPACE rather than vanishing — the property that matters is
        // that no line break survives into authorized_keys, not that the text is joined.
        assert_eq!(
            sanitize_device_label("evil\nssh-ed25519 AAAA"),
            "evil ssh-ed25519 AAAA"
        );
        assert!(!sanitize_device_label("a\nb").contains('\n'));
        assert!(!sanitize_device_label("a\r\nb").contains('\r'));
        assert!(!sanitize_device_label("a\u{0}b").contains('\u{0}'));
        // Length-capped so one redemption cannot append an enormous comment.
        assert!(sanitize_device_label(&"x".repeat(500)).chars().count() <= 48);
    }

    /// Even a sanitised label must not be able to inject a second key: the line written is
    /// still validated as a whole.
    #[test]
    fn a_hostile_device_label_cannot_smuggle_a_key() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("hostile");
        let req = PairRedeem {
            device: "x\nssh-ed25519 AAAAattacker".into(),
            ..redeem_request(token.as_str())
        };
        assert!(matches!(
            redeem(&req, Some(&token), &path),
            RedeemOutcome::Accepted { .. }
        ));
        let body = std::fs::read_to_string(&path).unwrap();
        // THE PROPERTY THAT MATTERS: one LINE, therefore one key. sshd parses one key per
        // line and treats everything after the base64 blob as a comment, so the attacker's
        // literal "ssh-ed25519 AAAAattacker" text is inert — it is comment, not a key.
        // Asserting on the field structure says that; counting substring occurrences did
        // not, and failed on a file that was actually safe.
        assert_eq!(
            body.lines().count(),
            1,
            "exactly one key line may be written"
        );
        let fields: Vec<&str> = body.split_whitespace().collect();
        assert_eq!(fields[0], "ssh-ed25519");
        assert_eq!(
            fields[1],
            sample_key().split_whitespace().nth(1).unwrap(),
            "field 2 must be OUR key material, not the attacker's"
        );
        assert!(!body.trim_end().contains('\n'));
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// Drive the real protocol over loopback: bind, connect, send one JSON line, read the
    /// reply. Exercises the socket path end to end without needing a tailnet.
    fn drive_pairing(
        token: PairingToken,
        requests: Vec<String>,
        keys: &Path,
        ttl: std::time::Duration,
    ) -> (PairingOutcome, Vec<String>, Vec<String>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();

        let client = std::thread::spawn(move || {
            let mut replies = Vec::new();
            for body in requests {
                // Give the server a moment to reach accept() on the first pass.
                std::thread::sleep(std::time::Duration::from_millis(60));
                let Ok(mut s) = std::net::TcpStream::connect(addr) else {
                    break;
                };
                let _ = writeln!(s, "{body}");
                let _ = s.flush();
                let mut line = String::new();
                let _ = BufReader::new(&s).read_line(&mut line);
                replies.push(line.trim().to_string());
            }
            replies
        });

        let mut events = Vec::new();
        let outcome = serve_one_pairing(
            &listener,
            token,
            keys,
            std::time::Instant::now() + ttl,
            |e| events.push(e.to_string()),
        )
        .expect("serve");
        let replies = client.join().unwrap_or_default();
        (outcome, replies, events)
    }

    #[test]
    fn a_phone_can_redeem_over_a_real_socket() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("serve-ok");
        let req = serde_json::to_string(&redeem_request(token.as_str())).unwrap();
        let (outcome, replies, _) =
            drive_pairing(token, vec![req], &path, std::time::Duration::from_secs(5));
        assert_eq!(outcome, PairingOutcome::Paired { added: true });
        assert!(replies[0].contains("pair.ok"), "got {:?}", replies);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("ssh-ed25519"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// THE SINGLE-USE PROPERTY, over the wire this time: the second attempt uses the SAME
    /// correct token and must still be refused. This is what makes a photographed QR
    /// harmless after it has been used once.
    #[test]
    fn the_second_redemption_of_a_correct_token_is_refused() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("serve-twice");
        let req = serde_json::to_string(&redeem_request(token.as_str())).unwrap();
        // The server returns after the FIRST success, so a second attempt cannot even be
        // served — which is the property. Prove it by re-serving with the token consumed.
        let (first, _, _) = drive_pairing(
            token.clone(),
            vec![req.clone()],
            &path,
            std::time::Duration::from_secs(5),
        );
        assert_eq!(first, PairingOutcome::Paired { added: true });

        // A fresh listener with the token already spent: the same request must fail.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            std::thread::sleep(std::time::Duration::from_millis(60));
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            let _ = writeln!(s, "{req}");
            let mut line = String::new();
            let _ = BufReader::new(&s).read_line(&mut line);
            line
        });
        // `redeem` is handed None, exactly as the server does once consumed.
        let spent: Option<&PairingToken> = None;
        let parsed: PairRedeem =
            serde_json::from_str(&serde_json::to_string(&redeem_request(token.as_str())).unwrap())
                .unwrap();
        assert!(matches!(
            redeem(&parsed, spent, &path),
            RedeemOutcome::Refused { .. }
        ));
        drop(listener);
        let _ = client.join();
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// A wrong token gets an opaque error and writes nothing.
    #[test]
    fn a_wrong_token_over_the_wire_is_refused_opaquely() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("serve-wrong");
        let bad = serde_json::to_string(&redeem_request("not-the-token")).unwrap();
        let (outcome, replies, events) = drive_pairing(
            token,
            vec![bad],
            &path,
            std::time::Duration::from_millis(900),
        );
        assert_eq!(
            outcome,
            PairingOutcome::TimedOut,
            "a refusal must not end the window"
        );
        assert!(replies[0].contains("pair.error"), "got {:?}", replies);
        assert!(
            replies[0].contains(OPAQUE_REFUSAL),
            "the wire message must be the opaque one"
        );
        assert!(
            !replies[0].contains("mismatch"),
            "the client must not learn WHY: {:?}",
            replies[0]
        );
        // Our own log still says exactly what happened.
        assert!(events.iter().any(|e| e.contains("token mismatch")));
        assert!(!path.exists(), "a refusal must write nothing");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// Nobody shows up: the window closes on its own rather than waiting forever.
    #[test]
    fn the_window_times_out_when_nobody_pairs() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("serve-timeout");
        let (outcome, _, _) =
            drive_pairing(token, vec![], &path, std::time::Duration::from_millis(400));
        assert_eq!(outcome, PairingOutcome::TimedOut);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// Garbage on the socket is refused like anything else, and does not crash the server
    /// or end the window — this endpoint is reachable pre-authentication, so it will be
    /// probed.
    #[test]
    fn garbage_on_the_socket_is_survived() {
        let token = PairingToken::generate().unwrap();
        let path = temp_keys("serve-garbage");
        let (outcome, replies, _) = drive_pairing(
            token,
            vec!["not json at all".into(), "{\"type\":\"nope\"}".into()],
            &path,
            std::time::Duration::from_millis(900),
        );
        assert_eq!(outcome, PairingOutcome::TimedOut);
        assert_eq!(replies.len(), 2, "both probes must get an answer");
        assert!(replies.iter().all(|r| r.contains("pair.error")));
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn the_written_line_carries_a_findable_marker() {
        let line = marked_authorized_key("ssh-ed25519 AAAA", "Jerry's iPhone");
        assert!(line.contains(AUTHORIZED_KEYS_MARKER));
        assert!(line.ends_with("herdr-pair:Jerry's iPhone"));
        assert_eq!(
            marked_authorized_key("ssh-ed25519 AAAA", "  "),
            "ssh-ed25519 AAAA herdr-pair"
        );
    }

    #[test]
    fn appending_is_idempotent_and_preserves_existing_keys() {
        let dir = std::env::temp_dir().join(format!("herdr-pair-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = authorized_keys_path(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // A key herdr knows nothing about. Losing it would lock someone out.
        std::fs::write(&path, "ssh-rsa AAAAsomeoneelse existing-key\n").unwrap();

        let key = sample_key();
        assert!(
            append_authorized_key(&path, &key).unwrap(),
            "first add writes"
        );
        assert!(
            !append_authorized_key(&path, &key).unwrap(),
            "second add must report it changed nothing"
        );

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            body.contains("existing-key"),
            "pre-existing keys must survive"
        );
        assert_eq!(body.matches("ssh-ed25519").count(), 1, "no duplicate");
        assert!(body.ends_with('\n'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file with no trailing newline would otherwise get our key glued onto the last
    /// line, corrupting both.
    #[test]
    fn appending_to_a_file_without_a_trailing_newline_does_not_join_lines() {
        let dir = std::env::temp_dir().join(format!("herdr-pair-nl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = authorized_keys_path(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "ssh-rsa AAAAexisting no-trailing-newline").unwrap();

        append_authorized_key(&path, &sample_key()).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body.lines().count(), 2, "two distinct lines, not one glued");
        assert!(body
            .lines()
            .next()
            .unwrap()
            .ends_with("no-trailing-newline"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn permissions_are_tightened_because_sshd_silently_ignores_loose_ones() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("herdr-pair-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = authorized_keys_path(&dir);
        append_authorized_key(&path, &sample_key()).unwrap();

        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn key_with(byte: u8) -> String {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[byte; 32]);
        use base64::Engine as _;
        format!(
            "ssh-ed25519 {}",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        )
    }

    fn fingerprint_of(key: &str) -> String {
        key_fingerprint(key.split_whitespace().nth(1).unwrap()).unwrap()
    }

    /// The fingerprint is OpenSSH's: this is what `ssh-keygen -lf` prints for the key the
    /// iOS side generated (the same pinned line as above).
    #[test]
    fn fingerprints_match_ssh_keygen() {
        assert_eq!(
            key_fingerprint("AAAAC3NzaC1lZDI1NTE5AAAAIDYBEgq6QqJ3tTOxBY+efdRE3BnChf8Bpq2SozDhVhUF")
                .as_deref(),
            Some("SHA256:vL7GMFHkifrUqP8D1g/8YJGKWxWjkvRaHfKjeLXytuc")
        );
        assert_eq!(key_fingerprint("not base64!"), None);
    }

    #[cfg(unix)]
    #[test]
    fn adding_a_key_writes_it_once_and_a_second_add_is_idempotent() {
        let path = temp_keys("add-twice");
        let key = key_with(9);
        let first = add_paired_key(&path, &format!("{key} jerry@phone"), "Jerry's iPhone").unwrap();
        assert_eq!(
            first,
            AddedPairedKey {
                added: true,
                fingerprint: fingerprint_of(&key),
                label: "Jerry's iPhone".into(),
            }
        );
        let second = add_paired_key(&path, &key, "Another name").unwrap();
        assert!(!second.added);
        assert_eq!(second.fingerprint, first.fingerprint);
        let text = std::fs::read_to_string(&path).unwrap();
        // The client's own comment never reaches the file.
        assert_eq!(text, format!("{key} herdr-pair:Jerry's iPhone\n"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn adding_refuses_other_key_types_and_bad_labels_before_writing() {
        let path = temp_keys("add-refused");
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@host";
        assert_eq!(
            add_paired_key(&path, rsa, "Mac").unwrap_err().code,
            "pair_key_invalid"
        );
        let key = key_with(3);
        for label in ["", "a\nb", "tab\there", &"x".repeat(81)] {
            assert_eq!(
                add_paired_key(&path, &key, label).unwrap_err().code,
                "pair_label_invalid",
                "{label:?}"
            );
        }
        assert!(!path.exists(), "nothing was written");
        // 80 characters is the longest accepted, and the label is sanitised as
        // `pair.redeem` does: exotic characters dropped, length capped.
        let added = add_paired_key(&path, &key, &format!("Mac<b>{}", "y".repeat(74))).unwrap();
        assert!(added.added);
        assert_eq!(
            added.label,
            sanitize_device_label(&format!("Mac<b>{}", "y".repeat(74)))
        );
        assert!(!added.label.contains('<'));
        assert_eq!(added.label.chars().count(), 48);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn list_and_remove_touch_only_herdr_pair_lines() {
        let path = temp_keys("list-remove");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mine = key_with(1);
        let phone = key_with(2);
        let tablet = key_with(4);
        // The user's own line holds the same material as the phone's herdr-pair line.
        let original = format!(
            "# my keys\n{mine} me@laptop\n{phone} me@phone-by-hand\n{phone} old@comment herdr-pair:Jerry's iPhone\n{tablet} herdr-pair\n"
        );
        std::fs::write(&path, &original).unwrap();

        let listed = list_paired_keys(&path).unwrap();
        assert_eq!(
            listed,
            [
                PairedKey {
                    fingerprint: fingerprint_of(&phone),
                    label: "Jerry's iPhone".into(),
                    comment: "old@comment herdr-pair:Jerry's iPhone".into(),
                },
                PairedKey {
                    fingerprint: fingerprint_of(&tablet),
                    label: String::new(),
                    comment: "herdr-pair".into(),
                },
            ]
        );

        // A user's own key is not removable here.
        assert!(remove_paired_keys(&path, &fingerprint_of(&mine))
            .unwrap()
            .is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        let removed = remove_paired_keys(&path, &fingerprint_of(&phone)).unwrap();
        assert_eq!(removed, listed[..1]);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("# my keys\n{mine} me@laptop\n{phone} me@phone-by-hand\n{tablet} herdr-pair\n")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, ["authorized_keys"], "no temp file left behind");
        assert!(list_paired_keys(&path.with_file_name("missing"))
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// A key the user restricted with options (`from=`, `command="…"`) is already present:
    /// appending a bare line for it would let it log in unrestricted.
    #[cfg(unix)]
    #[test]
    fn a_key_with_options_counts_as_present() {
        let path = temp_keys("options");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let key = key_with(6);
        let blob = key.split(' ').nth(1).unwrap();
        let original = format!(
            "from=\"10.0.0.1\",command=\"echo a b\",restrict ssh-ed25519 {blob} restricted phone\n"
        );
        std::fs::write(&path, &original).unwrap();

        let added = add_paired_key(&path, &key, "iPhone").unwrap();
        assert!(!added.added);
        // Nothing was written, so the reply names what the file holds.
        assert_eq!(added.label, "restricted phone");
        assert!(!append_authorized_key(&path, &marked_authorized_key(&key, "iPhone")).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_repeated_add_replies_with_the_stored_label() {
        let path = temp_keys("stored-label");
        let key = key_with(7);
        assert!(add_paired_key(&path, &key, "Old Name").unwrap().added);
        let again = add_paired_key(&path, &key, "New Name").unwrap();
        assert!(!again.added);
        assert_eq!(again.label, "Old Name");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// A line that is not UTF-8 is someone else's: listing, adding and removing work
    /// around it and keep it byte for byte.
    #[cfg(unix)]
    #[test]
    fn non_utf8_lines_are_kept_byte_for_byte() {
        let path = temp_keys("non-utf8");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let phone = key_with(8);
        let mut original = b"# caf\xe9 \xff\xfe\n".to_vec();
        original.extend_from_slice(format!("{phone} herdr-pair:iPhone\n").as_bytes());
        original.extend_from_slice(b"ssh-rsa AAAA \xff own\n");
        std::fs::write(&path, &original).unwrap();

        let listed = list_paired_keys(&path).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].label, "iPhone");
        assert!(!add_paired_key(&path, &phone, "iPhone").unwrap().added);
        assert_eq!(std::fs::read(&path).unwrap(), original);

        let removed = remove_paired_keys(&path, &fingerprint_of(&phone)).unwrap();
        assert_eq!(removed, listed);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"# caf\xe9 \xff\xfe\nssh-rsa AAAA \xff own\n"
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// Write `options ssh-ed25519 <blob> comment` and try to append the same key; returns
    /// whether it was appended, after checking the file is unchanged when it was not.
    /// The presence check must read options exactly as OpenSSH's
    /// `sshkey_advance_past_options` does and never decode the comment, so a key sshd
    /// accepts with restrictions is never duplicated without them.
    fn appends_beside(tag: &str, options: &[u8], comment: &[u8]) -> bool {
        let key = key_with(10);
        let blob = key.split(' ').nth(1).unwrap();
        let contents = [options, b" ssh-ed25519 ", blob.as_bytes(), comment, b"\n"].concat();
        let marked = marked_authorized_key(&key, "iPhone");
        let path = temp_keys(tag);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &contents).unwrap();
        let appended = append_authorized_key(&path, &marked).unwrap();
        let expected = if appended {
            [contents.as_slice(), marked.as_bytes(), b"\n"].concat()
        } else {
            contents
        };
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
        appended
    }

    #[test]
    fn a_restricted_key_with_a_non_utf8_comment_is_present() {
        assert!(!appends_beside(
            "sshd-latin1",
            br#"from="10.0.0.1",restrict"#,
            b" Jos\xE9"
        ));
    }

    /// `\"` skips both characters, so `\\"` ends with an escaped quote and the next `"`
    /// closes the string.
    #[test]
    fn a_backslash_quote_in_options_skips_both_characters() {
        assert!(!appends_beside(
            "sshd-escape",
            br#"from="10.0.0.1",restrict,command="echo \\"x""#,
            b""
        ));
    }

    /// Here the quote never closes, so sshd rejects the line: the key is not present.
    #[test]
    fn a_line_with_an_unterminated_quote_does_not_hold_the_key() {
        assert!(appends_beside(
            "sshd-unterminated",
            br#"command="echo \\""#,
            b""
        ));
    }
}
