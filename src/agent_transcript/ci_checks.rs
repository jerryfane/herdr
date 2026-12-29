//! Rate-limit-safe GitHub CI / checks watcher for `agent.transcript`.
//!
//! Scans shell tool calls (`bash`, `shell`, `run_command`, `exec_command`) and
//! their outputs on the active conversation branch for pull requests and
//! GitHub Actions workflow runs, then refreshes their status via GitHub's REST
//! API behind the page.
//!
//! Efficiency & quota safety invariants:
//! - Every GitHub GET sends `If-None-Match` when an `ETag` is cached (`304 Not
//!   Modified` costs 0 API quota and positively refreshes `confirmed`).
//! - Process-wide call budget: at most `MAX_PAID_PER_HOUR` (600) paid
//!   (non-304) calls per rolling hour, paced via a token bucket (`PAID_BURST`
//!   = 40) so quota is spent evenly, plus a total-call cap of
//!   `MAX_TOTAL_PER_MINUTE` (30/min, `MAX_TOTAL_PER_HOUR` = 1800/hr) including
//!   free `304`s so curl process spawns stay bounded on loaded hosts.
//! - Every response updates a process-wide rate-limit guard: if
//!   `X-RateLimit-Remaining` falls below half of `X-RateLimit-Limit` (2500 of
//!   5000) or status is `403`/`429` with a rate-limit header, all polling
//!   pauses until `X-RateLimit-Reset` (or bounded backoff, starting at 60s up
//!   to 15 min for secondary limits) while serving cached snapshots with their
//!   honest age (`STALE_ANSWER`).
//! - Polling is demand-only (`WANTED_FOR = 60s`), deduplicated process-wide by
//!   canonical key (`pr:owner/repo#N` / `run:owner/repo/ID`), bounded to
//!   `MAX_FETCHES = 2` concurrent workers, scales refresh intervals with the
//!   number of wanted checks while keeping the most recently opened session
//!   hot, skips `/jobs` on background-only running workflows, and stops
//!   once a PR is merged or closed, `LATE_CHECK_GRACE` has passed since its
//!   commit's checks ended and it was opened, or a workflow run completes. Only a
//!   newer mention polls such a PR again, and never a merged one.
//! - Cache slots are classified into `Held::{Finished, Inactive, Current, Unknown}` using
//!   the transcript record clock (not wall clock) so evicted ancient PRs never
//!   resurrect as pending, confirmed non-active checks unpin on earlier turns,
//!   confirmed active runs stay listed within the recency window, and unconfirmed
//!   stale answers degrade to `Unknown`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read as _, Write as _};
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::api::schema::{
    TranscriptCiCheck, TranscriptCiCheckKind, TranscriptCiCheckStatus, TranscriptCiJob,
};

use super::background_work::Tally;
use super::index::Kind;
use super::normalize::{self, AssistantLine, ResultLine};
use super::{TranscriptError, View};

/// CI check cards one transcript page lists at most.
const MAX_CI_CHECKS: usize = 5;
/// Maximum hidden earlier-turn `Held::Inactive` unfinished slots marked wanted
/// per page render for bounded background revalidation (e.g., detecting a new
/// commit SHA pushed to an open PR after `WANTED_FOR` expires).
const MAX_HIDDEN_REVALIDATIONS: usize = MAX_CI_CHECKS;
/// Individual check-runs or workflow jobs serialized per card.
const MAX_JOBS_PER_CHECK: usize = 40;
/// Maximum character length of a job's `detail` text.
const DETAIL_MAX_CHARS: usize = 160;
/// Concurrent GitHub HTTP workers at most.
const MAX_FETCHES: usize = 2;
/// Process-wide deduplicated CI check entries kept in memory.
const CACHED_CHECKS: usize = 512;
/// Earlier-turn finished check keys remembered past `CACHED_CHECKS` eviction
/// so a busy 24h session never thrashes evicted finished PRs/runs back into
/// GitHub polling.
const KNOWN_FINISHED: usize = 2048;
/// Default GitHub REST core limit assumed when `X-RateLimit-Limit` is omitted.
const DEFAULT_RATE_LIMIT_LIMIT: u32 = 5000;
/// Rolling window for the process-wide paid GitHub API call budget.
const PAID_BUDGET_WINDOW: Duration = Duration::from_secs(3600);
/// Maximum paid (non-304) GitHub API calls per rolling hour across the process.
const MAX_PAID_PER_HOUR: usize = 600;
/// Small burst capacity for the paid-call token bucket so paid calls are
/// spread evenly across the hour instead of spent in the first minutes.
const PAID_BURST: f64 = 40.0;
/// Steady-state paid token refill rate (`MAX_PAID_PER_HOUR / 3600s` = 1 / 6s).
const PAID_REFILL_PER_SEC: f64 = (MAX_PAID_PER_HOUR as f64) / 3600.0;
/// Rolling 1-minute window for total GitHub API calls (paid + free 304s).
const TOTAL_MINUTE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum total GitHub API calls (paid + 304) per rolling minute.
const MAX_TOTAL_PER_MINUTE: usize = 30;
/// Maximum total GitHub API calls (paid + 304) per rolling hour.
const MAX_TOTAL_PER_HOUR: usize = 1800;
/// Burst capacity for the total-call token bucket (refills at 30/min = 0.5/s).
const TOTAL_BURST: f64 = 20.0;
/// Steady-state total token refill rate (`MAX_TOTAL_PER_MINUTE / 60s`).
const TOTAL_REFILL_PER_SEC: f64 = (MAX_TOTAL_PER_MINUTE as f64) / 60.0;
/// Per-wanted-slot refresh spacing derived from the 600 paid/hr budget
/// (~2 calls per poll => 12s per wanted slot, floored at `STATUS_REFRESH`).
const SCALED_REFRESH_PER_SLOT_SECS: u64 = 12;
/// How long after a page lists an entry its status is kept fresh.
const WANTED_FOR: Duration = Duration::from_secs(60);
/// Minimum interval between polls for an unfinished check.
const STATUS_REFRESH: Duration = Duration::from_secs(25);
/// How long an open PR is still polled after its last check ended or it was
/// itself last changed: GitHub lists a job behind `needs:` only once the job
/// before it has ended, and a PR's own checks only some time after it is opened,
/// reopened or marked ready.
const LATE_CHECK_GRACE: Duration = Duration::from_secs(60);
/// How often an open PR with active checks re-checks `/pulls/{n}` for a new
/// `head_sha` (unless a newer transcript mention supplies one sooner).
const PR_META_REFRESH: Duration = Duration::from_secs(60);
/// How old an unfinished check's last positive confirmation (`200`/`304`) may
/// get before its status degrades to `Unknown` (floor; scaled slots stay valid
/// for their chosen refresh interval plus `STALE_ANSWER_MARGIN`).
const STALE_ANSWER: Duration = Duration::from_secs(90);
/// Margin added on top of a slot's effective refresh interval before an
/// unconfirmed answer degrades to `Unknown`, so a slot waiting for its own
/// scheduled poll never turns `Unknown` mid-interval.
const STALE_ANSWER_MARGIN: Duration = Duration::from_secs(45);
/// Timeout for each GitHub REST request.
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for `gh auth token`.
const GH_TOKEN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an in-memory GitHub token (or missing-auth result) is cached.
const TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
/// How long before the conversation's newest record an earlier-turn `Unknown`
/// check may be and still be listed (record clock, not wall clock).
const UNFINISHED_LISTED_FOR_MS: u64 = 6 * 60 * 60 * 1000;
/// How long before the conversation's newest record an earlier-turn confirmed
/// active (`Queued`/`Running`) check may stay listed (record clock, matching
/// GitHub Actions' 6-hour max job duration so stuck `PENDING` statuses never
/// pin forever).
const EARLIER_TURN_ACTIVE_FOR_MS: u64 = 6 * 60 * 60 * 1000;
/// Upper bound on pause computed from `X-RateLimit-Reset` (guards clock skew).
const MAX_RESET_PAUSE_SECS: u64 = 3600;
/// Upper bound on fallback rate-limit pause when no reset header is present.
const MAX_FALLBACK_PAUSE_SECS: u64 = 5 * 60;
/// Upper bound on secondary rate-limit pause (`Retry-After` or backoff).
const MAX_SECONDARY_PAUSE_SECS: u64 = 15 * 60;
/// Maximum pages fetched per commit from `/commits/{sha}/check-runs` when
/// `total_count > 100`.
const MAX_CHECK_RUN_PAGES: usize = 5;
/// Safety cap on HTTP response bytes read from curl stdout.
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Transient error backoff steps (`30s -> 60s -> 120s`).
const ERROR_BACKOFF_SECS: &[u64] = &[30, 60, 120];
/// Fallback primary rate-limit backoff steps when GitHub omits reset/retry-after.
const RATE_LIMIT_BACKOFF_SECS: &[u64] = &[30, 60, 120, 300];
/// Secondary rate-limit backoff steps when GitHub omits `Retry-After`
/// (GitHub documents a minimum 60s wait with exponential backoff).
const SECONDARY_RATE_LIMIT_BACKOFF_SECS: &[u64] = &[60, 120, 240, 480, 900];

static CI_POLLER: LazyLock<Arc<CiPoller>> = LazyLock::new(|| {
    Arc::new(CiPoller::new(
        Box::new(CurlGitHubClient::new()),
        Arc::new(SystemClock),
        true,
    ))
});

/// Canonical deduplication key for a tracked GitHub CI subject.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum CheckKey {
    PullRequest { repo: String, number: u64 },
    WorkflowRun { repo: String, run_id: u64 },
}

impl CheckKey {
    pub(super) fn id(&self) -> String {
        match self {
            Self::PullRequest { repo, number } => format!("pr:{repo}#{number}"),
            Self::WorkflowRun { repo, run_id } => format!("run:{repo}/{run_id}"),
        }
    }

    fn repo(&self) -> &str {
        match self {
            Self::PullRequest { repo, .. } | Self::WorkflowRun { repo, .. } => repo,
        }
    }

    fn default_url(&self) -> String {
        match self {
            Self::PullRequest { repo, number } => {
                format!("https://github.com/{repo}/pull/{number}")
            }
            Self::WorkflowRun { repo, run_id } => {
                format!("https://github.com/{repo}/actions/runs/{run_id}")
            }
        }
    }
}

/// A PR or workflow run reference parsed from a shell command or its output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MentionSeed {
    pub(super) key: CheckKey,
    pub(super) head_sha: Option<String>,
}

/// A deduplicated CI mention found on the active conversation branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Mention {
    pub(super) key: CheckKey,
    pub(super) head_sha: Option<String>,
    pub(super) updated_ms: u64,
    pub(super) position: usize,
}

/// Monotonic + wall clock abstraction so all timing tests are deterministic.
trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    fn unix_ms(&self) -> u64;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }
}

/// Parsed response from a GitHub REST API GET.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpResponse {
    status: u16,
    etag: Option<String>,
    rate_limit_limit: Option<u32>,
    rate_limit_remaining: Option<u32>,
    rate_limit_reset_secs: Option<u64>,
    retry_after_secs: Option<u64>,
    /// GitHub's own time of the response.
    date_ms: Option<u64>,
    body: Vec<u8>,
}

/// Reserve threshold: pause polling while `X-RateLimit-Remaining` is strictly
/// below half of `X-RateLimit-Limit` (2500 of 5000).
fn rate_limit_reserve(limit: Option<u32>) -> u32 {
    limit.filter(|&l| l > 0).unwrap_or(DEFAULT_RATE_LIMIT_LIMIT) / 2
}

/// Minimum refresh interval for non-hot wanted slots, scaling with the number
/// of active wanted checks so polling stays within the hourly paid budget.
fn scaled_refresh_interval(active_wanted: usize) -> Duration {
    STATUS_REFRESH.max(Duration::from_secs(
        (active_wanted as u64).saturating_mul(SCALED_REFRESH_PER_SLOT_SECS),
    ))
}

/// Validity window for an unfinished check given the refresh interval the
/// poller chose for that slot: at least `STALE_ANSWER`, and at least
/// `effective_interval + STALE_ANSWER_MARGIN`.
fn stale_after_for_interval(effective_interval: Duration) -> Duration {
    STALE_ANSWER.max(effective_interval.saturating_add(STALE_ANSWER_MARGIN))
}

#[derive(Debug)]
enum HttpError {
    /// `gh` is unavailable or not authenticated.
    NoAuth,
    /// Network, timeout, or parse failure.
    Transient(String),
}

/// Abstraction over GitHub REST API GET requests for deterministic unit tests.
trait GitHubClient: Send + Sync {
    fn get(&self, path: &str, if_none_match: Option<&str>) -> Result<HttpResponse, HttpError>;
}

struct CachedToken {
    token: Option<String>,
    fetched_at: Instant,
}

/// Production GitHub REST client using `gh auth token` + `curl -K -` via stdin.
struct CurlGitHubClient {
    token_cache: Mutex<Option<CachedToken>>,
}

impl CurlGitHubClient {
    fn new() -> Self {
        Self {
            token_cache: Mutex::new(None),
        }
    }

    fn token(&self) -> Option<String> {
        let now = Instant::now();
        {
            let guard = lock(&self.token_cache);
            if let Some(cached) = guard.as_ref() {
                if now.duration_since(cached.fetched_at) < TOKEN_TTL {
                    return cached.token.clone();
                }
            }
        }
        let fetched = fetch_gh_auth_token();
        let mut guard = lock(&self.token_cache);
        *guard = Some(CachedToken {
            token: fetched.clone(),
            fetched_at: Instant::now(),
        });
        fetched
    }

    fn invalidate_token(&self) {
        let mut guard = lock(&self.token_cache);
        *guard = None;
    }
}

impl GitHubClient for CurlGitHubClient {
    fn get(&self, path: &str, if_none_match: Option<&str>) -> Result<HttpResponse, HttpError> {
        if !is_safe_api_path(path) {
            return Err(HttpError::Transient(
                "rejected unsafe GitHub API path".into(),
            ));
        }
        let Some(token) = self.token() else {
            return Err(HttpError::NoAuth);
        };
        if !config_safe(&token) {
            return Err(HttpError::NoAuth);
        }
        let config = build_curl_config(&token, if_none_match);
        let url = format!("https://api.github.com{path}");
        let raw = run_curl_get(&url, &config)?;
        let response = parse_http_response(&raw)?;
        if response.status == 401 {
            self.invalidate_token();
        }
        Ok(response)
    }
}

fn build_curl_config(token: &str, if_none_match: Option<&str>) -> String {
    let mut config = format!(
        "header = \"Authorization: Bearer {token}\"\n\
         header = \"Accept: application/vnd.github+json\"\n\
         header = \"X-GitHub-Api-Version: 2022-11-28\"\n\
         header = \"User-Agent: herdr-ci-checks\"\n"
    );
    if let Some(etag) = if_none_match.filter(|tag| etag_safe(tag)) {
        let escaped = etag.replace('"', "\\\"");
        config.push_str(&format!("header = \"If-None-Match: {escaped}\"\n"));
    }
    config
}

fn config_safe(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|ch| ch == '"' || ch == '\\' || ch == '\n' || ch == '\r' || ch.is_control())
}

/// Validates an HTTP `ETag` value (allows RFC 9110 double quotes like `W/"abc"`
/// while rejecting CR/LF, control bytes, non-ASCII, and backslashes).
fn etag_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'\\')
}

fn is_safe_api_path(path: &str) -> bool {
    path.starts_with("/repos/")
        && path.len() <= 512
        && !path.contains("..")
        && path.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'?' | b'=' | b'&')
        })
}

fn fetch_gh_auth_token() -> Option<String> {
    let mut command = crate::noninteractive_process::command("gh");
    command
        .args(["auth", "token"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::platform::configure_status_command(&mut command);
    let mut child = command.spawn().ok()?;
    let mut group = match crate::platform::StatusCommandGuard::from_std(&child) {
        Ok(group) => group,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let stdout = child.stdout.take()?;
    let drained = match drain_limited(stdout, 16 * 1024) {
        Ok(drained) => drained,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let deadline = Instant::now() + GH_TOKEN_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    // End the process group now so any helper holding stdout open releases EOF.
    group.terminate();
    if !status.success() {
        return None;
    }
    let left = deadline.saturating_duration_since(Instant::now());
    let bytes = drained.recv_timeout(left).ok()?.ok()?;
    let token = String::from_utf8(bytes).ok()?;
    let token = token.trim();
    (!token.is_empty() && config_safe(token)).then(|| token.to_owned())
}

fn run_curl_get(url: &str, config_stdin: &str) -> Result<Vec<u8>, HttpError> {
    let mut command = crate::noninteractive_process::curl_command();
    command
        .args([
            "-sS",
            "-i",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            &HTTP_TIMEOUT.as_secs().to_string(),
            "-K",
            "-",
        ])
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::platform::configure_status_command(&mut command);
    let mut child = command
        .spawn()
        .map_err(|err| HttpError::Transient(format!("failed to spawn curl: {err}")))?;
    let mut group = match crate::platform::StatusCommandGuard::from_std(&child) {
        Ok(group) => group,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HttpError::Transient(err.to_string()));
        }
    };

    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(HttpError::Transient("curl output not captured".into()));
    };
    let (drained, errors) = match drain_limited(stdout, MAX_HTTP_RESPONSE_BYTES)
        .and_then(|out| Ok((out, drain_limited(stderr, 64 * 1024)?)))
    {
        Ok(pipes) => pipes,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HttpError::Transient(err.to_string()));
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(config_stdin.as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HttpError::Transient(format!(
                "failed to write curl config: {err}"
            )));
        }
        // Explicitly drop stdin so curl sees EOF and starts the request.
    }

    let deadline = Instant::now() + HTTP_TIMEOUT + Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HttpError::Transient("curl timed out".into()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HttpError::Transient(err.to_string()));
            }
        }
    };
    // End the process group now so no helper holding stdout/stderr open blocks drain.
    group.terminate();
    let left = || deadline.saturating_duration_since(Instant::now());
    if !status.success() {
        let err_bytes = errors
            .recv_timeout(left())
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let detail = String::from_utf8_lossy(&err_bytes);
        return Err(HttpError::Transient(format!(
            "curl exited with {status}: {}",
            detail.trim()
        )));
    }
    match drained.recv_timeout(left()) {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(err)) => Err(HttpError::Transient(err.to_string())),
        Err(_) => Err(HttpError::Transient("curl stdout read timed out".into())),
    }
}

fn drain_limited(
    pipe: impl io::Read + Send + 'static,
    max_bytes: usize,
) -> io::Result<std::sync::mpsc::Receiver<io::Result<Vec<u8>>>> {
    let (tx, rx) = std::sync::mpsc::channel();
    crate::thread_spawn::spawn_named("herdr-ci-http-read", move || {
        let mut out = Vec::new();
        let mut limited = pipe.take((max_bytes + 1) as u64);
        let res = limited.read_to_end(&mut out).and_then(|_| {
            if out.len() > max_bytes {
                Err(io::Error::other("HTTP response exceeded size limit"))
            } else {
                Ok(out)
            }
        });
        let _ = tx.send(res);
    })?;
    Ok(rx)
}

/// Parses `curl -i` output (headers + body), skipping any `1xx` interim blocks
/// and an HTTPS proxy's own reply to `CONNECT`: another status line follows
/// that one, while GitHub's JSON body never starts like a status line.
fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
    let mut cursor = raw;
    loop {
        let Some((header_bytes, rest)) = split_http_headers(cursor) else {
            return Err(HttpError::Transient(
                "missing HTTP header terminator".into(),
            ));
        };
        let header_text = String::from_utf8_lossy(header_bytes);
        let mut lines = header_text.lines();
        let Some(status_line) = lines.next() else {
            return Err(HttpError::Transient("empty HTTP status line".into()));
        };
        let status = parse_status_code(status_line)
            .ok_or_else(|| HttpError::Transient(format!("invalid HTTP status: {status_line}")))?;
        if (100..200).contains(&status) || rest.starts_with(b"HTTP/") {
            cursor = rest;
            continue;
        }
        let mut etag = None;
        let mut rate_limit_limit = None;
        let mut rate_limit_remaining = None;
        let mut rate_limit_reset_secs = None;
        let mut retry_after_secs = None;
        let mut date_ms = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("etag") && etag_safe(value) {
                etag = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("x-ratelimit-limit") {
                rate_limit_limit = value.parse::<u32>().ok();
            } else if name.eq_ignore_ascii_case("x-ratelimit-remaining") {
                rate_limit_remaining = value.parse::<u32>().ok();
            } else if name.eq_ignore_ascii_case("x-ratelimit-reset") {
                rate_limit_reset_secs = value.parse::<u64>().ok();
            } else if name.eq_ignore_ascii_case("retry-after") {
                retry_after_secs = value.parse::<u64>().ok();
            } else if name.eq_ignore_ascii_case("date") {
                date_ms = parse_http_date_ms(value);
            }
        }
        return Ok(HttpResponse {
            status,
            etag,
            rate_limit_limit,
            rate_limit_remaining,
            rate_limit_reset_secs,
            retry_after_secs,
            date_ms,
            body: rest.to_vec(),
        });
    }
}

/// `Sat, 06 Dec 2025 05:46:40 GMT` to epoch milliseconds.
fn parse_http_date_ms(value: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = value.split_whitespace().skip(1);
    let day = parts.next()?;
    let month = parts.next()?;
    let month = MONTHS.iter().position(|name| *name == month)? + 1;
    let year = parts.next()?;
    let time = parts.next()?;
    normalize::parse_iso8601_ms(&format!("{year}-{month:02}-{day}T{time}Z"))
}

fn split_http_headers(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    for (idx, window) in raw.windows(4).enumerate() {
        if window == b"\r\n\r\n" {
            return Some((&raw[..idx], &raw[idx + 4..]));
        }
    }
    for (idx, window) in raw.windows(2).enumerate() {
        if window == b"\n\n" {
            return Some((&raw[..idx], &raw[idx + 2..]));
        }
    }
    None
}

fn parse_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

// ---------------------------------------------------------------------------
// GitHub REST API JSON payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrState {
    Open,
    Draft,
    Closed,
    Merged,
}

impl PrState {
    fn as_wire_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Draft => "draft",
            Self::Closed => "closed",
            Self::Merged => "merged",
        }
    }

    fn is_closed_or_merged(self) -> bool {
        matches!(self, Self::Closed | Self::Merged)
    }
}

#[derive(Debug, Clone)]
struct PrMeta {
    title: Option<String>,
    state: PrState,
    branch: Option<String>,
    head_sha: Option<String>,
    html_url: Option<String>,
    updated_ms: Option<u64>,
}

impl PrMeta {
    fn is_closed_or_merged(&self) -> bool {
        self.state.is_closed_or_merged()
    }
}

#[derive(Debug, Clone)]
struct JobsSnapshot {
    status: TranscriptCiCheckStatus,
    passed: u32,
    failed: u32,
    running: u32,
    skipped: u32,
    total: u32,
    all_completed: bool,
    updated_ms: Option<u64>,
    jobs: Vec<TranscriptCiJob>,
}

#[derive(Debug, Clone)]
struct RunMeta {
    title: Option<String>,
    branch: Option<String>,
    head_sha: Option<String>,
    run_attempt: Option<u64>,
    status: TranscriptCiCheckStatus,
    completed: bool,
    event: Option<String>,
    pull_requests: Vec<u64>,
    html_url: Option<String>,
    updated_ms: Option<u64>,
}

#[derive(Deserialize)]
struct ApiPullRequest {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    head: Option<ApiPullHead>,
}

#[derive(Deserialize)]
struct ApiPullHead {
    #[serde(default)]
    sha: Option<String>,
    #[serde(rename = "ref", default)]
    git_ref: Option<String>,
}

#[derive(Deserialize)]
struct ApiCheckRunsResponse {
    #[serde(default)]
    total_count: Option<u64>,
    #[serde(default)]
    check_runs: Vec<ApiCheckRun>,
}

#[derive(Debug, Clone)]
struct CheckRunsPayload {
    /// True ONLY when Check Runs were observed completely and consistently
    /// (no page error, no page-cap truncation, no missing check-run IDs across
    /// pagination, no overlapping/shifted pages, and distinct count >= max_total_count).
    complete: bool,
    /// True when a clean multi-page Check Runs traversal hit the
    /// `MAX_CHECK_RUN_PAGES` policy cap with no page error, no early rate-limit
    /// stop, no missing IDs, and no duplicate/overlapping rows, AND a post-walk
    /// confirmation re-fetch of the first page containing a failed check run
    /// confirmed a failed check run is still present on that page, leaving
    /// `unshown_count > 0` strictly because of the page cap.
    capped: bool,
    /// Check runs reported by GitHub's `total_count` beyond the observed
    /// distinct runs (`max_total_count.saturating_sub(observed_count)`).
    unshown_count: u32,
    jobs: Vec<TranscriptCiJob>,
}

impl CheckRunsPayload {
    fn is_complete(&self) -> bool {
        self.complete && self.unshown_count == 0
    }

    fn is_capped_valid(&self) -> bool {
        !self.is_complete() && self.capped && self.unshown_count > 0
    }

    fn is_truncated(&self) -> bool {
        !self.is_complete()
    }
}

struct CheckRunRow {
    id: Option<u64>,
    job: Option<TranscriptCiJob>,
}

struct CheckRunsPage {
    total_count: Option<u64>,
    rows: Vec<CheckRunRow>,
}

#[derive(Deserialize)]
struct ApiCheckRun {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    started_at: Option<String>,
    #[serde(default)]
    completed_at: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    output: Option<ApiCheckRunOutput>,
}

#[derive(Deserialize)]
struct ApiCheckRunOutput {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Deserialize)]
struct ApiCommitStatusResponse {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    total_count: Option<u32>,
    #[serde(default)]
    statuses: Vec<ApiCommitStatus>,
}

#[derive(Debug, Clone)]
struct CommitStatusesPayload {
    aggregate_state: Option<TranscriptCiCheckStatus>,
    /// Contexts reported by GitHub's `total_count` beyond the returned
    /// `statuses` array (`total_count.saturating_sub(statuses.len())`).
    unshown_count: u32,
    jobs: Vec<TranscriptCiJob>,
}

impl CommitStatusesPayload {
    fn is_complete(&self) -> bool {
        self.unshown_count == 0
    }

    fn is_truncated(&self) -> bool {
        !self.is_complete()
    }

    /// True when GitHub's server-side combined `state` is `Passed` AND every
    /// returned status row is `Passed` (guaranteeing zero pending or failed
    /// contexts across all `total_count` statuses).
    fn is_all_passed_aggregate(&self) -> bool {
        self.aggregate_state == Some(TranscriptCiCheckStatus::Passed)
            && self
                .jobs
                .iter()
                .all(|job| job.status == TranscriptCiCheckStatus::Passed)
    }

    /// True when Commit Statuses has a conclusive PR outcome: either all
    /// contexts were returned (`is_complete`), OR GitHub's server-side
    /// combined `state` across all contexts is conclusive (`Passed` with no
    /// non-passing rows, or `Failed`), even when the displayed context list is
    /// truncated at 100.
    fn is_outcome_conclusive(&self) -> bool {
        self.is_complete() || self.is_all_passed_aggregate() || self.is_confirmed_failed()
    }

    /// True when Commit Statuses positively confirms a failure — either via
    /// GitHub's server-side aggregate `state` or an observed failed status.
    fn is_confirmed_failed(&self) -> bool {
        self.aggregate_state == Some(TranscriptCiCheckStatus::Failed)
            || self
                .jobs
                .iter()
                .any(|job| job.status == TranscriptCiCheckStatus::Failed)
    }
}

#[derive(Deserialize)]
struct ApiCommitStatus {
    #[serde(default)]
    context: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    target_url: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct ApiWorkflowRun {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    display_title: Option<String>,
    #[serde(default)]
    head_branch: Option<String>,
    #[serde(default)]
    head_sha: Option<String>,
    #[serde(default)]
    run_attempt: Option<u64>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    pull_requests: Vec<ApiRunPullRef>,
}

#[derive(Deserialize)]
struct ApiRunPullRef {
    #[serde(default)]
    number: Option<u64>,
}

#[derive(Deserialize)]
struct ApiWorkflowJobsResponse {
    #[serde(default)]
    total_count: Option<u32>,
    #[serde(default)]
    jobs: Vec<ApiWorkflowJob>,
}

#[derive(Debug, Clone)]
struct WorkflowJobsPayload {
    snapshot: JobsSnapshot,
    /// True when GitHub's `total_count` exceeds the jobs returned on page 1.
    truncated: bool,
    /// Maximum `run_attempt` observed across returned jobs (used to detect
    /// reruns started between `/actions/runs/{id}` and `/jobs`).
    max_job_attempt: Option<u64>,
}

#[derive(Deserialize)]
struct ApiWorkflowJob {
    #[serde(default)]
    name: String,
    #[serde(default)]
    run_attempt: Option<u64>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    started_at: Option<String>,
    #[serde(default)]
    completed_at: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    steps: Vec<ApiWorkflowStep>,
}

#[derive(Deserialize)]
struct ApiWorkflowStep {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    conclusion: Option<String>,
}

fn non_empty_trimmed(text: Option<String>) -> Option<String> {
    text.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn truncate_detail(text: &str) -> Option<String> {
    let first = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    Some(normalize::truncate_chars(first, DETAIL_MAX_CHARS))
}

fn parse_pr_meta(body: &[u8]) -> Option<PrMeta> {
    let pr: ApiPullRequest = serde_json::from_slice(body).ok()?;
    let state_raw = pr.state.as_deref().unwrap_or("open");
    let state = if pr.merged {
        PrState::Merged
    } else if state_raw.eq_ignore_ascii_case("closed") {
        PrState::Closed
    } else if pr.draft {
        PrState::Draft
    } else {
        PrState::Open
    };
    let head_sha = pr
        .head
        .as_ref()
        .and_then(|head| non_empty_trimmed(head.sha.clone()))
        .filter(|sha| is_valid_sha(sha));
    let branch = pr
        .head
        .as_ref()
        .and_then(|head| non_empty_trimmed(head.git_ref.clone()));
    Some(PrMeta {
        title: non_empty_trimmed(pr.title),
        state,
        branch,
        head_sha,
        html_url: non_empty_trimmed(pr.html_url),
        updated_ms: pr
            .updated_at
            .as_deref()
            .and_then(normalize::parse_iso8601_ms),
    })
}

fn map_github_status(status: Option<&str>, conclusion: Option<&str>) -> TranscriptCiCheckStatus {
    match status.unwrap_or_default() {
        "queued" | "waiting" | "pending" | "requested" => TranscriptCiCheckStatus::Queued,
        "in_progress" => TranscriptCiCheckStatus::Running,
        "completed" => match conclusion.unwrap_or_default() {
            "success" | "neutral" | "skipped" => TranscriptCiCheckStatus::Passed,
            "failure" | "timed_out" | "action_required" | "startup_failure" => {
                TranscriptCiCheckStatus::Failed
            }
            "cancelled" | "stale" => TranscriptCiCheckStatus::Cancelled,
            _ => TranscriptCiCheckStatus::Unknown,
        },
        _ => TranscriptCiCheckStatus::Unknown,
    }
}

fn is_skipped_conclusion(conclusion: Option<&str>) -> bool {
    matches!(conclusion, Some("skipped" | "neutral"))
}

fn job_sort_rank(job: &TranscriptCiJob) -> u8 {
    match job.status {
        TranscriptCiCheckStatus::Failed => 0,
        TranscriptCiCheckStatus::Running => 1,
        TranscriptCiCheckStatus::Queued => 2,
        TranscriptCiCheckStatus::Cancelled => 3,
        TranscriptCiCheckStatus::Unknown => 4,
        TranscriptCiCheckStatus::Passed if is_skipped_conclusion(job.conclusion.as_deref()) => 6,
        TranscriptCiCheckStatus::Passed => 5,
    }
}

fn sort_jobs(jobs: &mut [TranscriptCiJob]) {
    jobs.sort_by(|a, b| {
        job_sort_rank(a)
            .cmp(&job_sort_rank(b))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.conclusion.cmp(&b.conclusion))
            .then_with(|| {
                b.completed_ms
                    .or(b.started_ms)
                    .cmp(&a.completed_ms.or(a.started_ms))
            })
            .then_with(|| a.url.cmp(&b.url))
            .then_with(|| a.detail.cmp(&b.detail))
    });
}

/// Settles leftover `Running`/`Queued` checks on a closed or merged PR so a
/// permanently closed PR never reports in-flight CI (for example, an abandoned
/// `pending` Commit Status like `gitmoot/merge-gate` or `gitmoot/review-level`)
/// in `wire_status`, `into_wire`, `held`, or `background_work.ci_checks`.
///
/// When `any_source_incomplete` is true (e.g. a paginated Check Runs page-2
/// failure or truncation, or truncated pending Commit Statuses), unobserved
/// checks could still be failing: cancel the observed pending rows, keep
/// monotone `Failed` whenever failure is already confirmed, and otherwise
/// preserve `Unknown` rather than promoting to `Passed` or `Cancelled`.
fn settle_closed_pr_snapshot(
    mut snapshot: JobsSnapshot,
    closure: PrState,
    any_source_incomplete: bool,
) -> JobsSnapshot {
    debug_assert!(closure.is_closed_or_merged());
    let has_active_status = matches!(
        snapshot.status,
        TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
    );
    let has_active_job = snapshot.jobs.iter().any(|job| {
        matches!(
            job.status,
            TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
        )
    });
    if !has_active_status && snapshot.running == 0 && !has_active_job {
        return snapshot;
    }

    snapshot.skipped = snapshot.skipped.saturating_add(snapshot.running);
    snapshot.running = 0;
    for job in &mut snapshot.jobs {
        if matches!(
            job.status,
            TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
        ) {
            job.status = TranscriptCiCheckStatus::Cancelled;
        }
    }
    sort_jobs(&mut snapshot.jobs);

    if snapshot.failed > 0 || snapshot.status == TranscriptCiCheckStatus::Failed {
        snapshot.status = TranscriptCiCheckStatus::Failed;
    } else if matches!(
        snapshot.status,
        TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
    ) {
        snapshot.status = if any_source_incomplete {
            TranscriptCiCheckStatus::Unknown
        } else if closure == PrState::Merged && snapshot.passed > 0 {
            TranscriptCiCheckStatus::Passed
        } else {
            TranscriptCiCheckStatus::Cancelled
        };
    }
    snapshot
}

fn rollup_jobs(
    mut jobs: Vec<TranscriptCiJob>,
    fallback_status: TranscriptCiCheckStatus,
) -> JobsSnapshot {
    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut running = 0u32;
    let mut skipped = 0u32;
    let mut any_in_progress = false;
    let mut any_queued = false;
    let mut any_cancelled = false;
    let mut any_unknown = false;
    let mut newest_ms: Option<u64> = None;

    for job in &jobs {
        if let Some(ts) = job.completed_ms.or(job.started_ms) {
            newest_ms = Some(newest_ms.map_or(ts, |prev| prev.max(ts)));
        }
        match job.status {
            TranscriptCiCheckStatus::Failed => failed += 1,
            TranscriptCiCheckStatus::Running => {
                running += 1;
                any_in_progress = true;
            }
            TranscriptCiCheckStatus::Queued => {
                running += 1;
                any_queued = true;
            }
            TranscriptCiCheckStatus::Passed => {
                if is_skipped_conclusion(job.conclusion.as_deref()) {
                    skipped += 1;
                } else {
                    passed += 1;
                }
            }
            TranscriptCiCheckStatus::Cancelled => {
                any_cancelled = true;
                skipped += 1;
            }
            TranscriptCiCheckStatus::Unknown => {
                any_unknown = true;
            }
        }
    }

    let total = u32::try_from(jobs.len()).unwrap_or(u32::MAX);
    let all_completed = total > 0 && running == 0 && !any_unknown;
    let status = if failed > 0 {
        TranscriptCiCheckStatus::Failed
    } else if any_in_progress || (any_queued && (passed > 0 || skipped > 0)) {
        TranscriptCiCheckStatus::Running
    } else if any_queued {
        TranscriptCiCheckStatus::Queued
    } else if total > 0 && passed > 0 {
        TranscriptCiCheckStatus::Passed
    } else if total > 0 && any_cancelled {
        TranscriptCiCheckStatus::Cancelled
    } else if total > 0 && skipped == total {
        TranscriptCiCheckStatus::Passed
    } else {
        fallback_status
    };

    sort_jobs(&mut jobs);
    jobs.truncate(MAX_JOBS_PER_CHECK);

    JobsSnapshot {
        status,
        passed,
        failed,
        running,
        skipped,
        total,
        all_completed,
        updated_ms: newest_ms,
        jobs,
    }
}

fn parse_check_runs_page(body: &[u8]) -> Option<CheckRunsPage> {
    let parsed: ApiCheckRunsResponse = serde_json::from_slice(body).ok()?;
    let rows = parsed
        .check_runs
        .into_iter()
        .map(|run| {
            let job = (!run.name.trim().is_empty()).then(|| {
                let status = map_github_status(run.status.as_deref(), run.conclusion.as_deref());
                let detail = run.output.as_ref().and_then(|output| {
                    output
                        .title
                        .as_deref()
                        .and_then(truncate_detail)
                        .or_else(|| {
                            (status == TranscriptCiCheckStatus::Failed)
                                .then(|| output.summary.as_deref().and_then(truncate_detail))
                                .flatten()
                        })
                });
                TranscriptCiJob {
                    name: run.name.trim().to_owned(),
                    status,
                    conclusion: non_empty_trimmed(run.conclusion),
                    started_ms: run
                        .started_at
                        .as_deref()
                        .and_then(normalize::parse_iso8601_ms),
                    completed_ms: run
                        .completed_at
                        .as_deref()
                        .and_then(normalize::parse_iso8601_ms),
                    url: non_empty_trimmed(run.html_url),
                    detail,
                }
            });
            CheckRunRow { id: run.id, job }
        })
        .collect();
    Some(CheckRunsPage {
        total_count: parsed.total_count,
        rows,
    })
}

/// Unified collector for Check Runs ID deduplication, counting, and overlap
/// detection shared across single-page and multi-page fetches.
struct CheckRunCollector {
    seen_ids: HashSet<u64>,
    jobs: Vec<TranscriptCiJob>,
    raw_fetched: u64,
    missing_id: bool,
    saw_duplicate: bool,
}

impl CheckRunCollector {
    fn new(capacity: usize) -> Self {
        Self {
            seen_ids: HashSet::with_capacity(capacity),
            jobs: Vec::with_capacity(capacity),
            raw_fetched: 0,
            missing_id: false,
            saw_duplicate: false,
        }
    }

    /// Ingests one page of check-run rows and returns how many new rows were
    /// accepted (distinct IDs, or raw rows if an ID was missing).
    fn ingest(&mut self, rows: Vec<CheckRunRow>) -> usize {
        let mut added = 0usize;
        self.raw_fetched = self.raw_fetched.saturating_add(rows.len() as u64);
        for row in rows {
            match row.id {
                Some(id) => {
                    if self.seen_ids.insert(id) {
                        added += 1;
                        if let Some(job) = row.job {
                            self.jobs.push(job);
                        }
                    } else {
                        self.saw_duplicate = true;
                    }
                }
                None => {
                    self.missing_id = true;
                    added += 1;
                    if let Some(job) = row.job {
                        self.jobs.push(job);
                    }
                }
            }
        }
        added
    }

    fn observed_count(&self) -> u64 {
        if self.missing_id {
            self.raw_fetched
        } else {
            self.seen_ids.len() as u64
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckRunRowFingerprint {
    id: Option<u64>,
    name: Option<String>,
    status: Option<TranscriptCiCheckStatus>,
    conclusion: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckRunsPageFingerprint {
    total_count: Option<u64>,
    rows: Vec<CheckRunRowFingerprint>,
}

fn check_runs_page_fingerprint(page: &CheckRunsPage) -> CheckRunsPageFingerprint {
    let rows = page
        .rows
        .iter()
        .map(|row| CheckRunRowFingerprint {
            id: row.id,
            name: row.job.as_ref().map(|j| j.name.clone()),
            status: row.job.as_ref().map(|j| j.status),
            conclusion: row.job.as_ref().and_then(|j| j.conclusion.clone()),
        })
        .collect();
    CheckRunsPageFingerprint {
        total_count: page.total_count,
        rows,
    }
}

#[cfg(test)]
fn parse_check_run_jobs(body: &[u8]) -> Option<CheckRunsPayload> {
    let page = parse_check_runs_page(body)?;
    let raw_count = page.rows.len() as u64;
    let max_total_count = page.total_count.unwrap_or(raw_count).max(raw_count);
    let mut collector = CheckRunCollector::new(page.rows.len());
    collector.ingest(page.rows);
    let observed = collector.observed_count();
    let unshown_count = u32::try_from(max_total_count.saturating_sub(observed)).unwrap_or(u32::MAX);
    let complete = !collector.missing_id
        && !collector.saw_duplicate
        && unshown_count == 0
        && (collector.seen_ids.len() as u64) >= max_total_count;
    Some(CheckRunsPayload {
        complete,
        capped: false,
        unshown_count,
        jobs: collector.jobs,
    })
}

fn map_commit_status(state: Option<&str>) -> (TranscriptCiCheckStatus, Option<String>) {
    match state.unwrap_or_default() {
        "success" => (TranscriptCiCheckStatus::Passed, Some("success".to_owned())),
        "pending" => (TranscriptCiCheckStatus::Queued, None),
        "failure" => (TranscriptCiCheckStatus::Failed, Some("failure".to_owned())),
        "error" => (TranscriptCiCheckStatus::Failed, Some("error".to_owned())),
        _ => (TranscriptCiCheckStatus::Unknown, None),
    }
}

fn parse_commit_statuses(body: &[u8]) -> Option<CommitStatusesPayload> {
    let parsed: ApiCommitStatusResponse = serde_json::from_slice(body).ok()?;
    let raw_len = u32::try_from(parsed.statuses.len()).unwrap_or(u32::MAX);
    let unshown_count = parsed
        .total_count
        .map_or(0, |tc| tc.saturating_sub(raw_len));
    let aggregate_state = parsed
        .state
        .as_deref()
        .map(|s| map_commit_status(Some(s)).0);
    let jobs = parsed
        .statuses
        .into_iter()
        .filter(|st| !st.context.trim().is_empty())
        .map(|st| {
            let (status, conclusion) = map_commit_status(st.state.as_deref());
            let created_ms = st
                .created_at
                .as_deref()
                .and_then(normalize::parse_iso8601_ms);
            let updated_ms = st
                .updated_at
                .as_deref()
                .and_then(normalize::parse_iso8601_ms);
            let started_ms = created_ms.or(updated_ms);
            let completed_ms = matches!(
                status,
                TranscriptCiCheckStatus::Passed | TranscriptCiCheckStatus::Failed
            )
            .then(|| updated_ms.or(created_ms))
            .flatten();
            TranscriptCiJob {
                name: st.context.trim().to_owned(),
                status,
                conclusion,
                started_ms,
                completed_ms,
                url: non_empty_trimmed(st.target_url),
                detail: st.description.as_deref().and_then(truncate_detail),
            }
        })
        .collect();
    Some(CommitStatusesPayload {
        aggregate_state,
        unshown_count,
        jobs,
    })
}

/// Merges GitHub Check Runs and Commit Statuses for one commit SHA without
/// collapsing distinct check suites or cross-source same-name checks, and
/// honors truncation (`total_count`) on both Check Runs and Commit Statuses.
fn merge_pr_jobs(
    check_runs: Option<&CheckRunsPayload>,
    commit_statuses: Option<&CommitStatusesPayload>,
) -> JobsSnapshot {
    let cr_slice = check_runs.map_or(&[][..], |cr| cr.jobs.as_slice());
    let cs_slice = commit_statuses.map_or(&[][..], |cs| cs.jobs.as_slice());
    let mut jobs = Vec::with_capacity(cr_slice.len() + cs_slice.len());
    jobs.extend(cr_slice.iter().cloned());
    jobs.extend(cs_slice.iter().cloned());

    let mut snapshot = rollup_jobs(jobs, TranscriptCiCheckStatus::Unknown);
    let cr_truncated = check_runs.is_some_and(CheckRunsPayload::is_truncated);
    if let Some(cr) = check_runs.filter(|cr| cr.is_truncated()) {
        snapshot.total = snapshot.total.saturating_add(cr.unshown_count);
        snapshot.all_completed = false;
        if matches!(
            snapshot.status,
            TranscriptCiCheckStatus::Passed | TranscriptCiCheckStatus::Cancelled
        ) {
            snapshot.status = TranscriptCiCheckStatus::Unknown;
        }
    }
    if let Some(cs) = commit_statuses.filter(|cs| cs.is_truncated()) {
        snapshot.total = snapshot.total.saturating_add(cs.unshown_count);
        snapshot.all_completed = false;
        match cs.aggregate_state {
            Some(TranscriptCiCheckStatus::Failed) => {
                snapshot.status = TranscriptCiCheckStatus::Failed;
            }
            Some(TranscriptCiCheckStatus::Queued) => {
                if !matches!(
                    snapshot.status,
                    TranscriptCiCheckStatus::Failed | TranscriptCiCheckStatus::Running
                ) {
                    snapshot.status = if snapshot.passed > 0 || snapshot.skipped > 0 {
                        TranscriptCiCheckStatus::Running
                    } else {
                        TranscriptCiCheckStatus::Queued
                    };
                }
            }
            Some(TranscriptCiCheckStatus::Passed) => {
                if !cr_truncated && snapshot.status == TranscriptCiCheckStatus::Unknown {
                    snapshot.status = TranscriptCiCheckStatus::Passed;
                }
            }
            Some(TranscriptCiCheckStatus::Unknown) | None => {
                if matches!(
                    snapshot.status,
                    TranscriptCiCheckStatus::Passed | TranscriptCiCheckStatus::Cancelled
                ) {
                    snapshot.status = TranscriptCiCheckStatus::Unknown;
                }
            }
            Some(TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Cancelled) => {}
        }
    }
    snapshot
}

fn parse_workflow_run(body: &[u8]) -> Option<RunMeta> {
    let run: ApiWorkflowRun = serde_json::from_slice(body).ok()?;
    let status = map_github_status(run.status.as_deref(), run.conclusion.as_deref());
    let completed = run.status.as_deref() == Some("completed");
    let title = non_empty_trimmed(run.display_title).or_else(|| non_empty_trimmed(run.name));
    let pull_requests = run
        .pull_requests
        .into_iter()
        .filter_map(|pr| pr.number)
        .collect();
    let updated_ms = run
        .updated_at
        .as_deref()
        .and_then(normalize::parse_iso8601_ms)
        .or_else(|| {
            run.created_at
                .as_deref()
                .and_then(normalize::parse_iso8601_ms)
        });
    Some(RunMeta {
        title,
        branch: non_empty_trimmed(run.head_branch),
        head_sha: non_empty_trimmed(run.head_sha).filter(|sha| is_valid_sha(sha)),
        run_attempt: run.run_attempt,
        status,
        completed,
        event: non_empty_trimmed(run.event),
        pull_requests,
        html_url: non_empty_trimmed(run.html_url),
        updated_ms,
    })
}

fn workflow_job_step_detail(
    job: &ApiWorkflowJob,
    status: TranscriptCiCheckStatus,
) -> Option<String> {
    match status {
        TranscriptCiCheckStatus::Running => job
            .steps
            .iter()
            .find(|step| step.status.as_deref() == Some("in_progress"))
            .and_then(|step| step.name.as_deref())
            .and_then(truncate_detail),
        TranscriptCiCheckStatus::Failed => job
            .steps
            .iter()
            .find(|step| {
                matches!(
                    step.conclusion.as_deref(),
                    Some("failure" | "timed_out" | "action_required")
                )
            })
            .and_then(|step| step.name.as_deref())
            .and_then(truncate_detail),
        _ => None,
    }
}

fn parse_workflow_jobs(body: &[u8]) -> Option<WorkflowJobsPayload> {
    let parsed: ApiWorkflowJobsResponse = serde_json::from_slice(body).ok()?;
    let raw_len = u32::try_from(parsed.jobs.len()).unwrap_or(u32::MAX);
    let unshown_count = parsed
        .total_count
        .map_or(0, |tc| tc.saturating_sub(raw_len));
    let max_job_attempt = parsed.jobs.iter().filter_map(|job| job.run_attempt).max();
    let jobs = parsed
        .jobs
        .into_iter()
        .filter(|job| !job.name.trim().is_empty())
        .map(|job| {
            let status = map_github_status(job.status.as_deref(), job.conclusion.as_deref());
            let detail = workflow_job_step_detail(&job, status);
            TranscriptCiJob {
                name: job.name.trim().to_owned(),
                status,
                conclusion: non_empty_trimmed(job.conclusion),
                started_ms: job
                    .started_at
                    .as_deref()
                    .and_then(normalize::parse_iso8601_ms),
                completed_ms: job
                    .completed_at
                    .as_deref()
                    .and_then(normalize::parse_iso8601_ms),
                url: non_empty_trimmed(job.html_url),
                detail,
            }
        })
        .collect();
    let mut snapshot = rollup_jobs(jobs, TranscriptCiCheckStatus::Unknown);
    let truncated = unshown_count > 0;
    if truncated {
        snapshot.total = snapshot.total.saturating_add(unshown_count);
        snapshot.all_completed = false;
        if matches!(
            snapshot.status,
            TranscriptCiCheckStatus::Passed | TranscriptCiCheckStatus::Cancelled
        ) {
            snapshot.status = TranscriptCiCheckStatus::Unknown;
        }
    }
    Some(WorkflowJobsPayload {
        snapshot,
        truncated,
        max_job_attempt,
    })
}

// ---------------------------------------------------------------------------
// Cache & Poller State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CachedEndpoint<T> {
    etag: Option<String>,
    data: Option<T>,
    fetched_at: Option<Instant>,
}

impl<T> Default for CachedEndpoint<T> {
    fn default() -> Self {
        Self {
            etag: None,
            data: None,
            fetched_at: None,
        }
    }
}

impl<T> CachedEndpoint<T> {
    fn is_fresh(&self, now: Instant, stale_after: Duration) -> bool {
        self.data.is_some()
            && self
                .fetched_at
                .is_some_and(|at| now.duration_since(at) < stale_after)
    }

    fn clear(&mut self) {
        self.etag = None;
        self.data = None;
        self.fetched_at = None;
    }
}

#[derive(Debug, Clone)]
enum CommitEndpointData<T> {
    Payload(T),
    /// Explicit HTTP 403 permission denial (not rate-limited) for this SHA.
    PermissionDenied,
}

/// Cached commit-scoped GitHub endpoint (Check Runs or Commit Statuses)
/// storing the SHA alongside its ETag validator, payload (or explicit
/// permission denial), and confirmation time.
#[derive(Debug, Clone)]
struct CommitEndpointCache<T> {
    sha: Option<String>,
    etag: Option<String>,
    data: Option<CommitEndpointData<T>>,
    confirmed_at: Option<Instant>,
}

impl<T> Default for CommitEndpointCache<T> {
    fn default() -> Self {
        Self {
            sha: None,
            etag: None,
            data: None,
            confirmed_at: None,
        }
    }
}

impl<T> CommitEndpointCache<T> {
    fn etag_for(&self, sha: &str) -> Option<&str> {
        (self.sha.as_deref() == Some(sha) && self.has_payload())
            .then_some(self.etag.as_deref())
            .flatten()
    }

    fn has_payload(&self) -> bool {
        matches!(self.data, Some(CommitEndpointData::Payload(_)))
    }

    fn payload_sha(&self) -> Option<&str> {
        self.has_payload().then_some(self.sha.as_deref()).flatten()
    }

    fn payload_for(&self, sha: &str) -> Option<&T> {
        if self.sha.as_deref() != Some(sha) {
            return None;
        }
        match self.data.as_ref() {
            Some(CommitEndpointData::Payload(payload)) => Some(payload),
            _ => None,
        }
    }

    fn is_fresh_for(&self, sha: &str, now: Instant, stale_after: Duration) -> bool {
        self.sha.as_deref() == Some(sha)
            && self
                .confirmed_at
                .is_some_and(|at| now.duration_since(at) < stale_after)
    }

    fn fresh_payload_for(&self, sha: &str, now: Instant, stale_after: Duration) -> Option<&T> {
        if !self.is_fresh_for(sha, now, stale_after) {
            return None;
        }
        match self.data.as_ref() {
            Some(CommitEndpointData::Payload(payload)) => Some(payload),
            _ => None,
        }
    }

    fn is_fresh_permission_denied_for(
        &self,
        sha: &str,
        now: Instant,
        stale_after: Duration,
    ) -> bool {
        self.is_fresh_for(sha, now, stale_after)
            && matches!(self.data, Some(CommitEndpointData::PermissionDenied))
    }

    fn set_payload(&mut self, sha: &str, etag: Option<String>, payload: T, confirmed_at: Instant) {
        self.sha = Some(sha.to_owned());
        self.etag = etag;
        self.data = Some(CommitEndpointData::Payload(payload));
        self.confirmed_at = Some(confirmed_at);
    }

    fn set_permission_denied(&mut self, sha: &str, confirmed_at: Instant) {
        self.sha = Some(sha.to_owned());
        self.etag = None;
        self.data = Some(CommitEndpointData::PermissionDenied);
        self.confirmed_at = Some(confirmed_at);
    }

    fn clear(&mut self) {
        self.sha = None;
        self.etag = None;
        self.data = None;
        self.confirmed_at = None;
    }
}

/// Combined Check Runs + Commit Statuses rollup keyed by commit SHA, source
/// inclusion, and closed/merged settlement state.
#[derive(Debug, Clone)]
struct CombinedSnapshot {
    sha: String,
    snapshot: JobsSnapshot,
    includes_check_runs: bool,
    includes_commit_statuses: bool,
    /// `Some(PrState::Closed | PrState::Merged)` when `snapshot` was settled
    /// for a closed/merged PR; `None` when built for an open/draft/unknown PR.
    /// Any state transition (including `Closed -> Open` reopen) invalidates the
    /// cached rollup and rebuilds from raw sources.
    settled_for: Option<PrState>,
}

fn build_combined_snapshot(
    sha: &str,
    fresh_cr: Option<&CheckRunsPayload>,
    fresh_cs: Option<&CommitStatusesPayload>,
    closure: Option<PrState>,
) -> CombinedSnapshot {
    let any_source_incomplete = fresh_cr.is_some_and(CheckRunsPayload::is_truncated)
        || fresh_cs.is_some_and(|cs| !cs.is_outcome_conclusive());
    let raw = merge_pr_jobs(fresh_cr, fresh_cs);
    let (snapshot, settled_for) = match closure.filter(|s| s.is_closed_or_merged()) {
        Some(state) => (
            settle_closed_pr_snapshot(raw, state, any_source_incomplete),
            Some(state),
        ),
        None => (raw, None),
    };
    CombinedSnapshot {
        sha: sha.to_owned(),
        snapshot,
        includes_check_runs: fresh_cr.is_some(),
        includes_commit_statuses: fresh_cs.is_some(),
        settled_for,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrHeadSha<'a> {
    /// Authoritative SHA from GitHub PR metadata (`/pulls/{n}`).
    ConfirmedMeta(&'a str),
    /// SHA observed on a cached commit endpoint or combined rollup (before PR
    /// metadata arrived or when metadata omitted `head.sha`).
    CachedEndpoint(&'a str),
    /// Unconfirmed transcript-extracted SHA hint.
    Hint(&'a str),
}

impl<'a> PrHeadSha<'a> {
    fn as_str(self) -> &'a str {
        match self {
            Self::ConfirmedMeta(s) | Self::CachedEndpoint(s) | Self::Hint(s) => s,
        }
    }

    fn confirmed_meta(self) -> Option<&'a str> {
        match self {
            Self::ConfirmedMeta(s) => Some(s),
            Self::CachedEndpoint(_) | Self::Hint(_) => None,
        }
    }

    fn observed(self) -> Option<&'a str> {
        match self {
            Self::ConfirmedMeta(s) | Self::CachedEndpoint(s) => Some(s),
            Self::Hint(_) => None,
        }
    }
}

/// Resolution status of one PR commit endpoint (Check Runs or Commit Statuses)
/// against the active SHA and current rollup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceResolution {
    /// Fresh, complete payload currently merged into `combined`.
    FreshComplete,
    /// Fresh, valid Check Runs payload cleanly truncated only by the
    /// `MAX_CHECK_RUN_PAGES` policy cap (no errors, early stops, missing IDs,
    /// or shifted pages) with the first failed page revalidated unchanged,
    /// currently merged into `combined`. Conclusive ONLY for durable merged
    /// failure (`confirmed_merged_failure`) on a permanently closed
    /// (`Merged`) PR; never sets `slot.finished = true` and never settles as
    /// `Passed` or `Cancelled`.
    FreshCapped,
    /// Fresh truncated Commit Statuses payload whose server-side aggregate
    /// `state` is `Passed` with every returned row also `Passed` (guaranteeing
    /// zero pending or failed contexts across all `total_count` statuses),
    /// currently merged into `combined`.
    FreshAggregatePassed,
    /// Fresh truncated Commit Statuses payload confirming `Failed` (via
    /// server-side aggregate `state` or an observed failed row), currently
    /// merged into `combined`. Conclusive ONLY for durable merged failure
    /// (`confirmed_merged_failure`) on a `Merged` PR; never sets
    /// `slot.finished = true` so truncated rows and counts remain refreshable
    /// when visible under healthy quota.
    FreshAggregateFailed,
    /// Fresh explicit HTTP 403 permission denial (not rate-limited) for this
    /// SHA, excluded from `combined`.
    FreshDenied,
    /// Missing, expired, dropped from `combined`, or incomplete/truncated
    /// without a conclusive outcome.
    Incomplete,
}

impl SourceResolution {
    fn is_readable(self) -> bool {
        matches!(
            self,
            Self::FreshComplete | Self::FreshAggregatePassed | Self::FreshAggregateFailed
        )
    }
}

/// Borrowed PR projection shared by `CheckSlot::wire_status` and
/// `CheckSlot::project` so status fallback, expiry clearing, and settled
/// outcome stay identical without cloning detail on status-only reads.
struct PrProjectionRef<'a> {
    status: TranscriptCiCheckStatus,
    combined: Option<&'a JobsSnapshot>,
    outcome_settled: bool,
}

/// Durable aggregate failure proof for a permanently merged PR, see
/// `PrSlotState::confirmed_merged_failure`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfirmedMergedFailure {
    sha: String,
    /// Whether the latest readable Check Runs payload on `sha` proved `Failed`.
    check_runs: bool,
    /// Whether the latest readable Commit Statuses payload on `sha` proved
    /// `Failed`.
    commit_statuses: bool,
}

impl ConfirmedMergedFailure {
    /// True when a source that proved this failure is now only freshly denied:
    /// a permission denial says nothing about that source's outcome, so it
    /// can neither clear the failure nor settle the PR as complete.
    fn proof_denied(&self, sha: &str, cr: SourceResolution, cs: SourceResolution) -> bool {
        self.sha == sha
            && ((self.check_runs && cr == SourceResolution::FreshDenied)
                || (self.commit_statuses && cs == SourceResolution::FreshDenied))
    }
}

/// The `LATE_CHECK_GRACE` window of an open PR's head whose checks have all
/// ended, see `PrSlotState::note_checks_ended`.
#[derive(Debug, Clone)]
struct ChecksEnded {
    sha: Box<str>,
    /// GitHub's end time of the newest check. Only ever compared with another
    /// of GitHub's times, never with the local clock, which can be wrong.
    newest_ms: Option<u64>,
    /// Shows a draft marked ready on GitHub's page, which no mention tells.
    pr_state: Option<PrState>,
    timer: ChecksTimer,
}

/// Only after the grace window has elapsed can an old failure await its one
/// extra poll. A background observation does not start the reader's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChecksTimer {
    Grace(Instant),
    AwaitingOpen,
    Opened(Instant),
    /// The extra read has started, but we have no answer about this head yet.
    Retrying,
    Elapsed,
}

impl ChecksEnded {
    fn grace_elapsed(&self, now: Instant) -> bool {
        !matches!(self.timer, ChecksTimer::Grace(ends) if ends > now)
    }
}

#[derive(Debug, Clone, Default)]
struct PrSlotState {
    pr_meta: CachedEndpoint<PrMeta>,
    check_runs: CommitEndpointCache<CheckRunsPayload>,
    commit_statuses: CommitEndpointCache<CommitStatusesPayload>,
    combined: Option<CombinedSnapshot>,
    hint_sha: Option<Box<str>>,
    checks_ended: Option<ChecksEnded>,
    /// A head gets ordinary grace polls or one catch-up poll. A retry or
    /// mention while the first old failure settles spends neither.
    catch_up_spent: bool,
    /// Durable aggregate failure proof for a permanently merged PR: set for
    /// `head_sha` ONLY when `pr_meta` confirms `PrState::Merged` on
    /// `head_sha` AND at least one independently confirmed source proves
    /// `Failed` on `head_sha` (`FreshComplete`/`FreshCapped` Check Runs with a
    /// failed row, or `FreshComplete`/`FreshAggregateFailed` Commit Statuses
    /// with `is_confirmed_failed()`), remembering which sources proved it.
    /// Cleared only when both sources freshly resolve with a conclusive
    /// non-failing outcome on `head_sha` and every proving source has since
    /// been read as non-failing (a fresh permission denial on a proving
    /// source never clears it).
    ///
    /// Decouples durable aggregate outcome (`Failed`, `unresolved = 0`,
    /// survives cooldown without degrading to `Unknown`, excluded from hidden
    /// revalidation) from complete detail finality (`slot.finished = true`), so
    /// capped/incomplete merged PRs still repoll and correct incomplete rows
    /// when visible under healthy quota.
    confirmed_merged_failure: Option<ConfirmedMergedFailure>,
}

impl PrSlotState {
    fn resolve_head_sha(&self) -> Option<PrHeadSha<'_>> {
        if let Some(sha) = self
            .pr_meta
            .data
            .as_ref()
            .and_then(|m| m.head_sha.as_deref())
        {
            return Some(PrHeadSha::ConfirmedMeta(sha));
        }
        if let Some(sha) = self
            .combined
            .as_ref()
            .map(|c| c.sha.as_str())
            .or_else(|| self.check_runs.payload_sha())
            .or_else(|| self.commit_statuses.payload_sha())
        {
            return Some(PrHeadSha::CachedEndpoint(sha));
        }
        self.hint_sha.as_deref().map(PrHeadSha::Hint)
    }

    fn current_closure(&self) -> Option<PrState> {
        self.pr_meta
            .data
            .as_ref()
            .map(|m| m.state)
            .filter(|s| s.is_closed_or_merged())
    }

    /// Single owner of cached PR rollup refresh, expiry, SHA invalidation, and
    /// closed/merged/reopen settlement. Consumed by poll, status, held, and
    /// card projection so no caller depends on an external pre-pass.
    fn sync_combined(
        &mut self,
        finished: bool,
        now: Instant,
        stale_after: Duration,
        force_rebuild: bool,
    ) -> Option<&JobsSnapshot> {
        let Some(sha) = self
            .resolve_head_sha()
            .and_then(PrHeadSha::observed)
            .map(str::to_owned)
        else {
            self.combined = None;
            return None;
        };
        let current_closure = self.current_closure();

        if finished && !force_rebuild {
            if let Some(entry) = self.combined.as_ref() {
                if entry.sha == sha && entry.settled_for == current_closure {
                    return self.combined.as_ref().map(|c| &c.snapshot);
                }
            } else {
                return None;
            }
        }

        let fresh_cr = self.check_runs.fresh_payload_for(&sha, now, stale_after);
        let fresh_cs = self
            .commit_statuses
            .fresh_payload_for(&sha, now, stale_after);
        if fresh_cr.is_none() && fresh_cs.is_none() {
            self.combined = None;
            return None;
        }

        let cache_valid = !force_rebuild
            && self.combined.as_ref().is_some_and(|c| {
                c.sha == sha
                    && c.includes_check_runs == fresh_cr.is_some()
                    && c.includes_commit_statuses == fresh_cs.is_some()
                    && c.settled_for == current_closure
            });
        if !cache_valid {
            self.combined = Some(build_combined_snapshot(
                &sha,
                fresh_cr,
                fresh_cs,
                current_closure,
            ));
        }
        self.combined.as_ref().map(|c| &c.snapshot)
    }

    fn source_resolutions(
        &self,
        sha: &str,
        now: Instant,
        stale_after: Duration,
    ) -> (SourceResolution, SourceResolution) {
        let cr = if let Some(payload) = self
            .check_runs
            .fresh_payload_for(sha, now, stale_after)
            .filter(|_| {
                self.combined
                    .as_ref()
                    .is_some_and(|c| c.sha == sha && c.includes_check_runs)
            }) {
            if payload.is_complete() {
                SourceResolution::FreshComplete
            } else if payload.is_capped_valid() {
                SourceResolution::FreshCapped
            } else {
                SourceResolution::Incomplete
            }
        } else if self
            .check_runs
            .is_fresh_permission_denied_for(sha, now, stale_after)
            && self
                .combined
                .as_ref()
                .is_none_or(|c| c.sha == sha && !c.includes_check_runs)
        {
            SourceResolution::FreshDenied
        } else {
            SourceResolution::Incomplete
        };

        let cs = if let Some(payload) = self
            .commit_statuses
            .fresh_payload_for(sha, now, stale_after)
            .filter(|_| {
                self.combined
                    .as_ref()
                    .is_some_and(|c| c.sha == sha && c.includes_commit_statuses)
            }) {
            if payload.is_complete() {
                SourceResolution::FreshComplete
            } else if payload.is_all_passed_aggregate() {
                SourceResolution::FreshAggregatePassed
            } else if payload.is_confirmed_failed() {
                SourceResolution::FreshAggregateFailed
            } else {
                SourceResolution::Incomplete
            }
        } else if self
            .commit_statuses
            .is_fresh_permission_denied_for(sha, now, stale_after)
            && self
                .combined
                .as_ref()
                .is_none_or(|c| c.sha == sha && !c.includes_commit_statuses)
        {
            SourceResolution::FreshDenied
        } else {
            SourceResolution::Incomplete
        };

        (cr, cs)
    }

    /// Starts the `LATE_CHECK_GRACE` window when every check on `sha` has
    /// ended, restarts it when the head moved, a later check ended or a draft
    /// was marked ready since, and drops it while any check is open or unread.
    /// `github_ms` is GitHub's own time, so a PR whose checks ended and which was
    /// last changed long ago needs no further wait. A later change of the PR
    /// alone, such as a comment, never restarts the window: polling must end.
    /// Only a new mention does, see `fetch_pull_request`.
    fn note_checks_ended(
        &mut self,
        sha: &str,
        now: Instant,
        github_ms: Option<u64>,
        stale_after: Duration,
    ) {
        if self.current_closure().is_some()
            || !self.sources_complete_for_open(sha, now, stale_after)
        {
            self.checks_ended = None;
            return;
        }
        let newest_ms = self.combined.as_ref().and_then(|c| c.snapshot.updated_ms);
        let meta = self.pr_meta.data.as_ref();
        let pr_state = meta.map(|m| m.state);
        if self.checks_ended.as_ref().is_none_or(|ended| {
            ended.sha.as_ref() != sha || ended.newest_ms != newest_ms || ended.pr_state != pr_state
        }) {
            let changed_ms = newest_ms.max(meta.and_then(|m| m.updated_ms));
            let age_ms = github_ms
                .zip(changed_ms)
                .map_or(0, |(github, changed)| github.saturating_sub(changed));
            let remaining = LATE_CHECK_GRACE.saturating_sub(Duration::from_millis(age_ms));
            // An already old failure gets no live grace polls, even if it
            // took several attempts to read it successfully.
            let timer = if !self.catch_up_spent
                && remaining.is_zero()
                && self
                    .combined
                    .as_ref()
                    .is_some_and(|c| c.snapshot.status == TranscriptCiCheckStatus::Failed)
            {
                ChecksTimer::AwaitingOpen
            } else {
                self.catch_up_spent = true;
                ChecksTimer::Grace(now + remaining)
            };
            self.checks_ended = Some(ChecksEnded {
                sha: sha.into(),
                newest_ms,
                pr_state,
                timer,
            });
        }
    }

    fn sources_complete_for_open(&self, sha: &str, now: Instant, stale_after: Duration) -> bool {
        let (cr, cs) = self.source_resolutions(sha, now, stale_after);
        cr == SourceResolution::FreshComplete
            && cs == SourceResolution::FreshComplete
            && self
                .check_runs
                .fresh_payload_for(sha, now, stale_after)
                .is_some_and(|p| !p.jobs.is_empty())
            && self.combined.as_ref().is_some_and(|c| {
                c.sha == sha && c.settled_for.is_none() && c.snapshot.all_completed
            })
    }

    fn has_confirmed_merged_failure(&self) -> bool {
        self.current_closure() == Some(PrState::Merged)
            && self
                .resolve_head_sha()
                .and_then(PrHeadSha::confirmed_meta)
                .is_some_and(|sha| {
                    self.confirmed_merged_failure
                        .as_ref()
                        .is_some_and(|failure| failure.sha == sha)
                })
    }

    /// Merged-settled rollup for `sha`, present only when `pr_meta` confirms
    /// `PrState::Merged` on `sha`.
    fn merged_rollup_for(&self, sha: &str) -> Option<&JobsSnapshot> {
        if self.current_closure() != Some(PrState::Merged)
            || self.resolve_head_sha().and_then(PrHeadSha::confirmed_meta) != Some(sha)
        {
            return None;
        }
        self.combined
            .as_ref()
            .filter(|c| c.sha == sha && c.settled_for == Some(PrState::Merged))
            .map(|c| &c.snapshot)
    }

    /// Per-source outcome evidence on `sha` from the current fresh
    /// resolutions: `Some(true)` proves `Failed`, `Some(false)` proves a
    /// conclusive non-failing outcome, and `None` says nothing about the
    /// outcome (denied, incomplete, or capped without a failed row).
    fn source_failure_evidence(
        &self,
        sha: &str,
        (cr, cs): (SourceResolution, SourceResolution),
        now: Instant,
        stale_after: Duration,
    ) -> (Option<bool>, Option<bool>) {
        let cr_evidence = match cr {
            SourceResolution::FreshComplete | SourceResolution::FreshCapped => {
                let failed = self
                    .check_runs
                    .fresh_payload_for(sha, now, stale_after)
                    .is_some_and(|p| {
                        p.jobs
                            .iter()
                            .any(|job| job.status == TranscriptCiCheckStatus::Failed)
                    });
                (failed || cr == SourceResolution::FreshComplete).then_some(failed)
            }
            _ => None,
        };
        let cs_evidence = match cs {
            SourceResolution::FreshComplete
            | SourceResolution::FreshAggregatePassed
            | SourceResolution::FreshAggregateFailed => Some(
                self.commit_statuses
                    .fresh_payload_for(sha, now, stale_after)
                    .is_some_and(CommitStatusesPayload::is_confirmed_failed),
            ),
            _ => None,
        };
        (cr_evidence, cs_evidence)
    }

    /// Updates `confirmed_merged_failure` from the current fresh source
    /// resolutions on a merged `sha`: records durable failure (and its proving
    /// sources) when at least one source proves `Failed` in a `Failed` rollup,
    /// and clears a superseded failure only when both sources freshly resolve
    /// conclusively (`FreshComplete`, `FreshAggregatePassed`, or `FreshDenied`,
    /// at least one readable) in a non-`Failed` rollup AND no proving source
    /// is left unread (denied) since it proved the failure.
    fn reconcile_merged_failure(&mut self, sha: &str, now: Instant, stale_after: Duration) {
        let Some(rollup_failed) = self
            .merged_rollup_for(sha)
            .map(|rollup| rollup.status == TranscriptCiCheckStatus::Failed)
        else {
            return;
        };
        let resolutions = self.source_resolutions(sha, now, stale_after);
        let (cr_failed, cs_failed) =
            self.source_failure_evidence(sha, resolutions, now, stale_after);
        let prior = self
            .confirmed_merged_failure
            .as_ref()
            .filter(|failure| failure.sha == sha);
        let has_prior = prior.is_some();
        let check_runs = cr_failed.unwrap_or_else(|| prior.is_some_and(|f| f.check_runs));
        let commit_statuses = cs_failed.unwrap_or_else(|| prior.is_some_and(|f| f.commit_statuses));
        let (cr, cs) = resolutions;
        let conclusive = matches!(
            cr,
            SourceResolution::FreshComplete | SourceResolution::FreshDenied
        ) && matches!(
            cs,
            SourceResolution::FreshComplete
                | SourceResolution::FreshAggregatePassed
                | SourceResolution::FreshDenied
        ) && (cr.is_readable() || cs.is_readable());
        let proof = ConfirmedMergedFailure {
            sha: sha.to_owned(),
            check_runs,
            commit_statuses,
        };
        if rollup_failed && (cr_failed == Some(true) || cs_failed == Some(true)) {
            self.confirmed_merged_failure = Some(proof);
        } else if !rollup_failed && conclusive && !check_runs && !commit_statuses {
            self.confirmed_merged_failure = None;
        } else if has_prior {
            self.confirmed_merged_failure = Some(proof);
        }
    }

    fn sources_complete_for_closure(
        &self,
        sha: &str,
        now: Instant,
        stale_after: Duration,
        closure: PrState,
    ) -> bool {
        if !closure.is_closed_or_merged() {
            return false;
        }
        let combined_settled = self
            .combined
            .as_ref()
            .is_some_and(|c| c.sha == sha && c.settled_for == Some(closure));
        if !combined_settled {
            return false;
        }
        // Never permanently freeze `slot.finished = true` while any observed
        // Check Run is still active (`queued` / `in_progress`): unlike
        // abandoned merge-gate Commit Statuses, active Check Runs still run
        // and complete (potentially failing) after a PR merges or closes.
        if self.has_fresh_active_check_run_for(sha, now, stale_after) {
            return false;
        }
        let (cr, cs) = self.source_resolutions(sha, now, stale_after);
        if self
            .confirmed_merged_failure
            .as_ref()
            .is_some_and(|failure| failure.proof_denied(sha, cr, cs))
        {
            return false;
        }
        let cr_complete = matches!(
            cr,
            SourceResolution::FreshComplete | SourceResolution::FreshDenied
        );
        let cs_complete = matches!(
            cs,
            SourceResolution::FreshComplete
                | SourceResolution::FreshAggregatePassed
                | SourceResolution::FreshDenied
        );
        if !cr_complete || !cs_complete {
            return false;
        }
        // Require at least one readable source: when BOTH Check Runs and
        // Commit Statuses are `FreshDenied`, we have zero CI visibility and
        // must NOT permanently settle the PR so replacing the token recovers
        // the actual outcome.
        cr.is_readable() || cs.is_readable()
    }

    fn has_fresh_active_check_run_for(
        &self,
        sha: &str,
        now: Instant,
        stale_after: Duration,
    ) -> bool {
        self.check_runs
            .fresh_payload_for(sha, now, stale_after)
            .is_some_and(|cr| {
                cr.jobs.iter().any(|job| {
                    matches!(
                        job.status,
                        TranscriptCiCheckStatus::Queued | TranscriptCiCheckStatus::Running
                    )
                })
            })
    }

    fn has_fresh_active_check_run(&self, now: Instant, stale_after: Duration) -> bool {
        let Some(sha) = self.resolve_head_sha().and_then(PrHeadSha::observed) else {
            return false;
        };
        self.has_fresh_active_check_run_for(sha, now, stale_after)
    }

    /// Single borrowed PR projection helper shared by `CheckSlot::wire_status`
    /// and `CheckSlot::project`. `confirmed_merged_failure` acts ONLY as a
    /// fallback when complete authoritative detail is unavailable/expired —
    /// never overriding a `finished` authoritative snapshot.
    fn project_ref(
        &mut self,
        finished: bool,
        confirmed: Option<Instant>,
        now: Instant,
        stale_after: Duration,
    ) -> PrProjectionRef<'_> {
        let confirmed_merged_failure = self.has_confirmed_merged_failure();
        let stale = !finished && confirmed.is_none_or(|at| now.duration_since(at) >= stale_after);
        let combined = if stale {
            // Clear/omit expired unconfirmed detail counts rather than
            // pinning stale incomplete rows across cooldown expiry.
            let _ = self.sync_combined(finished, now, stale_after, false);
            None
        } else {
            self.sync_combined(finished, now, stale_after, false)
        };
        let status = if finished {
            combined.map_or(TranscriptCiCheckStatus::Unknown, |r| r.status)
        } else if stale {
            if confirmed_merged_failure {
                TranscriptCiCheckStatus::Failed
            } else {
                TranscriptCiCheckStatus::Unknown
            }
        } else if confirmed_merged_failure {
            TranscriptCiCheckStatus::Failed
        } else {
            combined.map_or(TranscriptCiCheckStatus::Unknown, |r| r.status)
        };
        PrProjectionRef {
            status,
            combined,
            outcome_settled: finished || confirmed_merged_failure,
        }
    }
}

#[derive(Debug, Clone)]
enum SlotKind {
    PullRequest(PrSlotState),
    WorkflowRun {
        run_meta: CachedEndpoint<RunMeta>,
        run_jobs: CachedEndpoint<WorkflowJobsPayload>,
        /// Highest `run_attempt` observed on either `/actions/runs/{id}` or
        /// `/jobs` for this workflow run (monotonic — never decreases).
        max_seen_attempt: Option<u64>,
    },
}

/// Cache slot lifecycle state for bounded-cache thrash prevention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Confirmed terminal (merged/closed PR, all check-runs completed,
    /// completed workflow run, or 404).
    Finished,
    /// Confirmed non-active status (`Passed | Failed | Cancelled`), remembered
    /// across wire-status expiry until a fresh active status or newer head SHA
    /// arrives.
    Inactive,
    /// Positively confirmed active (`Queued | Running`) backed by a live
    /// WorkflowRun or CheckRun (never dropped solely for mention age).
    CurrentLive,
    /// Positively confirmed active (`Queued | Running`) backed ONLY by pending
    /// external Commit Statuses (no active CheckRun); bounded by
    /// `EARLIER_TURN_ACTIVE_FOR_MS`.
    CurrentStatusOnly,
    /// Evicted, never-asked, or unconfirmed for >= `STALE_ANSWER` without
    /// confirmed-inactive retention history.
    Unknown,
}

/// Caller demand class for CI check refreshes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Demand {
    /// Interactive `agent.transcript` page opened by a client (shows check
    /// cards and job details; prioritized ahead of background-only probes).
    Opened,
    /// Background count probe (`AgentInfo.background_work`); only needs the
    /// running count, not job details while a workflow is still running.
    Background,
}

#[derive(Debug, Clone)]
struct CheckSlot {
    kind: SlotKind,
    finished: bool,
    /// Earlier-turn retention history separate from wire-status freshness:
    /// set when a fresh confirmation sees `Passed | Failed | Cancelled`,
    /// cleared when a fresh confirmation sees `Queued | Running`, on PR reopen,
    /// or when a newer commit SHA arrives.
    last_confirmed_inactive: bool,
    attempted: Option<Instant>,
    confirmed: Option<Instant>,
    fetched_ms: Option<u64>,
    fetching: bool,
    used: Instant,
    wanted: Instant,
    /// Monotonic sequence bumped each time this slot is marked wanted so ties
    /// at the same clock instant still order most-recently-requested first.
    wanted_seq: u64,
    /// When an interactive `agent.transcript` page last listed this slot.
    opened_at: Option<Instant>,
    /// Monotonic sequence bumped when an interactive page lists this slot.
    opened_seq: u64,
    /// True while the most recent transcript listing kept this slot visible or
    /// tallied; cleared when a listing observes the slot is hidden so an
    /// unexpired prior visible `wanted` lease cannot bypass
    /// `MAX_HIDDEN_REVALIDATIONS`.
    visible_wanted: bool,
    /// Dedicated single-poll budget flag for hidden earlier-turn revalidation,
    /// decoupled from the visible-card `wanted` lease so hidden revalidations
    /// never accumulate across rotations to exceed `MAX_HIDDEN_REVALIDATIONS`.
    hidden_revalidation_due: bool,
    /// Refresh interval chosen by the poller the last time this slot was
    /// scheduled, so answer freshness never drops below the interval the
    /// poller itself chose for this slot.
    poll_interval: Duration,
    /// True when the last poll of this running workflow skipped `/jobs`
    /// because no interactive page displayed it; triggers a prompt fetch once
    /// a page opens it.
    jobs_skipped_for_background: bool,
    consecutive_errors: u32,
    latest_mention_ms: u64,
    mention_generation: u64,
    force_meta_refresh: bool,
}

impl CheckSlot {
    fn new(key: &CheckKey, mention: &Mention, now: Instant) -> Self {
        let kind = match key {
            CheckKey::PullRequest { .. } => SlotKind::PullRequest(PrSlotState {
                hint_sha: mention.head_sha.as_deref().map(Into::into),
                ..PrSlotState::default()
            }),
            CheckKey::WorkflowRun { .. } => SlotKind::WorkflowRun {
                run_meta: CachedEndpoint::default(),
                run_jobs: CachedEndpoint::default(),
                max_seen_attempt: None,
            },
        };
        Self {
            kind,
            finished: false,
            last_confirmed_inactive: false,
            attempted: None,
            confirmed: None,
            fetched_ms: None,
            fetching: false,
            used: now,
            wanted: now,
            wanted_seq: 0,
            opened_at: None,
            opened_seq: 0,
            visible_wanted: true,
            hidden_revalidation_due: false,
            poll_interval: STATUS_REFRESH,
            jobs_skipped_for_background: false,
            consecutive_errors: 0,
            latest_mention_ms: mention.updated_ms,
            mention_generation: 0,
            force_meta_refresh: false,
        }
    }

    fn note_fresh_status(&mut self, status: TranscriptCiCheckStatus) {
        match status {
            TranscriptCiCheckStatus::Passed
            | TranscriptCiCheckStatus::Failed
            | TranscriptCiCheckStatus::Cancelled => {
                self.last_confirmed_inactive = true;
            }
            TranscriptCiCheckStatus::Queued | TranscriptCiCheckStatus::Running => {
                self.last_confirmed_inactive = false;
            }
            TranscriptCiCheckStatus::Unknown => {}
        }
    }

    /// Returns workflow jobs only when they are authoritative: either the
    /// workflow is terminal (`finished`), or `run_jobs` is independently fresh,
    /// not from an older `run_attempt` than `max_seen_attempt` / `run_meta`,
    /// and (unless `run_meta` is strictly superseded by a higher
    /// `max_seen_attempt`) confirmed at least as recently as `run_meta`.
    fn active_workflow_jobs(
        &self,
        now: Instant,
        stale_after: Duration,
    ) -> Option<&WorkflowJobsPayload> {
        let SlotKind::WorkflowRun {
            run_meta,
            run_jobs,
            max_seen_attempt,
            ..
        } = &self.kind
        else {
            return None;
        };
        if self.finished {
            return run_jobs.data.as_ref();
        }
        if !run_jobs.is_fresh(now, stale_after) {
            return None;
        }
        let jobs = run_jobs.data.as_ref()?;
        if matches!(
            (jobs.max_job_attempt, *max_seen_attempt),
            (Some(job_attempt), Some(max_attempt)) if job_attempt < max_attempt
        ) {
            return None;
        }
        let meta_superseded = run_meta
            .data
            .as_ref()
            .is_some_and(|meta| workflow_meta_superseded(meta, *max_seen_attempt));
        if !meta_superseded
            && run_meta
                .fetched_at
                .zip(run_jobs.fetched_at)
                .is_some_and(|(meta_at, jobs_at)| jobs_at < meta_at)
        {
            return None;
        }
        if !meta_superseded
            && run_meta
                .data
                .as_ref()
                .is_some_and(|meta| workflow_jobs_older_than_meta(meta, jobs))
        {
            return None;
        }
        Some(jobs)
    }

    /// Single projection helper combining `run_meta` and `run_jobs`:
    /// - Superseded `run_meta` (`meta.run_attempt < max_seen_attempt`) is
    ///   strictly ignored regardless of receipt timestamp or whether
    ///   `run_jobs` has aged out.
    /// - Terminal non-superseded `run_meta` (`completed` with concrete
    ///   conclusion) is authoritative over partial/page-1 `/jobs` rollups
    ///   UNLESS freshly observed `/jobs` supersede it via a newer `run_attempt`
    ///   or active jobs from a rerun started after `run_meta` was fetched.
    /// - Otherwise uses the observed job rollup status, falling back to fresh
    ///   non-superseded `run_meta.status` only when `/jobs` is missing, empty,
    ///   or truncated without superseding `run_meta`.
    fn workflow_wire_status(&self, now: Instant, stale_after: Duration) -> TranscriptCiCheckStatus {
        let SlotKind::WorkflowRun {
            run_meta,
            max_seen_attempt,
            ..
        } = &self.kind
        else {
            return TranscriptCiCheckStatus::Unknown;
        };
        let meta = (self.finished || run_meta.is_fresh(now, stale_after))
            .then_some(run_meta.data.as_ref())
            .flatten()
            .filter(|m| !workflow_meta_superseded(m, *max_seen_attempt));
        let jobs = self.active_workflow_jobs(now, stale_after);
        let jobs_supersede_meta = meta
            .zip(jobs)
            .is_some_and(|(m, j)| workflow_jobs_supersede_meta(m, j));

        if !jobs_supersede_meta {
            if let Some(meta) = meta.filter(|m| is_terminal_run_meta(m)) {
                return meta.status;
            }
        }
        if let Some(jobs) = jobs {
            if jobs.snapshot.status != TranscriptCiCheckStatus::Unknown {
                return jobs.snapshot.status;
            }
            if jobs_supersede_meta {
                return TranscriptCiCheckStatus::Unknown;
            }
        }
        meta.map_or(TranscriptCiCheckStatus::Unknown, |m| m.status)
    }

    fn has_confirmed_merged_failure(&self) -> bool {
        match &self.kind {
            SlotKind::PullRequest(pr) => pr.has_confirmed_merged_failure(),
            SlotKind::WorkflowRun { .. } => false,
        }
    }

    /// True when the slot's aggregate wire outcome is permanently settled
    /// (cannot become unresolved during cooldown/expiry or revert to active):
    /// either genuinely complete (`finished`) or a merged PR with an
    /// independently confirmed failure on its confirmed head SHA.
    fn has_settled_outcome(&self) -> bool {
        self.finished || self.has_confirmed_merged_failure()
    }

    /// The status a page shows: unknown once an unfinished answer no longer
    /// holds, except a merged PR with a durably confirmed failure whose
    /// authoritative detail is unavailable/expired.
    fn wire_status(&mut self, now: Instant, stale_after: Duration) -> TranscriptCiCheckStatus {
        let finished = self.finished;
        let confirmed = self.confirmed;
        match &mut self.kind {
            SlotKind::PullRequest(pr) => {
                pr.project_ref(finished, confirmed, now, stale_after).status
            }
            SlotKind::WorkflowRun { .. } => self.workflow_wire_status(now, stale_after),
        }
    }

    fn has_live_active_run_or_check(&self, now: Instant, stale_after: Duration) -> bool {
        match &self.kind {
            SlotKind::WorkflowRun { .. } => true,
            SlotKind::PullRequest(pr) => pr.has_fresh_active_check_run(now, stale_after),
        }
    }

    /// A closed PR can be reopened, a merged one cannot.
    fn is_permanently_closed(&self) -> bool {
        match &self.kind {
            SlotKind::PullRequest(pr) => pr
                .pr_meta
                .data
                .as_ref()
                .map_or(self.finished, |meta| meta.state == PrState::Merged),
            SlotKind::WorkflowRun { .. } => self.finished,
        }
    }

    fn has_recent_open(&self, now: Instant) -> bool {
        self.opened_at
            .is_some_and(|at| now.saturating_duration_since(at) < WANTED_FOR)
    }

    fn priority_key(&self, now: Instant) -> (bool, u64, u64) {
        (self.has_recent_open(now), self.opened_seq, self.wanted_seq)
    }

    fn remaining_validity(&self, now: Instant, stale_after: Duration) -> Option<Duration> {
        self.confirmed
            .map(|at| stale_after.saturating_sub(now.saturating_duration_since(at)))
    }

    fn is_active_wanted(&self, now: Instant) -> bool {
        !self.finished && self.visible_wanted && now.duration_since(self.wanted) < WANTED_FOR
    }

    fn refresh_interval(&self) -> Duration {
        if self.consecutive_errors == 0 {
            STATUS_REFRESH
        } else {
            let idx = (self.consecutive_errors as usize - 1).min(ERROR_BACKOFF_SECS.len() - 1);
            Duration::from_secs(ERROR_BACKOFF_SECS[idx])
        }
    }

    fn needs_open_jobs(&self, now: Instant) -> bool {
        !self.finished
            && self.consecutive_errors == 0
            && self.jobs_skipped_for_background
            && self.has_recent_open(now)
    }

    fn due_with_interval(&self, now: Instant, min_interval: Duration) -> bool {
        if self.fetching {
            return false;
        }
        if self.finished {
            return self.visible_wanted
                && self.has_recent_open(now)
                && matches!(&self.kind, SlotKind::PullRequest(pr)
                if pr.checks_ended.as_ref().is_some_and(|ended| {
                    match ended.timer {
                        ChecksTimer::Opened(at) => now.duration_since(at) >= LATE_CHECK_GRACE.max(min_interval),
                        ChecksTimer::Retrying => self.attempted.is_none_or(|at| {
                            now.duration_since(at) >= self.refresh_interval().max(min_interval)
                        }),
                        _ => false,
                    }
                }));
        }
        self.needs_open_jobs(now)
            || self.attempted.is_none_or(|at| {
                let visible_due =
                    self.visible_wanted && now.duration_since(self.wanted) < WANTED_FOR;
                (visible_due || self.hidden_revalidation_due)
                    && now.duration_since(at) >= self.refresh_interval().max(min_interval)
            })
    }

    fn held(&mut self, now: Instant, stale_after: Duration) -> Held {
        if self.finished {
            return Held::Finished;
        }
        match self.wire_status(now, stale_after) {
            TranscriptCiCheckStatus::Queued | TranscriptCiCheckStatus::Running => {
                if self.has_live_active_run_or_check(now, stale_after) {
                    Held::CurrentLive
                } else {
                    Held::CurrentStatusOnly
                }
            }
            TranscriptCiCheckStatus::Passed
            | TranscriptCiCheckStatus::Failed
            | TranscriptCiCheckStatus::Cancelled => Held::Inactive,
            TranscriptCiCheckStatus::Unknown => {
                if self.last_confirmed_inactive {
                    Held::Inactive
                } else {
                    Held::Unknown
                }
            }
        }
    }

    /// Never evict an in-flight or never-asked slot, nor an unfinished one a
    /// page or background count still wants: a count tallies every running
    /// check it keeps, so the cache bound applies only to slots nobody
    /// follows (or that settled for good).
    fn evictable(&self, now: Instant) -> Option<Instant> {
        let followed = !self.finished && now.saturating_duration_since(self.wanted) < WANTED_FOR;
        (!self.fetching && self.attempted.is_some() && !followed).then_some(self.used)
    }

    /// Incorporates a newer transcript mention for an already-cached slot.
    /// If an open PR had settled checks and a later turn pushed/re-mentioned
    /// it (or named a new SHA), re-open polling once. A closed PR may have been
    /// reopened since, so a newer mention polls it once too; a merged one never.
    fn note_mention(&mut self, mention: &Mention) {
        let newer_mention = mention.updated_ms > self.latest_mention_ms;
        if newer_mention {
            self.latest_mention_ms = mention.updated_ms;
        }
        if let SlotKind::PullRequest(pr) = &mut self.kind {
            let known_sha = pr.resolve_head_sha().and_then(PrHeadSha::observed);
            let new_sha = mention.head_sha.as_ref().is_some_and(|sha| {
                known_sha != Some(sha.as_str()) && pr.hint_sha.as_deref() != Some(sha.as_str())
            });
            if let Some(sha) = mention.head_sha.as_deref() {
                if pr.hint_sha.as_deref() != Some(sha) {
                    pr.hint_sha = Some(sha.into());
                }
            }
            let polling_ends = self.finished || self.fetching || pr.checks_ended.is_some();
            let named_again = newer_mention && polling_ends;
            let poll_again = match pr.current_closure() {
                Some(PrState::Merged) => false,
                Some(_) => named_again,
                None => new_sha || named_again,
            };
            if poll_again {
                self.finished = false;
                self.force_meta_refresh = true;
                if new_sha {
                    self.last_confirmed_inactive = false;
                }
                self.mention_generation = self.mention_generation.wrapping_add(1);
            }
        }
    }

    fn run_duplicates_pr(
        &self,
        repo: &str,
        prs: &HashSet<(String, u64)>,
        shas: &HashSet<(String, String)>,
    ) -> bool {
        let SlotKind::WorkflowRun { run_meta, .. } = &self.kind else {
            return false;
        };
        run_meta_duplicates_pr(run_meta.data.as_ref(), repo, prs, shas)
    }

    fn pr_head_sha(&self) -> Option<&str> {
        match &self.kind {
            SlotKind::PullRequest(pr) => pr.resolve_head_sha().map(PrHeadSha::as_str),
            SlotKind::WorkflowRun { .. } => None,
        }
    }

    /// Snapshots only the projected/capped fields needed for transcript wire
    /// rendering, consuming the single `sync_combined` helper for both status
    /// and card projection.
    fn project(&mut self, now: Instant, stale_after: Duration) -> SlotProjection {
        let finished = self.finished;
        let confirmed = self.confirmed;
        let fetched_ms = self.fetched_ms;
        match &mut self.kind {
            SlotKind::PullRequest(pr) => {
                let projected = pr.project_ref(finished, confirmed, now, stale_after);
                let status = projected.status;
                let outcome_settled = projected.outcome_settled;
                let combined = projected.combined.cloned();
                SlotProjection {
                    kind: ProjectedKind::PullRequest {
                        meta: pr.pr_meta.data.clone(),
                        head_sha: pr.resolve_head_sha().map(|h| h.as_str().to_owned()),
                        combined,
                    },
                    status,
                    outcome_settled,
                    fetched_ms,
                }
            }
            SlotKind::WorkflowRun { .. } => {
                let status = self.workflow_wire_status(now, stale_after);
                let jobs = self
                    .active_workflow_jobs(now, stale_after)
                    .map(|payload| payload.snapshot.clone());
                let meta = match &self.kind {
                    SlotKind::WorkflowRun { run_meta, .. } => run_meta.data.clone(),
                    SlotKind::PullRequest(_) => unreachable!(),
                };
                SlotProjection {
                    kind: ProjectedKind::WorkflowRun { meta, jobs },
                    status,
                    outcome_settled: finished,
                    fetched_ms,
                }
            }
        }
    }
}

fn bump_max_attempt(max_seen: &mut Option<u64>, observed: Option<u64>) {
    if let Some(attempt) = observed {
        *max_seen = Some(max_seen.map_or(attempt, |prev| prev.max(attempt)));
    }
}

fn is_terminal_run_meta(meta: &RunMeta) -> bool {
    meta.completed
        && matches!(
            meta.status,
            TranscriptCiCheckStatus::Passed
                | TranscriptCiCheckStatus::Failed
                | TranscriptCiCheckStatus::Cancelled
        )
}

fn workflow_meta_superseded(meta: &RunMeta, max_seen_attempt: Option<u64>) -> bool {
    matches!(
        (meta.run_attempt, max_seen_attempt),
        (Some(meta_attempt), Some(max_attempt)) if meta_attempt < max_attempt
    )
}

fn workflow_jobs_older_than_meta(meta: &RunMeta, jobs: &WorkflowJobsPayload) -> bool {
    matches!(
        (meta.run_attempt, jobs.max_job_attempt),
        (Some(meta_attempt), Some(job_attempt)) if job_attempt < meta_attempt
    )
}

/// Outcome of the current `/jobs` observation for a workflow run poll,
/// deriving settlement and metadata-refresh eligibility in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkflowJobsObservation {
    /// `/jobs` was not confirmed on this poll (HTTP error, 403 denied, no auth,
    /// or no payload cached).
    Unavailable,
    /// `/jobs` returned no attempt-attributable jobs (e.g. `total_count == 0,
    /// jobs: []`, or missing `run_attempt` on returned rows when `run_meta`
    /// carries `run_attempt`), so it cannot prove attempt identity without a
    /// post-jobs metadata confirmation reread.
    UnattributedEmpty,
    /// `/jobs` confirmed non-empty job rows attributable to the workflow run.
    Attributed {
        supersedes_meta: bool,
        older_attempt: bool,
        complete: bool,
    },
}

fn classify_workflow_jobs(
    meta: Option<&RunMeta>,
    jobs: Option<&WorkflowJobsPayload>,
    max_seen_attempt: Option<u64>,
    jobs_confirmed: bool,
) -> WorkflowJobsObservation {
    if !jobs_confirmed {
        return WorkflowJobsObservation::Unavailable;
    }
    let Some(jobs) = jobs else {
        return WorkflowJobsObservation::Unavailable;
    };
    if jobs.snapshot.jobs.is_empty()
        || (meta.is_some_and(|m| m.run_attempt.is_some()) && jobs.max_job_attempt.is_none())
    {
        return WorkflowJobsObservation::UnattributedEmpty;
    }
    let supersedes_meta = meta.is_some_and(|m| workflow_jobs_supersede_meta(m, jobs));
    let older_attempt = meta.is_some_and(|m| workflow_jobs_older_than_meta(m, jobs))
        || matches!(
            (jobs.max_job_attempt, max_seen_attempt),
            (Some(job_attempt), Some(max_attempt)) if job_attempt < max_attempt
        );
    WorkflowJobsObservation::Attributed {
        supersedes_meta,
        older_attempt,
        complete: !jobs.truncated,
    }
}

fn workflow_jobs_supersede_meta(meta: &RunMeta, jobs: &WorkflowJobsPayload) -> bool {
    if matches!(
        (meta.run_attempt, jobs.max_job_attempt),
        (Some(meta_attempt), Some(job_attempt)) if job_attempt > meta_attempt
    ) {
        return true;
    }
    meta.completed && jobs.snapshot.running > 0 && !workflow_jobs_older_than_meta(meta, jobs)
}

fn run_meta_duplicates_pr(
    meta: Option<&RunMeta>,
    repo: &str,
    prs: &HashSet<(String, u64)>,
    shas: &HashSet<(String, String)>,
) -> bool {
    let Some(meta) = meta else {
        return false;
    };
    if meta
        .pull_requests
        .iter()
        .any(|&pr| prs.contains(&(repo.to_owned(), pr)))
    {
        return true;
    }
    if meta.event.as_deref() == Some("pull_request") {
        if let Some(sha) = meta.head_sha.as_ref() {
            if shas.contains(&(repo.to_owned(), sha.clone())) {
                return true;
            }
        }
    }
    false
}

enum ProjectedKind {
    PullRequest {
        meta: Option<PrMeta>,
        head_sha: Option<String>,
        combined: Option<JobsSnapshot>,
    },
    WorkflowRun {
        meta: Option<RunMeta>,
        jobs: Option<JobsSnapshot>,
    },
}

struct SlotProjection {
    kind: ProjectedKind,
    status: TranscriptCiCheckStatus,
    outcome_settled: bool,
    fetched_ms: Option<u64>,
}

impl SlotProjection {
    fn pr_head_sha(&self) -> Option<&str> {
        match &self.kind {
            ProjectedKind::PullRequest { head_sha, .. } => head_sha.as_deref(),
            ProjectedKind::WorkflowRun { .. } => None,
        }
    }

    fn run_duplicates_pr(
        &self,
        repo: &str,
        prs: &HashSet<(String, u64)>,
        shas: &HashSet<(String, String)>,
    ) -> bool {
        let ProjectedKind::WorkflowRun { meta, .. } = &self.kind else {
            return false;
        };
        run_meta_duplicates_pr(meta.as_ref(), repo, prs, shas)
    }

    fn into_wire(self, key: &CheckKey, mention: &Mention, rate_limited: bool) -> TranscriptCiCheck {
        let show_rate_limited = rate_limited && !self.outcome_settled;
        match (key, self.kind) {
            (
                CheckKey::PullRequest { repo, number },
                ProjectedKind::PullRequest {
                    meta,
                    head_sha,
                    combined,
                },
            ) => {
                let updated_ms = [
                    Some(mention.updated_ms),
                    meta.as_ref().and_then(|m| m.updated_ms),
                    combined.as_ref().and_then(|r| r.updated_ms),
                ]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(mention.updated_ms);
                let (passed, failed, running, skipped, total, jobs) = match combined {
                    Some(r) => (r.passed, r.failed, r.running, r.skipped, r.total, r.jobs),
                    None => (0, 0, 0, 0, 0, Vec::new()),
                };
                TranscriptCiCheck {
                    id: key.id(),
                    kind: TranscriptCiCheckKind::PullRequest,
                    repo: repo.clone(),
                    pull_request: Some(*number),
                    run_id: None,
                    title: meta.as_ref().and_then(|m| m.title.clone()),
                    branch: meta.as_ref().and_then(|m| m.branch.clone()),
                    head_sha: head_sha.or_else(|| mention.head_sha.clone()),
                    pr_state: meta.as_ref().map(|m| m.state.as_wire_str().to_owned()),
                    url: meta
                        .and_then(|m| m.html_url)
                        .or_else(|| Some(key.default_url())),
                    status: self.status,
                    passed,
                    failed,
                    running,
                    skipped,
                    total,
                    updated_ms,
                    fetched_ms: self.fetched_ms,
                    rate_limited: show_rate_limited,
                    jobs,
                }
            }
            (CheckKey::WorkflowRun { repo, run_id }, ProjectedKind::WorkflowRun { meta, jobs }) => {
                let updated_ms = [
                    Some(mention.updated_ms),
                    meta.as_ref().and_then(|m| m.updated_ms),
                    jobs.as_ref().and_then(|j| j.updated_ms),
                ]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(mention.updated_ms);
                let (passed, failed, running, skipped, total, job_list) = match jobs {
                    Some(j) => (j.passed, j.failed, j.running, j.skipped, j.total, j.jobs),
                    None => (0, 0, 0, 0, 0, Vec::new()),
                };
                TranscriptCiCheck {
                    id: key.id(),
                    kind: TranscriptCiCheckKind::WorkflowRun,
                    repo: repo.clone(),
                    pull_request: None,
                    run_id: Some(*run_id),
                    title: meta.as_ref().and_then(|m| m.title.clone()),
                    branch: meta.as_ref().and_then(|m| m.branch.clone()),
                    head_sha: meta
                        .as_ref()
                        .and_then(|m| m.head_sha.clone())
                        .or_else(|| mention.head_sha.clone()),
                    pr_state: None,
                    url: meta
                        .and_then(|m| m.html_url)
                        .or_else(|| Some(key.default_url())),
                    status: self.status,
                    passed,
                    failed,
                    running,
                    skipped,
                    total,
                    updated_ms,
                    fetched_ms: self.fetched_ms,
                    rate_limited: show_rate_limited,
                    jobs: job_list,
                }
            }
            _ => unreachable!("slot kind always matches check key"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FinishedMark {
    mention_ms: u64,
    permanent: bool,
}

/// Finished check keys remembered past `CACHED_CHECKS` eviction (FIFO bounded).
#[derive(Default)]
struct KnownFinished {
    entries: HashMap<CheckKey, FinishedMark>,
    order: std::collections::VecDeque<CheckKey>,
}

impl KnownFinished {
    fn is_finished_for(&self, mention: &Mention) -> bool {
        self.entries
            .get(&mention.key)
            .is_some_and(|mark| mark.permanent || mention.updated_ms <= mark.mention_ms)
    }

    fn record(&mut self, key: CheckKey, mention_ms: u64, permanent: bool) {
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.mention_ms = existing.mention_ms.max(mention_ms);
            existing.permanent |= permanent;
            return;
        }
        self.entries.insert(
            key.clone(),
            FinishedMark {
                mention_ms,
                permanent,
            },
        );
        self.order.push_back(key);
        if self.order.len() > KNOWN_FINISHED {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }

    fn remove(&mut self, key: &CheckKey) {
        if self.entries.remove(key).is_some() {
            self.order.retain(|existing| existing != key);
        }
    }
}

/// GitHub REST endpoint kind tracked per-slot for secondary rate-limit
/// recovery isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EndpointKind {
    PrMeta,
    CheckRuns,
    CommitStatuses,
    RunMeta,
    RunJobs,
}

impl EndpointKind {
    fn label(self) -> &'static str {
        match self {
            Self::PrMeta => "pull-request",
            Self::CheckRuns => "check-runs",
            Self::CommitStatuses => "commit-statuses",
            Self::RunMeta => "workflow-run",
            Self::RunJobs => "workflow-jobs",
        }
    }
}

/// Secondary rate-limit backoff state isolated to the actually throttled
/// `(slot, endpoint)` pair(s), preventing an unrelated clean poll from
/// resetting the streak before the throttled endpoint recovers or a quiet
/// interval elapses.
#[derive(Default)]
struct SecondaryRateLimitState {
    streak: u32,
    generation: u64,
    throttled_endpoints: HashSet<(CheckKey, EndpointKind)>,
    last_pause_until: Option<Instant>,
    last_pause_duration: Duration,
}

impl SecondaryRateLimitState {
    fn reset(&mut self) {
        self.streak = 0;
        self.throttled_endpoints.clear();
        self.last_pause_until = None;
        self.last_pause_duration = Duration::ZERO;
    }

    /// Resets the secondary backoff streak once a full quiet interval equal to
    /// `last_pause_duration` has elapsed after the previous pause ended.
    fn decay_if_quiet(&mut self, now: Instant) {
        if self.streak == 0 {
            return;
        }
        let quiet_elapsed = self
            .last_pause_until
            .is_some_and(|until| now >= until + self.last_pause_duration);
        if quiet_elapsed {
            self.reset();
        }
    }
}

/// Orthogonal rate-limit observation produced by inspecting an HTTP response.
/// A response can BOTH deliver a valid semantic outcome (`200`, `304`, or an
/// explicit permission `403`) AND trigger a proactive primary-quota pause
/// (`remaining < rate_limit_reserve`) for subsequent requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RateLimitObservation {
    /// True iff the HTTP response itself was a rate-limit rejection (`429`,
    /// primary-exhausted `403`, `403` with `Retry-After`, or secondary-limit
    /// `403`). False for `200`/`304`/`404` and ordinary permission `403`s even
    /// when `X-RateLimit-Remaining < rate_limit_reserve`.
    response_throttled: bool,
    /// True iff the poller is globally paused after recording this response.
    global_paused: bool,
}

/// Process-wide GitHub API call budget: caps paid (non-304) calls at
/// `MAX_PAID_PER_HOUR` per rolling hour (paced via a token bucket with burst
/// `PAID_BURST`) and caps total calls (paid + free `304`s) at
/// `MAX_TOTAL_PER_MINUTE` per rolling minute and `MAX_TOTAL_PER_HOUR` per
/// rolling hour.
struct CallBudget {
    paid_hour: VecDeque<Instant>,
    total_minute: VecDeque<Instant>,
    total_hour: VecDeque<Instant>,
    paid_tokens: f64,
    total_tokens: f64,
    last_refill: Option<Instant>,
    in_flight: usize,
    /// Tests of the cache itself load hundreds of checks at one instant.
    #[cfg(test)]
    unmetered: bool,
}

impl Default for CallBudget {
    fn default() -> Self {
        Self {
            paid_hour: VecDeque::new(),
            total_minute: VecDeque::new(),
            total_hour: VecDeque::new(),
            paid_tokens: PAID_BURST,
            total_tokens: TOTAL_BURST,
            last_refill: None,
            in_flight: 0,
            #[cfg(test)]
            unmetered: false,
        }
    }
}

impl CallBudget {
    fn prune_and_refill(&mut self, now: Instant) {
        while self
            .paid_hour
            .front()
            .is_some_and(|&at| now.saturating_duration_since(at) >= PAID_BUDGET_WINDOW)
        {
            self.paid_hour.pop_front();
        }
        while self
            .total_minute
            .front()
            .is_some_and(|&at| now.saturating_duration_since(at) >= TOTAL_MINUTE_WINDOW)
        {
            self.total_minute.pop_front();
        }
        while self
            .total_hour
            .front()
            .is_some_and(|&at| now.saturating_duration_since(at) >= PAID_BUDGET_WINDOW)
        {
            self.total_hour.pop_front();
        }
        match self.last_refill {
            None => self.last_refill = Some(now),
            Some(prev) => {
                let elapsed = now.saturating_duration_since(prev).as_secs_f64();
                if elapsed > 0.0 {
                    self.paid_tokens =
                        (self.paid_tokens + elapsed * PAID_REFILL_PER_SEC).min(PAID_BURST);
                    self.total_tokens =
                        (self.total_tokens + elapsed * TOTAL_REFILL_PER_SEC).min(TOTAL_BURST);
                    self.last_refill = Some(now);
                }
            }
        }
    }

    fn can_start_request(&mut self, now: Instant) -> bool {
        #[cfg(test)]
        if self.unmetered {
            return true;
        }
        self.prune_and_refill(now);
        let inflight = self.in_flight;
        let inflight_f = inflight as f64;
        self.paid_hour.len() + inflight < MAX_PAID_PER_HOUR
            && self.total_minute.len() + inflight < MAX_TOTAL_PER_MINUTE
            && self.total_hour.len() + inflight < MAX_TOTAL_PER_HOUR
            && (self.paid_tokens - inflight_f) >= 1.0
            && (self.total_tokens - inflight_f) >= 1.0
    }

    fn try_reserve(&mut self, now: Instant) -> bool {
        if !self.can_start_request(now) {
            return false;
        }
        self.in_flight += 1;
        true
    }

    fn complete_reservation(&mut self, now: Instant, count_total: bool, paid: bool) {
        self.prune_and_refill(now);
        self.in_flight = self.in_flight.saturating_sub(1);
        if count_total {
            self.total_minute.push_back(now);
            self.total_hour.push_back(now);
            self.total_tokens = (self.total_tokens - 1.0).max(0.0);
        }
        if paid {
            self.paid_hour.push_back(now);
            self.paid_tokens = (self.paid_tokens - 1.0).max(0.0);
        }
    }
}

#[derive(Default)]
struct CiState {
    slots: HashMap<CheckKey, CheckSlot>,
    known_finished: KnownFinished,
    /// Bounded history of evicted slots whose aggregate outcome was durably
    /// settled (`has_confirmed_merged_failure()`) without `slot.finished = true`.
    /// Consulted ONLY for earlier-turn hiding (`Held::Finished` -> zero cards,
    /// `unresolved = 0`, no hidden revalidation) while the key has no slot or
    /// its replacement slot has no outcome evidence yet (`Held::Unknown`);
    /// never suppresses a visible newest-turn card's detail refresh.
    settled_outcome_history: KnownFinished,
    workers: usize,
    wanted_seq: u64,
    budget: CallBudget,
    rate_limited_until: Option<Instant>,
    rate_limit_streak: u32,
    primary_rate_limit_generation: u64,
    secondary: SecondaryRateLimitState,
    auth_disabled_until: Option<Instant>,
}

/// Detects GitHub's documented secondary rate-limit HTTP 403 responses
/// (which may arrive with `X-RateLimit-Remaining > 0` and no `Retry-After`
/// header), while keeping ordinary permission denials (such as
/// `"Resource not accessible by integration"`) distinct.
fn is_secondary_rate_limit_403(response: &HttpResponse) -> bool {
    if response.status != 403 {
        return false;
    }
    let body = String::from_utf8_lossy(&response.body);
    let lower = body.to_ascii_lowercase();
    lower.contains("secondary rate limit") || lower.contains("abuse")
}

#[derive(Debug, Clone, Copy, Default)]
struct ActiveWantedSummary {
    active_wanted: usize,
    /// Highest `opened_seq` among active wanted slots with a recent interactive
    /// open. Every displayed check on the most recently opened page shares this
    /// sequence and stays hot.
    hottest_open_seq: Option<u64>,
    /// Number of active wanted slots currently sharing `hottest_open_seq`.
    hot_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SlotPickKey {
    rank: u8,
    remaining: Duration,
    not_hot: bool,
    attempted: Option<Instant>,
    priority: std::cmp::Reverse<(bool, u64, u64)>,
}

impl ActiveWantedSummary {
    fn is_hot(self, now: Instant, slot: &CheckSlot) -> bool {
        self.hottest_open_seq
            .is_some_and(|seq| seq > 0 && slot.has_recent_open(now) && slot.opened_seq == seq)
    }

    fn effective_min_interval(self, now: Instant, slot: &CheckSlot) -> Duration {
        if self.is_hot(now, slot) {
            STATUS_REFRESH
        } else {
            scaled_refresh_interval(self.active_wanted)
        }
    }

    fn stale_after(self, now: Instant, slot: &CheckSlot) -> Duration {
        let interval = self
            .effective_min_interval(now, slot)
            .max(slot.poll_interval);
        stale_after_for_interval(interval)
    }

    /// Estimated time for one round of hot checks under steady-state paid
    /// pacing, used to promote a background slot that would otherwise pass its
    /// validity window before the next hot round finishes.
    fn bg_urgent_window(self) -> Duration {
        if self.hot_count == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs((self.hot_count as u64).saturating_mul(9))
            .clamp(STATUS_REFRESH, STALE_ANSWER_MARGIN)
    }

    /// Remaining-validity threshold below which a hot slot enters the urgent
    /// tier so waves of background slots cannot starve hot checks.
    fn hot_urgent_window(self) -> Duration {
        Duration::from_secs(30).max(self.bg_urgent_window())
    }

    fn pick_key(self, now: Instant, slot: &CheckSlot) -> SlotPickKey {
        let is_hot = self.is_hot(now, slot);
        let remaining = slot.remaining_validity(now, self.stale_after(now, slot));
        let (rank, urgent_remaining) = if (slot.attempted.is_none() || slot.needs_open_jobs(now))
            && slot.has_recent_open(now)
        {
            (0, Duration::ZERO)
        } else if let Some(rem) = is_hot
            // Asked but never answered: the open page shows it without a status.
            .then(|| remaining.unwrap_or_default())
            .filter(|&rem| rem <= self.hot_urgent_window())
        {
            (1, rem)
        } else if let Some(rem) = remaining.filter(|&rem| {
            !is_hot
                && slot.is_active_wanted(now)
                && !rem.is_zero()
                && rem <= self.bg_urgent_window()
        }) {
            (1, rem)
        } else if !is_hot && slot.is_active_wanted(now) && remaining.is_none_or(|rem| rem.is_zero())
        {
            (2, Duration::ZERO)
        } else if is_hot {
            (3, Duration::ZERO)
        } else {
            (4, Duration::ZERO)
        };
        SlotPickKey {
            rank,
            remaining: urgent_remaining,
            not_hot: rank == 1 && !is_hot,
            attempted: slot.attempted,
            priority: std::cmp::Reverse(slot.priority_key(now)),
        }
    }
}

impl CiState {
    fn held_for(&mut self, mention: &Mention, now: Instant, summary: ActiveWantedSummary) -> Held {
        let held = match self.slots.get_mut(&mention.key) {
            Some(slot) => {
                let stale_after = summary.stale_after(now, slot);
                slot.held(now, stale_after)
            }
            None if self.known_finished.is_finished_for(mention) => Held::Finished,
            None => Held::Unknown,
        };
        // A replacement slot without outcome evidence (e.g. blank, inserted by
        // a newest-turn view during cooldown) must not mask the remembered
        // evicted outcome; any evidence it gathers overrides the mark, and a
        // clean poll removes it.
        if held == Held::Unknown && self.settled_outcome_history.is_finished_for(mention) {
            Held::Finished
        } else {
            held
        }
    }

    /// LRU eviction of settled slots only; never drops in-flight, never-asked
    /// or still-followed unfinished slots. Those do not count against `bound`
    /// either: a cache full of followed checks still keeps the settled ones a
    /// page reads next. An evicted slot whose aggregate outcome is durably
    /// settled without `finished` leaves a `settled_outcome_history` mark; the
    /// slot itself is dropped at removal.
    fn evict_slots(&mut self, bound: usize, now: Instant) {
        let evictable = self
            .slots
            .values()
            .filter(|slot| slot.evictable(now).is_some())
            .count();
        let excess = evictable.saturating_sub(bound);
        if excess == 0 {
            return;
        }
        let mut oldest: Vec<(Instant, &CheckKey)> = self
            .slots
            .iter()
            .filter_map(|(key, slot)| slot.evictable(now).map(|used| (used, key)))
            .collect();
        oldest.select_nth_unstable_by_key(excess - 1, |(used, _)| *used);
        let doomed: Vec<CheckKey> = oldest[..excess]
            .iter()
            .map(|(_, key)| (*key).clone())
            .collect();
        for key in doomed {
            let Some(slot) = self.slots.remove(&key) else {
                continue;
            };
            if !slot.finished && slot.has_confirmed_merged_failure() {
                self.settled_outcome_history
                    .record(key, slot.latest_mention_ms, true);
            }
        }
    }

    fn next_wanted_seq(&mut self) -> u64 {
        self.wanted_seq = self.wanted_seq.wrapping_add(1);
        if self.wanted_seq == 0 {
            self.wanted_seq = 1;
        }
        self.wanted_seq
    }

    fn reserve_wanted_seqs(&mut self, count: usize) -> u64 {
        let base = self.wanted_seq;
        self.wanted_seq = self.wanted_seq.wrapping_add((count as u64).max(1));
        base
    }

    fn active_wanted_summary(&self, now: Instant) -> ActiveWantedSummary {
        let mut active_wanted = 0usize;
        let mut hottest_open_seq: Option<u64> = None;
        let mut hot_count = 0usize;
        for slot in self.slots.values() {
            if slot.is_active_wanted(now) {
                active_wanted += 1;
                if slot.has_recent_open(now) && slot.opened_seq > 0 {
                    match hottest_open_seq {
                        Some(best) if slot.opened_seq > best => {
                            hottest_open_seq = Some(slot.opened_seq);
                            hot_count = 1;
                        }
                        Some(best) if slot.opened_seq == best => {
                            hot_count += 1;
                        }
                        None => {
                            hottest_open_seq = Some(slot.opened_seq);
                            hot_count = 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        ActiveWantedSummary {
            active_wanted,
            hottest_open_seq,
            hot_count,
        }
    }

    fn is_rate_limited(&self, now: Instant) -> bool {
        self.rate_limited_until.is_some_and(|until| now < until)
    }

    fn is_auth_disabled(&self, now: Instant) -> bool {
        self.auth_disabled_until.is_some_and(|until| now < until)
    }

    fn record_rate_limit_headers(
        &mut self,
        key: &CheckKey,
        endpoint: EndpointKind,
        response: &HttpResponse,
        now: Instant,
        now_unix_ms: u64,
    ) -> RateLimitObservation {
        let reserve = rate_limit_reserve(response.rate_limit_limit);
        let low_remaining = response
            .rate_limit_remaining
            .is_some_and(|rem| rem < reserve);
        let primary_exhausted = response.status == 403 && response.rate_limit_remaining == Some(0);
        let secondary_limit = is_secondary_rate_limit_403(response);
        let response_throttled = response.status == 429
            || primary_exhausted
            || (response.status == 403 && response.retry_after_secs.is_some())
            || secondary_limit;

        if !low_remaining && !response_throttled {
            // Do not reset rate-limit backoff streaks on a single endpoint's
            // 200/304: a peer endpoint in the same poll may still be throttled.
            // Streaks reset via `note_clean_poll` once the full poll succeeds.
            return RateLimitObservation {
                response_throttled: false,
                global_paused: self.is_rate_limited(now),
            };
        }

        let now_unix_secs = now_unix_ms / 1000;
        // Only consult X-RateLimit-Reset when primary quota is actually low or
        // exhausted; secondary rate-limit 403s / 429s with healthy primary
        // remaining use Retry-After or bounded >=60s exponential backoff rather
        // than locking out until the hourly primary reset.
        let use_primary_reset = low_remaining || primary_exhausted;
        let pause_secs = if use_primary_reset {
            self.primary_rate_limit_generation = self.primary_rate_limit_generation.wrapping_add(1);
            let pause = if let Some(retry_after) = response.retry_after_secs {
                retry_after.clamp(1, MAX_FALLBACK_PAUSE_SECS)
            } else if let Some(reset_secs) = response
                .rate_limit_reset_secs
                .filter(|&r| r > now_unix_secs)
            {
                (reset_secs - now_unix_secs).clamp(1, MAX_RESET_PAUSE_SECS)
            } else {
                let idx = (self.rate_limit_streak as usize).min(RATE_LIMIT_BACKOFF_SECS.len() - 1);
                RATE_LIMIT_BACKOFF_SECS[idx]
            };
            self.rate_limit_streak = self.rate_limit_streak.saturating_add(1);
            pause
        } else {
            // Apply quiet-interval decay BEFORE choosing the next secondary
            // backoff so an old streak never lingers across an idle day.
            self.secondary.decay_if_quiet(now);
            self.secondary.generation = self.secondary.generation.wrapping_add(1);
            let pause = if let Some(retry_after) = response.retry_after_secs {
                retry_after.clamp(1, MAX_SECONDARY_PAUSE_SECS)
            } else {
                let idx = (self.secondary.streak as usize)
                    .min(SECONDARY_RATE_LIMIT_BACKOFF_SECS.len() - 1);
                SECONDARY_RATE_LIMIT_BACKOFF_SECS[idx]
            };
            self.secondary.streak = self.secondary.streak.saturating_add(1);
            if self.secondary.throttled_endpoints.len() >= 64 {
                self.secondary.throttled_endpoints.clear();
            }
            self.secondary
                .throttled_endpoints
                .insert((key.clone(), endpoint));
            let quiet_duration =
                Duration::from_secs(pause.max(SECONDARY_RATE_LIMIT_BACKOFF_SECS[0]));
            let pause_until = now + Duration::from_secs(pause);
            self.secondary.last_pause_until = Some(match self.secondary.last_pause_until {
                Some(existing) if existing > pause_until => existing,
                _ => pause_until,
            });
            self.secondary.last_pause_duration =
                self.secondary.last_pause_duration.max(quiet_duration);
            pause
        };
        let until = now + Duration::from_secs(pause_secs);
        self.rate_limited_until = Some(match self.rate_limited_until {
            Some(existing) if existing > until => existing,
            _ => until,
        });
        RateLimitObservation {
            response_throttled,
            global_paused: true,
        }
    }

    fn note_clean_poll(
        &mut self,
        key: &CheckKey,
        confirmed_endpoints: &[EndpointKind],
        settled_now: Instant,
        start_primary_gen: u64,
        start_secondary_gen: u64,
    ) {
        if self.primary_rate_limit_generation == start_primary_gen {
            self.rate_limit_streak = 0;
        }
        if self.secondary.generation == start_secondary_gen && self.secondary.streak > 0 {
            for &ep in confirmed_endpoints {
                self.secondary
                    .throttled_endpoints
                    .remove(&(key.clone(), ep));
            }
            self.secondary.decay_if_quiet(settled_now);
            if self.secondary.throttled_endpoints.is_empty() {
                self.secondary.reset();
            }
        }
    }
}

struct CiPoller {
    client: Box<dyn GitHubClient>,
    clock: Arc<dyn Clock>,
    background: bool,
    state: Mutex<CiState>,
}

struct ListedCheck {
    index: usize,
    projection: SlotProjection,
    rate_limited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitEndpointOutcome {
    /// Confirmed via 200 (`updated = true`) or 304 (`updated = false`).
    Confirmed { updated: bool },
    /// Permission denied (HTTP 403 without rate-limit headers/body).
    PermissionDenied,
    /// Rate-limited, transient, parse, or commit-level 404 error.
    RetryableError { needs_meta_refresh: bool },
}

/// Reason subsequent HTTP requests in the same poll must stop, orthogonal to
/// whether the completed request itself delivered a valid semantic outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchStop {
    None,
    BudgetExhausted,
    RateLimited,
    NoAuth,
}

impl FetchStop {
    fn should_stop_further_requests(self) -> bool {
        !matches!(self, Self::None)
    }

    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::NoAuth, _) | (_, Self::NoAuth) => Self::NoAuth,
            (Self::RateLimited, _) | (_, Self::RateLimited) => Self::RateLimited,
            (Self::BudgetExhausted, _) | (_, Self::BudgetExhausted) => Self::BudgetExhausted,
            (Self::None, Self::None) => Self::None,
        }
    }
}

enum BudgetedGet {
    Response(Result<HttpResponse, HttpError>),
    BudgetExhausted,
}

#[derive(Debug, Clone, Copy)]
struct EndpointFetchResult {
    /// Endpoint evidence received, or `None` when stopped before any response
    /// (for example `FetchStop::NoAuth`).
    outcome: Option<CommitEndpointOutcome>,
    stop: FetchStop,
    partial_error: bool,
    confirmed_at: Option<Instant>,
    confirmed_unix_ms: Option<u64>,
    /// GitHub's own time of the confirming response.
    confirmed_github_ms: Option<u64>,
}

enum FirstPageResponse<T> {
    Ok200 {
        parsed: T,
        etag: Option<String>,
        at: Instant,
        unix_ms: u64,
        github_ms: Option<u64>,
        stop: FetchStop,
    },
    Finished(EndpointFetchResult),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageRevalidation {
    Unchanged { at: Instant, unix_ms: u64 },
    Changed { at: Instant, unix_ms: u64 },
    Unavailable,
    NoAuth,
}

#[derive(Debug, Default)]
struct PollOutcome {
    clean: bool,
    confirmed_endpoints: Vec<EndpointKind>,
}

impl CiPoller {
    fn new(client: Box<dyn GitHubClient>, clock: Arc<dyn Clock>, background: bool) -> Self {
        Self {
            client,
            clock,
            background,
            state: Mutex::new(CiState::default()),
        }
    }

    /// [`Self::select_tallied`] without the tally.
    #[cfg(test)]
    fn select_and_build(
        self: &Arc<Self>,
        mentions: Vec<Mention>,
        newest_prompt: Option<usize>,
        newest_record_ms: u64,
    ) -> Vec<TranscriptCiCheck> {
        self.select_tallied(mentions, newest_prompt, newest_record_ms)
            .0
    }

    /// The page's checks, at most `MAX_CI_CHECKS`, and the tally of every
    /// check kept by the same rules, before that cap (interactive page read).
    fn select_tallied(
        self: &Arc<Self>,
        mentions: Vec<Mention>,
        newest_prompt: Option<usize>,
        newest_record_ms: u64,
    ) -> (Vec<TranscriptCiCheck>, Tally) {
        self.select_tallied_with_demand(mentions, newest_prompt, newest_record_ms, Demand::Opened)
    }

    /// Background-work tally (`AgentInfo.background_work`): lower priority than
    /// opened `agent.transcript` pages and skips `/jobs` while workflows run.
    fn select_tallied_background(
        self: &Arc<Self>,
        mentions: Vec<Mention>,
        newest_prompt: Option<usize>,
        newest_record_ms: u64,
    ) -> (Vec<TranscriptCiCheck>, Tally) {
        self.select_tallied_with_demand(
            mentions,
            newest_prompt,
            newest_record_ms,
            Demand::Background,
        )
    }

    fn select_tallied_with_demand(
        self: &Arc<Self>,
        mentions: Vec<Mention>,
        newest_prompt: Option<usize>,
        newest_record_ms: u64,
        demand: Demand,
    ) -> (Vec<TranscriptCiCheck>, Tally) {
        if mentions.is_empty() {
            return Default::default();
        }
        let mut candidates = mentions;
        candidates.sort_by_key(|m| {
            (
                std::cmp::Reverse(m.updated_ms),
                std::cmp::Reverse(m.position),
            )
        });

        let in_newest_turn = |m: &Mention| newest_prompt.is_none_or(|prompt| m.position > prompt);
        let active_recent = |m: &Mention| {
            newest_record_ms.saturating_sub(m.updated_ms) < EARLIER_TURN_ACTIVE_FOR_MS
        };
        let unknown_recent =
            |m: &Mention| newest_record_ms.saturating_sub(m.updated_ms) < UNFINISHED_LISTED_FOR_MS;
        let keep = |m: &Mention, held: Held| match held {
            _ if in_newest_turn(m) => true,
            Held::Finished | Held::Inactive => false,
            Held::CurrentLive => true,
            Held::CurrentStatusOnly => active_recent(m),
            Held::Unknown => unknown_recent(m),
        };
        let revalidate = |m: &Mention, held: Held| held == Held::Inactive && unknown_recent(m);

        self.list(&candidates, &keep, &revalidate, false, demand);
        self.refresh();
        let (listed, mut tally) = self.list(&candidates, &keep, &revalidate, true, demand);
        self.refresh();

        let mut selected: Vec<(&Mention, ListedCheck)> = Vec::with_capacity(listed.len());
        for item in listed {
            selected.push((&candidates[item.index], item));
        }

        // Final dedup pass in case a standalone WorkflowRun's metadata just arrived
        // and revealed it belongs to an already-listed PR on this page.
        let mut listed_prs: HashSet<(String, u64)> = HashSet::new();
        let mut listed_shas: HashSet<(String, String)> = HashSet::new();
        for (mention, item) in &selected {
            if let CheckKey::PullRequest { repo, number } = &mention.key {
                listed_prs.insert((repo.clone(), *number));
                if let Some(sha) = item.projection.pr_head_sha() {
                    listed_shas.insert((repo.clone(), sha.to_owned()));
                }
            }
        }

        let checks = selected
            .into_iter()
            .filter(|(mention, item)| {
                !item
                    .projection
                    .run_duplicates_pr(mention.key.repo(), &listed_prs, &listed_shas)
            })
            .map(|(mention, item)| {
                let outcome_settled = item.projection.outcome_settled;
                let check = item
                    .projection
                    .into_wire(&mention.key, mention, item.rate_limited);
                tally.note_ci_check(check.status, outcome_settled);
                check
            })
            .collect();
        (checks, tally)
    }

    /// One pass of `select_tallied` under one lock: marks each kept check
    /// wanted, including those past `MAX_CI_CHECKS` (counted, not listed), and
    /// keeps up to `MAX_HIDDEN_REVALIDATIONS` hidden unfinished `Held::Inactive`
    /// slots eligible for bounded background revalidation without listing or
    /// tallying them. With `snapshot`, returns the listed ones in order and the
    /// tally of those past `MAX_CI_CHECKS`.
    fn list(
        &self,
        candidates: &[Mention],
        keep: &impl Fn(&Mention, Held) -> bool,
        revalidate: &impl Fn(&Mention, Held) -> bool,
        snapshot: bool,
        demand: Demand,
    ) -> (Vec<ListedCheck>, Tally) {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        let rate_limited = state.is_rate_limited(now);
        let summary = state.active_wanted_summary(now);

        // First collect PRs that will be kept so any known-duplicate workflow
        // runs can be skipped without consuming a `MAX_CI_CHECKS` slot.
        let mut kept_prs: HashSet<(String, u64)> = HashSet::new();
        let mut kept_shas: HashSet<(String, String)> = HashSet::new();
        for mention in candidates {
            if let CheckKey::PullRequest { repo, number } = &mention.key {
                let held = state.held_for(mention, now, summary);
                if keep(mention, held) {
                    kept_prs.insert((repo.clone(), *number));
                    if let Some(sha) = state
                        .slots
                        .get(&mention.key)
                        .and_then(CheckSlot::pr_head_sha)
                        .or(mention.head_sha.as_deref())
                    {
                        kept_shas.insert((repo.clone(), sha.to_owned()));
                    }
                }
            }
        }

        let batch_base = state.reserve_wanted_seqs(candidates.len());
        let page_open_seq = (demand == Demand::Opened).then(|| state.next_wanted_seq());
        let mut kept = 0usize;
        let mut hidden_candidates: Vec<(Option<Instant>, usize, CheckKey)> = Vec::new();
        let mut listed = Vec::new();
        let mut beyond = Tally::default();
        let can_schedule_hidden = !snapshot && !rate_limited && !state.is_auth_disabled(now);
        for (index, mention) in candidates.iter().enumerate() {
            if let Some(slot) = state.slots.get_mut(&mention.key) {
                slot.used = now;
                slot.note_mention(mention);
                if slot.run_duplicates_pr(mention.key.repo(), &kept_prs, &kept_shas) {
                    slot.visible_wanted = false;
                    if !snapshot {
                        slot.hidden_revalidation_due = false;
                    }
                    continue;
                }
            }
            let held = state.held_for(mention, now, summary);
            if !keep(mention, held) {
                if let Some(slot) = state.slots.get_mut(&mention.key) {
                    slot.visible_wanted = false;
                    if !snapshot {
                        slot.hidden_revalidation_due = false;
                        if can_schedule_hidden
                            && revalidate(mention, held)
                            && !slot.has_settled_outcome()
                        {
                            let min_interval = summary.effective_min_interval(now, slot);
                            let ready = slot.attempted.is_none_or(|at| {
                                now.duration_since(at) >= slot.refresh_interval().max(min_interval)
                            });
                            if ready {
                                hidden_candidates.push((
                                    slot.attempted,
                                    index,
                                    mention.key.clone(),
                                ));
                            }
                        }
                    }
                }
                continue;
            }
            let seq = batch_base.wrapping_add((candidates.len() - index) as u64);
            let slot = state
                .slots
                .entry(mention.key.clone())
                .or_insert_with(|| CheckSlot::new(&mention.key, mention, now));
            slot.used = now;
            slot.wanted = now;
            slot.wanted_seq = seq;
            slot.visible_wanted = true;
            slot.hidden_revalidation_due = false;
            if kept == MAX_CI_CHECKS {
                if snapshot {
                    let stale_after = summary.stale_after(now, slot);
                    beyond.note_ci_check(
                        slot.wire_status(now, stale_after),
                        slot.has_settled_outcome(),
                    );
                }
                continue;
            }
            if let Some(open_seq) = page_open_seq {
                slot.opened_at = Some(now);
                slot.opened_seq = open_seq;
                if let SlotKind::PullRequest(pr) = &mut slot.kind {
                    if let Some(ended) = &mut pr.checks_ended {
                        if ended.timer == ChecksTimer::AwaitingOpen {
                            ended.timer = ChecksTimer::Opened(now);
                        }
                    }
                }
            }
            kept += 1;
            if snapshot {
                let stale_after = summary.stale_after(now, slot);
                listed.push(ListedCheck {
                    index,
                    projection: slot.project(now, stale_after),
                    rate_limited,
                });
            }
        }
        // Fair LRU hidden revalidation: mark at most `MAX_HIDDEN_REVALIDATIONS`
        // refresh-ready unfinished hidden slots with a one-poll flag (never
        // renewing the visible-card `wanted` lease), preferring the oldest
        // `attempted` timestamp (`None` first, tie-break by mention order) so
        // no eligible slot is starved and no single view exceeds the cap.
        if !hidden_candidates.is_empty() {
            hidden_candidates.sort_by_key(|(attempted, index, _)| (*attempted, *index));
            for (_, _, key) in hidden_candidates.into_iter().take(MAX_HIDDEN_REVALIDATIONS) {
                if let Some(slot) = state.slots.get_mut(&key) {
                    slot.hidden_revalidation_due = true;
                }
            }
        }
        // Eviction runs only when a fetch settles so newly registered
        // never-asked slots and in-flight slots are never dropped.
        (listed, beyond)
    }

    fn budgeted_get(&self, path: &str, if_none_match: Option<&str>) -> BudgetedGet {
        {
            let now = self.clock.now();
            let mut state = lock(&self.state);
            if state.is_rate_limited(now)
                || state.is_auth_disabled(now)
                || !state.budget.try_reserve(now)
            {
                return BudgetedGet::BudgetExhausted;
            }
        }
        let res = self.client.get(path, if_none_match);
        {
            let resp_now = self.clock.now();
            let (count_total, paid) = match &res {
                Ok(resp) => (true, resp.status != 304),
                Err(HttpError::NoAuth) => (false, false),
                Err(HttpError::Transient(_)) => (true, false),
            };
            lock(&self.state)
                .budget
                .complete_reservation(resp_now, count_total, paid);
        }
        BudgetedGet::Response(res)
    }

    fn refresh(self: &Arc<Self>) {
        if !self.background {
            self.drain(false);
            return;
        }
        let start = {
            let now = self.clock.now();
            let mut state = lock(&self.state);
            if state.is_rate_limited(now)
                || state.is_auth_disabled(now)
                || !state.budget.can_start_request(now)
            {
                return;
            }
            let summary = state.active_wanted_summary(now);
            let due = state
                .slots
                .values()
                .filter(|slot| {
                    let min_interval = summary.effective_min_interval(now, slot);
                    slot.due_with_interval(now, min_interval)
                })
                .count();
            let start = due.min(MAX_FETCHES.saturating_sub(state.workers));
            state.workers += start;
            start
        };
        for _ in 0..start {
            let this = Arc::clone(self);
            if let Err(error) =
                crate::thread_spawn::spawn_named("herdr-ci-checks", move || this.drain(true))
            {
                tracing::debug!(%error, "ci checks: could not start worker thread");
                lock(&self.state).workers -= 1;
            }
        }
    }

    fn drain(&self, worker: bool) {
        loop {
            let next = {
                let now = self.clock.now();
                let mut state = lock(&self.state);
                if state.is_rate_limited(now)
                    || state.is_auth_disabled(now)
                    || !state.budget.can_start_request(now)
                {
                    if worker {
                        state.workers -= 1;
                    }
                    return;
                }
                let summary = state.active_wanted_summary(now);
                // A check an open chat lists that has not been asked yet (or
                // only ran background polling and still needs `/jobs`) comes
                // first, then expiring still-valid checks (earliest deadline
                // first, hot winning ties) so hot checks cannot starve
                // background validity windows and background waves cannot
                // starve hot checks, then expired or never answered active
                // background checks,
                // then non-urgent hot checks, then remaining background checks.
                let picked_key = state
                    .slots
                    .iter()
                    .filter(|(_, slot)| {
                        let min_interval = summary.effective_min_interval(now, slot);
                        slot.due_with_interval(now, min_interval)
                    })
                    .min_by_key(|(_, slot)| summary.pick_key(now, slot))
                    .map(|(key, _)| key.clone());
                let picked = picked_key.and_then(|key| {
                    state.slots.get_mut(&key).map(|slot| {
                        slot.fetching = true;
                        slot.hidden_revalidation_due = false;
                        slot.poll_interval = summary.effective_min_interval(now, slot);
                        (key, slot.clone())
                    })
                });
                if picked.is_none() && worker {
                    state.workers -= 1;
                }
                picked
            };
            let Some((key, snapshot)) = next else {
                return;
            };
            self.fetch(&key, snapshot);
        }
    }

    fn fetch(&self, key: &CheckKey, mut snapshot: CheckSlot) {
        let (start_primary_gen, start_secondary_gen) = {
            let state = lock(&self.state);
            (
                state.primary_rate_limit_generation,
                state.secondary.generation,
            )
        };

        let poll = match key {
            CheckKey::PullRequest { repo, number } => {
                self.fetch_pull_request(key, repo, *number, &mut snapshot)
            }
            CheckKey::WorkflowRun { repo, run_id } => {
                self.fetch_workflow_run(key, repo, *run_id, &mut snapshot)
            }
        };

        let settled_now = self.clock.now();
        let mut state = lock(&self.state);
        if poll.clean && !state.is_rate_limited(settled_now) {
            state.note_clean_poll(
                key,
                &poll.confirmed_endpoints,
                settled_now,
                start_primary_gen,
                start_secondary_gen,
            );
        }
        let mut record_finished: Option<(u64, bool)> = None;
        let mut clear_settled_outcome = false;
        if let Some(slot) = state.slots.get_mut(key) {
            let mention_moved = slot.mention_generation != snapshot.mention_generation;
            let live_hint_sha = match &slot.kind {
                SlotKind::PullRequest(pr) => pr.hint_sha.clone(),
                SlotKind::WorkflowRun { .. } => None,
            };
            let snapshot_hint_sha = match &snapshot.kind {
                SlotKind::PullRequest(pr) => pr.hint_sha.clone(),
                SlotKind::WorkflowRun { .. } => None,
            };
            let snapshot_permanently_closed = snapshot.is_permanently_closed();
            slot.kind = snapshot.kind;
            if mention_moved {
                let hint_changed = live_hint_sha.is_some() && live_hint_sha != snapshot_hint_sha;
                if let SlotKind::PullRequest(pr) = &mut slot.kind {
                    if live_hint_sha.is_some() {
                        pr.hint_sha = live_hint_sha;
                    }
                }
                if snapshot_permanently_closed {
                    // Never overwrite an incomplete poll's `finished = false`
                    // just because the PR merged.
                    slot.finished = snapshot.finished;
                    slot.force_meta_refresh = snapshot.force_meta_refresh;
                    slot.last_confirmed_inactive = snapshot.last_confirmed_inactive;
                } else {
                    slot.finished = false;
                    slot.force_meta_refresh = true;
                    slot.last_confirmed_inactive = if hint_changed {
                        false
                    } else {
                        snapshot.last_confirmed_inactive
                    };
                }
            } else {
                slot.finished = snapshot.finished;
                slot.force_meta_refresh = snapshot.force_meta_refresh;
                slot.last_confirmed_inactive = snapshot.last_confirmed_inactive;
            }
            slot.attempted = Some(settled_now);
            slot.confirmed = snapshot.confirmed;
            slot.fetched_ms = snapshot.fetched_ms;
            slot.poll_interval = snapshot.poll_interval;
            slot.jobs_skipped_for_background = snapshot.jobs_skipped_for_background;
            slot.consecutive_errors = snapshot.consecutive_errors;
            slot.fetching = false;
            if slot.finished {
                record_finished = Some((slot.latest_mention_ms, slot.is_permanently_closed()));
                clear_settled_outcome = true;
            } else if poll.clean && !slot.has_confirmed_merged_failure() {
                clear_settled_outcome = true;
            }
        }
        if let Some((mention_ms, permanent)) = record_finished {
            state
                .known_finished
                .record(key.clone(), mention_ms, permanent);
        }
        if clear_settled_outcome {
            state.settled_outcome_history.remove(key);
        }
        state.evict_slots(CACHED_CHECKS, settled_now);
    }

    /// Shared first-page HTTP/ETag/403/404/NoAuth/Transient transition used by
    /// both Commit Statuses and Check Runs. Stamps confirmation using the clock
    /// after the HTTP response completes and decouples semantic outcome from
    /// proactive quota-reserve pauses.
    fn fetch_commit_first_page<C, P>(
        &self,
        key: &CheckKey,
        endpoint: EndpointKind,
        path: &str,
        sha: &str,
        cache: &mut CommitEndpointCache<C>,
        parse: fn(&[u8]) -> Option<P>,
    ) -> FirstPageResponse<P> {
        let etag = cache.etag_for(sha);
        let response = match self.budgeted_get(path, etag) {
            BudgetedGet::Response(res) => res,
            BudgetedGet::BudgetExhausted => {
                return FirstPageResponse::Finished(EndpointFetchResult {
                    outcome: None,
                    stop: FetchStop::BudgetExhausted,
                    partial_error: false,
                    confirmed_at: None,
                    confirmed_unix_ms: None,
                    confirmed_github_ms: None,
                });
            }
        };
        match response {
            Ok(resp) => {
                let resp_now = self.clock.now();
                let resp_unix_ms = self.clock.unix_ms();
                let obs = {
                    let mut state = lock(&self.state);
                    state.record_rate_limit_headers(key, endpoint, &resp, resp_now, resp_unix_ms)
                };
                let stop = if obs.global_paused {
                    FetchStop::RateLimited
                } else {
                    FetchStop::None
                };
                match resp.status {
                    200 => match parse(&resp.body) {
                        Some(parsed) => FirstPageResponse::Ok200 {
                            parsed,
                            etag: resp.etag,
                            at: resp_now,
                            unix_ms: resp_unix_ms,
                            github_ms: resp.date_ms,
                            stop,
                        },
                        None => FirstPageResponse::Finished(EndpointFetchResult {
                            outcome: Some(CommitEndpointOutcome::RetryableError {
                                needs_meta_refresh: false,
                            }),
                            stop,
                            partial_error: false,
                            confirmed_at: None,
                            confirmed_unix_ms: None,
                            confirmed_github_ms: None,
                        }),
                    },
                    304 => {
                        if cache.payload_for(sha).is_some() {
                            if resp.etag.is_some() {
                                cache.etag = resp.etag;
                            }
                            cache.sha = Some(sha.to_owned());
                            cache.confirmed_at = Some(resp_now);
                            FirstPageResponse::Finished(EndpointFetchResult {
                                outcome: Some(CommitEndpointOutcome::Confirmed { updated: false }),
                                stop,
                                partial_error: false,
                                confirmed_at: Some(resp_now),
                                confirmed_unix_ms: Some(resp_unix_ms),
                                confirmed_github_ms: resp.date_ms,
                            })
                        } else {
                            cache.etag = None;
                            FirstPageResponse::Finished(EndpointFetchResult {
                                outcome: Some(CommitEndpointOutcome::RetryableError {
                                    needs_meta_refresh: false,
                                }),
                                stop,
                                partial_error: false,
                                confirmed_at: None,
                                confirmed_unix_ms: None,
                                confirmed_github_ms: None,
                            })
                        }
                    }
                    404 => FirstPageResponse::Finished(EndpointFetchResult {
                        outcome: Some(CommitEndpointOutcome::RetryableError {
                            needs_meta_refresh: true,
                        }),
                        stop,
                        partial_error: false,
                        confirmed_at: None,
                        confirmed_unix_ms: None,
                        confirmed_github_ms: None,
                    }),
                    403 if !obs.response_throttled => {
                        // Explicit permission denial is orthogonal to proactive
                        // primary-quota reserve pauses: always clear any stale
                        // payload and record `PermissionDenied` for this SHA
                        // while still propagating `stop` if reserve was crossed.
                        cache.set_permission_denied(sha, resp_now);
                        FirstPageResponse::Finished(EndpointFetchResult {
                            outcome: Some(CommitEndpointOutcome::PermissionDenied),
                            stop,
                            partial_error: false,
                            confirmed_at: None,
                            confirmed_unix_ms: None,
                            confirmed_github_ms: None,
                        })
                    }
                    _ => FirstPageResponse::Finished(EndpointFetchResult {
                        outcome: Some(CommitEndpointOutcome::RetryableError {
                            needs_meta_refresh: false,
                        }),
                        stop,
                        partial_error: false,
                        confirmed_at: None,
                        confirmed_unix_ms: None,
                        confirmed_github_ms: None,
                    }),
                }
            }
            Err(HttpError::NoAuth) => {
                let check_now = self.clock.now();
                lock(&self.state).auth_disabled_until = Some(check_now + TOKEN_TTL);
                FirstPageResponse::Finished(EndpointFetchResult {
                    outcome: None,
                    stop: FetchStop::NoAuth,
                    partial_error: false,
                    confirmed_at: None,
                    confirmed_unix_ms: None,
                    confirmed_github_ms: None,
                })
            }
            Err(HttpError::Transient(err)) => {
                tracing::debug!(
                    error = %err,
                    endpoint = endpoint.label(),
                    "ci checks: transient GitHub fetch error"
                );
                let stop = if lock(&self.state).is_rate_limited(self.clock.now()) {
                    FetchStop::RateLimited
                } else {
                    FetchStop::None
                };
                FirstPageResponse::Finished(EndpointFetchResult {
                    outcome: Some(CommitEndpointOutcome::RetryableError {
                        needs_meta_refresh: false,
                    }),
                    stop,
                    partial_error: false,
                    confirmed_at: None,
                    confirmed_unix_ms: None,
                    confirmed_github_ms: None,
                })
            }
        }
    }

    fn fetch_commit_statuses(
        &self,
        key: &CheckKey,
        repo: &str,
        sha: &str,
        cache: &mut CommitEndpointCache<CommitStatusesPayload>,
    ) -> EndpointFetchResult {
        let path = format!("/repos/{repo}/commits/{sha}/status?per_page=100");
        match self.fetch_commit_first_page(
            key,
            EndpointKind::CommitStatuses,
            &path,
            sha,
            cache,
            parse_commit_statuses,
        ) {
            FirstPageResponse::Ok200 {
                parsed,
                etag,
                at,
                unix_ms,
                github_ms,
                stop,
            } => {
                cache.set_payload(sha, etag, parsed, at);
                EndpointFetchResult {
                    outcome: Some(CommitEndpointOutcome::Confirmed { updated: true }),
                    stop,
                    partial_error: false,
                    confirmed_at: Some(at),
                    confirmed_unix_ms: Some(unix_ms),
                    confirmed_github_ms: github_ms,
                }
            }
            FirstPageResponse::Finished(res) => res,
        }
    }

    /// Revalidates a single Check Runs page after a multi-page traversal via
    /// conditional GET (`If-None-Match` when an ETag was recorded). Records
    /// rate-limit headers into `stop`, leaves non-throttling 5xx/transport
    /// failures out of traversal `partial_error`, and returns whether the
    /// exact page snapshot is confirmed unchanged.
    #[allow(clippy::too_many_arguments)]
    fn revalidate_check_runs_page(
        &self,
        key: &CheckKey,
        repo: &str,
        sha: &str,
        page: usize,
        etag: Option<&str>,
        expected_fingerprint: &CheckRunsPageFingerprint,
        stop: &mut FetchStop,
    ) -> PageRevalidation {
        if stop.should_stop_further_requests() {
            return PageRevalidation::Unavailable;
        }
        let path = if page == 1 {
            format!("/repos/{repo}/commits/{sha}/check-runs?per_page=100")
        } else {
            format!("/repos/{repo}/commits/{sha}/check-runs?per_page=100&page={page}")
        };
        let response = match self.budgeted_get(&path, etag) {
            BudgetedGet::Response(res) => res,
            BudgetedGet::BudgetExhausted => {
                *stop = stop.merge(FetchStop::BudgetExhausted);
                return PageRevalidation::Unavailable;
            }
        };
        match response {
            Ok(resp) => {
                let at = self.clock.now();
                let unix_ms = self.clock.unix_ms();
                let obs = {
                    let mut state = lock(&self.state);
                    state.record_rate_limit_headers(
                        key,
                        EndpointKind::CheckRuns,
                        &resp,
                        at,
                        unix_ms,
                    )
                };
                if obs.global_paused {
                    *stop = stop.merge(FetchStop::RateLimited);
                }
                match resp.status {
                    304 if etag.is_some() => PageRevalidation::Unchanged { at, unix_ms },
                    200 => match parse_check_runs_page(&resp.body) {
                        Some(reval_page)
                            if check_runs_page_fingerprint(&reval_page)
                                == *expected_fingerprint =>
                        {
                            PageRevalidation::Unchanged { at, unix_ms }
                        }
                        Some(_) => PageRevalidation::Changed { at, unix_ms },
                        None => PageRevalidation::Unavailable,
                    },
                    _ => PageRevalidation::Unavailable,
                }
            }
            Err(HttpError::NoAuth) => {
                lock(&self.state).auth_disabled_until = Some(self.clock.now() + TOKEN_TTL);
                *stop = FetchStop::NoAuth;
                PageRevalidation::NoAuth
            }
            Err(HttpError::Transient(err)) => {
                tracing::debug!(
                    error = %err,
                    page,
                    "ci checks: transient GitHub check-runs page revalidation error"
                );
                if lock(&self.state).is_rate_limited(self.clock.now()) {
                    *stop = stop.merge(FetchStop::RateLimited);
                }
                PageRevalidation::Unavailable
            }
        }
    }

    /// Fetches `/commits/{sha}/check-runs`, preserving 1-page ETag 304 caching
    /// for complete single-page commits and paginating up to
    /// `MAX_CHECK_RUN_PAGES` with unified check-run ID collection, overlap
    /// detection, and page-1 snapshot revalidation when `total_count > 100`.
    fn fetch_check_runs(
        &self,
        key: &CheckKey,
        repo: &str,
        sha: &str,
        cache: &mut CommitEndpointCache<CheckRunsPayload>,
    ) -> EndpointFetchResult {
        let page1_path = format!("/repos/{repo}/commits/{sha}/check-runs?per_page=100");
        let (page1, page1_etag, page1_at, page1_unix_ms, page1_github_ms, mut stop) = match self
            .fetch_commit_first_page(
                key,
                EndpointKind::CheckRuns,
                &page1_path,
                sha,
                cache,
                parse_check_runs_page,
            ) {
            FirstPageResponse::Ok200 {
                parsed,
                etag,
                at,
                unix_ms,
                github_ms,
                stop,
            } => (parsed, etag, at, unix_ms, github_ms, stop),
            FirstPageResponse::Finished(res) => return res,
        };

        let page1_raw_len = page1.rows.len() as u64;
        let mut max_total_count = page1
            .total_count
            .unwrap_or(page1_raw_len)
            .max(page1_raw_len);
        let is_multipage = max_total_count > page1_raw_len;
        let page1_fingerprint = is_multipage.then(|| check_runs_page_fingerprint(&page1));

        let mut collector = CheckRunCollector::new(page1.rows.len());
        collector.ingest(page1.rows);

        if !is_multipage {
            let observed = collector.observed_count();
            let unshown_count =
                u32::try_from(max_total_count.saturating_sub(observed)).unwrap_or(u32::MAX);
            let complete = !collector.missing_id
                && !collector.saw_duplicate
                && unshown_count == 0
                && (collector.seen_ids.len() as u64) >= max_total_count;
            cache.set_payload(
                sha,
                complete.then_some(page1_etag).flatten(),
                CheckRunsPayload {
                    complete,
                    capped: false,
                    unshown_count,
                    jobs: collector.jobs,
                },
                page1_at,
            );
            return EndpointFetchResult {
                outcome: Some(CommitEndpointOutcome::Confirmed { updated: true }),
                stop,
                partial_error: false,
                confirmed_at: Some(page1_at),
                confirmed_unix_ms: Some(page1_unix_ms),
                confirmed_github_ms: page1_github_ms,
            };
        }

        let mut first_failed_page: Option<(usize, Option<String>, CheckRunsPageFingerprint)> =
            collector
                .jobs
                .iter()
                .any(|job| job.status == TranscriptCiCheckStatus::Failed)
                .then(|| {
                    page1_fingerprint
                        .as_ref()
                        .cloned()
                        .map(|fp| (1, page1_etag.clone(), fp))
                })
                .flatten();

        let mut partial_error = false;
        let mut stopped_early = false;
        let mut pages_fetched = 1usize;
        let mut last_at = page1_at;
        let mut last_unix_ms = page1_unix_ms;

        for page in 2..=MAX_CHECK_RUN_PAGES {
            if collector.observed_count() >= max_total_count {
                break;
            }
            if stop.should_stop_further_requests() {
                stopped_early = true;
                break;
            }
            let page_path =
                format!("/repos/{repo}/commits/{sha}/check-runs?per_page=100&page={page}");
            let page_response = match self.budgeted_get(&page_path, None) {
                BudgetedGet::Response(res) => res,
                BudgetedGet::BudgetExhausted => {
                    stop = stop.merge(FetchStop::BudgetExhausted);
                    stopped_early = true;
                    break;
                }
            };
            match page_response {
                Ok(page_resp) => {
                    let p_now = self.clock.now();
                    let p_unix_ms = self.clock.unix_ms();
                    let obs = {
                        let mut state = lock(&self.state);
                        state.record_rate_limit_headers(
                            key,
                            EndpointKind::CheckRuns,
                            &page_resp,
                            p_now,
                            p_unix_ms,
                        )
                    };
                    if obs.global_paused {
                        stop = stop.merge(FetchStop::RateLimited);
                    }
                    if page_resp.status == 200 {
                        if let Some(parsed) = parse_check_runs_page(&page_resp.body) {
                            pages_fetched += 1;
                            last_at = p_now;
                            last_unix_ms = p_unix_ms;
                            if let Some(tc) = parsed.total_count {
                                max_total_count = max_total_count.max(tc);
                            }
                            let page_len = parsed.rows.len();
                            if page_len == 0 {
                                break;
                            }
                            let page_failed_fingerprint = (first_failed_page.is_none()
                                && parsed.rows.iter().any(|row| {
                                    row.job.as_ref().is_some_and(|job| {
                                        job.status == TranscriptCiCheckStatus::Failed
                                    })
                                }))
                            .then(|| check_runs_page_fingerprint(&parsed));
                            let before_len = collector.jobs.len();
                            let added = collector.ingest(parsed.rows);
                            if first_failed_page.is_none()
                                && collector.jobs[before_len..]
                                    .iter()
                                    .any(|job| job.status == TranscriptCiCheckStatus::Failed)
                            {
                                if let Some(fp) = page_failed_fingerprint {
                                    first_failed_page = Some((page, page_resp.etag.clone(), fp));
                                }
                            }
                            if page_len < 100 || added == 0 {
                                break;
                            }
                        } else {
                            partial_error = true;
                            break;
                        }
                    } else {
                        partial_error = true;
                        break;
                    }
                }
                Err(HttpError::NoAuth) => {
                    lock(&self.state).auth_disabled_until = Some(self.clock.now() + TOKEN_TTL);
                    stop = FetchStop::NoAuth;
                    partial_error = true;
                    break;
                }
                Err(HttpError::Transient(err)) => {
                    tracing::debug!(
                        error = %err,
                        page,
                        "ci checks: transient GitHub check-runs page fetch error"
                    );
                    if lock(&self.state).is_rate_limited(self.clock.now()) {
                        stop = stop.merge(FetchStop::RateLimited);
                    }
                    partial_error = true;
                    break;
                }
            }
        }

        enum RevalidationKind {
            Complete,
            Capped,
        }

        let observed_count = collector.observed_count();
        let unshown_count =
            u32::try_from(max_total_count.saturating_sub(observed_count)).unwrap_or(u32::MAX);
        let tentative_complete = !partial_error
            && !stopped_early
            && !collector.missing_id
            && !collector.saw_duplicate
            && unshown_count == 0
            && (collector.seen_ids.len() as u64) >= max_total_count;
        let tentative_capped = !tentative_complete
            && !partial_error
            && !stopped_early
            && !collector.missing_id
            && !collector.saw_duplicate
            && pages_fetched == MAX_CHECK_RUN_PAGES
            && unshown_count > 0;

        // Multi-page offset traversal can miss a same-count latest-attempt
        // replacement on page 1 (complete walk) or mutate the page supplying
        // the observed failure (5-page capped walk). Select the single
        // revalidation target first and map `PageRevalidation` outcomes in one
        // place; non-throttling 5xx/transport errors leave the walk non-final
        // without tainting it as `partial_error`.
        let reval_target = if tentative_complete && pages_fetched > 1 {
            page1_fingerprint.as_ref().map(|fp| {
                (
                    RevalidationKind::Complete,
                    1usize,
                    page1_etag.as_deref(),
                    fp,
                )
            })
        } else if tentative_capped {
            first_failed_page
                .as_ref()
                .map(|(page, etag, fp)| (RevalidationKind::Capped, *page, etag.as_deref(), fp))
        } else {
            None
        };

        let mut complete = tentative_complete && pages_fetched <= 1;
        let mut capped = false;
        if let Some((kind, page, etag, fp)) = reval_target {
            let unchanged =
                match self.revalidate_check_runs_page(key, repo, sha, page, etag, fp, &mut stop) {
                    PageRevalidation::Unchanged { at, unix_ms } => {
                        last_at = at;
                        last_unix_ms = unix_ms;
                        true
                    }
                    PageRevalidation::Changed { at, unix_ms } => {
                        last_at = at;
                        last_unix_ms = unix_ms;
                        false
                    }
                    PageRevalidation::NoAuth => {
                        partial_error = true;
                        false
                    }
                    PageRevalidation::Unavailable => false,
                };
            match kind {
                RevalidationKind::Complete => complete = unchanged,
                RevalidationKind::Capped => capped = unchanged,
            }
        }

        // Do not cache a page-1 ETag across multi-page results: page 2+
        // can change while page 1's ETag stays identical.
        cache.set_payload(
            sha,
            None,
            CheckRunsPayload {
                complete,
                capped,
                unshown_count,
                jobs: collector.jobs,
            },
            last_at,
        );
        EndpointFetchResult {
            outcome: Some(CommitEndpointOutcome::Confirmed { updated: true }),
            stop,
            partial_error,
            confirmed_at: Some(last_at),
            confirmed_unix_ms: Some(last_unix_ms),
            confirmed_github_ms: page1_github_ms,
        }
    }

    fn fetch_pull_request(
        &self,
        key: &CheckKey,
        repo: &str,
        number: u64,
        slot: &mut CheckSlot,
    ) -> PollOutcome {
        let SlotKind::PullRequest(pr) = &mut slot.kind else {
            return PollOutcome::default();
        };

        // A PR named again may have changed in a way no poll saw, such as closed
        // and reopened. The wait for late checks starts over, and still counts
        // from GitHub's times, so a PR untouched for long settles in this poll.
        let start_now = self.clock.now();
        if slot.force_meta_refresh && pr.catch_up_spent {
            pr.checks_ended = None;
        } else if let Some(ended) = &mut pr.checks_ended {
            // Only a finished slot was scheduled for its extra poll. A
            // settling read can run earlier, while this timer is ticking.
            if slot.finished && matches!(ended.timer, ChecksTimer::Opened(_)) {
                // Keep the settled result visible throughout a failed metadata
                // read, lost budget reservation or quota pause.
                ended.timer = ChecksTimer::Retrying;
            }
        }
        let stale_after = stale_after_for_interval(slot.poll_interval);
        // The poll that settles an open PR reads its head first, so a push
        // since the last metadata read is never missed.
        let need_pr_meta = pr.pr_meta.data.is_none()
            || slot.force_meta_refresh
            || pr
                .checks_ended
                .as_ref()
                .is_some_and(|ended| ended.grace_elapsed(start_now))
            || pr.current_closure() == Some(PrState::Closed)
            || pr
                .pr_meta
                .fetched_at
                .is_none_or(|at| start_now.duration_since(at) >= PR_META_REFRESH);

        let mut meta_error = false;
        let mut confirmed_endpoints: Vec<EndpointKind> = Vec::with_capacity(3);

        if need_pr_meta {
            let path = format!("/repos/{repo}/pulls/{number}");
            let meta_response = match self.budgeted_get(&path, pr.pr_meta.etag.as_deref()) {
                BudgetedGet::Response(res) => res,
                BudgetedGet::BudgetExhausted => {
                    return PollOutcome::default();
                }
            };
            match meta_response {
                Ok(resp) => {
                    let resp_now = self.clock.now();
                    let resp_unix_ms = self.clock.unix_ms();
                    let obs = {
                        let mut state = lock(&self.state);
                        state.record_rate_limit_headers(
                            key,
                            EndpointKind::PrMeta,
                            &resp,
                            resp_now,
                            resp_unix_ms,
                        )
                    };
                    match resp.status {
                        200 => {
                            if let Some(meta) = parse_pr_meta(&resp.body) {
                                let prev_sha = pr.resolve_head_sha().and_then(PrHeadSha::observed);
                                let prev_closed = pr
                                    .pr_meta
                                    .data
                                    .as_ref()
                                    .is_some_and(PrMeta::is_closed_or_merged);
                                let head_moved = meta.head_sha.as_deref().is_some_and(|new_sha| {
                                    prev_sha.is_some_and(|old| old != new_sha)
                                });
                                let reopened = prev_closed && !meta.is_closed_or_merged();
                                // A new mention alone must not move the extra poll.
                                // A change on GitHub starts real grace instead.
                                if slot.force_meta_refresh
                                    && pr
                                        .pr_meta
                                        .data
                                        .as_ref()
                                        .is_some_and(|old| old.updated_ms != meta.updated_ms)
                                {
                                    pr.checks_ended = None;
                                }
                                if head_moved {
                                    // Commit SHA moved: immediately invalidate old endpoint
                                    // caches, combined rollup, confirmation timestamps, and
                                    // earlier-turn inactive retention so old SHA jobs never
                                    // bleed into the new SHA.
                                    pr.check_runs.clear();
                                    pr.commit_statuses.clear();
                                    pr.combined = None;
                                    pr.confirmed_merged_failure = None;
                                    // A catch-up belongs to the old head. The new
                                    // one is unread even if quota stops us here.
                                    pr.checks_ended = None;
                                    pr.catch_up_spent = false;
                                    slot.finished = false;
                                    slot.confirmed = None;
                                    slot.fetched_ms = None;
                                    slot.last_confirmed_inactive = false;
                                } else if reopened {
                                    pr.confirmed_merged_failure = None;
                                    slot.last_confirmed_inactive = false;
                                }
                                pr.pr_meta.etag = resp.etag;
                                pr.pr_meta.data = Some(meta);
                                pr.pr_meta.fetched_at = Some(resp_now);
                                slot.force_meta_refresh = false;
                                confirmed_endpoints.push(EndpointKind::PrMeta);
                            } else {
                                meta_error = true;
                            }
                        }
                        304 => {
                            if pr.pr_meta.data.is_some() {
                                if resp.etag.is_some() {
                                    pr.pr_meta.etag = resp.etag;
                                }
                                pr.pr_meta.fetched_at = Some(resp_now);
                                slot.force_meta_refresh = false;
                                confirmed_endpoints.push(EndpointKind::PrMeta);
                            } else {
                                pr.pr_meta.etag = None;
                                meta_error = true;
                            }
                        }
                        404 => {
                            // Clear any stale positive snapshot before stamping the
                            // terminal 404 negative result as fresh.
                            pr.pr_meta.clear();
                            pr.check_runs.clear();
                            pr.commit_statuses.clear();
                            pr.combined = None;
                            pr.confirmed_merged_failure = None;
                            pr.catch_up_spent = false;
                            slot.confirmed = None;
                            slot.finished = true;
                            slot.last_confirmed_inactive = false;
                            slot.force_meta_refresh = false;
                            slot.fetched_ms = Some(resp_unix_ms);
                            slot.consecutive_errors = 0;
                            return PollOutcome::default();
                        }
                        _ => {
                            meta_error = true;
                        }
                    }
                    if obs.global_paused || meta_error {
                        // Refresh/settle (or invalidate on reopen) via the single
                        // rollup owner before checking whether a closed/merged PR
                        // can legally become terminal or record a durable merged
                        // failure.
                        let _ = pr.sync_combined(slot.finished, resp_now, stale_after, false);
                        if obs.global_paused && !meta_error && !slot.force_meta_refresh {
                            if let Some(closure) = pr.current_closure() {
                                if closure == PrState::Merged {
                                    if let Some(sha) = pr
                                        .resolve_head_sha()
                                        .and_then(PrHeadSha::confirmed_meta)
                                        .map(str::to_owned)
                                    {
                                        pr.reconcile_merged_failure(&sha, resp_now, stale_after);
                                        if pr.sources_complete_for_closure(
                                            &sha,
                                            resp_now,
                                            stale_after,
                                            closure,
                                        ) {
                                            slot.finished = true;
                                            if pr.combined.as_ref().is_none_or(|c| {
                                                c.snapshot.status != TranscriptCiCheckStatus::Failed
                                            }) {
                                                pr.confirmed_merged_failure = None;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        slot.consecutive_errors = if meta_error {
                            slot.consecutive_errors.saturating_add(1)
                        } else {
                            0
                        };
                        return PollOutcome::default();
                    }
                }
                Err(HttpError::NoAuth) => {
                    lock(&self.state).auth_disabled_until = Some(self.clock.now() + TOKEN_TTL);
                    return PollOutcome::default();
                }
                Err(HttpError::Transient(err)) => {
                    tracing::debug!(error = %err, "ci checks: transient GitHub fetch error");
                    slot.consecutive_errors = slot.consecutive_errors.saturating_add(1);
                    return PollOutcome::default();
                }
            }
        }

        if slot.finished {
            if let Some(ended) = &mut pr.checks_ended {
                if ended.timer == ChecksTimer::Retrying {
                    slot.finished = false;
                    pr.catch_up_spent = true;
                    ended.timer = ChecksTimer::Elapsed;
                }
            }
        }
        let head_sha = pr.resolve_head_sha().and_then(|resolved| match resolved {
            PrHeadSha::ConfirmedMeta(sha) | PrHeadSha::Hint(sha) => Some(Box::<str>::from(sha)),
            PrHeadSha::CachedEndpoint(_) => pr.hint_sha.clone(),
        });

        let mut stop = if lock(&self.state).is_rate_limited(self.clock.now()) {
            FetchStop::RateLimited
        } else {
            FetchStop::None
        };

        if let Some(sha) = head_sha.as_deref() {
            let mut cr_res: Option<EndpointFetchResult> = None;
            let mut cs_res: Option<EndpointFetchResult> = None;

            if !stop.should_stop_further_requests() {
                let res = self.fetch_check_runs(key, repo, sha, &mut pr.check_runs);
                if matches!(
                    res.outcome,
                    Some(CommitEndpointOutcome::RetryableError {
                        needs_meta_refresh: true
                    })
                ) {
                    slot.force_meta_refresh = true;
                }
                stop = stop.merge(res.stop);
                cr_res = Some(res);
            }

            if !stop.should_stop_further_requests() {
                let res = self.fetch_commit_statuses(key, repo, sha, &mut pr.commit_statuses);
                if matches!(
                    res.outcome,
                    Some(CommitEndpointOutcome::RetryableError {
                        needs_meta_refresh: true
                    })
                ) {
                    slot.force_meta_refresh = true;
                }
                stop = stop.merge(res.stop);
                cs_res = Some(res);
            }

            let cr_confirmed = cr_res.as_ref().is_some_and(|r| {
                matches!(r.outcome, Some(CommitEndpointOutcome::Confirmed { .. }))
            });
            let cs_confirmed = cs_res.as_ref().is_some_and(|r| {
                matches!(r.outcome, Some(CommitEndpointOutcome::Confirmed { .. }))
            });
            let cr_updated = cr_res.as_ref().is_some_and(|r| {
                matches!(
                    r.outcome,
                    Some(CommitEndpointOutcome::Confirmed { updated: true })
                )
            });
            let cs_updated = cs_res.as_ref().is_some_and(|r| {
                matches!(
                    r.outcome,
                    Some(CommitEndpointOutcome::Confirmed { updated: true })
                )
            });
            let cr_partial_err = cr_res.as_ref().is_some_and(|r| r.partial_error);
            if cr_confirmed && !cr_partial_err {
                confirmed_endpoints.push(EndpointKind::CheckRuns);
            }
            if cs_confirmed {
                confirmed_endpoints.push(EndpointKind::CommitStatuses);
            }

            // Evaluate per-source freshness against the post-response clock via
            // the single rollup owner (handling updates, expiry, and state
            // transitions including `Closed -> Open` reopen).
            let eval_now = self.clock.now();
            let _ = pr.sync_combined(
                slot.finished,
                eval_now,
                stale_after,
                cr_updated || cs_updated,
            );

            let confirmed_any_source = cr_confirmed || cs_confirmed;
            let cr_retryable_err = cr_res.as_ref().is_some_and(|r| {
                matches!(
                    r.outcome,
                    Some(CommitEndpointOutcome::RetryableError { .. })
                )
            });
            let cs_retryable_err = cs_res.as_ref().is_some_and(|r| {
                matches!(
                    r.outcome,
                    Some(CommitEndpointOutcome::RetryableError { .. })
                )
            });
            let any_retryable_err = cr_retryable_err || cr_partial_err || cs_retryable_err;
            let any_no_auth = matches!(stop, FetchStop::NoAuth);
            let both_denied = cr_res.as_ref().is_some_and(|r| {
                matches!(r.outcome, Some(CommitEndpointOutcome::PermissionDenied))
            }) && cs_res.as_ref().is_some_and(|r| {
                matches!(r.outcome, Some(CommitEndpointOutcome::PermissionDenied))
            });

            let fresh_status = if confirmed_any_source {
                let latest_at = [
                    cr_res.as_ref().and_then(|r| r.confirmed_at),
                    cs_res.as_ref().and_then(|r| r.confirmed_at),
                ]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(eval_now);
                let latest_unix_ms = [
                    cr_res.as_ref().and_then(|r| r.confirmed_unix_ms),
                    cs_res.as_ref().and_then(|r| r.confirmed_unix_ms),
                ]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or_else(|| self.clock.unix_ms());
                slot.confirmed = Some(latest_at);
                slot.fetched_ms = Some(latest_unix_ms);
                slot.consecutive_errors = 0;
                pr.combined.as_ref().map(|c| c.snapshot.status)
            } else {
                if any_retryable_err || both_denied {
                    if pr.combined.is_none() {
                        slot.confirmed = None;
                    }
                    slot.consecutive_errors = slot.consecutive_errors.saturating_add(1);
                }
                None
            };

            // An open PR settles only when BOTH Check Runs (non-empty,
            // complete) and Commit Statuses (complete) were confirmed on this
            // poll and are currently fresh in `combined` with all jobs done, the
            // `LATE_CHECK_GRACE` window is over, and the head was read in this
            // poll too.
            let github_ms = cr_res
                .and_then(|r| r.confirmed_github_ms)
                .max(cs_res.and_then(|r| r.confirmed_github_ms));
            pr.note_checks_ended(sha, eval_now, github_ms, stale_after);
            let open_pr_done = need_pr_meta
                && cr_confirmed
                && cs_confirmed
                && pr
                    .checks_ended
                    .as_ref()
                    .is_some_and(|ended| ended.grace_elapsed(eval_now));

            // Record durable merged failure whenever PR metadata confirms
            // `Merged` on `sha` and at least one independently confirmed source
            // proves `Failed` on `sha`, without prematurely freezing
            // `slot.finished = true` when either source is capped or incomplete;
            // clear it whenever both sources freshly resolve as non-`Failed`.
            if !meta_error && !slot.force_meta_refresh {
                pr.reconcile_merged_failure(sha, eval_now, stale_after);
            }

            // A closed or merged PR sets `slot.finished = true` strictly when
            // BOTH sources are complete/denied (never capped or incomplete). An
            // unmerged `Closed` PR can be reopened, so it must NEVER
            // permanently settle from a poll that stopped early before
            // resolving both Check Runs and Commit Statuses in THIS poll (a
            // cached peer response from an earlier Open poll does not count).
            let cr_resolved_in_poll = cr_res.as_ref().is_some_and(|r| {
                matches!(
                    r.outcome,
                    Some(
                        CommitEndpointOutcome::Confirmed { .. }
                            | CommitEndpointOutcome::PermissionDenied
                    )
                )
            });
            let cs_resolved_in_poll = cs_res.as_ref().is_some_and(|r| {
                matches!(
                    r.outcome,
                    Some(
                        CommitEndpointOutcome::Confirmed { .. }
                            | CommitEndpointOutcome::PermissionDenied
                    )
                )
            });
            let closed_pr_done = pr.current_closure().is_some_and(|closure| {
                let sources_fetched_in_poll = match closure {
                    PrState::Merged => true,
                    PrState::Closed => cr_resolved_in_poll && cs_resolved_in_poll,
                    PrState::Open | PrState::Draft => false,
                };
                sources_fetched_in_poll
                    && pr.sources_complete_for_closure(sha, eval_now, stale_after, closure)
            });

            slot.finished = !any_retryable_err
                && !any_no_auth
                && !slot.force_meta_refresh
                && (closed_pr_done || open_pr_done);
            if slot.finished
                && pr
                    .combined
                    .as_ref()
                    .is_none_or(|c| c.snapshot.status != TranscriptCiCheckStatus::Failed)
            {
                pr.confirmed_merged_failure = None;
            }

            if let Some(status) = fresh_status {
                slot.note_fresh_status(status);
            }

            let any_permission_denied = cr_res.as_ref().is_some_and(|r| {
                matches!(r.outcome, Some(CommitEndpointOutcome::PermissionDenied))
            }) || cs_res.as_ref().is_some_and(|r| {
                matches!(r.outcome, Some(CommitEndpointOutcome::PermissionDenied))
            });

            PollOutcome {
                clean: !confirmed_endpoints.is_empty()
                    && !meta_error
                    && !any_retryable_err
                    && !any_no_auth
                    && !any_permission_denied
                    && !stop.should_stop_further_requests(),
                confirmed_endpoints,
            }
        } else {
            let pr_closed = pr.current_closure().is_some_and(|closure| {
                closure == PrState::Merged || !stop.should_stop_further_requests()
            });
            slot.finished = !meta_error && !slot.force_meta_refresh && pr_closed;
            PollOutcome {
                clean: !confirmed_endpoints.is_empty()
                    && !meta_error
                    && !stop.should_stop_further_requests(),
                confirmed_endpoints,
            }
        }
    }

    fn fetch_workflow_run(
        &self,
        key: &CheckKey,
        repo: &str,
        run_id: u64,
        slot: &mut CheckSlot,
    ) -> PollOutcome {
        let has_recent_open = slot.has_recent_open(self.clock.now());
        let stale_after = stale_after_for_interval(slot.poll_interval);
        let SlotKind::WorkflowRun {
            run_meta,
            run_jobs,
            max_seen_attempt,
        } = &mut slot.kind
        else {
            return PollOutcome::default();
        };

        let mut meta_error = false;
        let mut meta_confirmed_at: Option<(Instant, u64)> = None;
        let mut jobs_error = false;
        let mut jobs_no_auth = false;
        let mut jobs_permission_denied = false;
        let mut jobs_confirmed_at: Option<(Instant, u64)> = None;
        let mut paused_during_run = false;
        let mut confirmed_endpoints: Vec<EndpointKind> = Vec::with_capacity(2);

        let meta_path = format!("/repos/{repo}/actions/runs/{run_id}");
        let meta_etag = (!slot.force_meta_refresh)
            .then_some(run_meta.etag.as_deref())
            .flatten();
        let meta_response = match self.budgeted_get(&meta_path, meta_etag) {
            BudgetedGet::Response(res) => res,
            BudgetedGet::BudgetExhausted => {
                return PollOutcome::default();
            }
        };
        match meta_response {
            Ok(resp) => {
                let resp_now = self.clock.now();
                let resp_unix_ms = self.clock.unix_ms();
                let obs = {
                    let mut state = lock(&self.state);
                    state.record_rate_limit_headers(
                        key,
                        EndpointKind::RunMeta,
                        &resp,
                        resp_now,
                        resp_unix_ms,
                    )
                };
                paused_during_run |= obs.global_paused;
                match resp.status {
                    200 => {
                        if let Some(meta) = parse_workflow_run(&resp.body) {
                            bump_max_attempt(max_seen_attempt, meta.run_attempt);
                            let meta_superseded =
                                workflow_meta_superseded(&meta, *max_seen_attempt);
                            let cached_jobs_unattributed = matches!(
                                classify_workflow_jobs(
                                    Some(&meta),
                                    run_jobs.data.as_ref(),
                                    *max_seen_attempt,
                                    true,
                                ),
                                WorkflowJobsObservation::UnattributedEmpty
                            );
                            run_meta.etag = resp.etag;
                            run_meta.data = Some(meta);
                            run_meta.fetched_at = Some(resp_now);
                            slot.force_meta_refresh = meta_superseded || cached_jobs_unattributed;
                            meta_confirmed_at = Some((resp_now, resp_unix_ms));
                            confirmed_endpoints.push(EndpointKind::RunMeta);
                        } else {
                            meta_error = true;
                        }
                    }
                    304 => {
                        if run_meta.data.is_some() {
                            if resp.etag.is_some() {
                                run_meta.etag = resp.etag;
                            }
                            bump_max_attempt(
                                max_seen_attempt,
                                run_meta.data.as_ref().and_then(|m| m.run_attempt),
                            );
                            let meta_superseded = run_meta
                                .data
                                .as_ref()
                                .is_some_and(|m| workflow_meta_superseded(m, *max_seen_attempt));
                            let cached_jobs_unattributed = matches!(
                                classify_workflow_jobs(
                                    run_meta.data.as_ref(),
                                    run_jobs.data.as_ref(),
                                    *max_seen_attempt,
                                    true,
                                ),
                                WorkflowJobsObservation::UnattributedEmpty
                            );
                            run_meta.fetched_at = Some(resp_now);
                            slot.force_meta_refresh = meta_superseded || cached_jobs_unattributed;
                            meta_confirmed_at = Some((resp_now, resp_unix_ms));
                            confirmed_endpoints.push(EndpointKind::RunMeta);
                        } else {
                            run_meta.etag = None;
                            meta_error = true;
                        }
                    }
                    404 => {
                        // Clear any stale positive snapshot before stamping the
                        // terminal 404 negative result as fresh.
                        run_meta.clear();
                        run_jobs.clear();
                        slot.confirmed = None;
                        slot.finished = true;
                        slot.last_confirmed_inactive = false;
                        slot.force_meta_refresh = false;
                        slot.jobs_skipped_for_background = false;
                        slot.fetched_ms = Some(resp_unix_ms);
                        slot.consecutive_errors = 0;
                        return PollOutcome::default();
                    }
                    _ => {
                        meta_error = true;
                    }
                }
                if paused_during_run || meta_error {
                    if let Some((at, unix_ms)) = meta_confirmed_at {
                        slot.confirmed = Some(at);
                        slot.fetched_ms = Some(unix_ms);
                    }
                    slot.consecutive_errors = if meta_error {
                        slot.consecutive_errors.saturating_add(1)
                    } else {
                        0
                    };
                    if meta_confirmed_at.is_some() {
                        let wf_status = slot.workflow_wire_status(self.clock.now(), stale_after);
                        slot.note_fresh_status(wf_status);
                    }
                    return PollOutcome::default();
                }
            }
            Err(HttpError::NoAuth) => {
                lock(&self.state).auth_disabled_until = Some(self.clock.now() + TOKEN_TTL);
                return PollOutcome::default();
            }
            Err(HttpError::Transient(_)) => {
                slot.consecutive_errors = slot.consecutive_errors.saturating_add(1);
                return PollOutcome::default();
            }
        }

        let pre_meta_attempt = run_meta.data.as_ref().and_then(|meta| meta.run_attempt);
        let pre_meta_status = run_meta.data.as_ref().map(|meta| meta.status);
        let pre_meta_terminal = run_meta.data.as_ref().is_some_and(is_terminal_run_meta);
        let pre_meta_completed = run_meta.data.as_ref().is_some_and(|meta| meta.completed);
        let pre_meta_superseded = run_meta
            .data
            .as_ref()
            .is_some_and(|meta| workflow_meta_superseded(meta, *max_seen_attempt));

        // While nobody has the session's transcript open (background count only)
        // and the workflow is still running, `/actions/runs/{id}` already gives
        // the live status: skip `/jobs`, which mutates on every step and costs
        // a paid call each poll.
        if !has_recent_open
            && meta_confirmed_at.is_some()
            && !pre_meta_terminal
            && !pre_meta_completed
            && !pre_meta_superseded
        {
            if let Some((at, unix_ms)) = meta_confirmed_at {
                slot.confirmed = Some(at);
                slot.fetched_ms = Some(unix_ms);
            }
            slot.jobs_skipped_for_background = true;
            slot.consecutive_errors = 0;
            let wf_status = slot.workflow_wire_status(self.clock.now(), stale_after);
            slot.note_fresh_status(wf_status);
            return PollOutcome {
                clean: !paused_during_run,
                confirmed_endpoints,
            };
        }

        slot.jobs_skipped_for_background = false;
        let jobs_path = format!("/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100");
        match self.budgeted_get(&jobs_path, run_jobs.etag.as_deref()) {
            BudgetedGet::BudgetExhausted => {
                paused_during_run = true;
            }
            BudgetedGet::Response(Ok(resp)) => {
                let resp_now = self.clock.now();
                let resp_unix_ms = self.clock.unix_ms();
                let obs = {
                    let mut state = lock(&self.state);
                    state.record_rate_limit_headers(
                        key,
                        EndpointKind::RunJobs,
                        &resp,
                        resp_now,
                        resp_unix_ms,
                    )
                };
                paused_during_run |= obs.global_paused;
                match resp.status {
                    200 => {
                        if let Some(jobs) = parse_workflow_jobs(&resp.body) {
                            bump_max_attempt(max_seen_attempt, jobs.max_job_attempt);
                            run_jobs.etag = resp.etag;
                            run_jobs.data = Some(jobs);
                            run_jobs.fetched_at = Some(resp_now);
                            jobs_confirmed_at = Some((resp_now, resp_unix_ms));
                            confirmed_endpoints.push(EndpointKind::RunJobs);
                        } else {
                            jobs_error = true;
                        }
                    }
                    304 => {
                        if run_jobs.data.is_some() {
                            if resp.etag.is_some() {
                                run_jobs.etag = resp.etag;
                            }
                            bump_max_attempt(
                                max_seen_attempt,
                                run_jobs.data.as_ref().and_then(|j| j.max_job_attempt),
                            );
                            run_jobs.fetched_at = Some(resp_now);
                            jobs_confirmed_at = Some((resp_now, resp_unix_ms));
                            confirmed_endpoints.push(EndpointKind::RunJobs);
                        } else {
                            run_jobs.etag = None;
                            jobs_error = true;
                        }
                    }
                    403 if !obs.response_throttled => {
                        // Explicit permission denial on /jobs clears stale
                        // cached jobs independently of any proactive quota pause.
                        run_jobs.clear();
                        jobs_permission_denied = true;
                    }
                    404 => {
                        jobs_error = true;
                    }
                    _ => {
                        jobs_error = true;
                    }
                }
            }
            BudgetedGet::Response(Err(HttpError::NoAuth)) => {
                lock(&self.state).auth_disabled_until = Some(self.clock.now() + TOKEN_TTL);
                jobs_no_auth = true;
            }
            BudgetedGet::Response(Err(HttpError::Transient(_))) => {
                jobs_error = true;
            }
        }

        let jobs_confirmed =
            !jobs_error && !jobs_no_auth && !jobs_permission_denied && jobs_confirmed_at.is_some();
        let initial_jobs_obs = classify_workflow_jobs(
            run_meta.data.as_ref(),
            run_jobs.data.as_ref(),
            *max_seen_attempt,
            jobs_confirmed,
        );

        // Post-jobs metadata confirmation protocol for unattributed/empty `/jobs`
        // responses: never settle from a metadata read taken BEFORE `/jobs`
        // (a rerun could have started between `/runs/{id}` and `/jobs`). When
        // pre-jobs `run_meta` is terminal, `/jobs` just returned empty/unattributed
        // without running jobs or truncation, and quota permits one more GET,
        // issue one unconditional reread of `/actions/runs/{id}` strictly AFTER
        // `/jobs` to confirm the run is still on the exact same terminal attempt.
        let mut post_meta_confirmed_at: Option<(Instant, u64)> = None;
        let mut post_meta_no_auth = false;
        let mut empty_jobs_confirmed_terminal = false;
        let can_confirm_unattributed = !meta_error
            && !pre_meta_superseded
            && pre_meta_terminal
            && matches!(initial_jobs_obs, WorkflowJobsObservation::UnattributedEmpty)
            && run_jobs
                .data
                .as_ref()
                .is_some_and(|j| !j.truncated && j.snapshot.running == 0)
            && !paused_during_run
            && {
                let now = self.clock.now();
                let state = lock(&self.state);
                !state.is_rate_limited(now) && !state.is_auth_disabled(now)
            };

        if can_confirm_unattributed {
            match self.budgeted_get(&meta_path, None) {
                BudgetedGet::BudgetExhausted => {
                    paused_during_run = true;
                }
                BudgetedGet::Response(Ok(resp)) => {
                    let resp_now = self.clock.now();
                    let resp_unix_ms = self.clock.unix_ms();
                    let obs = {
                        let mut state = lock(&self.state);
                        state.record_rate_limit_headers(
                            key,
                            EndpointKind::RunMeta,
                            &resp,
                            resp_now,
                            resp_unix_ms,
                        )
                    };
                    paused_during_run |= obs.global_paused;
                    match resp.status {
                        200 => {
                            if let Some(post_meta) = parse_workflow_run(&resp.body) {
                                bump_max_attempt(max_seen_attempt, post_meta.run_attempt);
                                let same_attempt = post_meta.run_attempt == pre_meta_attempt;
                                let not_superseded =
                                    !workflow_meta_superseded(&post_meta, *max_seen_attempt);
                                let still_same_terminal = is_terminal_run_meta(&post_meta)
                                    && Some(post_meta.status) == pre_meta_status;
                                empty_jobs_confirmed_terminal =
                                    same_attempt && not_superseded && still_same_terminal;
                                run_meta.etag = resp.etag;
                                run_meta.data = Some(post_meta);
                                run_meta.fetched_at = Some(resp_now);
                                post_meta_confirmed_at = Some((resp_now, resp_unix_ms));
                            } else {
                                meta_error = true;
                            }
                        }
                        404 => {
                            run_meta.clear();
                            run_jobs.clear();
                            slot.confirmed = None;
                            slot.finished = true;
                            slot.last_confirmed_inactive = false;
                            slot.force_meta_refresh = false;
                            slot.fetched_ms = Some(resp_unix_ms);
                            slot.consecutive_errors = 0;
                            return PollOutcome::default();
                        }
                        _ => {
                            meta_error = true;
                        }
                    }
                }
                BudgetedGet::Response(Err(HttpError::NoAuth)) => {
                    lock(&self.state).auth_disabled_until = Some(self.clock.now() + TOKEN_TTL);
                    post_meta_no_auth = true;
                }
                BudgetedGet::Response(Err(HttpError::Transient(_))) => {
                    meta_error = true;
                }
            }
        }

        // Stamp slot confirmation from the freshest confirmed source without
        // renewing an unconfirmed `run_jobs` timestamp.
        if let Some((at, unix_ms)) = post_meta_confirmed_at
            .or(jobs_confirmed_at)
            .or(meta_confirmed_at)
        {
            slot.confirmed = Some(at);
            slot.fetched_ms = Some(unix_ms);
        }
        if meta_error || jobs_error {
            slot.consecutive_errors = slot.consecutive_errors.saturating_add(1);
        } else if post_meta_confirmed_at.is_some()
            || jobs_confirmed_at.is_some()
            || meta_confirmed_at.is_some()
        {
            slot.consecutive_errors = 0;
        }

        // A completed workflow becomes terminal once either:
        // - a post-jobs metadata reread confirmed an empty/unattributed `/jobs`
        //   response still belongs to the exact same terminal attempt, OR
        // - `run_jobs` is confirmed with attempt-attributable jobs aligned to
        //   `run_meta` and EITHER `run_meta` carries a confirmed terminal
        //   conclusion (`Passed`/`Failed`/`Cancelled`, authoritative even if
        //   `/jobs` page 1 was truncated) OR `run_meta` is completed and `/jobs`
        //   is complete.
        let meta_superseded = run_meta
            .data
            .as_ref()
            .is_some_and(|meta| workflow_meta_superseded(meta, *max_seen_attempt));
        let meta_completed = run_meta.data.as_ref().is_some_and(|meta| meta.completed);
        let meta_terminal = run_meta.data.as_ref().is_some_and(is_terminal_run_meta);
        let jobs_obs = classify_workflow_jobs(
            run_meta.data.as_ref(),
            run_jobs.data.as_ref(),
            *max_seen_attempt,
            jobs_confirmed,
        );

        slot.force_meta_refresh = meta_superseded
            || (!empty_jobs_confirmed_terminal
                && matches!(
                    jobs_obs,
                    WorkflowJobsObservation::UnattributedEmpty
                        | WorkflowJobsObservation::Attributed {
                            supersedes_meta: true,
                            ..
                        }
                        | WorkflowJobsObservation::Attributed {
                            older_attempt: true,
                            ..
                        }
                ));
        slot.finished = !meta_error
            && !post_meta_no_auth
            && !meta_superseded
            && (empty_jobs_confirmed_terminal
                || matches!(
                    jobs_obs,
                    WorkflowJobsObservation::Attributed {
                        supersedes_meta: false,
                        older_attempt: false,
                        complete,
                    } if meta_terminal || (meta_completed && complete)
                ));

        if post_meta_confirmed_at.is_some()
            || jobs_confirmed_at.is_some()
            || meta_confirmed_at.is_some()
        {
            let wf_status = slot.workflow_wire_status(self.clock.now(), stale_after);
            slot.note_fresh_status(wf_status);
        }

        PollOutcome {
            clean: !confirmed_endpoints.is_empty()
                && !meta_error
                && !jobs_error
                && !jobs_no_auth
                && !post_meta_no_auth
                && !jobs_permission_denied
                && !paused_during_run,
            confirmed_endpoints,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---------------------------------------------------------------------------
// Transcript Discovery (Shell Tool Calls & Tool Outputs Only)
// ---------------------------------------------------------------------------

pub(super) fn is_shell_tool(name: &str) -> bool {
    matches!(name, "bash" | "shell" | "run_command" | "exec_command")
}

fn is_valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && owner.as_bytes()[0].is_ascii_alphanumeric()
        && !owner.contains("..")
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_repo_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_repo_slug(slug: &str) -> Option<String> {
    let trimmed = slug.trim();
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let (owner, repo) = trimmed.split_once('/')?;
    if repo.contains('/') {
        return None;
    }
    if !is_valid_owner(owner) || !is_valid_repo_name(repo) {
        return None;
    }
    Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

fn parse_positive_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > 19 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok().filter(|&n| n > 0)
}

fn is_valid_sha(sha: &str) -> bool {
    (7..=40).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Replaces ANSI CSI / OSC control sequences with spaces so colored output and
/// OSC-8 hyperlinks preserve clean URL boundaries.
fn strip_ansi(text: &str) -> Cow<'_, str> {
    if !text.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    out.push(' ');
                }
                b']' => {
                    // OSC sequence (e.g. OSC 8 hyperlink: `]8;params;URL\x07`).
                    i += 1;
                    if bytes[i..].starts_with(b"8;") {
                        i += 2;
                        while i < bytes.len()
                            && bytes[i] != b';'
                            && bytes[i] != 0x07
                            && bytes[i] != 0x1b
                        {
                            i += 1;
                        }
                        if i < bytes.len() && bytes[i] == b';' {
                            i += 1;
                        }
                        out.push(' ');
                        // Let the hyperlink URL bytes pass through until BEL or ST.
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                out.push(' ');
                                break;
                            }
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                out.push(' ');
                                break;
                            }
                            if let Some(ch) = text[i..].chars().next() {
                                out.push(ch);
                                i += ch.len_utf8();
                            } else {
                                i += 1;
                            }
                        }
                    } else {
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                        out.push(' ');
                    }
                }
                _ => {
                    let step = text[i..].chars().next().map_or(1, char::len_utf8);
                    i += step;
                    out.push(' ');
                }
            }
            continue;
        }
        if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// Extracts the pull requests and workflow runs that tool output names.
pub(super) fn extract_from_output(text: &str) -> Vec<MentionSeed> {
    let mut seeds = extract_urls(text);
    if text.contains('✓') {
        for key in strip_ansi(text).lines().filter_map(parse_gh_pr_change) {
            push_seed(
                &mut seeds,
                MentionSeed {
                    key,
                    head_sha: None,
                },
            );
        }
    }
    seeds
}

/// The pull request in the line that `gh pr reopen` or `gh pr ready` prints once
/// it has changed one. The command is in the chat before it has run, so a poll in
/// between sees the old state, and this line, which has no link, tells of the new.
/// `index::Record::has_ci_hint` looks for the same words.
fn parse_gh_pr_change(line: &str) -> Option<CheckKey> {
    let message = line.trim().strip_prefix('✓')?.trim_start();
    let name = if let Some(rest) = message.strip_prefix("Reopened pull request ") {
        rest.strip_suffix(')')?.split_once(" (")?.0
    } else {
        message
            .strip_prefix("Pull request ")?
            .strip_suffix(" is marked as \"ready for review\"")?
    };
    let (repo, number) = name.split_once('#')?;
    Some(CheckKey::PullRequest {
        repo: parse_repo_slug(repo)?,
        number: parse_positive_u64(number)?,
    })
}

/// Extracts GitHub PR and Actions run URLs from tool output or command text.
fn extract_urls(text: &str) -> Vec<MentionSeed> {
    if !text.contains("github.com/") {
        return Vec::new();
    }
    let clean = strip_ansi(text);
    let mut seeds = Vec::new();
    for prefix in ["https://github.com/", "http://github.com/"] {
        let mut search_from = 0;
        while let Some(rel) = clean[search_from..].find(prefix) {
            let start = search_from + rel;
            let after_prefix = start + prefix.len();
            search_from = after_prefix;
            if start > 0 {
                let prev = clean[..start].chars().next_back().unwrap_or(' ');
                if prev.is_ascii_alphanumeric() {
                    continue;
                }
            }
            let rest = &clean[after_prefix..];
            let end = rest
                .find(|ch: char| {
                    ch.is_whitespace()
                        || ch.is_control()
                        || matches!(
                            ch,
                            '"' | '\''
                                | '`'
                                | ')'
                                | ']'
                                | '>'
                                | '<'
                                | ','
                                | ';'
                                | '?'
                                | '#'
                                | '|'
                                | '\\'
                        )
                })
                .unwrap_or(rest.len());
            let path = rest[..end].trim_end_matches(['.', ':']);
            if let Some(key) = parse_github_url_path(path) {
                push_seed(
                    &mut seeds,
                    MentionSeed {
                        key,
                        head_sha: None,
                    },
                );
            }
        }
    }
    seeds
}

fn parse_github_url_path(path: &str) -> Option<CheckKey> {
    let mut parts = path.split('/');
    let owner = parts.next()?;
    let repo_name = parts.next()?;
    if !is_valid_owner(owner) || !is_valid_repo_name(repo_name) {
        return None;
    }
    let repo = format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo_name.to_ascii_lowercase()
    );
    match parts.next()? {
        "pull" => {
            let number = parse_positive_u64(parts.next()?)?;
            Some(CheckKey::PullRequest { repo, number })
        }
        "actions" => {
            if parts.next()? != "runs" {
                return None;
            }
            let run_id = parse_positive_u64(parts.next()?)?;
            Some(CheckKey::WorkflowRun { repo, run_id })
        }
        _ => None,
    }
}

/// Extracts PR and workflow run mentions from a shell command string.
pub(super) fn extract_from_command(command: &str) -> Vec<MentionSeed> {
    let mut seeds = extract_urls(command);
    for segment in split_shell_segments(command) {
        let words = tokenize_shell_words(segment);
        let Some(cmd_idx) = first_command_word(&words) else {
            continue;
        };
        let cmd = words[cmd_idx].as_str();
        let bin = cmd.rsplit('/').next().unwrap_or(cmd);
        let rest = &words[cmd_idx + 1..];
        match bin {
            "gh" => {
                if let Some(seed) = parse_gh_invocation(rest) {
                    push_seed(&mut seeds, seed);
                }
            }
            "gitmoot" => {
                if let Some(seed) = parse_gitmoot_invocation(rest) {
                    push_seed(&mut seeds, seed);
                }
            }
            _ => {}
        }
    }
    seeds
}

fn push_seed(seeds: &mut Vec<MentionSeed>, seed: MentionSeed) {
    if let Some(existing) = seeds.iter_mut().find(|existing| existing.key == seed.key) {
        if seed.head_sha.is_some() {
            existing.head_sha = seed.head_sha;
        }
    } else {
        seeds.push(seed);
    }
}

/// Splits a shell command into pipeline/list segments while respecting quotes.
fn split_shell_segments(command: &str) -> Vec<&str> {
    let bytes = command.as_bytes();
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if !in_single && b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if matches!(b, b';' | b'\n' | b'|') {
                let seg = command[start..i].trim();
                if !seg.is_empty() {
                    segments.push(seg);
                }
                if b == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
                continue;
            }
            if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                let seg = command[start..i].trim();
                if !seg.is_empty() {
                    segments.push(seg);
                }
                i += 2;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    if start < command.len() {
        let seg = command[start..].trim();
        if !seg.is_empty() {
            segments.push(seg);
        }
    }
    segments
}

fn tokenize_shell_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = segment.chars().peekable();
    while let Some(ch) = chars.next() {
        if !in_single && ch == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            }
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn first_command_word(words: &[String]) -> Option<usize> {
    for (idx, word) in words.iter().enumerate() {
        if word == "env" {
            continue;
        }
        if let Some((name, _)) = word.split_once('=') {
            if !name.is_empty()
                && !name.starts_with('-')
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                continue;
            }
        }
        return Some(idx);
    }
    None
}

fn is_shell_expansion(value: &str) -> bool {
    value.contains('$') || value.contains('`')
}

fn parse_gh_invocation(args: &[String]) -> Option<MentionSeed> {
    let group = args.first()?.as_str();
    let subcmd = args.get(1)?.as_str();
    match group {
        "pr" if matches!(
            subcmd,
            "create"
                | "checks"
                | "view"
                | "merge"
                | "edit"
                | "ready"
                | "close"
                | "reopen"
                | "status"
        ) =>
        {
            parse_gh_pr(&args[2..])
        }
        "run" if matches!(subcmd, "view" | "watch") => parse_gh_run(&args[2..]),
        _ => None,
    }
}

fn parse_gh_pr(args: &[String]) -> Option<MentionSeed> {
    let mut repo: Option<String> = None;
    let mut pr_number: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some((flag, inline)) = arg.split_once('=') {
            if matches!(flag, "-R" | "--repo") && !is_shell_expansion(inline) {
                repo = parse_repo_slug(inline);
            }
            i += 1;
            continue;
        }
        if matches!(arg, "-R" | "--repo") {
            if let Some(val) = args.get(i + 1) {
                if !is_shell_expansion(val) {
                    repo = parse_repo_slug(val);
                }
                i += 2;
            } else {
                break;
            }
            continue;
        }
        if matches!(
            arg,
            "-b" | "--body"
                | "-F"
                | "--body-file"
                | "-t"
                | "--title"
                | "-B"
                | "--base"
                | "-H"
                | "--head"
                | "-a"
                | "--assignee"
                | "-l"
                | "--label"
                | "-m"
                | "--milestone"
                | "-p"
                | "--project"
                | "-r"
                | "--reviewer"
                | "-q"
                | "--jq"
                | "--json"
                | "--template"
                | "-i"
                | "--interval"
                | "--match-head-commit"
                | "--author-email"
                | "--subject"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if pr_number.is_none() && !is_shell_expansion(arg) {
            let trimmed = arg.strip_prefix('#').unwrap_or(arg);
            if let Some(num) = parse_positive_u64(trimmed) {
                pr_number = Some(num);
            }
        }
        i += 1;
    }
    Some(MentionSeed {
        key: CheckKey::PullRequest {
            repo: repo?,
            number: pr_number?,
        },
        head_sha: None,
    })
}

fn parse_gh_run(args: &[String]) -> Option<MentionSeed> {
    let mut repo: Option<String> = None;
    let mut run_id: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some((flag, inline)) = arg.split_once('=') {
            if matches!(flag, "-R" | "--repo") && !is_shell_expansion(inline) {
                repo = parse_repo_slug(inline);
            }
            i += 1;
            continue;
        }
        if matches!(arg, "-R" | "--repo") {
            if let Some(val) = args.get(i + 1) {
                if !is_shell_expansion(val) {
                    repo = parse_repo_slug(val);
                }
                i += 2;
            } else {
                break;
            }
            continue;
        }
        if matches!(
            arg,
            "-i" | "--interval"
                | "-j"
                | "--job"
                | "-q"
                | "--jq"
                | "--json"
                | "-t"
                | "--template"
                | "-a"
                | "--attempt"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if run_id.is_none() && !is_shell_expansion(arg) {
            if let Some(id) = parse_positive_u64(arg) {
                run_id = Some(id);
            }
        }
        i += 1;
    }
    Some(MentionSeed {
        key: CheckKey::WorkflowRun {
            repo: repo?,
            run_id: run_id?,
        },
        head_sha: None,
    })
}

fn parse_gitmoot_invocation(args: &[String]) -> Option<MentionSeed> {
    if args.first()?.as_str() != "review" {
        return None;
    }
    let subcmd = args.get(1)?.as_str();
    if !matches!(subcmd, "request" | "level" | "status") {
        return None;
    }
    let mut repo: Option<String> = None;
    let mut pr_number: Option<u64> = None;
    let mut head_sha: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, value, step) = if let Some((f, v)) = arg.split_once('=') {
            (f, Some(v), 1)
        } else if matches!(arg, "--repo" | "--pr" | "--head-sha") {
            (arg, args.get(i + 1).map(String::as_str), 2)
        } else if matches!(
            arg,
            "--message" | "-m" | "--reviewer" | "--org-role" | "--model"
        ) {
            i += 2;
            continue;
        } else {
            i += 1;
            continue;
        };
        if let Some(val) = value {
            if !val.is_empty() && !is_shell_expansion(val) {
                match flag {
                    "--repo" => repo = parse_repo_slug(val),
                    "--pr" => pr_number = parse_positive_u64(val),
                    "--head-sha" if is_valid_sha(val) => head_sha = Some(val.to_owned()),
                    _ => {}
                }
            }
        }
        i += step;
    }
    Some(MentionSeed {
        key: CheckKey::PullRequest {
            repo: repo?,
            number: pr_number?,
        },
        head_sha,
    })
}

fn insert_dedup_mention(map: &mut HashMap<CheckKey, Mention>, mention: Mention) {
    match map.get_mut(&mention.key) {
        Some(existing) => {
            if (mention.updated_ms, mention.position) >= (existing.updated_ms, existing.position) {
                let prev_sha = existing.head_sha.take();
                *existing = mention;
                if existing.head_sha.is_none() {
                    existing.head_sha = prev_sha;
                }
            } else if existing.head_sha.is_none() {
                existing.head_sha = mention.head_sha;
            }
        }
        None => {
            map.insert(mention.key.clone(), mention);
        }
    }
}

/// Deduplicates raw mentions by canonical key, keeping the latest mention time
/// and position (and preserving any `head_sha` hint).
pub(super) fn dedup_mentions(raw: Vec<Mention>) -> Vec<Mention> {
    let mut map: HashMap<CheckKey, Mention> = HashMap::new();
    for mention in raw {
        insert_dedup_mention(&mut map, mention);
    }
    map.into_values().collect()
}

// ---------------------------------------------------------------------------
// Integration with OMP (`View`) and AGY (`agy::read_page`)
// ---------------------------------------------------------------------------

/// Any record's clocks: its message's epoch ms, else its entry's ISO8601 stamp.
#[derive(Deserialize)]
struct CiStampLine {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    message: Option<CiStampMessage>,
}

#[derive(Deserialize)]
struct CiStampMessage {
    #[serde(default)]
    timestamp: Option<u64>,
}

impl View<'_> {
    /// Owner-only CI checks referenced in shell tool calls/outputs on the
    /// visible active branch, with the tally of every one kept, before the
    /// display cap.
    pub(super) fn current_ci_checks(
        &self,
    ) -> Result<(Vec<TranscriptCiCheck>, Tally), TranscriptError> {
        self.ci_checks_with(&CI_POLLER)
    }

    /// Background-work CI check tally (`AgentInfo.background_work`): lower
    /// priority than opened pages and skips `/jobs` on running workflows.
    pub(super) fn background_ci_checks(
        &self,
    ) -> Result<(Vec<TranscriptCiCheck>, Tally), TranscriptError> {
        let (mentions, newest_prompt, newest_record_ms) = self.ci_mentions()?;
        if mentions.is_empty() {
            return Ok(Default::default());
        }
        Ok(CI_POLLER.select_tallied_background(mentions, newest_prompt, newest_record_ms))
    }

    fn ci_checks_with(
        &self,
        poller: &Arc<CiPoller>,
    ) -> Result<(Vec<TranscriptCiCheck>, Tally), TranscriptError> {
        let (mentions, newest_prompt, newest_record_ms) = self.ci_mentions()?;
        if mentions.is_empty() {
            return Ok(Default::default());
        }
        Ok(poller.select_tallied(mentions, newest_prompt, newest_record_ms))
    }

    fn extract_record_ci_mentions(
        &self,
        record: u32,
    ) -> Result<super::index::RecordCiMentions, TranscriptError> {
        let meta = self.index.record(record);
        match meta.kind {
            Kind::Assistant => {
                let Some(line) = self.parse::<AssistantLine>(record)? else {
                    return Ok(super::index::RecordCiMentions {
                        ts_ms: 0,
                        seeds: Vec::new(),
                    });
                };
                let ts_ms = normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
                let mut seeds = Vec::new();
                for part in &line.message.content {
                    if part.kind != "toolCall" {
                        continue;
                    }
                    if !part.name.as_deref().is_some_and(is_shell_tool) {
                        continue;
                    }
                    let Some(command) = part.arguments.as_ref().and_then(|args| {
                        args.get("command")
                            .or_else(|| args.get("CommandLine"))
                            .and_then(serde_json::Value::as_str)
                    }) else {
                        continue;
                    };
                    seeds.extend(extract_from_command(command));
                }
                Ok(super::index::RecordCiMentions { ts_ms, seeds })
            }
            Kind::ToolResult | Kind::ReviewResult => {
                let Some(line) = self.parse::<ResultLine>(record)? else {
                    return Ok(super::index::RecordCiMentions {
                        ts_ms: 0,
                        seeds: Vec::new(),
                    });
                };
                let ts_ms = normalize::ts_ms(line.message.timestamp, line.timestamp.as_deref());
                let text = normalize::content_text(&line.message.content);
                Ok(super::index::RecordCiMentions {
                    ts_ms,
                    seeds: extract_from_output(&text),
                })
            }
            _ => Ok(super::index::RecordCiMentions {
                ts_ms: 0,
                seeds: Vec::new(),
            }),
        }
    }

    pub(super) fn ci_mentions(
        &self,
    ) -> Result<(Vec<Mention>, Option<usize>, u64), TranscriptError> {
        let (need_reset, start) = {
            let cache = self.index.ci_cache.borrow();
            if cache.prefix.matches(self.branch) {
                let start = cache.prefix.scanned_len;
                if start == self.branch.len()
                    && (cache.deduped.is_empty() || cache.latest_branch_ts.is_some())
                {
                    if cache.deduped.is_empty() {
                        return Ok((Vec::new(), cache.newest_prompt, 0));
                    }
                    let newest_record_ms = cache
                        .max_mention_ms
                        .max(cache.latest_branch_ts.unwrap_or(0));
                    return Ok((
                        cache.deduped.values().cloned().collect(),
                        cache.newest_prompt,
                        newest_record_ms,
                    ));
                }
                (false, start)
            } else {
                (true, 0)
            }
        };

        // Populate immutable per-record extracted CI seeds for any unseen
        // records in the delta slice with no RefCell borrow held across I/O.
        let mut missing = Vec::new();
        {
            let cache = self.index.ci_cache.borrow();
            for &record in &self.branch[start..] {
                let meta = self.index.record(record);
                if meta.kind != Kind::User
                    && meta.has_ci_hint
                    && !cache.by_record.contains_key(&record)
                {
                    missing.push(record);
                }
            }
        }
        for record in missing {
            let extracted = self.extract_record_ci_mentions(record)?;
            self.index
                .ci_cache
                .borrow_mut()
                .by_record
                .insert(record, extracted);
        }

        // Determine whether the folded branch will contain any mentions and
        // complete the fallible timestamp read BEFORE mutating the branch
        // accumulator or publishing the new `BranchPrefix`.
        let (will_have_mentions, existing_ts) = {
            let cache = self.index.ci_cache.borrow();
            let had_mentions = !need_reset && !cache.deduped.is_empty();
            let delta_has_mentions = self.branch[start..].iter().any(|&record| {
                let meta = self.index.record(record);
                meta.kind != Kind::User
                    && meta.has_ci_hint
                    && cache
                        .by_record
                        .get(&record)
                        .is_some_and(|rec| !rec.seeds.is_empty())
            });
            let existing_ts = (!need_reset).then_some(cache.latest_branch_ts).flatten();
            (had_mentions || delta_has_mentions, existing_ts)
        };

        // Conversation newest record timestamp (record clock, not wall clock):
        // scan only newly appended records when extending an already-timestamped
        // branch. Run this fallible I/O before publishing `prefix` so any read
        // error leaves the cached prefix and accumulator untouched.
        let latest_branch_ts = if will_have_mentions {
            let scan_slice = if existing_ts.is_none() {
                self.branch
            } else {
                &self.branch[start..]
            };
            let mut newest_ts = existing_ts.unwrap_or(0);
            for &record in scan_slice.iter().rev() {
                let ts = self.parse::<CiStampLine>(record)?.map(|line| {
                    normalize::ts_ms(
                        line.message.and_then(|message| message.timestamp),
                        line.timestamp.as_deref(),
                    )
                });
                if let Some(ms) = ts.filter(|&ms| ms > 0) {
                    newest_ts = ms;
                    break;
                }
            }
            Some(newest_ts)
        } else {
            None
        };

        // All fallible reads succeeded; fold the delta and publish the new
        // prefix atomically in one infallible critical section.
        let mut cache = self.index.ci_cache.borrow_mut();
        if need_reset {
            cache.prefix = super::index::BranchPrefix::default();
            cache.newest_prompt = None;
            cache.max_mention_ms = 0;
            cache.deduped.clear();
            cache.latest_branch_ts = None;
        }
        for (offset, &record) in self.branch[start..].iter().enumerate() {
            let position = start + offset;
            let meta = self.index.record(record);
            if meta.kind == Kind::User {
                cache.newest_prompt = Some(position);
                continue;
            }
            if !meta.has_ci_hint {
                continue;
            }
            let Some(rec) = cache.by_record.get(&record).cloned() else {
                continue;
            };
            for seed in rec.seeds {
                cache.max_mention_ms = cache.max_mention_ms.max(rec.ts_ms);
                insert_dedup_mention(
                    &mut cache.deduped,
                    Mention {
                        key: seed.key,
                        head_sha: seed.head_sha,
                        updated_ms: rec.ts_ms,
                        position,
                    },
                );
            }
        }
        cache.latest_branch_ts = latest_branch_ts;
        cache.prefix = super::index::BranchPrefix::of(self.branch);
        if cache.deduped.is_empty() {
            return Ok((Vec::new(), cache.newest_prompt, 0));
        }
        let newest_record_ms = cache.max_mention_ms.max(latest_branch_ts.unwrap_or(0));
        Ok((
            cache.deduped.values().cloned().collect(),
            cache.newest_prompt,
            newest_record_ms,
        ))
    }
}

/// Evaluates CI checks for an `agy` conversation's pre-extracted mentions,
/// with the tally of every one kept, before the display cap.
pub(super) fn current_agy_checks(
    mentions: Vec<Mention>,
    newest_prompt: Option<usize>,
    newest_record_ms: u64,
) -> (Vec<TranscriptCiCheck>, Tally) {
    if mentions.is_empty() {
        return Default::default();
    }
    CI_POLLER.select_tallied(dedup_mentions(mentions), newest_prompt, newest_record_ms)
}

/// Background-work CI check tally for an `agy` conversation.
pub(super) fn current_agy_checks_background(
    mentions: Vec<Mention>,
    newest_prompt: Option<usize>,
    newest_record_ms: u64,
) -> (Vec<TranscriptCiCheck>, Tally) {
    if mentions.is_empty() {
        return Default::default();
    }
    CI_POLLER.select_tallied_background(dedup_mentions(mentions), newest_prompt, newest_record_ms)
}

#[cfg(test)]
pub(super) struct SeededFinishedCheckGuard {
    key: CheckKey,
}

#[cfg(test)]
impl Drop for SeededFinishedCheckGuard {
    fn drop(&mut self) {
        let mut state = lock(&CI_POLLER.state);
        state.slots.remove(&self.key);
    }
}

/// Seeds a permanently finished `PullRequest` slot into `CI_POLLER` for
/// deterministic offline tests: `select_and_build` renders the cached card
/// immediately while the slot is not due (zero background threads,
/// zero GitHub API calls). Removed automatically when the guard drops.
#[cfg(test)]
pub(super) fn seed_finished_pr_for_test(
    repo: &str,
    number: u64,
    title: &str,
    updated_ms: u64,
) -> SeededFinishedCheckGuard {
    let key = CheckKey::PullRequest {
        repo: repo.to_owned(),
        number,
    };
    let now = CI_POLLER.clock.now();
    let slot = CheckSlot {
        kind: SlotKind::PullRequest(PrSlotState {
            pr_meta: CachedEndpoint {
                etag: None,
                data: Some(PrMeta {
                    title: Some(title.to_owned()),
                    state: PrState::Merged,
                    branch: Some("test-branch".to_owned()),
                    head_sha: Some("deadbeef1234".to_owned()),
                    html_url: Some(key.default_url()),
                    updated_ms: Some(updated_ms),
                }),
                fetched_at: Some(now),
            },
            check_runs: CommitEndpointCache {
                sha: Some("deadbeef1234".to_owned()),
                etag: None,
                data: Some(CommitEndpointData::Payload(CheckRunsPayload {
                    complete: true,
                    capped: false,
                    unshown_count: 0,
                    jobs: Vec::new(),
                })),
                confirmed_at: Some(now),
            },
            commit_statuses: CommitEndpointCache {
                sha: Some("deadbeef1234".to_owned()),
                etag: None,
                data: Some(CommitEndpointData::Payload(CommitStatusesPayload {
                    aggregate_state: Some(TranscriptCiCheckStatus::Passed),
                    unshown_count: 0,
                    jobs: Vec::new(),
                })),
                confirmed_at: Some(now),
            },
            combined: Some(CombinedSnapshot {
                sha: "deadbeef1234".to_owned(),
                snapshot: JobsSnapshot {
                    status: TranscriptCiCheckStatus::Passed,
                    passed: 1,
                    failed: 0,
                    running: 0,
                    skipped: 0,
                    total: 1,
                    all_completed: true,
                    updated_ms: Some(updated_ms),
                    jobs: Vec::new(),
                },
                includes_check_runs: true,
                includes_commit_statuses: true,
                settled_for: Some(PrState::Merged),
            }),
            hint_sha: Some("deadbeef1234".into()),
            checks_ended: None,
            catch_up_spent: true,
            confirmed_merged_failure: None,
        }),
        finished: true,
        last_confirmed_inactive: true,
        attempted: Some(now),
        confirmed: Some(now),
        fetched_ms: Some(updated_ms),
        fetching: false,
        used: now,
        wanted: now,
        wanted_seq: 0,
        opened_at: None,
        opened_seq: 0,
        visible_wanted: false,
        hidden_revalidation_due: false,
        poll_interval: STATUS_REFRESH,
        jobs_skipped_for_background: false,
        consecutive_errors: 0,
        latest_mention_ms: updated_ms,
        mention_generation: 0,
        force_meta_refresh: false,
    };
    lock(&CI_POLLER.state).slots.insert(key.clone(), slot);
    SeededFinishedCheckGuard { key }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use serde_json::json;

    use super::super::tests::{call, text, Fixture};
    use super::super::with_index;
    use super::*;

    struct FakeClock {
        base: Instant,
        offset_ms: AtomicU64,
        epoch_base_ms: u64,
    }

    impl FakeClock {
        fn new(epoch_base_ms: u64) -> Arc<Self> {
            Arc::new(Self {
                base: Instant::now(),
                offset_ms: AtomicU64::new(0),
                epoch_base_ms,
            })
        }

        fn advance(&self, duration: Duration) {
            self.offset_ms
                .fetch_add(duration.as_millis() as u64, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.base + Duration::from_millis(self.offset_ms.load(Ordering::SeqCst))
        }

        fn unix_ms(&self) -> u64 {
            self.epoch_base_ms + self.offset_ms.load(Ordering::SeqCst)
        }
    }

    type Responder =
        Box<dyn Fn(&str, Option<&str>, usize) -> Result<HttpResponse, HttpError> + Send + Sync>;
    type RecordedPaths = Arc<Mutex<Vec<(String, Option<String>)>>>;
    type MockHarness = (
        Box<dyn GitHubClient>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        RecordedPaths,
    );

    struct MockGitHub {
        responder: Responder,
        calls: Arc<AtomicUsize>,
        etags_sent: Arc<AtomicUsize>,
        paths: RecordedPaths,
    }

    impl MockGitHub {
        fn build(
            responder: impl Fn(&str, Option<&str>, usize) -> Result<HttpResponse, HttpError>
                + Send
                + Sync
                + 'static,
        ) -> MockHarness {
            let calls = Arc::new(AtomicUsize::new(0));
            let etags_sent = Arc::new(AtomicUsize::new(0));
            let paths = Arc::new(Mutex::new(Vec::new()));
            let client = Self {
                responder: Box::new(responder),
                calls: Arc::clone(&calls),
                etags_sent: Arc::clone(&etags_sent),
                paths: Arc::clone(&paths),
            };
            (Box::new(client), calls, etags_sent, paths)
        }
    }

    impl GitHubClient for MockGitHub {
        fn get(&self, path: &str, if_none_match: Option<&str>) -> Result<HttpResponse, HttpError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if if_none_match.is_some() {
                self.etags_sent.fetch_add(1, Ordering::SeqCst);
            }
            lock(&self.paths).push((path.to_owned(), if_none_match.map(str::to_owned)));
            (self.responder)(path, if_none_match, n)
        }
    }

    fn ok_json(
        etag: &str,
        remaining: u32,
        body: serde_json::Value,
    ) -> Result<HttpResponse, HttpError> {
        Ok(HttpResponse {
            status: 200,
            etag: Some(etag.to_owned()),
            rate_limit_limit: None,
            rate_limit_remaining: Some(remaining),
            rate_limit_reset_secs: Some(2_000_000_000),
            retry_after_secs: None,
            date_ms: None,
            body: body.to_string().into_bytes(),
        })
    }

    fn not_modified(etag: &str, remaining: u32) -> Result<HttpResponse, HttpError> {
        Ok(HttpResponse {
            status: 304,
            etag: Some(etag.to_owned()),
            rate_limit_limit: None,
            rate_limit_remaining: Some(remaining),
            rate_limit_reset_secs: Some(2_000_000_000),
            retry_after_secs: None,
            date_ms: None,
            body: Vec::new(),
        })
    }

    fn bash_at(session: &mut Fixture, call_id: &str, command: &str, output: &str, ms: u64) {
        bash_call_at(session, call_id, command, ms);
        bash_output_at(session, call_id, output, ms + 500);
    }

    fn bash_call_at(session: &mut Fixture, call_id: &str, command: &str, ms: u64) {
        session.push(json!({
            "type": "message",
            "message": {
                "role": "assistant",
                "content": [call(call_id, "bash", None, json!({"command": command}))],
                "stopReason": "toolUse",
                "timestamp": ms,
                "completedAt": ms + 200,
                "api": "x",
                "provider": "x",
                "model": "x",
                "usage": {"input": 1, "output": 1}
            }
        }));
    }

    fn bash_output_at(session: &mut Fixture, call_id: &str, output: &str, ms: u64) {
        session.push(json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": call_id,
                "toolName": "bash",
                "isError": false,
                "content": [text(output)],
                "timestamp": ms
            }
        }));
    }

    fn pr_body(title: &str, state: &str, merged: bool, sha: &str) -> serde_json::Value {
        json!({
            "title": title,
            "state": state,
            "merged": merged,
            "draft": false,
            "html_url": "https://github.com/jerryfane/herdr/pull/1158",
            "updated_at": "2026-12-08T05:00:00Z",
            "head": { "sha": sha, "ref": "feat/ci-panel" }
        })
    }

    #[test]
    fn extracts_from_shell_commands_and_outputs_and_ignores_plain_prose() {
        let mut session = Fixture::new("ci-extract");
        let t0 = 1_765_000_000_000u64;
        session.user("check https://github.com/ignore/user-prose/pull/999");
        session.assistant(
            vec![text(
                "Look at https://github.com/ignore/assistant-prose/pull/888 and https://github.com/ignore/prose/actions/runs/77777",
            )],
            "stop",
        );
        bash_at(
            &mut session,
            "c1",
            "gh pr create --title 'feat' --body 'x'",
            "\x1b[32mhttps://github.com/jerryfane/herdr/pull/101\x1b[0m\n",
            t0 + 1_000,
        );
        bash_at(
            &mut session,
            "c2",
            "gh pr checks 102 -R jerryfane/herdr --interval 10",
            "All checks were successful",
            t0 + 2_000,
        );
        bash_at(
            &mut session,
            "c3",
            "gh run view 47936685090 --repo=jerryfane/herdrup --job 999",
            "in_progress",
            t0 + 3_000,
        );
        bash_at(
            &mut session,
            "c4",
            "gitmoot review request --repo jerryfane/herdr --pr 103 --head-sha deadbeef1234",
            "run: rv-1 (queued)\n",
            t0 + 4_000,
        );
        bash_at(
            &mut session,
            "c5",
            "git push origin feat",
            "remote: Create a pull request:\nremote:   https://github.com/jerryfane/herdr/pull/new/feat\nSee https://github.com/jerryfane/herdrup/actions/runs/987654321/job/111222\n",
            t0 + 5_000,
        );
        bash_at(
            &mut session,
            "c6",
            "gh pr close 104 -R jerryfane/herdr && gh pr reopen 104 -R jerryfane/herdr",
            "✓ Closed pull request jerryfane/herdr#104 (feat)\n✓ Reopened pull request jerryfane/herdr#104 (feat)\n",
            t0 + 6_000,
        );
        // Without `-R` only the output says which repository it is.
        bash_at(
            &mut session,
            "c7",
            "gh pr reopen 105",
            "\x1b[0;32m✓\x1b[0m Reopened pull request jerryfane/herdr#105 (feat (part 2))\n",
            t0 + 7_000,
        );
        bash_at(
            &mut session,
            "c8",
            "gh pr ready",
            "✓ Pull request jerryfane/herdr#106 is marked as \"ready for review\"\n",
            t0 + 8_000,
        );
        // Text about a change is not the change.
        bash_at(
            &mut session,
            "c9",
            "gh pr comment --body 'note\n\n✓ Reopened pull request jerryfane/herdr#901 (feat)\n'",
            "Reopened pull request jerryfane/herdr#902 (feat)\n\
             ✓ Reopened pull request jerryfane/herdr#903 and went on\n\
             notes.md:3:✓ Reopened pull request jerryfane/herdr#904 (feat)\n\
             ✓ jerryfane/herdr#905\n\
             Pull request jerryfane/herdr#906 is marked as \"ready for review\"\n\
             ✓ Pull request jerryfane/herdr#907 is marked as \"ready for review\" by now\n",
            t0 + 9_000,
        );

        let (mentions, _, _) = with_index(&session.path, |view| view.ci_mentions()).unwrap();
        let mut ids: Vec<String> = mentions.iter().map(|m| m.key.id()).collect();
        ids.sort();
        assert_eq!(
            ids,
            vec![
                "pr:jerryfane/herdr#101",
                "pr:jerryfane/herdr#102",
                "pr:jerryfane/herdr#103",
                "pr:jerryfane/herdr#104",
                "pr:jerryfane/herdr#105",
                "pr:jerryfane/herdr#106",
                "run:jerryfane/herdrup/47936685090",
                "run:jerryfane/herdrup/987654321",
            ]
        );
        let pr103 = mentions
            .iter()
            .find(|m| m.key.id() == "pr:jerryfane/herdr#103")
            .unwrap();
        assert_eq!(pr103.head_sha.as_deref(), Some("deadbeef1234"));
    }

    #[test]
    fn etag_304_preserves_cached_jobs_and_refreshes_confirmation_at_zero_quota() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, etags_sent, _) = MockGitHub::build(|path, inm, _| {
            if path == "/repos/jerryfane/herdr/pulls/1158" {
                if inm == Some("W/\"pr-1\"") {
                    return not_modified("W/\"pr-1\"", 4900);
                }
                return ok_json(
                    "W/\"pr-1\"",
                    4900,
                    pr_body("CI panel", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/jerryfane/herdr/commits/aaaa1111/check-runs") {
                if inm == Some("W/\"cr-1\"") {
                    return not_modified("W/\"cr-1\"", 4900);
                }
                return ok_json(
                    "W/\"cr-1\"",
                    4900,
                    json!({
                        "check_runs": [
                            {
                                "id": 1,
                                "name": "cargo-test",
                                "status": "in_progress",
                                "conclusion": null,
                                "started_at": "2026-12-08T05:00:10Z",
                                "html_url": "https://github.com/jerryfane/herdr/runs/1"
                            },
                            {
                                "id": 2,
                                "name": "clippy",
                                "status": "completed",
                                "conclusion": "success",
                                "started_at": "2026-12-08T05:00:05Z",
                                "completed_at": "2026-12-08T05:00:20Z"
                            }
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/jerryfane/herdr/commits/aaaa1111/status") {
                if inm == Some("W/\"cs-1\"") {
                    return not_modified("W/\"cs-1\"", 4900);
                }
                return ok_json(
                    "W/\"cs-1\"",
                    4900,
                    json!({"state": "pending", "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "jerryfane/herdr".into(),
                number: 1158,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // Initial fetch: pulls/1158 + commits/aaaa1111/check-runs + commits/aaaa1111/status (3 calls).
        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(first[0].passed, 1);
        assert_eq!(first[0].running, 1);
        assert_eq!(first[0].jobs.len(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(etags_sent.load(Ordering::SeqCst), 0);

        // Advance 30s (> STATUS_REFRESH 25s, < PR_META_REFRESH 60s):
        // ONLY check-runs + commit status are polled with If-None-Match (2 calls, both 304!).
        clock.advance(Duration::from_secs(30));
        let second = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert_eq!(etags_sent.load(Ordering::SeqCst), 2);
        assert_eq!(second[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(second[0].jobs.len(), 2);

        // Advance another 40s (total 70s from start, 40s since last 304) and again 40s
        // (total 110s > STALE_ANSWER 90s from initial 200!): because 304 positively
        // refreshed `confirmed`, status MUST stay Running (NOT degrade to Unknown).
        clock.advance(Duration::from_secs(40));
        let third = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(third[0].status, TranscriptCiCheckStatus::Running);
        assert!(etags_sent.load(Ordering::SeqCst) >= 3);

        clock.advance(Duration::from_secs(40));
        let fourth = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(fourth[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(fourth[0].jobs.len(), 2);
    }

    #[test]
    fn rate_limit_floor_and_429_pause_fetches_and_serve_cached_data() {
        let clock = FakeClock::new(1_765_000_000_000);
        let reset_secs = 1_765_000_000 + 180; // 3 min from start
        let (client, calls, _, _) = MockGitHub::build(move |path, _, call_num| {
            if path == "/repos/o/r/pulls/1" {
                return Ok(HttpResponse {
                    status: 200,
                    etag: Some("\"e1\"".into()),
                    // Below half of the limit (2500): triggers immediate pause!
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(420),
                    rate_limit_reset_secs: Some(reset_secs),
                    retry_after_secs: None,
                    date_ms: None,
                    body: pr_body("Low quota", "open", false, "bbbb2222")
                        .to_string()
                        .into_bytes(),
                });
            }
            if call_num > 1 {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(0),
                    rate_limit_reset_secs: Some(reset_secs + 60),
                    retry_after_secs: Some(60),
                    date_ms: None,
                    body: b"{}".to_vec(),
                });
            }
            panic!("unexpected path {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first.len(), 1);
        assert!(first[0].rate_limited);
        assert_eq!(first[0].title.as_deref(), Some("Low quota"));
        // Paused right after pulls/1 returned remaining=420 -> did NOT even call check-runs!
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Even after 60s (< 180s reset), still paused: zero additional calls.
        clock.advance(Duration::from_secs(60));
        let second = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(second[0].rate_limited);

        // After 185s (> 180s reset), pause expires and next request fires (hits 429 -> re-pauses).
        clock.advance(Duration::from_secs(125));
        let third = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert!(calls.load(Ordering::SeqCst) >= 2);
        assert!(third[0].rate_limited);
        let calls_after_429 = calls.load(Ordering::SeqCst);

        // 30s later (< 60s Retry-After): still paused with cached title preserved.
        clock.advance(Duration::from_secs(30));
        let fourth = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_429);
        assert_eq!(fourth[0].title.as_deref(), Some("Low quota"));
        assert!(fourth[0].rate_limited);
    }

    #[test]
    fn pr_head_sha_advance_switches_check_runs_to_new_commit() {
        let clock = FakeClock::new(1_765_000_000_000);
        let pr_call = Arc::new(AtomicUsize::new(0));
        let pr_call_c = Arc::clone(&pr_call);
        let (client, _, _, paths) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/5" {
                let n = pr_call_c.fetch_add(1, Ordering::SeqCst);
                let sha = if n == 0 { "1111111a" } else { "2222222b" };
                let etag = if n == 0 { "\"p1\"" } else { "\"p2\"" };
                return ok_json(etag, 4800, pr_body("Head moves", "open", false, sha));
            }
            if path.starts_with("/repos/o/r/commits/1111111a/check-runs") {
                return ok_json(
                    "\"c1\"",
                    4800,
                    json!({"check_runs": [{"id": 1, "name": "build", "status": "in_progress"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222222b/check-runs") {
                return ok_json(
                    "\"c2\"",
                    4800,
                    json!({"check_runs": [{"id": 2, "name": "build", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111111a/status")
                || path.starts_with("/repos/o/r/commits/2222222b/status")
            {
                return ok_json("\"s\"", 4800, json!({"state": "pending", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 5,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first[0].head_sha.as_deref(), Some("1111111a"));
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Running);

        // Advance past PR_META_REFRESH (60s): pulls/5 returns new SHA -> fetches new check-runs without stale ETag!
        clock.advance(Duration::from_secs(65));
        let second = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(second[0].head_sha.as_deref(), Some("2222222b"));
        assert_eq!(second[0].status, TranscriptCiCheckStatus::Passed);
        let recorded = lock(&paths);
        assert!(recorded
            .iter()
            .any(|(p, inm)| p.contains("/commits/2222222b/check-runs") && inm.is_none()));
    }

    #[test]
    fn terminal_stop_halts_polling_once_pr_merges_or_all_checks_complete() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/10" {
                return ok_json(
                    "\"m\"",
                    4900,
                    pr_body("Merged PR", "closed", true, "cccc3333"),
                );
            }
            if path == "/repos/o/r/pulls/11" {
                return ok_json("\"o\"", 4900, pr_body("Done PR", "open", false, "dddd4444"));
            }
            if path.starts_with("/repos/o/r/commits/cccc3333/check-runs")
                || path.starts_with("/repos/o/r/commits/dddd4444/check-runs")
            {
                return ok_json(
                    "\"ok\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2025-12-06T05:40:00Z"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/cccc3333/status")
                || path.starts_with("/repos/o/r/commits/dddd4444/status")
            {
                return ok_json("\"st\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = vec![
            Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 10,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            },
            Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 11,
                },
                head_sha: None,
                updated_ms: 1_765_000_001_000,
                position: 2,
            },
        ];

        let first = poller.select_and_build(mentions.clone(), Some(0), 1_765_000_001_000);
        assert_eq!(first.len(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 6);

        // The open PR settles on one more poll once late checks had their time.
        clock.advance(LATE_CHECK_GRACE);
        let _ = poller.select_and_build(mentions.clone(), Some(0), 1_765_000_001_000);
        let settled_calls = calls.load(Ordering::SeqCst);
        assert_eq!(settled_calls, 9);

        // Even 10 minutes later, zero new GitHub calls are made!
        clock.advance(Duration::from_secs(600));
        let second = poller.select_and_build(mentions, Some(0), 1_765_000_001_000);
        assert_eq!(second.len(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), settled_calls);
    }

    #[test]
    fn an_open_prs_check_added_after_the_others_ended_is_shown() {
        let clock = FakeClock::new(1_765_000_000_000);
        let later = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = later.clone();
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json("\"p\"", 4900, pr_body("Open PR", "open", false, "aaaa1111"));
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                // Ended ten seconds before the first poll.
                let scope = json!({"id": 1, "name": "scope", "status": "completed", "conclusion": "success", "completed_at": "2025-12-06T05:46:30Z"});
                let build = json!({"id": 2, "name": "build", "status": "in_progress"});
                return if started.load(Ordering::SeqCst) {
                    ok_json("\"c2\"", 4900, json!({"check_runs": [scope, build]}))
                } else {
                    ok_json("\"c1\"", 4900, json!({"check_runs": [scope]}))
                };
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let read = || poller.select_and_build(pr_mentions(1), Some(0), 1_765_000_001_000);
        assert_eq!(read()[0].status, TranscriptCiCheckStatus::Passed);

        later.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(60));
        assert_eq!(read()[0].status, TranscriptCiCheckStatus::Running);
    }

    #[test]
    fn a_push_while_late_checks_are_awaited_shows_the_new_heads_checks() {
        const START_MS: u64 = 1_765_000_000_000;
        // The push comes five seconds after this poll, with or without a new
        // mention of the pull request; the next poll must show its check.
        for (poll_before_push, mentioned) in [(3, true), (3, false), (1, true)] {
            let clock = FakeClock::new(START_MS);
            let github = clock.clone();
            let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
                let elapsed_secs = (github.unix_ms() - START_MS) / 1000;
                if path == "/repos/o/r/pulls/1" {
                    let pushed = elapsed_secs >= poll_before_push * 25 + 5;
                    let sha = if pushed { "bbbb2222" } else { "aaaa1111" };
                    return ok_json("\"p\"", 4900, pr_body("Open PR", "open", false, sha));
                }
                if path.ends_with("/status") {
                    return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
                }
                let ended = path.contains("aaaa1111") && elapsed_secs >= 20;
                let ci = if ended {
                    json!({"id": 1, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2025-12-06T05:47:00Z"})
                } else {
                    json!({"id": 2, "name": "ci", "status": "in_progress"})
                };
                ok_json("\"c\"", 4900, json!({"check_runs": [ci]}))
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mut mentions = pr_mentions(1);
            let read = |mentions: &[Mention]| {
                poller.select_and_build(mentions.to_vec(), Some(0), START_MS + 1000)[0].status
            };
            assert_eq!(read(&mentions), TranscriptCiCheckStatus::Running);
            for _ in 0..poll_before_push {
                clock.advance(Duration::from_secs(25));
                assert_eq!(read(&mentions), TranscriptCiCheckStatus::Passed);
            }

            clock.advance(Duration::from_secs(25));
            if mentioned {
                mentions[0].updated_ms += 1000;
            }
            assert_eq!(
                read(&mentions),
                TranscriptCiCheckStatus::Running,
                "push after poll {poll_before_push}, mentioned: {mentioned}"
            );
        }
    }

    #[test]
    fn a_wrong_local_clock_neither_hides_a_late_check_nor_keeps_polling() {
        const START_MS: u64 = 1_765_000_000_000;
        // The local clock is an hour ahead of GitHub's, then an hour behind.
        for (scope_ended, build_ended) in [
            ("2025-12-06T04:46:30Z", "2025-12-06T04:47:25Z"),
            ("2025-12-06T06:46:30Z", "2025-12-06T06:47:25Z"),
        ] {
            let clock = FakeClock::new(START_MS);
            let github = clock.clone();
            let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json("\"p\"", 4900, pr_body("Open PR", "open", false, "aaaa1111"));
                }
                if path.ends_with("/status") {
                    return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
                }
                let mut runs = vec![
                    json!({"id": 1, "name": "scope", "status": "completed", "conclusion": "success", "completed_at": scope_ended}),
                ];
                match (github.unix_ms() - START_MS) / 1000 {
                    0..5 => {}
                    5..45 => {
                        runs.push(json!({"id": 2, "name": "build", "status": "in_progress"}));
                    }
                    _ => runs.push(json!({"id": 2, "name": "build", "status": "completed", "conclusion": "success", "completed_at": build_ended})),
                }
                ok_json("\"c\"", 4900, json!({"check_runs": runs}))
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let read =
                || poller.select_and_build(pr_mentions(1), Some(0), START_MS + 1000)[0].status;
            assert_eq!(read(), TranscriptCiCheckStatus::Passed);
            clock.advance(Duration::from_secs(25));
            assert_eq!(read(), TranscriptCiCheckStatus::Running);
            for _ in 0..4 {
                clock.advance(Duration::from_secs(25));
                assert_eq!(read(), TranscriptCiCheckStatus::Passed);
            }

            let settled_calls = calls.load(Ordering::SeqCst);
            clock.advance(Duration::from_secs(25));
            assert_eq!(read(), TranscriptCiCheckStatus::Passed);
            assert_eq!(calls.load(Ordering::SeqCst), settled_calls);
        }
    }

    #[test]
    fn an_old_failure_restarted_after_first_view_shows_the_rerun() {
        const START_MS: u64 = 1_765_000_000_000;
        for (rerun, background, first_error, mentioned_again) in [
            (true, true, None, false),
            (true, true, None, true),
            (true, false, None, false),
            (false, false, None, false),
            (true, false, Some("/pulls/1"), false),
            (true, false, Some("/check-runs"), false),
            (true, false, Some("/status"), false),
        ] {
            let clock = FakeClock::new(START_MS);
            let delay = if background {
                90
            } else if first_error.is_some() {
                30
            } else {
                0
            };
            let github = clock.clone();
            let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
                let now = github.unix_ms();
                if now == START_MS && first_error.is_some_and(|endpoint| path.contains(endpoint)) {
                    return Err(HttpError::Transient("offline".into()));
                }
                let mut response = if path == "/repos/o/r/pulls/1" {
                    let mut pr = pr_body("Open PR", "open", false, "aaaa1111");
                    pr["updated_at"] = json!("2025-12-06T05:30:00Z");
                    ok_json("\"p\"", 4900, pr)
                } else if path.ends_with("/status") {
                    ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}))
                } else {
                    let run = match ((now - START_MS) / 1000).saturating_sub(delay) {
                        35..90 if rerun => json!({"id": 2, "name": "ci", "status": "in_progress"}),
                        90.. if rerun => {
                            json!({"id": 2, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2025-12-06T05:48:10Z"})
                        }
                        _ => {
                            json!({"id": 1, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2025-12-06T05:36:40Z"})
                        }
                    };
                    ok_json("\"c\"", 4900, json!({"check_runs": [run]}))
                }?;
                response.date_ms = Some(now);
                Ok(response)
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mut mentions = pr_mentions(1);
            if first_error.is_some() {
                let _ = poller.select_and_build(mentions.clone(), Some(0), START_MS + 1000);
                clock.advance(Duration::from_secs(delay));
            }
            if background {
                let background_read = |mentions| {
                    let (checks, _) =
                        poller.select_tallied_background(mentions, Some(0), START_MS + 1000);
                    assert_eq!(checks[0].status, TranscriptCiCheckStatus::Failed);
                };
                background_read(mentions.clone());
                if mentioned_again {
                    clock.advance(Duration::from_secs(40));
                    mentions[0].updated_ms += 1000;
                    background_read(mentions.clone());
                    clock.advance(Duration::from_secs(delay - 40));
                } else {
                    clock.advance(Duration::from_secs(delay));
                }
            }
            let read =
                || poller.select_and_build(mentions.clone(), Some(0), START_MS + 1000)[0].status;
            let before_open = calls.load(Ordering::SeqCst);
            assert_eq!(read(), TranscriptCiCheckStatus::Failed);
            if background {
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    before_open,
                    "rechecked on open"
                );
            }
            clock.advance(Duration::from_secs(30));
            assert_eq!(read(), TranscriptCiCheckStatus::Failed);
            clock.advance(Duration::from_secs(30));
            let result = if rerun {
                assert_eq!(read(), TranscriptCiCheckStatus::Running);
                for _ in 0..3 {
                    clock.advance(Duration::from_secs(30));
                    assert_eq!(read(), TranscriptCiCheckStatus::Passed);
                }
                TranscriptCiCheckStatus::Passed
            } else {
                assert_eq!(read(), TranscriptCiCheckStatus::Failed);
                TranscriptCiCheckStatus::Failed
            };
            let settled_calls = calls.load(Ordering::SeqCst);
            for _ in 0..4 {
                clock.advance(Duration::from_secs(30));
                assert_eq!(read(), result);
            }
            assert_eq!(calls.load(Ordering::SeqCst), settled_calls);
        }
    }

    #[test]
    fn late_checks_after_a_new_mention_get_grace_only_for_a_changed_pr() {
        for mention in [50, 60] {
            for changed in [true, false] {
                let (poller, clock, calls) = old_failure_with_late_checks(changed, None);
                let mut mentions = pr_mentions(1);
                let read = |mentions| {
                    poller.select_and_build(mentions, Some(0), clock.unix_ms())[0].status
                };
                assert_eq!(read(mentions.clone()), TranscriptCiCheckStatus::Failed);
                clock.advance(Duration::from_secs(mention));
                mentions[0].updated_ms = clock.unix_ms();
                assert_eq!(read(mentions.clone()), TranscriptCiCheckStatus::Failed);
                clock.advance(Duration::from_secs(10));
                assert_eq!(read(mentions.clone()), TranscriptCiCheckStatus::Failed);
                let settled = calls.load(Ordering::SeqCst);
                clock.advance(Duration::from_secs(30));
                if changed {
                    assert_eq!(read(mentions.clone()), TranscriptCiCheckStatus::Running);
                    clock.advance(Duration::from_secs(30));
                    assert_eq!(read(mentions), TranscriptCiCheckStatus::Passed);
                } else {
                    assert_eq!(read(mentions), TranscriptCiCheckStatus::Failed);
                    assert_eq!(calls.load(Ordering::SeqCst), settled);
                }
            }
        }
    }

    fn old_failure_then_push(pause: bool) -> (Arc<CiPoller>, Arc<FakeClock>) {
        const START: u64 = 1_765_000_000_000;
        let clock = FakeClock::new(START);
        let github = clock.clone();
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            let now = github.unix_ms();
            let elapsed = (now - START) / 1000;
            let mut response = if path.ends_with("/pulls/1") {
                let sha = if elapsed == 0 { "aaaa1111" } else { "bbbb2222" };
                let mut pr = pr_body("Open PR", "open", false, sha);
                pr["updated_at"] = json!("2025-12-06T05:30:00Z");
                if pause && elapsed == 60 {
                    let mut limited = ok_json("\"b\"", 1, pr)?;
                    limited.rate_limit_reset_secs = Some(START / 1000 + 360);
                    return Ok(limited);
                }
                ok_json(sha, 4900, pr)
            } else if path.ends_with("/status") {
                ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}))
            } else {
                let run = if path.contains("aaaa1111") || (!pause && elapsed < 660) {
                    json!({"id": 1, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2025-12-06T05:36:40Z"})
                } else if elapsed < 720 {
                    json!({"id": 2, "name": "ci", "status": "in_progress"})
                } else {
                    json!({"id": 2, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2025-12-06T05:58:30Z"})
                };
                ok_json("\"c\"", 4900, json!({"check_runs": [run]}))
            }?;
            response.date_ms = Some(now);
            Ok(response)
        });
        (Arc::new(CiPoller::new(client, clock.clone(), false)), clock)
    }

    #[test]
    fn catch_up_finding_an_old_failure_on_a_new_head_shows_its_rerun() {
        let (poller, clock) = old_failure_then_push(false);
        let read = || {
            poller
                .select_and_build(pr_mentions(1), Some(0), clock.unix_ms())
                .remove(0)
        };
        assert_eq!(read().status, TranscriptCiCheckStatus::Failed);
        clock.advance(Duration::from_secs(600));
        let next = read();
        assert_eq!(next.head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(next.status, TranscriptCiCheckStatus::Failed);
        clock.advance(LATE_CHECK_GRACE);
        assert_eq!(read().status, TranscriptCiCheckStatus::Running);
        clock.advance(Duration::from_secs(60));
        assert_eq!(read().status, TranscriptCiCheckStatus::Passed);
    }

    #[test]
    fn catch_up_finding_a_new_head_at_the_quota_floor_keeps_it_for_the_next_turn() {
        let (poller, clock) = old_failure_then_push(true);
        let read = |prompt| poller.select_tallied(pr_mentions(1), Some(prompt), clock.unix_ms());
        assert_eq!(read(0).0[0].status, TranscriptCiCheckStatus::Failed);
        clock.advance(LATE_CHECK_GRACE);
        let (cards, tally) = read(0);
        assert_eq!(cards[0].head_sha.as_deref(), Some("bbbb2222"));
        assert!(cards[0].rate_limited);
        assert_eq!(tally.unresolved, 1);
        clock.advance(Duration::from_secs(30));
        // The next prompt follows the PR mention at position 1.
        assert!(read(2).0[0].rate_limited);
        clock.advance(Duration::from_secs(270));
        assert_eq!(read(2).0[0].status, TranscriptCiCheckStatus::Running);
    }

    #[test]
    fn catch_up_retries_after_metadata_or_budget_failure() {
        for budget in [false, true] {
            let (poller, clock, _) =
                old_failure_with_late_checks(false, (!budget).then_some(Outage::Once));
            let read =
                || poller.select_and_build(pr_mentions(1), Some(0), clock.unix_ms())[0].status;
            assert_eq!(read(), TranscriptCiCheckStatus::Failed);
            clock.advance(LATE_CHECK_GRACE);
            if budget {
                // Another worker used the last reservation after dispatch.
                let key = pr_mentions(1).remove(0).key;
                let snapshot = {
                    let mut state = lock(&poller.state);
                    state.budget.paid_tokens = 0.0;
                    state.budget.last_refill = Some(clock.now());
                    state.slots[&key].clone()
                };
                poller.fetch(&key, snapshot);
            } else {
                assert_eq!(read(), TranscriptCiCheckStatus::Failed);
            }
            clock.advance(Duration::from_secs(30));
            assert_eq!(read(), TranscriptCiCheckStatus::Running);
            clock.advance(Duration::from_secs(30));
            assert_eq!(read(), TranscriptCiCheckStatus::Passed);
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Outage {
        Once,
        Offline,
        RateLimit,
        NoAuth,
    }

    #[test]
    fn failed_catch_up_keeps_the_settled_answer_until_recovery() {
        for outage in [Outage::Offline, Outage::RateLimit, Outage::NoAuth] {
            let (poller, clock, calls) = old_failure_with_late_checks(false, Some(outage));
            let read =
                || poller.select_and_build(pr_mentions(1), Some(0), clock.unix_ms())[0].status;
            assert_eq!(read(), TranscriptCiCheckStatus::Failed);
            clock.advance(LATE_CHECK_GRACE);
            assert_eq!(read(), TranscriptCiCheckStatus::Failed);
            let attempts = calls.load(Ordering::SeqCst);
            for _ in 0..9 {
                clock.advance(Duration::from_secs(30));
                assert_eq!(read(), TranscriptCiCheckStatus::Failed, "{outage:?}");
            }
            if matches!(outage, Outage::NoAuth | Outage::RateLimit) {
                assert_eq!(calls.load(Ordering::SeqCst), attempts);
            }
            clock.advance(TOKEN_TTL);
            assert_eq!(read(), TranscriptCiCheckStatus::Passed, "{outage:?}");
        }
    }

    fn old_failure_with_late_checks(
        changed: bool,
        outage: Option<Outage>,
    ) -> (Arc<CiPoller>, Arc<FakeClock>, Arc<AtomicUsize>) {
        const START: u64 = 1_765_000_000_000;
        let clock = FakeClock::new(START);
        let github = clock.clone();
        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            let now = github.unix_ms();
            let elapsed = (now - START) / 1000;
            let mut response = if path.ends_with("/pulls/1") {
                match outage {
                    Some(Outage::Once) if elapsed == 60 => {
                        return Err(HttpError::Transient("offline".into()))
                    }
                    Some(Outage::Offline) if (60..400).contains(&elapsed) => {
                        return Err(HttpError::Transient("offline".into()))
                    }
                    Some(Outage::NoAuth) if elapsed == 60 => return Err(HttpError::NoAuth),
                    Some(Outage::RateLimit) if elapsed == 60 => {
                        let mut limited = ok_json("\"p\"", 4900, json!({}))?;
                        limited.status = 429;
                        limited.retry_after_secs = Some(300);
                        return Ok(limited);
                    }
                    _ => {}
                }
                let mut pr = pr_body("Open PR", "open", false, "aaaa1111");
                pr["updated_at"] = json!(if changed && elapsed >= 48 {
                    "2025-12-06T05:47:28Z"
                } else {
                    "2025-12-06T05:30:00Z"
                });
                ok_json("\"p\"", 4900, pr)
            } else if path.ends_with("/status") {
                ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}))
            } else {
                let run = match elapsed {
                    0..75 => {
                        json!({"id": 1, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2025-12-06T05:36:40Z"})
                    }
                    75..110 => json!({"id": 2, "name": "ci", "status": "in_progress"}),
                    _ => {
                        json!({"id": 2, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2025-12-06T05:48:30Z"})
                    }
                };
                ok_json("\"c\"", 4900, json!({"check_runs": [run]}))
            }?;
            response.date_ms = Some(now);
            Ok(response)
        });
        (
            Arc::new(CiPoller::new(client, clock.clone(), false)),
            clock,
            calls,
        )
    }

    #[test]
    fn a_reopened_chat_still_shows_checks_that_ended_long_ago_by_githubs_clock() {
        const GITHUB_MS: u64 = 1_765_000_000_000;
        const HOUR_MS: u64 = 3_600_000;
        // The chat is closed after one answer and reopened ten minutes later,
        // while GitHub does not answer. The local clock is an hour wrong.
        for (local_ms, ended_at, reopened) in [
            (
                GITHUB_MS - HOUR_MS,
                "2025-12-06T05:36:40Z",
                TranscriptCiCheckStatus::Passed,
            ),
            // Ten seconds after the end a late check may still come.
            (
                GITHUB_MS + HOUR_MS,
                "2025-12-06T05:46:30Z",
                TranscriptCiCheckStatus::Unknown,
            ),
        ] {
            let clock = FakeClock::new(local_ms);
            let github = clock.clone();
            let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
                if github.unix_ms() > local_ms {
                    return Err(HttpError::Transient("offline".into()));
                }
                let body = if path == "/repos/o/r/pulls/1" {
                    let mut pr = pr_body("Open PR", "open", false, "aaaa1111");
                    pr["updated_at"] = json!("2025-12-06T05:30:00Z");
                    pr
                } else if path.ends_with("/check-runs?per_page=100") {
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": ended_at}]})
                } else {
                    json!({"state": "success", "statuses": []})
                };
                parse_http_response(
                    format!("HTTP/2 200\r\ndate: Sat, 06 Dec 2025 05:46:40 GMT\r\n\r\n{body}")
                        .as_bytes(),
                )
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let read =
                || poller.select_and_build(pr_mentions(1), Some(0), GITHUB_MS + 1000)[0].status;
            assert_eq!(read(), TranscriptCiCheckStatus::Passed);
            clock.advance(Duration::from_secs(600));
            assert_eq!(read(), reopened, "ended at {ended_at}");
        }
    }

    /// 2026-11-17T13:14:15Z
    const PR_OPENED_MS: u64 = 1_794_921_255_000;

    /// A commit whose push check passed at 13:09:28. Its pull request is a draft
    /// until `PR_OPENED_MS`; its own check starts 7 s later, takes 10 s, and is
    /// listed only once it has started. Somebody comments every 25 s from then on.
    fn pr_opened_on_a_passed_commit(
        clock: &Arc<FakeClock>,
        conclusion: &'static str,
    ) -> MockHarness {
        let github = clock.clone();
        MockGitHub::build(move |path, _, _| {
            let now_ms = github.unix_ms();
            let open_secs = now_ms.checked_sub(PR_OPENED_MS).map(|ms| ms / 1000);
            let mut response = if path == "/repos/o/r/pulls/1" {
                let mut pr = pr_body("Open PR", "open", false, "aaaa1111");
                pr["draft"] = json!(open_secs.is_none());
                pr["updated_at"] = match open_secs {
                    None => json!("2026-11-17T13:09:19Z"),
                    Some(secs) => {
                        let secs = 15 + secs / 25 * 25;
                        json!(format!(
                            "2026-11-17T13:{}:{:02}Z",
                            14 + secs / 60,
                            secs % 60
                        ))
                    }
                };
                ok_json("\"p\"", 4900, pr)
            } else if path.ends_with("/check-runs?per_page=100") {
                let mut runs = vec![
                    json!({"id": 1, "name": "unit", "status": "completed", "conclusion": "success", "completed_at": "2026-11-17T13:09:28Z", "check_suite": {"id": 1}}),
                ];
                match open_secs {
                    None | Some(0..7) => {}
                    Some(7..17) => runs.push(json!({"id": 2, "name": "unit", "status": "in_progress", "check_suite": {"id": 2}})),
                    Some(_) => runs.push(json!({"id": 2, "name": "unit", "status": "completed", "conclusion": conclusion, "completed_at": "2026-11-17T13:14:32Z", "check_suite": {"id": 2}})),
                }
                ok_json("\"c\"", 4900, json!({"check_runs": runs}))
            } else {
                ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}))
            }?;
            response.date_ms = Some(now_ms);
            Ok(response)
        })
    }

    #[test]
    fn a_new_pull_request_on_a_long_passed_commit_shows_its_own_checks() {
        for (conclusion, result) in [
            ("success", TranscriptCiCheckStatus::Passed),
            ("failure", TranscriptCiCheckStatus::Failed),
        ] {
            let clock = FakeClock::new(PR_OPENED_MS + 2000);
            let (client, calls, _, _) = pr_opened_on_a_passed_commit(&clock, conclusion);
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let read = || {
                let card = poller
                    .select_and_build(pr_mentions(1), Some(0), 1_765_000_001_000)
                    .remove(0);
                (card.status, card.total)
            };
            assert_eq!(read(), (TranscriptCiCheckStatus::Passed, 1));
            for _ in 0..4 {
                clock.advance(Duration::from_secs(25));
                assert_eq!(read(), (result, 2));
            }

            // The comments that go on do not keep the polling alive.
            let settled_calls = calls.load(Ordering::SeqCst);
            for _ in 0..4 {
                clock.advance(Duration::from_secs(25));
                assert_eq!(read(), (result, 2));
            }
            assert_eq!(calls.load(Ordering::SeqCst), settled_calls);
        }
    }

    #[test]
    fn a_settled_draft_marked_ready_shows_the_checks_that_start_then() {
        let clock = FakeClock::new(PR_OPENED_MS - 120_000);
        let (client, _, _, _) = pr_opened_on_a_passed_commit(&clock, "failure");
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mut mentions = pr_mentions(1);
        let read = |mentions: &[Mention]| {
            poller.select_and_build(mentions.to_vec(), Some(0), 1_765_000_002_000)[0].status
        };
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Passed);

        // `gh pr ready` names the pull request again.
        clock.advance(Duration::from_secs(122));
        mentions[0].updated_ms += 1000;
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Passed);
        clock.advance(Duration::from_secs(25));
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Failed);
    }

    #[test]
    fn a_settled_pull_request_closed_and_reopened_between_polls_shows_its_new_checks() {
        const REOPENED_MS: u64 = PR_OPENED_MS;
        let clock = FakeClock::new(REOPENED_MS - 120_000);
        let github = clock.clone();
        // Every poll finds the pull request open. Its own check starts 9 s after
        // the reopening and fails 10 s later.
        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            let now_ms = github.unix_ms();
            let reopened_secs = now_ms.checked_sub(REOPENED_MS).map(|ms| ms / 1000);
            let mut response = if path == "/repos/o/r/pulls/1" {
                let mut pr = pr_body("Open PR", "open", false, "aaaa1111");
                pr["updated_at"] = json!(match reopened_secs {
                    None => "2026-11-17T13:09:19Z",
                    Some(_) => "2026-11-17T13:14:15Z",
                });
                ok_json("\"p\"", 4900, pr)
            } else if path.ends_with("/check-runs?per_page=100") {
                let mut runs = vec![
                    json!({"id": 1, "name": "unit", "status": "completed", "conclusion": "success", "completed_at": "2026-11-17T13:09:28Z", "check_suite": {"id": 1}}),
                ];
                match reopened_secs {
                    None | Some(0..9) => {}
                    Some(9..19) => runs.push(json!({"id": 2, "name": "unit", "status": "in_progress", "check_suite": {"id": 2}})),
                    Some(_) => runs.push(json!({"id": 2, "name": "unit", "status": "completed", "conclusion": "failure", "completed_at": "2026-11-17T13:14:34Z", "check_suite": {"id": 2}})),
                }
                ok_json("\"c\"", 4900, json!({"check_runs": runs}))
            } else {
                ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}))
            }?;
            response.date_ms = Some(now_ms);
            Ok(response)
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mut mentions = pr_mentions(1);
        let read = |mentions: &[Mention]| {
            poller.select_and_build(mentions.to_vec(), Some(0), 1_765_000_010_000)[0].status
        };
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Passed);
        clock.advance(Duration::from_secs(25));
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Passed);
        assert_eq!(calls.load(Ordering::SeqCst), 3, "settled on one poll");

        // `gh pr close 1 && gh pr reopen 1` names the pull request again.
        clock.advance(Duration::from_secs(97));
        mentions[0].updated_ms += 1000;
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Passed);
        clock.advance(Duration::from_secs(25));
        assert_eq!(read(&mentions), TranscriptCiCheckStatus::Failed);

        // Naming it before every read costs one poll each and never keeps the
        // polling alive once the naming stops.
        let calls_before = calls.load(Ordering::SeqCst);
        for _ in 0..4 {
            clock.advance(Duration::from_secs(25));
            mentions[0].updated_ms += 1000;
            assert_eq!(read(&mentions), TranscriptCiCheckStatus::Failed);
        }
        let settled_calls = calls.load(Ordering::SeqCst);
        assert_eq!(settled_calls, calls_before + 4 * 3);
        for _ in 0..4 {
            clock.advance(Duration::from_secs(25));
            assert_eq!(read(&mentions), TranscriptCiCheckStatus::Failed);
        }
        assert_eq!(calls.load(Ordering::SeqCst), settled_calls);
    }

    #[test]
    fn a_poll_before_the_command_has_run_does_not_hide_the_checks_it_starts() {
        for (name, command, draft_before, output) in [
            (
                "ci-early-poll-reopen",
                "gh pr close 1 -R o/r && gh pr reopen 1 -R o/r",
                false,
                "✓ Closed pull request o/r#1 (feat)\n✓ Reopened pull request o/r#1 (feat)\n",
            ),
            (
                "ci-early-poll-ready",
                "gh pr ready 1 -R o/r",
                true,
                "✓ Pull request o/r#1 is marked as \"ready for review\"\n",
            ),
        ] {
            let clock = FakeClock::new(PR_OPENED_MS);
            let github = clock.clone();
            let has_run = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ran = Arc::clone(&has_run);
            let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
                let ran = ran.load(Ordering::SeqCst);
                let mut response = if path == "/repos/o/r/pulls/1" {
                    let mut pr = pr_body("Open PR", "open", false, "aaaa1111");
                    pr["draft"] = json!(draft_before && !ran);
                    pr["updated_at"] = json!("2026-11-17T13:09:19Z");
                    ok_json("\"p\"", 4900, pr)
                } else if path.contains("/check-runs") {
                    let mut runs = vec![
                        json!({"id": 1, "name": "scope", "status": "completed", "conclusion": "success", "completed_at": "2026-11-17T13:09:28Z"}),
                    ];
                    if ran {
                        runs.push(json!({"id": 2, "name": "build", "status": "in_progress"}));
                    }
                    ok_json("\"c\"", 4900, json!({"check_runs": runs}))
                } else {
                    ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}))
                }?;
                response.date_ms = Some(github.unix_ms());
                Ok(response)
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mut session = Fixture::new(name);
            let read = |session: &Fixture| {
                let (cards, _) =
                    with_index(&session.path, |view| view.ci_checks_with(&poller)).unwrap();
                cards[0].status
            };

            session.user("run the checks again");
            bash_call_at(&mut session, "c1", command, PR_OPENED_MS);
            assert_eq!(read(&session), TranscriptCiCheckStatus::Passed, "{name}");
            assert_eq!(calls.load(Ordering::SeqCst), 3, "{name}: settled at once");

            has_run.store(true, Ordering::SeqCst);
            bash_output_at(&mut session, "c1", output, PR_OPENED_MS + 3_000);
            clock.advance(Duration::from_secs(25));
            assert_eq!(read(&session), TranscriptCiCheckStatus::Running, "{name}");
        }
    }

    #[test]
    fn a_closed_pull_request_named_again_shows_its_reopening_and_a_merged_one_stays_finished() {
        // An evicted pull request is known only by its mark in `known_finished`.
        for (merged, evicted) in [(false, false), (false, true), (true, false), (true, true)] {
            let clock = FakeClock::new(1_765_000_000_000);
            let is_reopened = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reopened = Arc::clone(&is_reopened);
            let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
                let reopened = reopened.load(Ordering::SeqCst);
                if path == "/repos/o/r/pulls/1" {
                    let state = if reopened { "open" } else { "closed" };
                    return ok_json("\"p\"", 4900, pr_body("PR", state, merged, "aaaa1111"));
                }
                if !path.contains("/check-runs") {
                    return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
                }
                let mut runs = vec![
                    json!({"id": 1, "name": "scope", "status": "completed", "conclusion": "success"}),
                ];
                if reopened {
                    runs.push(json!({"id": 2, "name": "build", "status": "in_progress"}));
                }
                ok_json("\"c\"", 4900, json!({"check_runs": runs}))
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mut mentions = pr_mentions(1);
            let read = |mentions: &[Mention], newest_prompt: usize| {
                clock.advance(Duration::from_secs(25));
                let cards = poller.select_and_build(
                    mentions.to_vec(),
                    Some(newest_prompt),
                    1_765_000_010_000,
                );
                let status = cards.first().map(|card| card.status);
                (status, calls.load(Ordering::SeqCst))
            };
            let passed = Some(TranscriptCiCheckStatus::Passed);
            for _ in 0..3 {
                assert_eq!(read(&mentions, 0), (passed, 3), "merged: {merged}");
            }

            // Named while it is still closed: one more poll, then none.
            mentions[0].updated_ms += 1000;
            let polled = if merged { 3 } else { 6 };
            for _ in 0..3 {
                assert_eq!(read(&mentions, 0), (passed, polled), "merged: {merged}");
            }

            // Reopened and named, and the user has written since.
            is_reopened.store(!merged, Ordering::SeqCst);
            mentions[0].updated_ms += 1000;
            if evicted {
                lock(&poller.state).slots.remove(&mentions[0].key);
            }
            let expected = if merged {
                (None, 3)
            } else {
                (Some(TranscriptCiCheckStatus::Running), 9)
            };
            assert_eq!(
                read(&mentions, 5),
                expected,
                "merged: {merged}, evicted: {evicted}"
            );
        }
    }

    #[test]
    fn a_reopening_named_while_a_poll_still_finds_it_closed_is_not_missed() {
        const START_MS: u64 = 1_765_000_000_000;
        let clock = FakeClock::new(START_MS);
        let github = clock.clone();
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            let reopened = github.unix_ms() > START_MS;
            if path == "/repos/o/r/pulls/1" {
                let state = if reopened { "open" } else { "closed" };
                return ok_json("\"p\"", 4900, pr_body("PR", state, false, "aaaa1111"));
            }
            if !path.contains("/check-runs") {
                return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
            }
            let run = if reopened {
                json!({"id": 2, "name": "build", "status": "in_progress"})
            } else {
                json!({"id": 1, "name": "build", "status": "completed", "conclusion": "success"})
            };
            ok_json("\"c\"", 4900, json!({"check_runs": [run]}))
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mut mentions = pr_mentions(1);
        let key = mentions[0].key.clone();
        let mut slot = CheckSlot::new(&key, &mentions[0], clock.now());
        slot.fetching = true;
        let in_flight = slot.clone();
        mentions[0].updated_ms += 1000;
        slot.note_mention(&mentions[0]);
        lock(&poller.state).slots.insert(key.clone(), slot);
        poller.fetch(&key, in_flight);

        clock.advance(Duration::from_secs(25));
        let cards = poller.select_and_build(mentions, Some(0), START_MS + 10_000);
        assert_eq!(cards[0].status, TranscriptCiCheckStatus::Running);
    }

    fn pr_mentions(count: u64) -> Vec<Mention> {
        (1..=count)
            .map(|number| Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000 + number,
                position: usize::try_from(number).unwrap(),
            })
            .collect()
    }

    #[test]
    fn every_running_check_counts_though_the_page_lists_at_most_max_ci_checks() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if let Some(number) = path.strip_prefix("/repos/o/r/pulls/") {
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body("Open PR", "open", false, &format!("aaaa{number:0>4}")),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa") && path.contains("/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress", "conclusion": null}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa") && path.contains("/status") {
                return ok_json("\"s\"", 4900, json!({"state": "pending", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mentions = pr_mentions(MAX_CI_CHECKS as u64 + 2);
        // `MAX_FETCHES` workers resolve a few checks per read; the probe keeps
        // reading while some stay unresolved.
        let read = || poller.select_tallied(mentions.clone(), Some(0), 1_765_000_001_000);
        let (mut cards, mut tally) = read();
        for _ in 0..MAX_CI_CHECKS + 2 {
            if tally.unresolved == 0 {
                break;
            }
            (cards, tally) = read();
        }
        assert_eq!(cards.len(), MAX_CI_CHECKS);
        assert!(cards
            .iter()
            .all(|card| card.status == TranscriptCiCheckStatus::Running));
        assert_eq!(tally.running, MAX_CI_CHECKS as u32 + 2);
        assert_eq!(tally.unresolved, 0);
    }

    #[test]
    fn every_running_check_counts_past_the_process_wide_cache_bound() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if let Some(number) = path.strip_prefix("/repos/o/r/pulls/") {
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body("Open PR", "open", false, &format!("aaaa{number:0>4}")),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa") && path.contains("/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress", "conclusion": null}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa") && path.contains("/status") {
                return ok_json("\"s\"", 4900, json!({"state": "pending", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        lock(&poller.state).budget.unmetered = true;
        let mentions = pr_mentions(CACHED_CHECKS as u64 + 1);
        let read = || poller.select_tallied(mentions.clone(), Some(0), 1_765_000_001_000);
        let (_, mut tally) = read();
        for _ in 0..4 {
            (_, tally) = read();
        }
        assert_eq!(tally.running, CACHED_CHECKS as u32 + 1);
        assert_eq!(tally.unresolved, 0);
    }

    #[test]
    fn a_completed_check_stays_readable_past_a_cache_full_of_followed_running_checks() {
        let clock = FakeClock::new(1_765_000_000_000);
        let completed = CACHED_CHECKS as u64 + 1;
        let completed_runs = format!("/repos/o/r/commits/aaaa{completed:0>4}/check-runs");
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            if let Some(number) = path.strip_prefix("/repos/o/r/pulls/") {
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body("Open PR", "open", false, &format!("aaaa{number:0>4}")),
                );
            }
            if path.starts_with(&completed_runs) {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa") && path.contains("/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress", "conclusion": null}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa") && path.contains("/status") {
                return ok_json("\"s\"", 4900, json!({"statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        // The newest turn names the completed PR; every older one still runs.
        lock(&poller.state).budget.unmetered = true;
        let mentions = pr_mentions(completed);
        let read = || poller.select_tallied(mentions.clone(), Some(0), 1_765_000_001_000);
        let completed_id = format!("pr:o/r#{completed}");
        for _ in 0..4 {
            read();
        }
        // Each later read still finds the completed check's answer: the
        // followed running checks do not crowd it out of the cache.
        for _ in 0..3 {
            let (cards, tally) = read();
            assert_eq!(tally.running, CACHED_CHECKS as u32);
            assert_eq!(tally.unresolved, 0);
            let card = cards
                .iter()
                .find(|card| card.id == completed_id)
                .expect("the newest check is listed");
            assert_eq!(card.status, TranscriptCiCheckStatus::Passed);
        }
    }

    #[test]
    fn checks_a_rate_limit_leaves_unanswered_stay_unresolved() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|_, _, _| {
            Ok(HttpResponse {
                status: 429,
                etag: None,
                rate_limit_limit: None,
                rate_limit_remaining: Some(0),
                rate_limit_reset_secs: Some(1_765_000_000 + 180),
                retry_after_secs: Some(60),
                date_ms: None,
                body: b"{}".to_vec(),
            })
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mentions = pr_mentions(MAX_CI_CHECKS as u64 + 1);
        let (cards, tally) = poller.select_tallied(mentions, Some(0), 1_765_000_001_000);
        assert!(cards
            .iter()
            .all(|card| card.status == TranscriptCiCheckStatus::Unknown));
        assert_eq!(tally.running, 0);
        assert_eq!(tally.unresolved, MAX_CI_CHECKS as u32 + 1);
    }

    #[test]
    fn workflow_run_extracts_active_and_failed_steps_and_dedups_against_listed_pr() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/50" {
                return ok_json("\"pr\"", 4900, pr_body("PR 50", "open", false, "eeee5555"));
            }
            if path.starts_with("/repos/o/r/commits/eeee5555/check-runs") {
                return ok_json(
                    "\"cr\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "test", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/eeee5555/status") {
                return ok_json("\"st\"", 4900, json!({"state": "success", "statuses": []}));
            }
            // Duplicate run triggered by PR 50.
            if path == "/repos/o/r/actions/runs/1001" {
                return ok_json(
                    "\"r1\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "PR 50 CI",
                        "head_branch": "feat",
                        "head_sha": "eeee5555",
                        "status": "completed",
                        "conclusion": "success",
                        "event": "pull_request",
                        "pull_requests": [{"number": 50}]
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/1001/jobs?per_page=100" {
                return ok_json("\"j1\"", 4900, json!({"jobs": []}));
            }
            // Standalone TestFlight workflow run (non-PR).
            if path == "/repos/o/r/actions/runs/2002" {
                return ok_json(
                    "\"r2\"",
                    4900,
                    json!({
                        "name": "TestFlight",
                        "display_title": "Release v1.3.38",
                        "head_branch": "v1.3.38",
                        "head_sha": "ffff6666",
                        "status": "in_progress",
                        "conclusion": null,
                        "event": "workflow_dispatch",
                        "pull_requests": []
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/2002/jobs?per_page=100" {
                return ok_json(
                    "\"j2\"",
                    4900,
                    json!({
                        "jobs": [
                            {
                                "name": "ios-release",
                                "status": "in_progress",
                                "steps": [
                                    {"name": "Checkout", "status": "completed", "conclusion": "success"},
                                    {"name": "Archive", "status": "in_progress", "conclusion": null}
                                ]
                            },
                            {
                                "name": "lint",
                                "status": "completed",
                                "conclusion": "failure",
                                "steps": [
                                    {"name": "Run swiftlint", "status": "completed", "conclusion": "failure"}
                                ]
                            }
                        ]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mentions = vec![
            Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 50,
                },
                head_sha: None,
                updated_ms: 1_765_000_001_000,
                position: 1,
            },
            Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: 1001,
                },
                head_sha: None,
                updated_ms: 1_765_000_002_000,
                position: 2,
            },
            Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: 2002,
                },
                head_sha: None,
                updated_ms: 1_765_000_003_000,
                position: 3,
            },
        ];

        let cards = poller.select_and_build(mentions, Some(0), 1_765_000_003_000);
        let ids: Vec<&str> = cards.iter().map(|c| c.id.as_str()).collect();
        // Duplicate PR run 1001 is omitted; PR 50 and standalone run 2002 remain!
        assert_eq!(ids, vec!["run:o/r/2002", "pr:o/r#50"]);
        let tf = &cards[0];
        assert_eq!(tf.status, TranscriptCiCheckStatus::Failed);
        // Sorted failed first, then running.
        assert_eq!(tf.jobs[0].name, "lint");
        assert_eq!(tf.jobs[0].detail.as_deref(), Some("Run swiftlint"));
        assert_eq!(tf.jobs[1].name, "ios-release");
        assert_eq!(tf.jobs[1].detail.as_deref(), Some("Archive"));
    }

    #[test]
    fn cache_eviction_thrash_never_resurrects_old_evicted_prs_as_pending() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path.contains("/pulls/") {
                return ok_json("\"p\"", 4900, pr_body("Old PR", "closed", true, "aaaa1111"));
            }
            if path.contains("/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.contains("/status") {
                return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        lock(&poller.state).budget.unmetered = true;

        // Fill cache beyond CACHED_CHECKS with finished PRs spread over earlier
        // turns, plus 1 brand-new turn later.
        let total = CACHED_CHECKS as u64 + 11;
        let hour = 60 * 60 * 1000u64;
        let t0 = 1_700_000_000_000u64;
        let mut mentions = Vec::new();
        for i in 1..=total {
            let m = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: i,
                },
                head_sha: None,
                updated_ms: t0 + i * hour,
                position: i as usize,
            };
            // Poll each as it arrives so it enters and settles in cache,
            // eventually evicting the oldest ones once len > CACHED_CHECKS.
            let _ = poller.select_and_build(vec![m.clone()], Some(0), m.updated_ms);
            mentions.push(m);
            clock.advance(Duration::from_millis(10));
        }

        // Confirm oldest PR #1 was evicted from the cache.
        assert!(
            !lock(&poller.state)
                .slots
                .contains_key(&CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 1,
                }),
            "oldest PR should have been evicted once cache exceeded CACHED_CHECKS"
        );

        let calls_before = calls.load(Ordering::SeqCst);
        // Conversation advances to a turn well past 24h after even the newest PR.
        let newest_record_ms = t0 + (total + 45) * hour;
        let cards = poller.select_and_build(mentions, Some(total as usize + 50), newest_record_ms);
        assert!(
            cards.is_empty(),
            "evicted >24h old PRs must NOT resurrect as pending; got {cards:?}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_before,
            "zero GitHub calls should fire for >24h old evicted PRs"
        );
    }

    #[test]
    fn stale_unfinished_answer_degrades_to_unknown_rather_than_claiming_running() {
        let clock = FakeClock::new(1_765_000_000_000);
        let fail_after_first = Arc::new(AtomicUsize::new(0));
        let flag = Arc::clone(&fail_after_first);
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            if flag.load(Ordering::SeqCst) > 0 {
                return Err(HttpError::Transient("upstream 502".into()));
            }
            if path == "/repos/o/r/pulls/7" {
                return ok_json("\"p\"", 4900, pr_body("PR 7", "open", false, "abcd1234"));
            }
            if path.starts_with("/repos/o/r/commits/abcd1234/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/abcd1234/status") {
                return ok_json("\"s\"", 4900, json!({"state": "pending", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 7,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Running);

        // GitHub starts failing and STALE_ANSWER (90s) elapses.
        fail_after_first.store(1, Ordering::SeqCst);
        clock.advance(STALE_ANSWER + Duration::from_secs(5));
        let stale = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(stale[0].status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(stale[0].title.as_deref(), Some("PR 7"));
    }

    #[test]
    fn confirmed_running_item_older_than_24h_stays_listed_until_it_finishes() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, inm, _| {
            if path == "/repos/o/r/pulls/88" {
                if inm.is_some() {
                    return not_modified("\"p\"", 4900);
                }
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body("Long build", "open", false, "beef1234"),
                );
            }
            if path.starts_with("/repos/o/r/commits/beef1234/check-runs") {
                if inm.is_some() {
                    return not_modified("\"c\"", 4900);
                }
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 88, "name": "long-job", "status": "in_progress"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/beef1234/status") {
                if inm.is_some() {
                    return not_modified("\"s\"", 4900);
                }
                return ok_json("\"s\"", 4900, json!({"state": "pending", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let hour = 60 * 60 * 1000u64;
        let t0 = 1_700_000_000_000u64;
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 88,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // Confirmed active on initial poll.
        let first = poller.select_and_build(vec![mention.clone()], Some(0), t0);
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Running);

        // Even when the conversation moves to an earlier turn 7h or 30h later,
        // a freshly confirmed active CheckRun stays listed until it finishes.
        clock.advance(Duration::from_secs(30));
        let at_7h = poller.select_and_build(vec![mention.clone()], Some(10), t0 + 7 * hour);
        assert_eq!(at_7h.len(), 1);
        assert_eq!(at_7h[0].id, "pr:o/r#88");
        assert_eq!(at_7h[0].status, TranscriptCiCheckStatus::Running);

        clock.advance(Duration::from_secs(30));
        let at_30h = poller.select_and_build(vec![mention], Some(20), t0 + 30 * hour);
        assert_eq!(at_30h.len(), 1);
        assert_eq!(at_30h[0].id, "pr:o/r#88");
        assert_eq!(at_30h[0].status, TranscriptCiCheckStatus::Running);
    }

    #[test]
    fn eviction_never_drops_in_flight_or_never_asked_slots() {
        let now = Instant::now();
        let mut slots = HashMap::new();
        for i in 1..=(CACHED_CHECKS as u64 + 2) {
            let key = CheckKey::PullRequest {
                repo: "o/r".into(),
                number: i,
            };
            let mention = Mention {
                key: key.clone(),
                head_sha: None,
                updated_ms: i,
                position: i as usize,
            };
            let mut slot = CheckSlot::new(&key, &mention, now + Duration::from_secs(i));
            slot.attempted = Some(now + Duration::from_secs(i));
            slots.insert(key, slot);
        }
        // Add an in-flight slot (oldest `used`) and a never-asked slot (second oldest `used`).
        let inflight_key = CheckKey::PullRequest {
            repo: "o/r".into(),
            number: 901,
        };
        let mut inflight = CheckSlot::new(
            &inflight_key,
            &Mention {
                key: inflight_key.clone(),
                head_sha: None,
                updated_ms: 1,
                position: 1,
            },
            now,
        );
        inflight.fetching = true;
        inflight.attempted = Some(now);
        slots.insert(inflight_key.clone(), inflight);

        let never_asked_key = CheckKey::PullRequest {
            repo: "o/r".into(),
            number: 902,
        };
        let never_asked = CheckSlot::new(
            &never_asked_key,
            &Mention {
                key: never_asked_key.clone(),
                head_sha: None,
                updated_ms: 2,
                position: 2,
            },
            now,
        );
        slots.insert(never_asked_key.clone(), never_asked);

        let mut state = CiState {
            slots,
            ..CiState::default()
        };
        state.evict_slots(
            CACHED_CHECKS,
            now + Duration::from_secs(CACHED_CHECKS as u64 + 2) + WANTED_FOR,
        );
        let slots = state.slots;
        // The bound applies to the settled slots; the two kept ones take none
        // of it.
        assert_eq!(slots.len(), CACHED_CHECKS + 2);
        assert!(
            slots.contains_key(&inflight_key),
            "in-flight slot must stay"
        );
        assert!(
            slots.contains_key(&never_asked_key),
            "never-asked slot must stay"
        );
        // The two oldest settled slots (#1 and #2) were evicted instead.
        assert!(!slots.contains_key(&CheckKey::PullRequest {
            repo: "o/r".into(),
            number: 1
        }));
        assert!(!slots.contains_key(&CheckKey::PullRequest {
            repo: "o/r".into(),
            number: 2
        }));
    }

    #[test]
    fn http_response_parser_handles_100_continue_mixed_case_and_304() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200 \r\nETag: W/\"abc\"\r\nX-RateLimit-Remaining: 4512\r\nX-RateLimit-Reset: 1800000000\r\n\r\n{\"ok\":true}";
        let parsed = parse_http_response(raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.etag.as_deref(), Some("W/\"abc\""));
        assert_eq!(parsed.rate_limit_remaining, Some(4512));
        assert_eq!(parsed.rate_limit_reset_secs, Some(1_800_000_000));
        assert_eq!(parsed.body, b"{\"ok\":true}");

        let raw_304 = b"HTTP/2 304\r\netag: \"xyz\"\r\nx-ratelimit-remaining: 4512\r\nretry-after: 30\r\n\r\n";
        let parsed_304 = parse_http_response(raw_304).unwrap();
        assert_eq!(parsed_304.status, 304);
        assert_eq!(parsed_304.etag.as_deref(), Some("\"xyz\""));
        assert_eq!(parsed_304.retry_after_secs, Some(30));
        assert!(parsed_304.body.is_empty());

        let cfg = build_curl_config("ghp_tok", parsed.etag.as_deref());
        assert!(cfg.contains("header = \"Authorization: Bearer ghp_tok\"\n"));
        assert!(cfg.contains("header = \"If-None-Match: W/\\\"abc\\\"\"\n"));
        let bad_cfg = build_curl_config("ghp_tok", Some("\"bad\nheader\""));
        assert!(!bad_cfg.contains("If-None-Match"));
    }

    #[test]
    fn a_proxys_connect_reply_is_not_read_as_githubs_answer() {
        let raw = b"HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 304 \r\netag: \"xyz\"\r\nx-ratelimit-remaining: 4512\r\n\r\n";
        let parsed = parse_http_response(raw).unwrap();
        assert_eq!(parsed.status, 304);
        assert_eq!(parsed.etag.as_deref(), Some("\"xyz\""));
        assert_eq!(parsed.rate_limit_remaining, Some(4512));
        assert!(parsed.body.is_empty());
    }

    #[test]
    fn guest_page_request_populates_ci_checks_like_owner() {
        let mut session = Fixture::new("ci-guest-gate");
        let t0 = 1_765_000_000_000u64;
        session.user("open pr");
        bash_at(
            &mut session,
            "c1",
            "gh pr create --title 'secret'",
            "https://github.com/private/repo/pull/99\n",
            t0 + 1_000,
        );
        let owner_page = super::super::read_page(
            &session.path,
            &super::super::PageRequest {
                guest: false,
                ..Default::default()
            },
        )
        .unwrap();
        let guest_page = super::super::read_page(
            &session.path,
            &super::super::PageRequest {
                guest: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(guest_page.ci_checks, owner_page.ci_checks);
    }

    #[test]
    fn later_user_turn_with_message_timestamp_ages_old_unanswered_pr() {
        let mut session = Fixture::new("ci-user-turn-ages");
        let hour = 60 * 60 * 1000u64;
        let t0 = 1_765_000_000_000u64;
        session.user("friday");
        bash_at(
            &mut session,
            "c1",
            "gh pr create --title 'friday'",
            "https://github.com/o/r/pull/77\n",
            t0,
        );
        // Monday user turn stamped only via `message.timestamp` (no entry ISO8601).
        session.push(json!({
            "type": "message",
            "message": {
                "role": "user",
                "content": [{"type": "text", "text": "monday"}],
                "attribution": "user",
                "timestamp": t0 + 72 * hour,
            }
        }));
        let clock = FakeClock::new(t0 + 72 * hour);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            panic!("should not poll >24h old unanswered PR: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let (cards, _) = with_index(&session.path, |view| view.ci_checks_with(&poller)).unwrap();
        assert!(
            cards.is_empty(),
            "expected aged-out PR to drop, got {cards:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn concurrent_newer_mention_during_inflight_fetch_is_not_clobbered() {
        let clock = FakeClock::new(1_765_000_000_000);
        let key = CheckKey::PullRequest {
            repo: "o/r".into(),
            number: 42,
        };
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/42" {
                return ok_json("\"p1\"", 4900, pr_body("PR 42", "open", false, "1111aaaa"));
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/check-runs") {
                return ok_json(
                    "\"c1\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/status") {
                return ok_json("\"s1\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let old_mention = Mention {
            key: key.clone(),
            head_sha: Some("1111aaaa".into()),
            updated_ms: 1_765_000_000_000,
            position: 1,
        };
        let now = clock.now();
        let mut initial_slot = CheckSlot::new(&key, &old_mention, now);
        initial_slot.fetching = true;
        let snapshot = initial_slot.clone();
        lock(&poller.state).slots.insert(key.clone(), initial_slot);

        // While the old fetch is in flight, a newer turn pushes a new commit SHA.
        let newer_mention = Mention {
            key: key.clone(),
            head_sha: Some("2222bbbb".into()),
            updated_ms: 1_765_000_060_000,
            position: 5,
        };
        lock(&poller.state)
            .slots
            .get_mut(&key)
            .unwrap()
            .note_mention(&newer_mention);

        // Now the stale in-flight fetch settles.
        poller.fetch(&key, snapshot);

        let state = lock(&poller.state);
        let settled = state.slots.get(&key).unwrap();
        assert!(
            !settled.finished,
            "newer commit mention must keep PR polling open"
        );
        assert!(settled.force_meta_refresh, "must force PR metadata refresh");
        assert_eq!(settled.pr_head_sha(), Some("1111aaaa"));
        let SlotKind::PullRequest(pr) = &settled.kind else {
            panic!("expected PR slot");
        };
        assert_eq!(pr.hint_sha.as_deref(), Some("2222bbbb"));
    }

    #[test]
    fn within_24h_evicted_finished_prs_do_not_thrash_github_polling() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path.contains("/pulls/") {
                return ok_json("\"p\"", 4900, pr_body("Done PR", "open", false, "aaaa1111"));
            }
            if path.contains("/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.contains("/status") {
                return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        lock(&poller.state).budget.unmetered = true;

        let t0 = 1_765_000_000_000u64;
        let mut mentions = Vec::new();
        // Finished PRs all within the SAME hour (< 24h), exceeding CACHED_CHECKS.
        let total = CACHED_CHECKS as u64 + 6;
        for i in 1..=total {
            let m = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: i,
                },
                head_sha: None,
                updated_ms: t0 + i * 1_000,
                position: i as usize,
            };
            let _ = poller.select_and_build(vec![m.clone()], Some(0), m.updated_ms);
            clock.advance(LATE_CHECK_GRACE);
            let _ = poller.select_and_build(vec![m.clone()], Some(0), m.updated_ms);
            mentions.push(m);
            clock.advance(Duration::from_millis(5));
        }

        // PR #1 was evicted from `slots`, but remembered in `known_finished`.
        assert!(!lock(&poller.state)
            .slots
            .contains_key(&CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            }));

        let calls_before = calls.load(Ordering::SeqCst);
        // Conversation moves to a new turn still within the same hour (< 24h!).
        let cards = poller.select_and_build(mentions, Some(total as usize + 10), t0 + 1_200_000);
        assert!(
            cards.is_empty(),
            "evicted finished earlier-turn PRs must not resurrect within 24h: {cards:?}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_before,
            "zero GitHub calls should fire for evicted finished PRs remembered in known_finished"
        );
    }

    #[test]
    fn seeded_fuzz_extraction_never_panics_and_only_emits_valid_keys() {
        // Deterministic xorshift64 PRNG over 300 randomized shell commands & tool outputs,
        // including multi-byte UTF-8 after ESC (`\x1b✓`, `\x1bé`) and malformed ANSI/OSC-8.
        let mut seed: u64 = 0x5eed_cafe_beef_1234;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let fragments = [
            "gh pr checks ",
            "gh pr create ",
            "gh pr view ",
            "gh run watch ",
            "gitmoot review request ",
            "--repo ",
            "-R ",
            "--pr ",
            "--head-sha ",
            "--message \"--pr 999\" ",
            "https://github.com/",
            "http://github.com/",
            "owner/repo",
            "jerryfane/herdr",
            "a/.github",
            "../evil/repo",
            "bad..owner/repo",
            "owner/bad..repo",
            "owner/repo.",
            "/pull/123",
            "/pull/0",
            "/pull/new/branch",
            "/pull/999999999999999999999999",
            "/actions/runs/47936685090/job/555",
            "/actions/runs/abc",
            "$PR_NUM",
            "`whoami`",
            "\x1b[31m",
            "\x1b[0m",
            "\x1b✓",
            "\x1bé",
            "\x1b[éA",
            "\x1b]8;;https://github.com/org/app/pull/42\x07link\x1b]8;;\x07",
            "\x1b]8;id=1;https://github.com/org/app/pull/43\x1b\\🚀\x1b]8;;\x1b\\",
            "\x1b]0;title✓\x07",
            "\"unclosed quote",
            "'single quote",
            " && ",
            " | ",
            "; ",
            "\n",
            " --interval 15 ",
            " #42 ",
            "deadbeef",
            "zzzzzzzz",
            "\\\"",
        ];

        for _ in 0..300 {
            let count = (next_u64() % 14 + 1) as usize;
            let mut input = String::new();
            for _ in 0..count {
                let frag = fragments[(next_u64() as usize) % fragments.len()];
                input.push_str(frag);
            }
            let _ = strip_ansi(&input);
            for seed_item in extract_from_command(&input)
                .into_iter()
                .chain(extract_from_output(&input))
            {
                let (repo, num) = match &seed_item.key {
                    CheckKey::PullRequest { repo, number } => (repo.as_str(), *number),
                    CheckKey::WorkflowRun { repo, run_id } => (repo.as_str(), *run_id),
                };
                assert!(num > 0, "extracted zero id from {input:?}");
                let (owner, name) = repo.split_once('/').expect("repo has slash");
                assert!(
                    is_valid_owner(owner),
                    "invalid owner {owner:?} from {input:?}"
                );
                assert!(
                    is_valid_repo_name(name),
                    "invalid repo {name:?} from {input:?}"
                );
                assert!(!repo.contains(".."), "path traversal leaked: {repo:?}");
                if let Some(sha) = &seed_item.head_sha {
                    assert!(is_valid_sha(sha), "invalid sha {sha:?}");
                }
            }
        }
    }

    #[test]
    fn seeded_fuzz_http_and_github_json_payloads_stay_safe_and_bounded() {
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let statuses = [
            None,
            Some("queued"),
            Some("waiting"),
            Some("pending"),
            Some("requested"),
            Some("in_progress"),
            Some("completed"),
            Some("unexpected_state"),
            Some(""),
        ];
        let conclusions = [
            None,
            Some("success"),
            Some("failure"),
            Some("neutral"),
            Some("skipped"),
            Some("cancelled"),
            Some("timed_out"),
            Some("action_required"),
            Some("stale"),
            Some("weird"),
        ];
        let http_headers = [
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 200\r\nETag: W/\"abc\"\r\nX-RateLimit-Remaining: 450\r\nX-RateLimit-Reset: 1900000000\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nETag: \"bad\ninjection\"\r\nRetry-After: 45\r\n\r\n",
            "HTTP/2 429\r\nx-ratelimit-remaining: 0\r\n\r\n",
            "NOT_HTTP 999\r\n\r\n",
            "HTTP/1.1 200\n\n",
            "",
        ];

        for iter in 0..300u64 {
            // 1. Fuzz HTTP header parser with valid, truncated, and header-injected frames.
            let hdr = http_headers[(next_u64() as usize) % http_headers.len()];
            let mut raw = hdr.as_bytes().to_vec();
            if iter % 5 == 0 {
                raw.extend_from_slice(&[0xff, 0x00, b'{', b'}']);
            }
            if let Ok(resp) = parse_http_response(&raw) {
                if let Some(etag) = &resp.etag {
                    assert!(etag_safe(etag), "unsafe etag leaked: {etag:?}");
                }
            }

            // 2. Fuzz check-runs and workflow-jobs JSON payloads with 0..65 jobs & long unicode details.
            let job_count = (next_u64() % 65) as usize;
            let mut check_runs = Vec::with_capacity(job_count);
            let mut wf_jobs = Vec::with_capacity(job_count);
            for j in 0..job_count {
                let st = statuses[(next_u64() as usize) % statuses.len()];
                let conc = conclusions[(next_u64() as usize) % conclusions.len()];
                let long_detail = if j % 7 == 0 {
                    Some(format!("\n  {}\nsecond line", "🚀".repeat(200)))
                } else if j % 3 == 0 {
                    Some(format!("step-{j}"))
                } else {
                    None
                };
                let name = if j % 19 == 0 {
                    "   ".to_owned()
                } else {
                    format!("job-{j}")
                };
                check_runs.push(json!({
                    "id": (j as u64) + 1,
                    "name": name,
                    "status": st,
                    "conclusion": conc,
                    "started_at": if j % 2 == 0 { Some("2026-12-08T05:00:00Z") } else { Some("not-a-date") },
                    "completed_at": if j % 3 == 0 { Some("2026-12-08T05:01:00Z") } else { None },
                    "output": { "title": long_detail, "summary": long_detail },
                }));
                wf_jobs.push(json!({
                    "name": name,
                    "status": st,
                    "conclusion": conc,
                    "steps": [
                        { "name": long_detail, "status": st, "conclusion": conc }
                    ]
                }));
            }

            let cr_body = json!({ "check_runs": check_runs }).to_string();
            let cr_jobs = parse_check_run_jobs(cr_body.as_bytes()).expect("valid JSON");
            let snap = merge_pr_jobs(Some(&cr_jobs), None);
            assert!(snap.jobs.len() <= MAX_JOBS_PER_CHECK);
            assert!(snap.passed + snap.failed + snap.running + snap.skipped <= snap.total);
            for job in &snap.jobs {
                assert!(!job.name.is_empty());
                if let Some(detail) = &job.detail {
                    assert!(detail.chars().count() <= DETAIL_MAX_CHARS);
                    assert!(!detail.contains('\n'));
                }
            }
            if snap.all_completed {
                assert!(snap.total > 0);
                assert_eq!(snap.running, 0);
                assert!(snap.jobs.iter().all(|j| !matches!(
                    j.status,
                    TranscriptCiCheckStatus::Queued
                        | TranscriptCiCheckStatus::Running
                        | TranscriptCiCheckStatus::Unknown
                )));
            }

            let wf_body = json!({ "jobs": wf_jobs }).to_string();
            let wsnap = parse_workflow_jobs(wf_body.as_bytes())
                .expect("valid JSON")
                .snapshot;
            assert!(wsnap.jobs.len() <= MAX_JOBS_PER_CHECK);
            assert!(wsnap.passed + wsnap.failed + wsnap.running + wsnap.skipped <= wsnap.total);

            // 3. Fuzz PR & workflow run metadata parsing (including malformed JSON).
            let pr_json = if iter % 11 == 0 {
                b"{not json".to_vec()
            } else {
                json!({
                    "title": if iter % 2 == 0 { Some("PR") } else { Some("   ") },
                    "state": if iter % 3 == 0 { "closed" } else { "open" },
                    "merged": iter % 4 == 0,
                    "draft": iter % 5 == 0,
                    "head": {
                        "sha": if iter % 6 == 0 { "not-a-sha!!!" } else { "deadbeef1234" },
                        "ref": "feat/x"
                    }
                })
                .to_string()
                .into_bytes()
            };
            if let Some(meta) = parse_pr_meta(&pr_json) {
                if let Some(sha) = &meta.head_sha {
                    assert!(is_valid_sha(sha));
                }
            }

            let run_json = json!({
                "name": "CI",
                "display_title": "Run",
                "status": st_pick(iter, &statuses),
                "conclusion": conc_pick(iter, &conclusions),
                "head_sha": if iter % 5 == 0 { "../bad" } else { "abcdef12" },
                "pull_requests": [{"number": 1}, {}]
            })
            .to_string();
            if let Some(run_meta) = parse_workflow_run(run_json.as_bytes()) {
                if let Some(sha) = &run_meta.head_sha {
                    assert!(is_valid_sha(sha));
                }
            }
        }
    }

    fn st_pick<'a>(iter: u64, statuses: &[Option<&'a str>]) -> Option<&'a str> {
        statuses[(iter as usize) % statuses.len()]
    }

    fn conc_pick<'a>(iter: u64, conclusions: &[Option<&'a str>]) -> Option<&'a str> {
        conclusions[(iter as usize) % conclusions.len()]
    }

    #[test]
    fn seeded_fuzz_poller_state_transitions_preserve_invariants() {
        let mut seed: u64 = 0xfeed_face_cafe_0001;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let clock = FakeClock::new(1_765_000_000_000);
        let mode = Arc::new(AtomicU64::new(0));
        let mode_c = Arc::clone(&mode);
        let clock_c = Arc::clone(&clock);
        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let m = mode_c.load(Ordering::SeqCst) % 7;
            let now_secs = clock_c.unix_ms() / 1000;
            match m {
                0 => {
                    if inm.is_some() {
                        return not_modified("\"e\"", 4500);
                    }
                    if path.contains("/pulls/") {
                        ok_json("\"e\"", 4500, pr_body("Open", "open", false, "aaaa1111"))
                    } else if path.contains("/check-runs") {
                        ok_json(
                            "\"e\"",
                            4500,
                            json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                        )
                    } else if path.contains("/status") {
                        ok_json(
                            "\"e\"",
                            4500,
                            json!({"state": "pending", "statuses": [{"context": "gitmoot/merge-gate", "state": "pending"}]}),
                        )
                    } else if path.contains("/jobs") {
                        ok_json(
                            "\"e\"",
                            4500,
                            json!({"jobs": [{"name": "build", "status": "in_progress"}]}),
                        )
                    } else {
                        ok_json(
                            "\"e\"",
                            4500,
                            json!({"name": "WF", "status": "in_progress", "pull_requests": []}),
                        )
                    }
                }
                1 => {
                    if path.contains("/pulls/") {
                        ok_json("\"f\"", 4500, pr_body("Merged", "closed", true, "bbbb2222"))
                    } else if path.contains("/check-runs") {
                        ok_json(
                            "\"f\"",
                            4500,
                            json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                        )
                    } else if path.contains("/status") {
                        ok_json(
                            "\"f\"",
                            4500,
                            json!({"state": "success", "statuses": [{"context": "gitmoot/merge-gate", "state": "success"}]}),
                        )
                    } else if path.contains("/jobs") {
                        ok_json(
                            "\"f\"",
                            4500,
                            json!({"jobs": [{"name": "build", "status": "completed", "conclusion": "success"}]}),
                        )
                    } else {
                        ok_json(
                            "\"f\"",
                            4500,
                            json!({"name": "WF", "status": "completed", "conclusion": "success", "pull_requests": []}),
                        )
                    }
                }
                2 => Ok(HttpResponse {
                    status: 404,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4500),
                    rate_limit_reset_secs: Some(now_secs + 60),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{}".to_vec(),
                }),
                3 => Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(0),
                    rate_limit_reset_secs: Some(now_secs + 30),
                    retry_after_secs: Some(30),
                    date_ms: None,
                    body: b"{}".to_vec(),
                }),
                4 => Ok(HttpResponse {
                    status: 200,
                    etag: Some("\"low\"".into()),
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(300),
                    rate_limit_reset_secs: Some(now_secs + 40),
                    retry_after_secs: None,
                    date_ms: None,
                    body: pr_body("Low", "open", false, "cccc3333")
                        .to_string()
                        .into_bytes(),
                }),
                5 => Err(HttpError::Transient("502".into())),
                _ => Ok(HttpResponse {
                    status: 500,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4500),
                    rate_limit_reset_secs: Some(now_secs + 60),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{}".to_vec(),
                }),
            }
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mut record_ms = 1_765_000_000_000u64;
        let mut mentions = Vec::new();
        let mut newest_prompt = 0usize;

        for step in 0..300usize {
            let r = next_u64();
            mode.store(r, Ordering::SeqCst);

            // Advance wall clock by 0..120s.
            let dt = Duration::from_secs(r % 121);
            clock.advance(dt);
            record_ms += (r % 5) * 60 * 60 * 1000;

            // Occasionally add a new PR or workflow run mention across up to 90 distinct IDs
            // to fuzz poller state transitions (bounded eviction past CACHED_CHECKS = 512 is
            // covered directly by the dedicated `evict_slots` tests above).
            let key_id = (r % 90) + 1;
            let key = if r & 1 == 0 {
                CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: key_id,
                }
            } else {
                CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: key_id,
                }
            };
            mentions.push(Mention {
                key,
                head_sha: if r % 3 == 0 {
                    Some(format!("{:08x}", (r as u32) | 0x1000_0000))
                } else {
                    None
                },
                updated_ms: record_ms,
                position: step + 1,
            });
            if mentions.len() > 25 {
                mentions.remove(0);
            }
            if r % 4 == 0 {
                newest_prompt = step;
            }

            let was_rate_limited = lock(&poller.state).is_rate_limited(clock.now());
            let calls_before = calls.load(Ordering::SeqCst);
            let cards = poller.select_and_build(
                dedup_mentions(mentions.clone()),
                Some(newest_prompt),
                record_ms,
            );
            if was_rate_limited {
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    calls_before,
                    "step {step}: fired GitHub call while rate-limited"
                );
            }
            assert!(
                cards.len() <= MAX_CI_CHECKS,
                "step {step}: returned {} cards > {MAX_CI_CHECKS}",
                cards.len()
            );
            let state = lock(&poller.state);
            let now = clock.now();
            let settled_slots = state
                .slots
                .values()
                .filter(|s| s.evictable(now).is_some())
                .count();
            assert!(
                settled_slots <= CACHED_CHECKS,
                "step {step}: settled cache grew to {settled_slots} > {CACHED_CHECKS}",
            );
            if !state.is_rate_limited(now) {
                let unfollowed = state
                    .slots
                    .values()
                    .filter(|s| s.finished || now.saturating_duration_since(s.wanted) >= WANTED_FOR)
                    .count();
                assert!(
                    unfollowed <= CACHED_CHECKS,
                    "step {step}: unfollowed cache grew to {unfollowed} > {CACHED_CHECKS} when not rate-limited",
                );
            }
            for card in &cards {
                assert!(card.jobs.len() <= MAX_JOBS_PER_CHECK);
                if matches!(
                    card.status,
                    TranscriptCiCheckStatus::Queued | TranscriptCiCheckStatus::Running
                ) {
                    // Must be positively confirmed within the window of the
                    // slowest interval the slot may be polled at.
                    let scaled =
                        scaled_refresh_interval(state.active_wanted_summary(now).active_wanted);
                    let matching_slot = state.slots.iter().find(|(k, _)| k.id() == card.id);
                    if let Some((_, slot)) = matching_slot {
                        assert!(
                            slot.finished
                                || slot.confirmed.is_some_and(|at| now.duration_since(at)
                                    < stale_after_for_interval(slot.poll_interval.max(scaled))),
                            "step {step}: card {} claimed {:?} without fresh confirmation",
                            card.id,
                            card.status
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn commit_statuses_only_map_pending_success_failure_and_error_without_unknown() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if let Some(num) = path.strip_prefix("/repos/o/r/pulls/") {
                let sha = format!("aaaa000{num}");
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body("Status-only PR", "open", false, &sha),
                );
            }
            if path.contains("/check-runs") {
                return ok_json("\"cr\"", 4900, json!({"check_runs": []}));
            }
            if path.starts_with("/repos/o/r/commits/aaaa0001/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "statuses": [{
                            "context": "gitmoot/review-level",
                            "state": "pending",
                            "description": "Classifying PR",
                            "target_url": "https://example.test/1",
                            "created_at": "2026-12-10T10:00:00Z",
                            "updated_at": "2026-12-10T10:00:05Z"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa0002/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "success",
                        "statuses": [{
                            "context": "gitmoot/review-level",
                            "state": "success",
                            "description": "level2_background",
                            "updated_at": "2026-12-10T10:01:00Z"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa0003/status") {
                return ok_json(
                    "\"cs3\"",
                    4900,
                    json!({
                        "state": "failure",
                        "statuses": [{
                            "context": "gitmoot/merge-gate",
                            "state": "failure",
                            "description": "Changes requested",
                            "updated_at": "2026-12-10T10:02:00Z"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa0004/status") {
                return ok_json(
                    "\"cs4\"",
                    4900,
                    json!({
                        "state": "failure",
                        "statuses": [{
                            "context": "cloudflare/pages",
                            "state": "error",
                            "description": "Deploy hook errored",
                            "updated_at": "2026-12-10T10:03:00Z"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mentions = pr_mentions(4);
        let cards = poller.select_and_build(mentions, Some(0), 1_765_000_000_010);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();

        let pending = by_pr[&1];
        assert_eq!(pending.status, TranscriptCiCheckStatus::Queued);
        assert_eq!(pending.running, 1);
        assert_eq!(pending.total, 1);
        assert_eq!(pending.jobs[0].name, "gitmoot/review-level");
        assert_eq!(pending.jobs[0].detail.as_deref(), Some("Classifying PR"));
        assert_eq!(
            pending.jobs[0].url.as_deref(),
            Some("https://example.test/1")
        );

        let success = by_pr[&2];
        assert_eq!(success.status, TranscriptCiCheckStatus::Passed);
        assert_eq!(success.passed, 1);
        assert_eq!(success.total, 1);
        assert_eq!(success.jobs[0].conclusion.as_deref(), Some("success"));

        let failure = by_pr[&3];
        assert_eq!(failure.status, TranscriptCiCheckStatus::Failed);
        assert_eq!(failure.failed, 1);
        assert_eq!(failure.total, 1);
        assert_eq!(failure.jobs[0].conclusion.as_deref(), Some("failure"));

        let error = by_pr[&4];
        assert_eq!(error.status, TranscriptCiCheckStatus::Failed);
        assert_eq!(error.failed, 1);
        assert_eq!(error.total, 1);
        assert_eq!(error.jobs[0].conclusion.as_deref(), Some("error"));
    }

    #[test]
    fn check_runs_and_commit_statuses_merge_dedup_and_rollup_precedence() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Running mixed", "open", false, "1111aaaa"),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/check-runs") {
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "check_runs": [
                            {
                                "id": 1,
                                "name": "clippy",
                                "status": "completed",
                                "conclusion": "success",
                                "started_at": "2026-12-10T10:00:00Z",
                                "completed_at": "2026-12-10T10:00:30Z"
                            },
                            {
                                "id": 2,
                                "name": "shared-ci",
                                "status": "in_progress",
                                "started_at": "2026-12-10T10:00:10Z"
                            }
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "statuses": [
                            {
                                "context": "gitmoot/review-level",
                                "state": "success",
                                "updated_at": "2026-12-10T10:00:15Z"
                            },
                            {
                                "context": "gitmoot/merge-gate",
                                "state": "pending",
                                "created_at": "2026-12-10T10:00:16Z"
                            },
                            {
                                "context": "shared-ci",
                                "state": "pending",
                                "created_at": "2026-12-10T10:00:10Z"
                            }
                        ]
                    }),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body("Failing gate", "open", false, "2222bbbb"),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222bbbb/check-runs") {
                return ok_json(
                    "\"cr2\"",
                    4900,
                    json!({
                        "check_runs": [
                            {
                                "id": 1,
                                "name": "cargo-test",
                                "status": "completed",
                                "conclusion": "success"
                            },
                            {
                                "id": 2,
                                "name": "deploy-preview",
                                "status": "in_progress"
                            }
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222bbbb/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "failure",
                        "statuses": [
                            {
                                "context": "gitmoot/merge-gate",
                                "state": "failure",
                                "description": "P1 open"
                            }
                        ]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let cards = poller.select_and_build(pr_mentions(2), Some(0), 1_765_000_000_010);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();

        // PR #1: 2 check-runs + 3 commit statuses with 1 overlapping name ("shared-ci") -> all 5 distinct checks preserved!
        let mixed = by_pr[&1];
        assert_eq!(mixed.status, TranscriptCiCheckStatus::Running);
        assert_eq!(mixed.total, 5);
        assert_eq!(mixed.passed, 2);
        assert_eq!(mixed.running, 3);
        assert_eq!(mixed.failed, 0);
        let shared: Vec<TranscriptCiCheckStatus> = mixed
            .jobs
            .iter()
            .filter(|j| j.name == "shared-ci")
            .map(|j| j.status)
            .collect();
        assert_eq!(
            shared,
            vec![
                TranscriptCiCheckStatus::Running,
                TranscriptCiCheckStatus::Queued,
            ]
        );

        // PR #2: failing commit status beats running + passing check-runs (failing > pending > passing).
        let failing = by_pr[&2];
        assert_eq!(failing.status, TranscriptCiCheckStatus::Failed);
        assert_eq!(failing.total, 3);
        assert_eq!(failing.passed, 1);
        assert_eq!(failing.running, 1);
        assert_eq!(failing.failed, 1);
        assert_eq!(failing.jobs[0].name, "gitmoot/merge-gate");
    }

    #[test]
    fn commit_status_etag_304_reuses_cached_rollup_and_head_move_drops_etag() {
        let clock = FakeClock::new(1_765_000_000_000);
        let pr_calls = Arc::new(AtomicUsize::new(0));
        let pr_calls_c = Arc::clone(&pr_calls);
        let (client, calls, etags_sent, paths) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/9" {
                let n = pr_calls_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return ok_json(
                        "W/\"pr-9a\"",
                        4900,
                        pr_body("Status ETag", "draft", false, "aaaa1111"),
                    );
                }
                return ok_json(
                    "W/\"pr-9b\"",
                    4900,
                    pr_body("Status ETag", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if inm == Some("W/\"cr-a\"") {
                    return not_modified("W/\"cr-a\"", 4900);
                }
                return ok_json("W/\"cr-a\"", 4900, json!({"check_runs": []}));
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("W/\"cs-a\"") {
                    return not_modified("W/\"cs-a\"", 4900);
                }
                return ok_json(
                    "W/\"cs-a\"",
                    4900,
                    json!({
                        "state": "pending",
                        "statuses": [{"context": "gitmoot/merge-gate", "state": "pending"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                return ok_json(
                    "W/\"cr-b\"",
                    4900,
                    json!({
                        "check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "W/\"cs-b\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "gitmoot/merge-gate", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 9,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Queued);
        assert_eq!(first[0].total, 1);

        // Advance 30s -> both check-runs and commit status receive If-None-Match and return 304.
        clock.advance(Duration::from_secs(30));
        let second = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(second[0].status, TranscriptCiCheckStatus::Queued);
        assert_eq!(second[0].total, 1);
        assert_eq!(etags_sent.load(Ordering::SeqCst), 2);
        {
            let recorded = lock(&paths);
            assert!(recorded
                .iter()
                .any(|(p, inm)| p.contains("/commits/aaaa1111/status")
                    && inm.as_deref() == Some("W/\"cs-a\"")));
        }

        // Advance past PR_META_REFRESH -> head moves to bbbb2222 -> status fetched without stale ETag.
        clock.advance(Duration::from_secs(35));
        let third = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(third[0].head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(third[0].status, TranscriptCiCheckStatus::Passed);
        assert_eq!(third[0].passed, 2);
        {
            let recorded = lock(&paths);
            assert!(recorded
                .iter()
                .any(|(p, inm)| p.contains("/commits/bbbb2222/status") && inm.is_none()));
        }

        // Settled PR stops polling completely.
        clock.advance(LATE_CHECK_GRACE);
        let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        let calls_settled = calls.load(Ordering::SeqCst);
        clock.advance(Duration::from_secs(300));
        let fourth = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(fourth[0].status, TranscriptCiCheckStatus::Passed);
        assert_eq!(calls.load(Ordering::SeqCst), calls_settled);
    }

    #[test]
    fn cache_retains_more_than_64_distinct_prs_without_thrashing() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path.contains("/pulls/") {
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body("Fleet PR", "open", false, "aaaa1111"),
                );
            }
            if path.contains("/check-runs") {
                return ok_json(
                    "\"c\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.contains("/status") {
                return ok_json("\"s\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        lock(&poller.state).budget.unmetered = true;

        // 100 distinct PRs across active agents (> old 64-entry LRU cap).
        let mentions = pr_mentions(100);
        for m in &mentions {
            let cards = poller.select_and_build(vec![m.clone()], Some(0), m.updated_ms);
            assert_eq!(cards[0].status, TranscriptCiCheckStatus::Passed);
            clock.advance(Duration::from_millis(5));
        }

        assert!(
            lock(&poller.state).slots.len() >= 100,
            "cache should retain >64 distinct PRs without evicting active fleet PRs"
        );
        assert!(lock(&poller.state)
            .slots
            .contains_key(&CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            }));

        // Re-reading PR #1 in the newest turn must serve from warm cache with 0 GitHub calls.
        let calls_before = calls.load(Ordering::SeqCst);
        let cached = poller.select_and_build(vec![mentions[0].clone()], Some(0), 1_765_000_001_000);
        assert_eq!(cached[0].status, TranscriptCiCheckStatus::Passed);
        assert!(cached[0].fetched_ms.is_some());
        assert_eq!(calls.load(Ordering::SeqCst), calls_before);
    }

    #[test]
    fn cold_open_triggers_deduped_background_refresh_and_returns_unfetched_immediately() {
        let clock = FakeClock::new(1_765_000_000_000);
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let gate_c = Arc::clone(&gate);
        let started = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let started_c = Arc::clone(&started);
        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/77" {
                {
                    let (s_lock, s_cv) = &*started_c;
                    *lock(s_lock) = true;
                    s_cv.notify_all();
                }
                let (g_lock, g_cv) = &*gate_c;
                let mut open = lock(g_lock);
                while !*open {
                    open = g_cv
                        .wait(open)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
                return ok_json(
                    "\"p77\"",
                    4900,
                    pr_body("Cold PR", "open", false, "cccc7777"),
                );
            }
            if path.starts_with("/repos/o/r/commits/cccc7777/check-runs") {
                return ok_json("\"cr77\"", 4900, json!({"check_runs": []}));
            }
            if path.starts_with("/repos/o/r/commits/cccc7777/status") {
                return ok_json(
                    "\"cs77\"",
                    4900,
                    json!({
                        "state": "success",
                        "statuses": [{"context": "gitmoot/review-level", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, true));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 77,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // Cold open #1 returns immediately with fetched_ms: None while background fetch runs.
        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(first[0].fetched_ms, None);

        // Wait until the single background worker is blocked inside GitHub GET.
        {
            let (s_lock, s_cv) = &*started;
            let mut s = lock(s_lock);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !*s {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "background worker never started");
                let (guard, _) = s_cv
                    .wait_timeout(s, left)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                s = guard;
            }
        }

        // Concurrent cold open #2 from another client/pane hits the same deduped slot.
        let second = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(second[0].status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(second[0].fetched_ms, None);

        // Release the background worker and wait for it to finish.
        {
            let (g_lock, g_cv) = &*gate;
            *lock(g_lock) = true;
            g_cv.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while lock(&poller.state).workers > 0 {
            assert!(
                Instant::now() < deadline,
                "background worker never finished"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Exactly 1 set of fetches (pulls + check-runs + status) despite 2 concurrent opens.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let warm = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(warm[0].status, TranscriptCiCheckStatus::Passed);
        assert!(warm[0].fetched_ms.is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn terminal_404_stamps_fetched_ms_distinct_from_cold_unfetched_slot() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/private/repo/pulls/404"
                || path == "/repos/private/repo/actions/runs/4040"
            {
                return Ok(HttpResponse {
                    status: 404,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Not Found\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = vec![
            Mention {
                key: CheckKey::PullRequest {
                    repo: "private/repo".into(),
                    number: 404,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            },
            Mention {
                key: CheckKey::WorkflowRun {
                    repo: "private/repo".into(),
                    run_id: 4040,
                },
                head_sha: None,
                updated_ms: 1_765_000_001_000,
                position: 2,
            },
        ];

        let cards = poller.select_and_build(mentions.clone(), Some(0), 1_765_000_001_000);
        assert_eq!(cards.len(), 2);
        for card in &cards {
            assert_eq!(card.status, TranscriptCiCheckStatus::Unknown);
            assert!(
                !card.rate_limited,
                "404 card must not claim rate_limited: {card:?}"
            );
            assert_eq!(
                card.fetched_ms,
                Some(1_765_000_000_000),
                "settled terminal 404 must stamp fetched_ms so clients distinguish it from an unfetched cold slot: {card:?}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Negative-cache TTL: subsequent polls never re-query GitHub for terminal 404.
        clock.advance(Duration::from_secs(600));
        let later = poller.select_and_build(mentions, Some(0), 1_765_000_001_000);
        assert_eq!(later.len(), 2);
        assert!(later
            .iter()
            .all(|c| c.fetched_ms == Some(1_765_000_000_000)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn seeded_fuzz_commit_status_and_check_run_merge_preserves_invariants() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let cr_statuses = [
            None,
            Some("queued"),
            Some("in_progress"),
            Some("completed"),
            Some("unknown_state"),
        ];
        let cr_conclusions = [
            None,
            Some("success"),
            Some("failure"),
            Some("neutral"),
            Some("skipped"),
            Some("cancelled"),
            Some("timed_out"),
        ];
        let cs_states = [
            None,
            Some("success"),
            Some("pending"),
            Some("failure"),
            Some("error"),
            Some("bogus"),
        ];
        let shared_names = [
            "ci/build",
            "gitmoot/review-level",
            "gitmoot/merge-gate",
            "cloudflare/pages",
            "clippy",
            "  ",
        ];

        for iter in 0..300u64 {
            let cr_count = (next_u64() % 25) as usize;
            let cs_count = (next_u64() % 25) as usize;
            let mut check_runs = Vec::with_capacity(cr_count);
            for j in 0..cr_count {
                let r = next_u64();
                let name = if r % 3 == 0 {
                    shared_names[(r as usize) % shared_names.len()].to_owned()
                } else {
                    format!("cr-{j}")
                };
                check_runs.push(json!({
                    "id": (j as u64) + 1,
                    "name": name,
                    "status": cr_statuses[(r as usize) % cr_statuses.len()],
                    "conclusion": cr_conclusions[((r >> 4) as usize) % cr_conclusions.len()],
                    "started_at": if r % 2 == 0 { Some("2026-12-10T10:00:00Z") } else { None },
                    "completed_at": if r % 3 == 0 { Some("2026-12-10T10:01:00Z") } else { None },
                }));
            }
            let mut statuses = Vec::with_capacity(cs_count);
            for j in 0..cs_count {
                let r = next_u64();
                let ctx = if r % 2 == 0 {
                    shared_names[(r as usize) % shared_names.len()].to_owned()
                } else {
                    format!("cs-{j}")
                };
                let desc = if j % 5 == 0 {
                    Some(format!("\n{}\nsecond line", "✓".repeat(200)))
                } else {
                    Some(format!("desc-{j}"))
                };
                statuses.push(json!({
                    "context": ctx,
                    "state": cs_states[(r as usize) % cs_states.len()],
                    "description": desc,
                    "target_url": if j % 2 == 0 { Some("https://example.test/status") } else { None },
                    "created_at": if r % 2 == 0 { Some("2026-12-10T10:00:00Z") } else { Some("bad-ts") },
                    "updated_at": if r % 3 == 0 { Some("2026-12-10T10:02:00Z") } else { None },
                }));
            }

            let cr_payload = json!({ "check_runs": check_runs });
            let agg_state = cs_states[(next_u64() as usize) % cs_states.len()];
            let truncated_extra = if iter % 5 == 0 {
                (next_u64() % 10) as usize + 1
            } else {
                0
            };
            let total_count = statuses.len() + truncated_extra;
            let cs_payload = json!({
                "state": agg_state,
                "total_count": total_count,
                "statuses": statuses
            });
            let sha = format!("{:08x}", (iter as u32) | 0x1000_0000);
            let sha_c = sha.clone();
            let clock = FakeClock::new(1_765_000_000_000 + iter * 1000);
            let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
                if path.contains("/pulls/") {
                    return ok_json("\"p\"", 4900, pr_body("Fuzz PR", "open", false, &sha_c));
                }
                if path.contains("/check-runs") {
                    return ok_json("\"cr\"", 4900, cr_payload.clone());
                }
                if path.contains("/status") {
                    return ok_json("\"cs\"", 4900, cs_payload.clone());
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock, false));
            let mention = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: iter + 1,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000 + iter * 1000,
                position: 1,
            };
            let cards =
                poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000 + iter * 1000);
            assert_eq!(cards.len(), 1);
            let card = &cards[0];
            assert!(card.jobs.len() <= MAX_JOBS_PER_CHECK);
            assert!(card.passed + card.failed + card.running + card.skipped <= card.total);
            for job in &card.jobs {
                assert!(!job.name.is_empty());
                if let Some(detail) = &job.detail {
                    assert!(detail.chars().count() <= DETAIL_MAX_CHARS);
                    assert!(!detail.contains('\n'));
                }
            }
            if truncated_extra > 0 {
                if matches!(agg_state, Some("failure" | "error")) {
                    assert_eq!(card.status, TranscriptCiCheckStatus::Failed);
                } else if agg_state == Some("pending") {
                    assert_ne!(card.status, TranscriptCiCheckStatus::Passed);
                }
            } else if card.failed > 0 {
                assert_eq!(card.status, TranscriptCiCheckStatus::Failed);
            } else if card.running > 0 {
                assert!(matches!(
                    card.status,
                    TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
                ));
            } else if card.passed > 0 {
                assert_eq!(card.status, TranscriptCiCheckStatus::Passed);
            }
        }
    }

    #[test]
    fn denied_commit_statuses_keeps_confirmed_check_runs_visible_and_tallied() {
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/private/repo/pulls/1" {
                return ok_json(
                    "\"pr1\"",
                    4900,
                    pr_body("App token PR", "open", false, "aaaa1111"),
                );
            }
            if path == "/repos/private/repo/pulls/2" {
                return ok_json(
                    "\"pr2\"",
                    4900,
                    pr_body("Both denied PR", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/private/repo/commits/aaaa1111/check-runs") {
                if p == 0 {
                    return ok_json(
                        "\"cr1-run\"",
                        4900,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if p == 1 && inm == Some("\"cr1-run\"") {
                    return not_modified("\"cr1-run\"", 4900);
                }
                return ok_json(
                    "\"cr1-done\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/private/repo/commits/aaaa1111/status")
                || path.starts_with("/repos/private/repo/commits/bbbb2222/check-runs")
                || path.starts_with("/repos/private/repo/commits/bbbb2222/status")
            {
                return Ok(HttpResponse {
                    status: 403,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let m1 = Mention {
            key: CheckKey::PullRequest {
                repo: "private/repo".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };
        let m2 = Mention {
            key: CheckKey::PullRequest {
                repo: "private/repo".into(),
                number: 2,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_001,
            position: 2,
        };

        // PR #1: Check Runs 200 (in_progress) + Commit Statuses 403 -> Running, fetched_ms stamped, tallied!
        // PR #2: Both 403 -> Unknown with no fetched_ms.
        let (cards, tally) =
            poller.select_tallied(vec![m1.clone(), m2.clone()], Some(0), 1_765_000_000_010);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();
        let pr1 = by_pr[&1];
        assert_eq!(pr1.status, TranscriptCiCheckStatus::Running);
        assert_eq!(pr1.fetched_ms, Some(1_765_000_000_000));
        assert_eq!(pr1.running, 1);
        assert_eq!(pr1.total, 1);
        assert!(!pr1.rate_limited);
        assert_eq!(tally.running, 1);

        let pr2 = by_pr[&2];
        assert_eq!(pr2.status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(pr2.fetched_ms, None);
        assert!(!pr2.rate_limited);

        // Advance 30s: Check Runs returns 304, Commit Statuses still 403 -> stays Running with fresh fetched_ms.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let (cards2, tally2) = poller.select_tallied(vec![m1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(cards2[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(cards2[0].fetched_ms, Some(1_765_000_030_000));
        assert_eq!(tally2.running, 1);

        // Advance 30s: Check Runs completes (success), Commit Statuses still 403 -> Passed,
        // and keeps polling while open so recovered Commit Statuses permission is observed.
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let (cards3, tally3) = poller.select_tallied(vec![m1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(cards3[0].status, TranscriptCiCheckStatus::Passed);
        assert_eq!(cards3[0].passed, 1);
        assert_eq!(cards3[0].fetched_ms, Some(1_765_000_060_000));
        assert_eq!(tally3.running, 0);
        assert!(!lock(&poller.state).slots[&m1.key].finished);

        let calls_after_done = calls.load(Ordering::SeqCst);
        clock.advance(Duration::from_secs(300));
        let (cards4, _) = poller.select_tallied(vec![m1], Some(0), 1_765_000_000_010);
        assert_eq!(cards4[0].status, TranscriptCiCheckStatus::Passed);
        assert!(calls.load(Ordering::SeqCst) > calls_after_done);
    }

    #[test]
    fn distinct_same_name_check_suites_and_cross_source_preserve_failure() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Two suites", "open", false, "1111aaaa"),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body("Cross-source CR fail", "open", false, "2222bbbb"),
                );
            }
            if path == "/repos/o/r/pulls/3" {
                return ok_json(
                    "\"p3\"",
                    4900,
                    pr_body("Cross-source CS fail", "open", false, "3333cccc"),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/check-runs") {
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "check_runs": [
                            {
                                "id": 5001,
                                "name": "build",
                                "status": "completed",
                                "conclusion": "failure",
                                "completed_at": "2026-12-10T10:00:30Z",
                                "check_suite": { "id": 500 }
                            },
                            {
                                "id": 6001,
                                "name": "build",
                                "status": "completed",
                                "conclusion": "success",
                                "completed_at": "2026-12-10T10:01:00Z",
                                "check_suite": { "id": 600 }
                            }
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222bbbb/check-runs") {
                return ok_json(
                    "\"cr2\"",
                    4900,
                    json!({
                        "check_runs": [{
                            "id": 1,
                            "name": "build",
                            "status": "completed",
                            "conclusion": "failure",
                            "completed_at": "2026-12-10T10:00:30Z"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222bbbb/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{
                            "context": "build",
                            "state": "success",
                            "updated_at": "2026-12-10T10:01:00Z"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/3333cccc/check-runs") {
                return ok_json(
                    "\"cr3\"",
                    4900,
                    json!({
                        "check_runs": [{
                            "id": 1,
                            "name": "build",
                            "status": "completed",
                            "conclusion": "success",
                            "completed_at": "2026-12-10T10:01:00Z"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/3333cccc/status") {
                return ok_json(
                    "\"cs3\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 1,
                        "statuses": [{
                            "context": "build",
                            "state": "failure",
                            "updated_at": "2026-12-10T10:00:30Z"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let cards = poller.select_and_build(pr_mentions(3), Some(0), 1_765_000_000_010);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();

        for pr_num in [1u64, 2, 3] {
            let card = by_pr[&pr_num];
            assert_eq!(
                card.status,
                TranscriptCiCheckStatus::Failed,
                "PR #{pr_num}: newer same-name success must never erase a distinct failure: {card:?}"
            );
            assert_eq!(card.total, 2, "PR #{pr_num}: {card:?}");
            assert_eq!(card.failed, 1, "PR #{pr_num}: {card:?}");
            assert_eq!(card.passed, 1, "PR #{pr_num}: {card:?}");
            assert_eq!(card.jobs.len(), 2, "PR #{pr_num}: {card:?}");
        }
    }

    #[test]
    fn passing_commit_status_with_empty_check_runs_keeps_polling_open_pr() {
        let clock = FakeClock::new(1_765_000_000_000);
        let cr_calls = Arc::new(AtomicUsize::new(0));
        let cr_calls_c = Arc::clone(&cr_calls);
        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Delayed Actions PR", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let n = cr_calls_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return ok_json("\"cr0\"", 4900, json!({"check_runs": []}));
                }
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs0\"") {
                    return not_modified("\"cs0\"", 4900);
                }
                return ok_json(
                    "\"cs0\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{
                            "context": "gitmoot/review-level",
                            "state": "success"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // Poll 1: passing commit status + empty check runs -> Passed, but MUST keep polling!
        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Passed);
        assert_eq!(first[0].passed, 1);

        // 30s later (same mention, same SHA): Actions publishes a failed check run -> MUST observe Failed!
        clock.advance(Duration::from_secs(30));
        let second = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(
            second[0].status,
            TranscriptCiCheckStatus::Failed,
            "open PR with empty check-runs must keep polling until check-runs appear"
        );
        assert_eq!(second[0].failed, 1);
        assert_eq!(second[0].passed, 1);
        assert_eq!(second[0].total, 2);

        // Now that check-runs is non-empty and completed (and commit statuses settled), polling stops.
        clock.advance(LATE_CHECK_GRACE);
        let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        let calls_settled = calls.load(Ordering::SeqCst);
        clock.advance(Duration::from_secs(300));
        let third = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(third[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(calls.load(Ordering::SeqCst), calls_settled);
    }

    #[test]
    fn head_move_while_rate_limited_clears_old_jobs_without_stamping_fetched_ms() {
        let clock = FakeClock::new(1_765_000_000_000);
        let pr_calls = Arc::new(AtomicUsize::new(0));
        let pr_calls_c = Arc::clone(&pr_calls);
        let (client, _, _, paths) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                let n = pr_calls_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Head move pause", "open", false, "aaaa1111"),
                    );
                }
                return ok_json(
                    "\"p2\"",
                    2499,
                    pr_body("Head move pause", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                return ok_json("\"cr-a\"", 4900, json!({"check_runs": []}));
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs-a\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{
                            "context": "gitmoot/merge-gate",
                            "state": "pending"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_000);
        assert_eq!(first[0].head_sha.as_deref(), Some("aaaa1111"));
        assert_eq!(first[0].status, TranscriptCiCheckStatus::Queued);
        assert_eq!(first[0].total, 1);
        assert_eq!(first[0].fetched_ms, Some(1_765_000_000_000));

        // Advance past PR_META_REFRESH: PR metadata announces bbbb2222 with remaining=2499 (rate-limit pause).
        clock.advance(Duration::from_secs(65));
        let second = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_000);
        assert_eq!(second[0].head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(
            second[0].status,
            TranscriptCiCheckStatus::Unknown,
            "old SHA status must not be published under new SHA: {:?}",
            second[0]
        );
        assert!(
            second[0].jobs.is_empty() && second[0].total == 0,
            "old SHA jobs must be cleared on head change: {:?}",
            second[0]
        );
        assert_eq!(
            second[0].fetched_ms, None,
            "metadata-only pause on new head must not stamp fetched_ms: {:?}",
            second[0]
        );
        assert!(second[0].rate_limited);
        let recorded = lock(&paths);
        assert!(
            !recorded.iter().any(|(p, _)| p.contains("bbbb2222")),
            "must not query commit endpoints for bbbb2222 while paused"
        );
    }

    #[test]
    fn commit_statuses_respects_global_pause_and_secondary_rate_limit_403() {
        // Part A: Concurrent worker sets process-wide rate-limit pause while Worker A is in check-runs.
        // Worker A pauses on check-runs until Worker B's poll actually returns (recording the global pause),
        // then resumes with zero private-state polling or OnceLock/Weak back-references.
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let (a_in_cr_tx, a_in_cr_rx) = std::sync::mpsc::channel();
            let (b_poll_done_tx, b_poll_done_rx) = std::sync::mpsc::channel();
            let a_in_cr_tx = Mutex::new(Some(a_in_cr_tx));
            let b_poll_done_rx = Mutex::new(b_poll_done_rx);
            let (client, _, _, paths) = MockGitHub::build(move |path, _, _| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json("\"p1\"", 4900, pr_body("PR A", "open", false, "aaaa1111"));
                }
                if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                    if let Some(tx) = lock(&a_in_cr_tx).take() {
                        let _ = tx.send(());
                    }
                    lock(&b_poll_done_rx)
                        .recv_timeout(Duration::from_secs(5))
                        .expect("timed out waiting for Worker B's poll to return");
                    return ok_json(
                        "\"cr1\"",
                        4900,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if path == "/repos/o/r/pulls/2" {
                    return Ok(HttpResponse {
                        status: 429,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(0),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: Some(60),
                        date_ms: None,
                        body: b"{\"message\":\"API rate limit exceeded\"}".to_vec(),
                    });
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                    return ok_json("\"cs1\"", 4900, json!({"state": "success", "statuses": []}));
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock, false));
            let mut mentions = pr_mentions(2);
            let m2 = mentions.pop().unwrap();
            let m1 = mentions.pop().unwrap();

            let poller_a = Arc::clone(&poller);
            let worker_a = std::thread::spawn(move || {
                poller_a.select_and_build(vec![m1], Some(0), 1_765_000_000_010)
            });

            a_in_cr_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("timed out waiting for Worker A to enter check-runs");
            // Worker B completes its poll on PR #2 (429 -> records global rate-limit pause).
            let _ = poller.select_and_build(vec![m2], Some(0), 1_765_000_000_010);
            // Signal Worker A AFTER Worker B's poll has returned and committed the pause.
            b_poll_done_tx.send(()).unwrap();
            let _ = worker_a.join().expect("Worker A thread panicked");

            let recorded = lock(&paths);
            assert!(
                !recorded.iter().any(|(p, _)| p.contains("/commits/aaaa1111/status")),
                "Worker A must not issue /status GET after Worker B set global rate-limit pause: {recorded:?}"
            );
        }

        // Part B: Secondary rate-limit 403 (with healthy primary remaining & no Retry-After)
        // must pause with a bounded cooldown (>= 60s initial backoff, NOT 3500s primary reset)
        // and NOT issue /status GET.
        for body in [
            "{\"message\":\"You have exceeded a secondary rate limit. Please wait a few minutes before you try again.\"}",
            "{\"message\":\"You have triggered an abuse detection mechanism.\"}",
        ] {
            let clock = FakeClock::new(1_765_000_000_000);
            let body_owned = body.as_bytes().to_vec();
            let (client, _, _, paths) = MockGitHub::build(move |path, _, _| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json("\"p1\"", 4900, pr_body("Secondary 403", "open", false, "cccc3333"));
                }
                if path.starts_with("/repos/o/r/commits/cccc3333/check-runs") {
                    return Ok(HttpResponse {
                        status: 403,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(1_765_003_500),
                        retry_after_secs: None,
                        date_ms: None,
                        body: body_owned.clone(),
                    });
                }
                if path.starts_with("/repos/o/r/commits/cccc3333/status") {
                    return ok_json("\"cs\"", 4900, json!({"state": "success", "statuses": []}));
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let cards = poller.select_and_build(pr_mentions(1), Some(0), 1_765_000_000_010);
            assert!(
                cards[0].rate_limited,
                "secondary rate-limit 403 must engage global rate-limit pause for body {body}"
            );
            let recorded = lock(&paths);
            assert!(
                !recorded.iter().any(|(p, _)| p.contains("/commits/cccc3333/status")),
                "must not issue /status GET after secondary rate-limit 403: {recorded:?}"
            );
            // Pause must be >= 60s initial backoff and bounded (NOT 3500s primary reset).
            assert!(lock(&poller.state).is_rate_limited(clock.now()));
            clock.advance(Duration::from_secs(55));
            assert!(
                lock(&poller.state).is_rate_limited(clock.now()),
                "secondary rate-limit 403 initial backoff must be >= 60s"
            );
            clock.advance(Duration::from_secs(6));
            assert!(
                !lock(&poller.state).is_rate_limited(clock.now()),
                "secondary rate-limit 403 pause should use bounded backoff, not 1h primary reset"
            );
        }
    }

    #[test]
    fn warm_404_clears_stale_positive_snapshot_before_stamping_fetched_ms() {
        let clock = FakeClock::new(1_765_000_000_000);
        let revoked = Arc::new(AtomicUsize::new(0));
        let revoked_c = Arc::clone(&revoked);
        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            let is_revoked = revoked_c.load(Ordering::SeqCst) > 0;
            if is_revoked && (path == "/repos/o/r/pulls/1" || path == "/repos/o/r/actions/runs/2") {
                return Ok(HttpResponse {
                    status: 404,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Not Found\"}".to_vec(),
                });
            }
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Warm PR", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            if path == "/repos/o/r/actions/runs/2" {
                return ok_json(
                    "\"r2\"",
                    4900,
                    json!({
                        "name": "Deploy",
                        "display_title": "Deploy",
                        "status": "in_progress",
                        "head_branch": "main",
                        "head_sha": "dddd4444",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/2/jobs") {
                return ok_json(
                    "\"j2\"",
                    4900,
                    json!({"jobs": [{"name": "build", "status": "in_progress"}]}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = vec![
            Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 1,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            },
            Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: 2,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_001,
                position: 2,
            },
        ];

        // Warm both slots with positive Running snapshots.
        let (warm, tally_warm) =
            poller.select_tallied(mentions.clone(), Some(0), 1_765_000_000_010);
        assert_eq!(warm.len(), 2);
        assert_eq!(tally_warm.running, 2);
        for card in &warm {
            assert_eq!(card.status, TranscriptCiCheckStatus::Running);
            assert_eq!(card.jobs.len(), 1);
            assert_eq!(card.fetched_ms, Some(1_765_000_000_000));
        }

        // Revoke access -> both PR metadata and workflow run return terminal 404.
        revoked.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (after_404, tally_404) =
            poller.select_tallied(mentions.clone(), Some(0), 1_765_000_000_010);
        assert_eq!(after_404.len(), 2);
        assert_eq!(tally_404.running, 0);
        assert_eq!(tally_404.unresolved, 0);
        for card in &after_404 {
            assert_eq!(
                card.status,
                TranscriptCiCheckStatus::Unknown,
                "warm 404 must clear stale positive status before stamping fetched_ms: {card:?}"
            );
            assert!(
                card.jobs.is_empty() && card.total == 0 && card.running == 0,
                "warm 404 must clear stale jobs: {card:?}"
            );
            assert_eq!(card.fetched_ms, Some(1_765_000_065_000));
            assert!(!card.rate_limited);
        }

        // Terminal negative cache: subsequent polls do not re-query GitHub.
        let calls_after_404 = calls.load(Ordering::SeqCst);
        clock.advance(Duration::from_secs(300));
        let (later, _) = poller.select_tallied(mentions, Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_404);
        assert!(later
            .iter()
            .all(|c| c.status == TranscriptCiCheckStatus::Unknown && c.jobs.is_empty()));
    }

    #[test]
    fn truncated_commit_statuses_honors_aggregate_state_and_total_count() {
        let clock = FakeClock::new(1_765_000_000_000);
        let passing_100: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                json!({
                    "context": format!("ctx-{i:03}"),
                    "state": "success",
                    "updated_at": "2026-12-10T10:00:00Z"
                })
            })
            .collect();
        let passing_100_c = passing_100.clone();
        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Truncated fail", "open", false, "1111aaaa"),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body("Truncated pending", "open", false, "2222bbbb"),
                );
            }
            if path == "/repos/o/r/pulls/3" {
                return ok_json(
                    "\"p3\"",
                    4900,
                    pr_body("Empty default pending", "open", false, "3333cccc"),
                );
            }
            if path.contains("/check-runs") {
                if inm.is_some() {
                    return not_modified("\"cr\"", 4900);
                }
                return ok_json(
                    "\"cr\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/1111aaaa/status") {
                if inm.is_some() {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 105,
                        "statuses": passing_100
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222bbbb/status") {
                if inm.is_some() {
                    return not_modified("\"cs2\"", 4900);
                }
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 102,
                        "statuses": passing_100_c
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/3333cccc/status") {
                return ok_json(
                    "\"cs3\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 0,
                        "statuses": []
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = pr_mentions(3);
        let (cards, tally) = poller.select_tallied(mentions.clone(), Some(0), 1_765_000_000_010);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();

        // PR #1: 100 visible statuses passed, but total_count=105 and aggregate state="failure" -> Failed!
        let pr1 = by_pr[&1];
        assert_eq!(pr1.status, TranscriptCiCheckStatus::Failed);
        assert_eq!(pr1.total, 106);

        // PR #2: 100 visible statuses passed, but total_count=102 and aggregate state="pending" -> Running & tallied!
        let pr2 = by_pr[&2];
        assert_eq!(pr2.status, TranscriptCiCheckStatus::Running);
        assert_eq!(pr2.total, 103);
        assert_eq!(tally.running, 1);

        // PR #3: non-truncated empty commit statuses (GitHub returns state="pending", total_count=0) -> Passed!
        let pr3 = by_pr[&3];
        assert_eq!(pr3.status, TranscriptCiCheckStatus::Passed);
        assert_eq!(pr3.total, 1);

        // Once PR #3 settled, PR #1 and PR #2 (truncated) MUST keep polling, while PR #3 MUST NOT.
        clock.advance(LATE_CHECK_GRACE);
        let _ = poller.select_tallied(mentions.clone(), Some(0), 1_765_000_000_010);
        let calls_before = calls.load(Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let _ = poller.select_tallied(mentions, Some(0), 1_765_000_000_010);
        // PR #1 (2 calls) + PR #2 (2 calls) = 4 calls; PR #3 = 0 calls.
        assert_eq!(calls.load(Ordering::SeqCst) - calls_before, 4);
    }

    #[test]
    fn warm_permission_denial_does_not_freeze_stale_failure_or_stop_polling() {
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm.is_some() {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Warm 403 recovery", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if p == 0 {
                    return ok_json(
                        "\"cr-run\"",
                        4900,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if inm == Some("\"cr-pass\"") {
                    return not_modified("\"cr-pass\"", 4900);
                }
                return ok_json(
                    "\"cr-pass\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return match p {
                    0 => ok_json(
                        "\"cs-fail\"",
                        4900,
                        json!({
                            "state": "failure",
                            "total_count": 1,
                            "statuses": [{"context": "deploy/check", "state": "failure"}]
                        }),
                    ),
                    1 => Ok(HttpResponse {
                        status: 403,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                    }),
                    _ => ok_json(
                        "\"cs-pass\"",
                        4900,
                        json!({
                            "state": "success",
                            "total_count": 1,
                            "statuses": [{"context": "deploy/check", "state": "success"}]
                        }),
                    ),
                };
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // Phase 0: Check Runs running + Commit Status failed -> Failed (total 2).
        let p0 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(p0[0].total, 2);

        // Phase 1: Check Runs passes, Commit Statuses returns 403 -> must NOT freeze stale failure
        // and must NOT mark the open PR finished.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p1 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_ne!(
            p1[0].status,
            TranscriptCiCheckStatus::Failed,
            "denied commit status must not be re-projected as freshly confirmed failure: {:?}",
            p1[0]
        );
        assert!(
            !lock(&poller.state).slots[&mention.key].finished,
            "open PR with denied Commit Statuses must keep polling"
        );

        // Phase 2: Access returns and Commit Status succeeds -> keeps polling and reports Passed!
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p2 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p2[0].status,
            TranscriptCiCheckStatus::Passed,
            "recovered Commit Status success must be observed: {:?}",
            p2[0]
        );
        assert_eq!(p2[0].passed, 2);
        assert_eq!(p2[0].failed, 0);
        assert_eq!(p2[0].total, 2);
        clock.advance(LATE_CHECK_GRACE);
        let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert!(lock(&poller.state).slots[&mention.key].finished);
    }

    #[test]
    fn persistent_denial_does_not_reconfirm_stale_peer_source() {
        // Part A: Persistent 403 on Commit Statuses while Check Runs returns 304.
        // Part B: Persistent 500 on Commit Statuses while Check Runs returns 304 past STALE_ANSWER.
        for deny_status in [403u16, 500u16] {
            let clock = FakeClock::new(1_765_000_000_000);
            let denied = Arc::new(AtomicUsize::new(0));
            let denied_c = Arc::clone(&denied);
            let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
                if path == "/repos/o/r/pulls/1" {
                    if inm.is_some() {
                        return not_modified("\"p1\"", 4900);
                    }
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Stale peer source", "open", false, "bbbb2222"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                    if inm == Some("\"cr-run\"") {
                        return not_modified("\"cr-run\"", 4900);
                    }
                    return ok_json(
                        "\"cr-run\"",
                        4900,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                    if denied_c.load(Ordering::SeqCst) == 0 {
                        return ok_json(
                            "\"cs-fail\"",
                            4900,
                            json!({
                                "state": "failure",
                                "total_count": 1,
                                "statuses": [{"context": "ext/gate", "state": "failure"}]
                            }),
                        );
                    }
                    return Ok(HttpResponse {
                        status: deny_status,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: if deny_status == 403 {
                            b"{\"message\":\"Resource not accessible by integration\"}".to_vec()
                        } else {
                            b"{\"message\":\"Internal Server Error\"}".to_vec()
                        },
                    });
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 1,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            };

            let warm = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(warm[0].status, TranscriptCiCheckStatus::Failed);
            assert_eq!(warm[0].failed, 1);
            assert_eq!(warm[0].total, 2);

            // Start failing Commit Statuses while Check Runs keeps returning 304 every 30s past STALE_ANSWER (90s).
            denied.store(1, Ordering::SeqCst);
            for _ in 0..4 {
                clock.advance(Duration::from_secs(30));
                let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            }
            // At t=120s (> STALE_ANSWER = 90s), stale Commit Status failure must NOT be projected as fresh!
            let after = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
            assert_eq!(
                after[0].status,
                TranscriptCiCheckStatus::Running,
                "status={deny_status}: persistent failure on Commit Statuses must not keep stamping stale failure as fresh past staleness: {:?}",
                after[0]
            );
            assert_eq!(after[0].failed, 0, "status={deny_status}: {:?}", after[0]);
            assert_eq!(after[0].total, 1, "status={deny_status}: {:?}", after[0]);
        }
    }

    #[test]
    fn secondary_rate_limit_backoff_starts_at_60s_escalates_and_ignores_peer_304() {
        for (status, body) in [
            (429u16, "{\"message\":\"You have exceeded a secondary rate limit\"}"),
            (
                403u16,
                "{\"message\":\"You have exceeded a secondary rate limit. Please wait a few minutes.\"}",
            ),
        ] {
            let clock = FakeClock::new(1_765_000_000_000);
            let throttle = Arc::new(AtomicUsize::new(1));
            let throttle_c = Arc::clone(&throttle);
            let status_calls = Arc::new(AtomicUsize::new(0));
            let status_calls_c = Arc::clone(&status_calls);
            let body_bytes = body.as_bytes().to_vec();
            let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
                if path == "/repos/o/r/pulls/1" {
                    if inm.is_some() {
                        return not_modified("\"p1\"", 4900);
                    }
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Secondary backoff", "open", false, "aaaa1111"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                    if inm == Some("\"cr1\"") {
                        return not_modified("\"cr1\"", 4900);
                    }
                    return ok_json(
                        "\"cr1\"",
                        4900,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                    status_calls_c.fetch_add(1, Ordering::SeqCst);
                    if throttle_c.load(Ordering::SeqCst) > 0 {
                        return Ok(HttpResponse {
                            status,
                            etag: None,
                            rate_limit_limit: None,
                            rate_limit_remaining: Some(4900),
                            rate_limit_reset_secs: Some(1_765_003_500),
                            retry_after_secs: None,
                            date_ms: None,
                            body: body_bytes.clone(),
                        });
                    }
                    return ok_json(
                        "\"cs1\"",
                        4900,
                        json!({"state": "success", "total_count": 0, "statuses": []}),
                    );
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 1,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            };

            // Poll 1 (t=0): Check Runs 200, /status throttles -> must pause >= 60s.
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(status_calls.load(Ordering::SeqCst), 1, "status={status}");

            // At t=31s and t=59s: must remain paused (no retry before 60s!).
            clock.advance(Duration::from_secs(31));
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                status_calls.load(Ordering::SeqCst),
                1,
                "status={status}: must not retry /status at 31s"
            );
            clock.advance(Duration::from_secs(28));
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                status_calls.load(Ordering::SeqCst),
                1,
                "status={status}: must not retry /status at 59s"
            );

            // At t=61s: first retry fires; Check Runs returns 304 (must NOT reset streak!),
            // /status throttles again -> next pause must escalate to >= 120s!
            clock.advance(Duration::from_secs(2));
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(status_calls.load(Ordering::SeqCst), 2, "status={status}");

            // At t=61+62s and t=61+119s: must STILL be paused!
            clock.advance(Duration::from_secs(62));
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                status_calls.load(Ordering::SeqCst),
                2,
                "status={status}: Check Runs 304 must not reset secondary backoff streak (no retry at +62s)"
            );
            clock.advance(Duration::from_secs(57));
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                status_calls.load(Ordering::SeqCst),
                2,
                "status={status}: second secondary throttle must back off >= 120s"
            );

            // At t=61+121s: second retry fires; throttle clears -> clean poll succeeds and resets streak.
            throttle.store(0, Ordering::SeqCst);
            clock.advance(Duration::from_secs(2));
            let recovered =
                poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
            assert_eq!(status_calls.load(Ordering::SeqCst), 3, "status={status}");
            assert!(!recovered[0].rate_limited, "status={status}");
        }
    }

    #[test]
    fn check_runs_pagination_finds_page2_failure_and_handles_truncation_safely() {
        let clock = FakeClock::new(1_765_000_000_000);
        let passing_100: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                json!({
                    "id": i + 1,
                    "name": format!("job-{i:03}"),
                    "status": "completed",
                    "conclusion": "success"
                })
            })
            .collect();
        let passing_100_c = passing_100.clone();
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("101 check runs", "open", false, "1111aaaa"),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body("600 check runs", "open", false, "2222bbbb"),
                );
            }
            if path == "/repos/o/r/pulls/3" {
                return ok_json(
                    "\"p3\"",
                    4900,
                    pr_body("Page 2 fails", "open", false, "3333cccc"),
                );
            }
            if path == "/repos/o/r/commits/1111aaaa/check-runs?per_page=100" {
                return ok_json(
                    "\"cr1-p1\"",
                    4900,
                    json!({"total_count": 101, "check_runs": passing_100}),
                );
            }
            if path == "/repos/o/r/commits/1111aaaa/check-runs?per_page=100&page=2" {
                return ok_json(
                    "\"cr1-p2\"",
                    4900,
                    json!({
                        "total_count": 101,
                        "check_runs": [{
                            "id": 101,
                            "name": "job-101",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/2222bbbb/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                let base = (page - 1) * 100;
                let page_runs: Vec<serde_json::Value> = (1..=100)
                    .map(|i| {
                        let id = base + i;
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    "\"cr2\"",
                    4900,
                    json!({"total_count": 600, "check_runs": page_runs}),
                );
            }
            if path == "/repos/o/r/commits/3333cccc/check-runs?per_page=100" {
                return ok_json(
                    "\"cr3-p1\"",
                    4900,
                    json!({"total_count": 150, "check_runs": passing_100_c}),
                );
            }
            if path == "/repos/o/r/commits/3333cccc/check-runs?per_page=100&page=2" {
                return Err(HttpError::Transient("upstream 500".into()));
            }
            if path.contains("/status") {
                return ok_json(
                    "\"cs\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = pr_mentions(3);
        let _ = poller.select_and_build(mentions.clone(), Some(0), 1_765_000_000_010);
        clock.advance(LATE_CHECK_GRACE);
        let cards = poller.select_and_build(mentions.clone(), Some(0), 1_765_000_000_010);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();

        // PR #1: 100 passing on page 1 + 1 failing on page 2 -> Failed, total=101, finished=true.
        let pr1 = by_pr[&1];
        assert_eq!(pr1.status, TranscriptCiCheckStatus::Failed, "{pr1:?}");
        assert_eq!(pr1.total, 101, "{pr1:?}");
        assert_eq!(pr1.failed, 1, "{pr1:?}");
        assert_eq!(pr1.passed, 100, "{pr1:?}");
        assert!(lock(&poller.state).slots[&mentions[0].key].finished);

        // PR #2: 600 total check runs (exceeds page cap) -> Unknown (NOT Passed!) and finished=false.
        let pr2 = by_pr[&2];
        assert_eq!(
            pr2.status,
            TranscriptCiCheckStatus::Unknown,
            "truncated check runs beyond cap must not report Passed: {pr2:?}"
        );
        assert_eq!(pr2.total, 600, "{pr2:?}");
        assert!(!lock(&poller.state).slots[&mentions[1].key].finished);

        // PR #3: page 2 fails -> Unknown (NOT Passed!), total=150, finished=false.
        let pr3 = by_pr[&3];
        assert_eq!(
            pr3.status,
            TranscriptCiCheckStatus::Unknown,
            "truncated check runs with failed page 2 must not report Passed: {pr3:?}"
        );
        assert_eq!(pr3.total, 150, "{pr3:?}");
        assert!(!lock(&poller.state).slots[&mentions[2].key].finished);
    }

    #[test]
    fn mid_poll_no_auth_preserves_already_confirmed_check_runs_and_workflow_meta() {
        // Part A: PR Check Runs returns 200 Running, then /status returns NoAuth.
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let (client, _, _, _) = MockGitHub::build(|path, _, _| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Mid-poll NoAuth PR", "open", false, "aaaa1111"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                    return ok_json(
                        "\"cr1\"",
                        4900,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                    return Err(HttpError::NoAuth);
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 1,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            };
            let (cards, tally) =
                poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                cards[0].status,
                TranscriptCiCheckStatus::Running,
                "mid-poll NoAuth on /status must preserve confirmed Check Runs: {:?}",
                cards[0]
            );
            assert_eq!(cards[0].fetched_ms, Some(1_765_000_000_000));
            assert_eq!(cards[0].running, 1);
            assert_eq!(cards[0].total, 1);
            assert_eq!(tally.running, 1);
            assert!(!lock(&poller.state).slots[&mention.key].finished);
            assert!(lock(&poller.state).is_auth_disabled(clock.now()));
        }

        // Part B: Workflow Run meta returns 200 Running, then /jobs returns NoAuth.
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let (client, _, _, _) = MockGitHub::build(|path, _, _| {
                if path == "/repos/o/r/actions/runs/42" {
                    return ok_json(
                        "\"r42\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "status": "in_progress",
                            "head_branch": "main",
                            "head_sha": "bbbb2222",
                            "pull_requests": []
                        }),
                    );
                }
                if path.starts_with("/repos/o/r/actions/runs/42/jobs") {
                    return Err(HttpError::NoAuth);
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: 42,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            };
            let (cards, tally) =
                poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                cards[0].status,
                TranscriptCiCheckStatus::Running,
                "mid-poll NoAuth on /jobs must preserve confirmed WorkflowRun meta: {:?}",
                cards[0]
            );
            assert_eq!(cards[0].fetched_ms, Some(1_765_000_000_000));
            assert_eq!(tally.running, 1);
            assert!(!lock(&poller.state).slots[&mention.key].finished);
            assert!(lock(&poller.state).is_auth_disabled(clock.now()));
        }
    }

    #[test]
    fn merged_pr_with_passing_checks_and_leftover_pending_status_settles_passed_and_zero_tally() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/jerryfane/local-image-studio/pulls/80" {
                return ok_json(
                    "\"p80\"",
                    4900,
                    pr_body("Fix canvas", "closed", true, "aaaa0080"),
                );
            }
            if path.starts_with("/repos/jerryfane/local-image-studio/commits/aaaa0080/check-runs") {
                return ok_json(
                    "\"cr80\"",
                    4900,
                    json!({
                        "total_count": 3,
                        "check_runs": [
                            {"id": 1, "name": "build", "status": "completed", "conclusion": "success", "started_at": "2026-12-09T00:00:00Z", "completed_at": "2026-12-09T00:01:00Z"},
                            {"id": 2, "name": "lint", "status": "completed", "conclusion": "success", "started_at": "2026-12-09T00:00:00Z", "completed_at": "2026-12-09T00:00:30Z"},
                            {"id": 3, "name": "test", "status": "completed", "conclusion": "success", "started_at": "2026-12-09T00:00:00Z", "completed_at": "2026-12-09T00:02:00Z"}
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/jerryfane/local-image-studio/commits/aaaa0080/status") {
                return ok_json(
                    "\"cs80\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [
                            {
                                "context": "gitmoot/merge-gate",
                                "state": "pending",
                                "description": "Waiting for review",
                                "created_at": "2026-12-09T00:00:00Z",
                                "updated_at": "2026-12-09T00:00:00Z"
                            }
                        ]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "jerryfane/local-image-studio".into(),
                number: 80,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let (cards, tally) = poller.select_tallied(vec![mention], Some(0), 1_765_000_000_010);
        assert_eq!(cards.len(), 1);
        let card = &cards[0];
        assert_eq!(card.pr_state.as_deref(), Some("merged"));
        assert_eq!(
            card.status,
            TranscriptCiCheckStatus::Passed,
            "merged PR with passing checks and leftover pending commit status must settle Passed: {card:?}"
        );
        assert_eq!(card.passed, 3, "{card:?}");
        assert_eq!(card.failed, 0, "{card:?}");
        assert_eq!(card.running, 0, "merged PR must report running=0: {card:?}");
        assert_eq!(card.skipped, 1, "{card:?}");
        assert_eq!(card.total, 4, "{card:?}");
        let gate = card
            .jobs
            .iter()
            .find(|j| j.name == "gitmoot/merge-gate")
            .expect("leftover commit status still listed for inspection");
        assert_eq!(
            gate.status,
            TranscriptCiCheckStatus::Cancelled,
            "leftover pending job on merged PR must settle to Cancelled so clients do not tick live elapsed time: {gate:?}"
        );
        assert_eq!(
            tally.running, 0,
            "merged PR must never count in background_work.ci_checks"
        );
        assert_eq!(tally.unresolved, 0);
    }

    #[test]
    fn merged_pr_with_zero_passed_and_only_pending_status_settles_cancelled_and_zero_tally() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/jerryfane/deimos-forge/pulls/176" {
                return ok_json(
                    "\"p176\"",
                    4900,
                    pr_body("Docs tweak", "closed", true, "dddd0176"),
                );
            }
            if path.starts_with("/repos/jerryfane/deimos-forge/commits/dddd0176/check-runs") {
                return ok_json(
                    "\"cr176\"",
                    4900,
                    json!({"total_count": 0, "check_runs": []}),
                );
            }
            if path.starts_with("/repos/jerryfane/deimos-forge/commits/dddd0176/status") {
                return ok_json(
                    "\"cs176\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [
                            {"context": "gitmoot/review-level", "state": "pending", "created_at": "2026-12-09T00:00:00Z"}
                        ]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "jerryfane/deimos-forge".into(),
                number: 176,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let (cards, tally) = poller.select_tallied(vec![mention], Some(0), 1_765_000_000_010);
        assert_eq!(cards.len(), 1);
        let card = &cards[0];
        assert_eq!(card.pr_state.as_deref(), Some("merged"));
        assert_eq!(
            card.status,
            TranscriptCiCheckStatus::Cancelled,
            "merged PR with 0 passed checks and only leftover pending status must settle Cancelled (never Running/Queued/Passed): {card:?}"
        );
        assert_eq!(card.passed, 0, "{card:?}");
        assert_eq!(card.failed, 0, "{card:?}");
        assert_eq!(card.running, 0, "{card:?}");
        assert_eq!(card.skipped, 1, "{card:?}");
        assert_eq!(card.total, 1, "{card:?}");
        assert_eq!(card.jobs[0].status, TranscriptCiCheckStatus::Cancelled);
        assert_eq!(tally.running, 0);
        assert_eq!(tally.unresolved, 0);
    }

    #[test]
    fn closed_unmerged_pr_with_pending_statuses_settles_cancelled_and_preserves_all_passed() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/jerryfane/geelark-agent/pulls/340" {
                return ok_json(
                    "\"p340\"",
                    4900,
                    pr_body("Abandoned PR", "closed", false, "cccc0340"),
                );
            }
            if path == "/repos/jerryfane/geelark-agent/pulls/341" {
                return ok_json(
                    "\"p341\"",
                    4900,
                    pr_body("Closed green PR", "closed", false, "cccc0341"),
                );
            }
            if path.starts_with("/repos/jerryfane/geelark-agent/commits/cccc0340/check-runs") {
                return ok_json(
                    "\"cr340\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [
                            {"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/jerryfane/geelark-agent/commits/cccc0340/status") {
                return ok_json(
                    "\"cs340\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 2,
                        "statuses": [
                            {"context": "gitmoot/merge-gate", "state": "pending"},
                            {"context": "gitmoot/review-level", "state": "pending"}
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/jerryfane/geelark-agent/commits/cccc0341/check-runs") {
                return ok_json(
                    "\"cr341\"",
                    4900,
                    json!({
                        "total_count": 2,
                        "check_runs": [
                            {"id": 1, "name": "build", "status": "completed", "conclusion": "success"},
                            {"id": 2, "name": "test", "status": "completed", "conclusion": "success"}
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/jerryfane/geelark-agent/commits/cccc0341/status") {
                return ok_json(
                    "\"cs341\"",
                    4900,
                    json!({"state": "success", "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mentions = vec![
            Mention {
                key: CheckKey::PullRequest {
                    repo: "jerryfane/geelark-agent".into(),
                    number: 340,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            },
            Mention {
                key: CheckKey::PullRequest {
                    repo: "jerryfane/geelark-agent".into(),
                    number: 341,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_100,
                position: 2,
            },
        ];

        let (cards, tally) = poller.select_tallied(mentions, Some(0), 1_765_000_000_200);
        let by_pr: HashMap<u64, &TranscriptCiCheck> = cards
            .iter()
            .filter_map(|c| c.pull_request.map(|n| (n, c)))
            .collect();

        let pr340 = by_pr[&340];
        assert_eq!(pr340.pr_state.as_deref(), Some("closed"));
        assert_eq!(
            pr340.status,
            TranscriptCiCheckStatus::Cancelled,
            "closed unmerged PR with leftover pending statuses must settle Cancelled: {pr340:?}"
        );
        assert_eq!(pr340.passed, 1, "{pr340:?}");
        assert_eq!(pr340.running, 0, "{pr340:?}");
        assert_eq!(pr340.skipped, 2, "{pr340:?}");
        assert_eq!(pr340.total, 3, "{pr340:?}");
        assert!(pr340
            .jobs
            .iter()
            .filter(|j| j.name.starts_with("gitmoot/"))
            .all(|j| j.status == TranscriptCiCheckStatus::Cancelled));

        let pr341 = by_pr[&341];
        assert_eq!(pr341.pr_state.as_deref(), Some("closed"));
        assert_eq!(
            pr341.status,
            TranscriptCiCheckStatus::Passed,
            "closed PR where all checks already passed must remain Passed: {pr341:?}"
        );
        assert_eq!(pr341.passed, 2);
        assert_eq!(pr341.running, 0);
        assert_eq!(pr341.skipped, 0);

        assert_eq!(tally.running, 0);
        assert_eq!(tally.unresolved, 0);
    }

    #[test]
    fn closed_or_merged_pr_with_real_failure_and_leftover_pending_stays_failed_with_zero_running() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Force merged", "closed", true, "ffff0001"),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body("Closed failing", "closed", false, "ffff0002"),
                );
            }
            if path.contains("/check-runs") {
                return ok_json(
                    "\"cr\"",
                    4900,
                    json!({
                        "total_count": 2,
                        "check_runs": [
                            {"id": 1, "name": "unit-tests", "status": "completed", "conclusion": "failure"},
                            {"id": 2, "name": "lint", "status": "completed", "conclusion": "success"}
                        ]
                    }),
                );
            }
            if path.contains("/status") {
                return ok_json(
                    "\"cs\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [
                            {"context": "gitmoot/merge-gate", "state": "pending"}
                        ]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let (cards, tally) = poller.select_tallied(pr_mentions(2), Some(0), 1_765_000_001_000);
        assert_eq!(cards.len(), 2);
        for card in &cards {
            assert_eq!(
                card.status,
                TranscriptCiCheckStatus::Failed,
                "real failure on closed/merged PR must stay Failed: {card:?}"
            );
            assert_eq!(card.failed, 1, "{card:?}");
            assert_eq!(card.passed, 1, "{card:?}");
            assert_eq!(card.running, 0, "{card:?}");
            assert_eq!(card.skipped, 1, "{card:?}");
            assert_eq!(card.total, 3, "{card:?}");
            assert_eq!(card.jobs[0].name, "unit-tests");
            assert_eq!(card.jobs[0].status, TranscriptCiCheckStatus::Failed);
            let gate = card
                .jobs
                .iter()
                .find(|j| j.name == "gitmoot/merge-gate")
                .expect("merge-gate present");
            assert_eq!(gate.status, TranscriptCiCheckStatus::Cancelled);
        }
        assert_eq!(tally.running, 0);
        assert_eq!(tally.unresolved, 0);
    }

    #[test]
    fn open_pr_with_pending_commit_status_stays_running_until_merged_even_on_304() {
        let clock = FakeClock::new(1_765_000_000_000);
        let merged = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let merged_flag = Arc::clone(&merged);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/80" {
                let is_merged = merged_flag.load(Ordering::SeqCst);
                let (etag, state) = if is_merged {
                    ("\"p80-merged\"", "closed")
                } else {
                    ("\"p80-open\"", "open")
                };
                return ok_json(etag, 4900, pr_body("Live PR", state, is_merged, "aaaa0080"));
            }
            if path.starts_with("/repos/o/r/commits/aaaa0080/check-runs") {
                if inm == Some("\"cr80\"") {
                    return not_modified("\"cr80\"", 4900);
                }
                return ok_json(
                    "\"cr80\"",
                    4900,
                    json!({
                        "total_count": 3,
                        "check_runs": [
                            {"id": 1, "name": "build", "status": "completed", "conclusion": "success"},
                            {"id": 2, "name": "lint", "status": "completed", "conclusion": "success"},
                            {"id": 3, "name": "test", "status": "completed", "conclusion": "success"}
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa0080/status") {
                if inm == Some("\"cs80\"") {
                    return not_modified("\"cs80\"", 4900);
                }
                return ok_json(
                    "\"cs80\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [
                            {"context": "gitmoot/merge-gate", "state": "pending"}
                        ]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 80,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // While open, pending commit status MUST remain Running and count in tally.
        let (open_cards, open_tally) =
            poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(open_cards[0].pr_state.as_deref(), Some("open"));
        assert_eq!(open_cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(open_cards[0].running, 1);
        assert_eq!(open_tally.running, 1);
        assert_eq!(open_tally.unresolved, 0);
        assert_eq!(
            open_cards[0]
                .jobs
                .iter()
                .find(|j| j.name == "gitmoot/merge-gate")
                .unwrap()
                .status,
            TranscriptCiCheckStatus::Queued
        );

        // PR merges with the same SHA; check-runs and status return 304 Not Modified.
        merged.store(true, Ordering::SeqCst);
        clock.advance(PR_META_REFRESH + Duration::from_secs(5));
        let (merged_cards, merged_tally) =
            poller.select_tallied(vec![mention], Some(0), 1_765_000_070_000);
        assert_eq!(merged_cards[0].pr_state.as_deref(), Some("merged"));
        assert_eq!(
            merged_cards[0].status,
            TranscriptCiCheckStatus::Passed,
            "304 transition from open to merged must immediately settle Passed: {:?}",
            merged_cards[0]
        );
        assert_eq!(merged_cards[0].running, 0);
        assert_eq!(merged_cards[0].skipped, 1);
        assert_eq!(
            merged_cards[0]
                .jobs
                .iter()
                .find(|j| j.name == "gitmoot/merge-gate")
                .unwrap()
                .status,
            TranscriptCiCheckStatus::Cancelled
        );
        assert_eq!(merged_tally.running, 0);
        assert_eq!(merged_tally.unresolved, 0);
    }

    #[test]
    fn beyond_max_ci_checks_and_settled_unknown_closed_prs_never_count_running_or_unresolved() {
        let clock = FakeClock::new(1_765_000_000_000);
        // Mentions 1..=8 are sorted newest-first in select_tallied:
        // Listed (MAX_CI_CHECKS = 5): PR #8, #7, #6, #5, #4
        //   - #8: merged, 0 checks (settled Unknown)
        //   - #7..=#4: open, all checks passed (settled Passed)
        // Beyond MAX_CI_CHECKS: PR #3, #2, #1
        //   - #3: merged, 3 passed + 1 leftover pending gitmoot/merge-gate
        //   - #2: closed, 0 checks (settled Unknown)
        //   - #1: open, 1 pending gitmoot/merge-gate (MUST still count!)
        let (client, _, _, _) = MockGitHub::build(|path, _, _| {
            if let Some(number_str) = path.strip_prefix("/repos/o/r/pulls/") {
                let n: u64 = number_str.parse().unwrap();
                let (state, merged) = match n {
                    8 | 3 => ("closed", true),
                    2 => ("closed", false),
                    _ => ("open", false),
                };
                return ok_json(
                    "\"p\"",
                    4900,
                    pr_body(&format!("PR {n}"), state, merged, &format!("aaaa{n:0>4}")),
                );
            }
            if path.contains("/check-runs") {
                if path.contains("aaaa0008")
                    || path.contains("aaaa0002")
                    || path.contains("aaaa0001")
                {
                    return ok_json("\"cr\"", 4900, json!({"total_count": 0, "check_runs": []}));
                }
                return ok_json(
                    "\"cr\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [
                            {"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}
                        ]
                    }),
                );
            }
            if path.contains("/status") {
                if path.contains("aaaa0003") || path.contains("aaaa0001") {
                    return ok_json(
                        "\"cs\"",
                        4900,
                        json!({
                            "state": "pending",
                            "total_count": 1,
                            "statuses": [
                                {"context": "gitmoot/merge-gate", "state": "pending"}
                            ]
                        }),
                    );
                }
                return ok_json("\"cs\"", 4900, json!({"state": "success", "statuses": []}));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        lock(&poller.state).budget.unmetered = true;
        let mentions = pr_mentions(MAX_CI_CHECKS as u64 + 3);
        let (cards, tally) = poller.select_tallied(mentions, Some(0), 1_765_000_001_000);
        assert_eq!(cards.len(), MAX_CI_CHECKS);
        let pr8 = cards
            .iter()
            .find(|c| c.pull_request == Some(8))
            .expect("PR #8 listed");
        assert_eq!(pr8.status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(
            tally.running, 1,
            "only open PR #1 beyond MAX_CI_CHECKS should count as running (not merged PR #3): {tally:?}"
        );
        assert_eq!(
            tally.unresolved, 0,
            "settled 0-check merged/closed PRs (listed #8 and beyond #2) must not mark tally.unresolved: {tally:?}"
        );
    }

    #[test]
    fn p1_1_completed_workflow_jobs_crossing_quota_reserve_still_finishes() {
        // Part A: Completed standalone workflow whose final /jobs HTTP 200 crosses quota reserve (2499).
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
                if path == "/repos/o/r/actions/runs/501" {
                    return ok_json(
                        "\"r501\"",
                        2500,
                        json!({
                            "name": "Release",
                            "display_title": "Release",
                            "status": "completed",
                            "conclusion": "success",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                if path.starts_with("/repos/o/r/actions/runs/501/jobs") {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"j501\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_300),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "jobs": [{"name": "build", "status": "completed", "conclusion": "success"}]
                        }))
                        .unwrap(),
                    });
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: 501,
                },
                head_sha: None,
                updated_ms: 1_765_000_000_000,
                position: 1,
            };

            let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(first[0].status, TranscriptCiCheckStatus::Passed);
            assert_eq!(first[0].passed, 1);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert!(
                lock(&poller.state).is_rate_limited(clock.now()),
                "crossing primary quota reserve on /jobs must still record global pause"
            );
            assert!(
                lock(&poller.state).slots[&mention.key].finished,
                "fully confirmed completed workflow must become terminal even when final /jobs crosses quota reserve"
            );
            assert!(
                !first[0].rate_limited,
                "finished card must not display rate_limited badge"
            );

            // After STALE_ANSWER (91s), the terminal workflow must STILL display Passed with zero extra GETs.
            clock.advance(Duration::from_secs(91));
            let later = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
            assert_eq!(
                later[0].status,
                TranscriptCiCheckStatus::Passed,
                "confirmed terminal workflow must not degrade to Unknown after 91s: {:?}",
                later[0]
            );
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }

        // Part B: Open PR whose final /status HTTP 200 completes all checks AND crosses quota reserve (2499).
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let (client, calls, _, _) = MockGitHub::build(|path, _, call| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json(
                        "\"p1\"",
                        2501,
                        pr_body("PR Final", "open", false, "bbbb2222"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                    return ok_json(
                        "\"cr1\"",
                        2500,
                        json!({"total_count": 1, "check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1\"".into()),
                        rate_limit_limit: None,
                        // The last answer of the second poll, which settles the PR.
                        rate_limit_remaining: Some(if call == 6 { 2499 } else { 2500 }),
                        rate_limit_reset_secs: Some(1_765_000_300),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(
                            &json!({"state": "success", "total_count": 0, "statuses": []}),
                        )
                        .unwrap(),
                    });
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = pr_mentions(1).pop().unwrap();
            let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            clock.advance(LATE_CHECK_GRACE);
            let settled =
                poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(settled[0].status, TranscriptCiCheckStatus::Passed);
            assert!(lock(&poller.state).is_rate_limited(clock.now()));
            assert!(lock(&poller.state).slots[&mention.key].finished);
            clock.advance(Duration::from_secs(91));
            let later = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
            assert_eq!(later[0].status, TranscriptCiCheckStatus::Passed);
            assert_eq!(calls.load(Ordering::SeqCst), 6);
        }
    }

    #[test]
    fn p1_2_workflow_jobs_no_auth_uses_fresh_meta_without_renewing_stale_jobs() {
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/actions/runs/502" {
                if p == 0 {
                    return ok_json(
                        "\"r502-0\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "status": "in_progress",
                            "head_branch": "main",
                            "head_sha": "bbbb2222",
                            "pull_requests": []
                        }),
                    );
                }
                return ok_json(
                    "\"r502-1\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "status": "completed",
                        "conclusion": "failure",
                        "head_branch": "main",
                        "head_sha": "bbbb2222",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/502/jobs") {
                if p == 0 {
                    return ok_json(
                        "\"j502-0\"",
                        4900,
                        json!({"jobs": [{"name": "test", "status": "in_progress"}]}),
                    );
                }
                return Err(HttpError::NoAuth);
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 502,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // t=0: workflow is Running with 1 in_progress job.
        let t0 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(t0[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(t0[0].running, 1);

        // t=80s: metadata reports completed/failure, but /jobs fails with NoAuth.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(80));
        let t80 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            t80[0].status,
            TranscriptCiCheckStatus::Failed,
            "newly confirmed terminal failure in run_meta must override older unconfirmed run_jobs: {:?}",
            t80[0]
        );
        assert_eq!(
            t80[0].running, 0,
            "stale running jobs must not be projected over newer meta: {:?}",
            t80[0]
        );
        assert!(!lock(&poller.state).slots[&mention.key].finished);

        // t=91s (> STALE_ANSWER from t=0, < STALE_ANSWER from t=80): must still show Failed (NOT Running!).
        clock.advance(Duration::from_secs(11));
        let t91 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            t91[0].status,
            TranscriptCiCheckStatus::Failed,
            "at t=91s confirmed failure metadata must still be shown without renewing old Running jobs: {:?}",
            t91[0]
        );
        assert_eq!(t91[0].running, 0);

        // t=171s (> STALE_ANSWER from t=80): unfinished workflow metadata also expires -> Unknown.
        clock.advance(Duration::from_secs(80));
        let t171 = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
        assert_eq!(t171[0].status, TranscriptCiCheckStatus::Unknown);
    }

    #[test]
    fn p1_3_check_runs_pagination_shift_overlap_and_missing_ids_stay_incomplete() {
        // Part A: Exact shift trigger — 101 completed runs (IDs 101..=2 on page 1),
        // then a new queued run is inserted at front before page 2 so page 2 returns
        // IDs 2 and 1 with total_count=102.
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let poll_round = Arc::new(AtomicUsize::new(0));
            let poll_round_c = Arc::clone(&poll_round);
            let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Matrix PR", "open", false, "aaaa1111"),
                    );
                }
                if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                    let round = poll_round_c.fetch_add(1, Ordering::SeqCst);
                    if round == 0 {
                        let runs: Vec<serde_json::Value> = (2..=101)
                            .rev()
                            .map(|id| {
                                json!({
                                    "id": id,
                                    "name": format!("job-{id:03}"),
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            })
                            .collect();
                        return ok_json(
                            "\"cr-p1\"",
                            4900,
                            json!({"total_count": 101, "check_runs": runs}),
                        );
                    }
                    // Round 1: clean consistent snapshot showing new queued run ID 102 + IDs 101..=3.
                    let mut runs = vec![json!({
                        "id": 102,
                        "name": "job-102",
                        "status": "queued"
                    })];
                    runs.extend((3..=101).rev().map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    }));
                    return ok_json(
                        "\"cr-p1-r2\"",
                        4900,
                        json!({"total_count": 102, "check_runs": runs}),
                    );
                }
                if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100&page=2" {
                    return ok_json(
                        "\"cr-p2\"",
                        4900,
                        json!({
                            "total_count": 102,
                            "check_runs": [
                                {"id": 2, "name": "job-002", "status": "completed", "conclusion": "success"},
                                {"id": 1, "name": "job-001", "status": "completed", "conclusion": "success"}
                            ]
                        }),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                    return ok_json(
                        "\"cs\"",
                        4900,
                        json!({"state": "success", "total_count": 0, "statuses": []}),
                    );
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = pr_mentions(1).pop().unwrap();

            let r1 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                r1[0].status,
                TranscriptCiCheckStatus::Unknown,
                "overlapping shifted check-runs pagination must degrade to Unknown, not Passed: {:?}",
                r1[0]
            );
            assert_eq!(
                r1[0].passed, 101,
                "duplicate ID 2 must not be double-counted: {:?}",
                r1[0]
            );
            assert_eq!(r1[0].total, 102, "{:?}", r1[0]);
            assert!(
                !lock(&poller.state).slots[&mention.key].finished,
                "inconsistent shifted pagination must not mark PR finished"
            );

            // Next poll after STATUS_REFRESH must poll again and discover the newly queued run ID 102!
            clock.advance(Duration::from_secs(30));
            let r2 = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
            assert_eq!(
                r2[0].status,
                TranscriptCiCheckStatus::Running,
                "subsequent poll must discover queued check 102: {:?}",
                r2[0]
            );
            assert_eq!(r2[0].running, 1);
            assert_eq!(r2[0].passed, 101);
            assert_eq!(r2[0].total, 102);
        }

        // Part B: Simultaneous delete+insert where total_count stays 101 and page 2 overlaps ID 2,
        // AND Part C: multi-page items missing "id" field.
        for missing_ids in [false, true] {
            let clock = FakeClock::new(1_765_000_000_000);
            let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
                if path == "/repos/o/r/pulls/1" {
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Overlap/NoId PR", "open", false, "bbbb2222"),
                    );
                }
                if path == "/repos/o/r/commits/bbbb2222/check-runs?per_page=100" {
                    let runs: Vec<serde_json::Value> = (2..=101)
                        .rev()
                        .map(|id| {
                            if missing_ids {
                                json!({"name": format!("job-{id:03}"), "status": "completed", "conclusion": "success"})
                            } else {
                                json!({"id": id, "name": format!("job-{id:03}"), "status": "completed", "conclusion": "success"})
                            }
                        })
                        .collect();
                    return ok_json(
                        "\"cr-p1\"",
                        4900,
                        json!({"total_count": 101, "check_runs": runs}),
                    );
                }
                if path == "/repos/o/r/commits/bbbb2222/check-runs?per_page=100&page=2" {
                    let runs = if missing_ids {
                        vec![
                            json!({"name": "job-001", "status": "completed", "conclusion": "success"}),
                        ]
                    } else {
                        vec![
                            json!({"id": 2, "name": "job-002", "status": "completed", "conclusion": "success"}),
                            json!({"id": 1, "name": "job-001", "status": "completed", "conclusion": "success"}),
                        ]
                    };
                    return ok_json(
                        "\"cr-p2\"",
                        4900,
                        json!({"total_count": 101, "check_runs": runs}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                    return ok_json(
                        "\"cs\"",
                        4900,
                        json!({"state": "success", "total_count": 0, "statuses": []}),
                    );
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock, false));
            let mention = pr_mentions(1).pop().unwrap();
            let res = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                res[0].status,
                TranscriptCiCheckStatus::Unknown,
                "missing_ids={missing_ids}: must stay Unknown: {:?}",
                res[0]
            );
            assert!(
                !lock(&poller.state).slots[&mention.key].finished,
                "missing_ids={missing_ids}: must not mark PR finished"
            );
        }
    }

    #[test]
    fn p1_4_incomplete_check_runs_never_finishes_when_pr_merges_during_quota_pause() {
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if p == 0 {
                    return ok_json(
                        "\"p1-open\"",
                        4900,
                        pr_body("Matrix PR", "open", false, "aaaa1111"),
                    );
                }
                if p == 1 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"p1-merged\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_125),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&pr_body("Matrix PR", "closed", true, "aaaa1111"))
                            .unwrap(),
                    });
                }
                return not_modified("\"p1-merged\"", 4900);
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                let runs: Vec<serde_json::Value> = (2..=101)
                    .rev()
                    .map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    "\"cr-p1\"",
                    4900,
                    json!({"total_count": 101, "check_runs": runs}),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100&page=2" {
                if p < 2 {
                    return Ok(HttpResponse {
                        status: 500,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Internal Server Error\"}".to_vec(),
                    });
                }
                return ok_json(
                    "\"cr-p2\"",
                    4900,
                    json!({
                        "total_count": 101,
                        "check_runs": [
                            {"id": 1, "name": "job-001", "status": "completed", "conclusion": "success"}
                        ]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({"state": "success", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        // Phase 0 (t=0): page 2 returns HTTP 500, Commit Statuses succeeds -> Unknown, unfinished (4 GETs).
        let p0 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Unknown);
        assert!(!lock(&poller.state).slots[&mention.key].finished);
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // Phase 1 (t=65s): PR merges and metadata crosses primary quota reserve (remaining=2499).
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p1 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert!(
            !lock(&poller.state).slots[&mention.key].finished,
            "merged PR with incomplete Check Runs must NOT permanently finish during quota pause: {:?}",
            p1[0]
        );
        assert!(p1[0].rate_limited);

        // Phase 2 (t=130s, after quota reset): polls again, page 2 succeeds -> Passed & finished!
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p2 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert!(
            calls.load(Ordering::SeqCst) > 5,
            "must resume polling after quota reset"
        );
        assert_eq!(p2[0].status, TranscriptCiCheckStatus::Passed, "{:?}", p2[0]);
        assert_eq!(p2[0].passed, 101);
        assert_eq!(p2[0].total, 101);
        assert!(lock(&poller.state).slots[&mention.key].finished);
    }

    #[test]
    fn p1_5_unrelated_clean_poll_does_not_reset_secondary_rate_limit_streak() {
        let clock = FakeClock::new(1_765_000_000_000);
        let throttle_status = Arc::new(AtomicUsize::new(1));
        let throttle_status_c = Arc::clone(&throttle_status);
        let status_calls = Arc::new(AtomicUsize::new(0));
        let status_calls_c = Arc::clone(&status_calls);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                if inm.is_some() {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Throttled PR", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if inm == Some("\"cr1\"") {
                    return not_modified("\"cr1\"", 4900);
                }
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                status_calls_c.fetch_add(1, Ordering::SeqCst);
                if throttle_status_c.load(Ordering::SeqCst) > 0 {
                    return Ok(HttpResponse {
                        status: 429,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(1_765_003_500),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"You have exceeded a secondary rate limit\"}"
                            .to_vec(),
                    });
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({"state": "success", "total_count": 0, "statuses": []}),
                );
            }
            if path == "/repos/o/r/actions/runs/99" || path == "/repos/o/r/actions/runs/100" {
                return ok_json(
                    "\"r99\"",
                    4900,
                    json!({
                        "name": "Other WF",
                        "display_title": "Other WF",
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "cccc3333",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/99/jobs")
                || path.starts_with("/repos/o/r/actions/runs/100/jobs")
            {
                return ok_json(
                    "\"j99\"",
                    4900,
                    json!({"jobs": [{"name": "ok", "status": "completed", "conclusion": "success"}]}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr_mention = pr_mentions(1).pop().unwrap();
        let wf_mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 99,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_005,
            position: 2,
        };

        // t=0: PR #1 /status returns 429 -> 60s pause.
        let _ = poller.select_and_build(vec![pr_mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(status_calls.load(Ordering::SeqCst), 1);

        // t=61s: Newly listed workflow run #99 runs a clean poll FIRST (attempted=None < Some(t0)),
        // then PR #1 retries /status and gets 429 again -> MUST escalate to 120s!
        clock.advance(Duration::from_secs(61));
        let _ = poller.select_and_build(
            vec![pr_mention.clone(), wf_mention.clone()],
            Some(0),
            1_765_000_000_010,
        );
        assert_eq!(status_calls.load(Ordering::SeqCst), 2);
        assert!(lock(&poller.state).slots[&wf_mention.key].finished);

        // t=122s (61s after second 429): must STILL be paused (120s cooldown, NOT 60s)!
        clock.advance(Duration::from_secs(61));
        let _ = poller.select_and_build(vec![pr_mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            status_calls.load(Ordering::SeqCst),
            2,
            "unrelated clean workflow poll must not reset secondary rate-limit streak (no 3rd /status call at t=122s)"
        );

        // t=182s (121s after second 429): /status recovers with 200 -> call count becomes 3 and streak resets.
        throttle_status.store(0, Ordering::SeqCst);
        clock.advance(Duration::from_secs(60));
        let recovered =
            poller.select_and_build(vec![pr_mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(status_calls.load(Ordering::SeqCst), 3);
        assert!(!recovered[0].rate_limited);
        assert_eq!(lock(&poller.state).secondary.streak, 0);

        // Quiet-interval reset: throttle PR #1 once (60s pause), abandon PR #1, wait 125s (> 60s + 60s),
        // then an unrelated clean workflow poll resets the streak cleanly.
        throttle_status.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let _ = poller.select_and_build(vec![pr_mention], Some(0), 1_765_000_000_010);
        assert_eq!(lock(&poller.state).secondary.streak, 1);

        clock.advance(Duration::from_secs(125));
        let wf2 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 100,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_010,
            position: 3,
        };
        let _ = poller.select_and_build(vec![wf2], Some(0), 1_765_000_000_010);
        assert_eq!(
            lock(&poller.state).secondary.streak,
            0,
            "quiet interval >= pause after cooldown should decay secondary streak cleanly"
        );
    }

    #[test]
    fn p1_6_permission_denial_403_below_quota_reserve_clears_stale_source_and_pauses() {
        // Part A: Commit Statuses returns permission 403 with remaining=2499 after prior failure.
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let denied = Arc::new(AtomicUsize::new(0));
            let denied_c = Arc::clone(&denied);
            let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
                if path == "/repos/o/r/pulls/1" {
                    if inm.is_some() {
                        return not_modified("\"p1\"", 4900);
                    }
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("Perm + Reserve", "open", false, "aaaa1111"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                    if inm == Some("\"cr1\"") {
                        return not_modified("\"cr1\"", 2500);
                    }
                    return ok_json(
                        "\"cr1\"",
                        2500,
                        json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                    if denied_c.load(Ordering::SeqCst) == 0 {
                        return ok_json(
                            "\"cs-fail\"",
                            2500,
                            json!({
                                "state": "failure",
                                "total_count": 1,
                                "statuses": [{"context": "ext/gate", "state": "failure"}]
                            }),
                        );
                    }
                    return Ok(HttpResponse {
                        status: 403,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_300),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                    });
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = pr_mentions(1).pop().unwrap();

            let warm = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(warm[0].status, TranscriptCiCheckStatus::Failed);
            assert_eq!(warm[0].failed, 1);
            assert_eq!(warm[0].total, 2);

            denied.store(1, Ordering::SeqCst);
            clock.advance(Duration::from_secs(30));
            let after = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(
                after[0].status,
                TranscriptCiCheckStatus::Running,
                "explicit permission 403 below quota reserve must clear stale denied Commit Statuses: {:?}",
                after[0]
            );
            assert_eq!(after[0].failed, 0, "{:?}", after[0]);
            assert_eq!(after[0].total, 1, "{:?}", after[0]);
            assert!(
                after[0].rate_limited,
                "proactive primary quota pause must ALSO be recorded: {:?}",
                after[0]
            );
            assert!(!lock(&poller.state).slots[&mention.key].finished);
        }

        // Part B: Check Runs returns permission 403 with remaining=2499 after prior failure.
        {
            let clock = FakeClock::new(1_765_000_000_000);
            let denied = Arc::new(AtomicUsize::new(0));
            let denied_c = Arc::clone(&denied);
            let (client, _, _, paths) = MockGitHub::build(move |path, inm, _| {
                if path == "/repos/o/r/pulls/1" {
                    if inm.is_some() {
                        return not_modified("\"p1\"", 4900);
                    }
                    return ok_json(
                        "\"p1\"",
                        4900,
                        pr_body("CR Perm + Reserve", "open", false, "bbbb2222"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                    if denied_c.load(Ordering::SeqCst) == 0 {
                        return ok_json(
                            "\"cr-fail\"",
                            2500,
                            json!({"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "failure"}]}),
                        );
                    }
                    return Ok(HttpResponse {
                        status: 403,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_300),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                    });
                }
                if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                    return ok_json(
                        "\"cs-pend\"",
                        2500,
                        json!({
                            "state": "pending",
                            "total_count": 1,
                            "statuses": [{"context": "ext/gate", "state": "pending"}]
                        }),
                    );
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = pr_mentions(1).pop().unwrap();

            let warm = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
            assert_eq!(warm[0].status, TranscriptCiCheckStatus::Failed);
            assert_eq!(warm[0].total, 2);

            denied.store(1, Ordering::SeqCst);
            let status_calls_before = lock(&paths)
                .iter()
                .filter(|(p, _)| p.contains("/status"))
                .count();
            clock.advance(Duration::from_secs(30));
            let after = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
            assert_eq!(
                after[0].status,
                TranscriptCiCheckStatus::Queued,
                "explicit permission 403 on Check Runs below quota reserve must clear stale denied Check Runs: {:?}",
                after[0]
            );
            assert_eq!(after[0].failed, 0, "{:?}", after[0]);
            assert_eq!(after[0].total, 1, "{:?}", after[0]);
            assert!(after[0].rate_limited);
            let status_calls_after = lock(&paths)
                .iter()
                .filter(|(p, _)| p.contains("/status"))
                .count();
            assert_eq!(
                status_calls_after, status_calls_before,
                "proactive quota pause on Check Runs 403 must stop subsequent /status GET"
            );
        }
    }

    #[test]
    fn p1_earlier_turn_confirmed_failed_with_pending_status_and_aged_running_unpin() {
        let hour = 60 * 60 * 1000u64;
        let t0 = 1_765_000_000_000u64;

        // Part A: Exact jarvis msg 653262 bug — open PR #1917 with Failed check-run + stuck PENDING commit status.
        {
            let clock = FakeClock::new(t0);
            let (client, _, _, _) = MockGitHub::build(|path, inm, _| {
                if path == "/repos/jerryfane/energy-finance-map/pulls/1917" {
                    if inm.is_some() {
                        return not_modified("\"p1917\"", 4900);
                    }
                    return ok_json(
                        "\"p1917\"",
                        4900,
                        pr_body("PR 1917", "open", false, "dead1917"),
                    );
                }
                if path
                    .starts_with("/repos/jerryfane/energy-finance-map/commits/dead1917/check-runs")
                {
                    if inm.is_some() {
                        return not_modified("\"cr1917\"", 4900);
                    }
                    return ok_json(
                        "\"cr1917\"",
                        4900,
                        json!({
                            "total_count": 1,
                            "check_runs": [{"id": 1, "name": "all-checks", "status": "completed", "conclusion": "failure"}]
                        }),
                    );
                }
                if path.starts_with("/repos/jerryfane/energy-finance-map/commits/dead1917/status") {
                    if inm.is_some() {
                        return not_modified("\"cs1917\"", 4900);
                    }
                    return ok_json(
                        "\"cs1917\"",
                        4900,
                        json!({
                            "state": "pending",
                            "total_count": 1,
                            "statuses": [{"context": "gitmoot/review-level", "state": "pending"}]
                        }),
                    );
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::PullRequest {
                    repo: "jerryfane/energy-finance-map".into(),
                    number: 1917,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            };

            // In the newest turn: MUST still be listed as Failed (with 0 background running tally).
            let (newest, tally_newest) =
                poller.select_tallied(vec![mention.clone()], Some(0), t0 + 1_000);
            assert_eq!(newest.len(), 1);
            assert_eq!(newest[0].status, TranscriptCiCheckStatus::Failed);
            assert_eq!(tally_newest.running, 0);
            assert!(!lock(&poller.state).slots[&mention.key].finished);

            // On a later turn just 1h later (still within 6h): confirmed Failed MUST NOT stay pinned!
            clock.advance(Duration::from_secs(30));
            let (later_1h, tally_1h) =
                poller.select_tallied(vec![mention.clone()], Some(10), t0 + hour);
            assert!(
                later_1h.is_empty(),
                "confirmed Failed PR with stuck PENDING status must not stay pinned on an earlier turn (1h later): {later_1h:?}"
            );
            assert_eq!(tally_1h.running, 0);

            // On a later turn 19h later (jarvis's exact case): MUST NOT stay pinned!
            let (later_19h, tally_19h) =
                poller.select_tallied(vec![mention], Some(50), t0 + 19 * hour);
            assert!(
                later_19h.is_empty(),
                "confirmed Failed PR 19h earlier must not stay pinned in chatview: {later_19h:?}"
            );
            assert_eq!(tally_19h.running, 0);
        }

        // Part B: Earlier-turn Held::Current (stuck PENDING / Running) stays listed within 6h and expires after 6h.
        {
            let clock = FakeClock::new(t0);
            let (client, _, _, _) = MockGitHub::build(|path, inm, _| {
                if path == "/repos/o/r/pulls/1918" {
                    if inm.is_some() {
                        return not_modified("\"p1918\"", 4900);
                    }
                    return ok_json(
                        "\"p1918\"",
                        4900,
                        pr_body("Stuck Pending", "open", false, "beef1918"),
                    );
                }
                if path.starts_with("/repos/o/r/commits/beef1918/check-runs") {
                    if inm.is_some() {
                        return not_modified("\"cr1918\"", 4900);
                    }
                    return ok_json(
                        "\"cr1918\"",
                        4900,
                        json!({"total_count": 0, "check_runs": []}),
                    );
                }
                if path.starts_with("/repos/o/r/commits/beef1918/status") {
                    if inm.is_some() {
                        return not_modified("\"cs1918\"", 4900);
                    }
                    return ok_json(
                        "\"cs1918\"",
                        4900,
                        json!({
                            "state": "pending",
                            "total_count": 1,
                            "statuses": [{"context": "gitmoot/review-level", "state": "pending"}]
                        }),
                    );
                }
                panic!("unexpected path: {path}");
            });
            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: 1918,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            };

            let (first, _) = poller.select_tallied(vec![mention.clone()], Some(0), t0 + 1_000);
            assert_eq!(first[0].status, TranscriptCiCheckStatus::Queued);

            // 5h later (< 6h): still listed as active.
            clock.advance(Duration::from_secs(30));
            let (at_5h, tally_5h) =
                poller.select_tallied(vec![mention.clone()], Some(10), t0 + 5 * hour);
            assert_eq!(at_5h.len(), 1);
            assert_eq!(at_5h[0].status, TranscriptCiCheckStatus::Queued);
            assert_eq!(tally_5h.running, 1);

            // 7h later (> 6h): expires cleanly so a stuck PENDING status never pins forever.
            clock.advance(Duration::from_secs(30));
            let (at_7h, tally_7h) = poller.select_tallied(vec![mention], Some(20), t0 + 7 * hour);
            assert!(
                at_7h.is_empty(),
                "earlier-turn active PR older than 6h must expire cleanly: {at_7h:?}"
            );
            assert_eq!(tally_7h.running, 0);
        }
    }

    #[test]
    fn p1_865_merged_pr_with_incomplete_page2_and_pending_status_stays_unknown_until_complete() {
        // #865 review P1: merged PR with 101 check runs (page 1 = 100 successes,
        // page 2 = HTTP 500 hiding a failure) and a leftover pending commit status
        // MUST cancel the pending row and preserve Unknown (NOT Passed!) while
        // keeping unresolved > 0 until page 2 succeeds.
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm.is_some() {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 101-run PR", "closed", true, "aaaa1111"),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                let runs: Vec<serde_json::Value> = (1..=100)
                    .map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    "\"cr-p1\"",
                    4900,
                    json!({"total_count": 101, "check_runs": runs}),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100&page=2" {
                if p == 0 {
                    return Ok(HttpResponse {
                        status: 500,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Internal Server Error\"}".to_vec(),
                    });
                }
                return ok_json(
                    "\"cr-p2\"",
                    4900,
                    json!({
                        "total_count": 101,
                        "check_runs": [{
                            "id": 101,
                            "name": "job-101",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gitmoot/merge-gate", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        // Phase 0: page 2 fails (HTTP 500) -> observed pending status cancelled,
        // status MUST be Unknown (NEVER Passed!), finished=false, tally.unresolved=1.
        let (p0, tally0) = poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p0[0].status,
            TranscriptCiCheckStatus::Unknown,
            "merged PR with incomplete page-2 check-runs must NOT settle to Passed: {:?}",
            p0[0]
        );
        assert_eq!(
            p0[0].running, 0,
            "leftover pending row should be cancelled: {:?}",
            p0[0]
        );
        assert!(p0[0].jobs.iter().all(|j| !matches!(
            j.status,
            TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
        )));
        assert!(!lock(&poller.state).slots[&mention.key].finished);
        assert_eq!(tally0.running, 0);
        assert_eq!(tally0.unresolved, 1);

        // Phase 1: page 2 recovers and reveals the real failure on job-101 -> Failed, finished=true, unresolved=0.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(35));
        let (p1, tally1) = poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p1[0].status, TranscriptCiCheckStatus::Failed, "{:?}", p1[0]);
        assert_eq!(p1[0].failed, 1);
        assert_eq!(p1[0].running, 0);
        assert!(lock(&poller.state).slots[&mention.key].finished);
        assert_eq!(tally1.running, 0);
        assert_eq!(tally1.unresolved, 0);
    }

    #[test]
    fn p2_7_slow_multi_page_poll_stamps_response_time_not_poll_start() {
        let clock = FakeClock::new(1_765_000_000_000);
        let clock_c = clock.clone();
        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            // Every GitHub HTTP response takes 14s (within the 15s timeout).
            // 7 requests total (meta + 5 check-runs pages + commit statuses) = 98s > STALE_ANSWER (90s).
            clock_c.advance(Duration::from_secs(14));
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Slow 5-page PR", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                let base_id = (page - 1) * 100;
                let runs: Vec<serde_json::Value> = (1..=100)
                    .map(|i| {
                        let id = base_id + i;
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr-p{page}\""),
                    4900,
                    json!({"total_count": 500, "check_runs": runs}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "ext/deploy", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock, false));
        let mention = pr_mentions(1).pop().unwrap();

        let cards = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
        // 8 requests total: meta + 5 check-runs pages + page-1 revalidation + commit statuses (112s > 90s).
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        assert_eq!(
            cards[0].status,
            TranscriptCiCheckStatus::Running,
            "slow 8-request poll must stamp source confirmation from response completion time, not poll start: {:?}",
            cards[0]
        );
        assert_eq!(cards[0].passed, 500);
        assert_eq!(cards[0].running, 1);
        assert_eq!(cards[0].total, 501);
        assert!(!cards[0].jobs.is_empty());
        assert_eq!(cards[0].fetched_ms, Some(1_765_000_112_000));
    }

    #[test]
    fn p3_8_pagination_page2_no_auth_stops_before_commit_statuses() {
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, _, _, paths) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Page2 NoAuth", "open", false, "aaaa1111"),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                let runs: Vec<serde_json::Value> = (1..=100)
                    .map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    "\"cr-p1\"",
                    4900,
                    json!({"total_count": 150, "check_runs": runs}),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100&page=2" {
                return Err(HttpError::NoAuth);
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs\"",
                    4900,
                    json!({"state": "success", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        let cards = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        let recorded = lock(&paths);
        assert!(
            !recorded.iter().any(|(p, _)| p.contains("/status")),
            "page-two NoAuth must stop before calling /status: {recorded:?}"
        );
        assert_eq!(cards[0].status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(cards[0].total, 150);
        assert!(!lock(&poller.state).slots[&mention.key].finished);
        assert!(lock(&poller.state).is_auth_disabled(clock.now()));
    }

    #[test]
    fn p3_9_partial_expiry_caches_surviving_rollup_once_per_freshness_transition() {
        let clock = FakeClock::new(1_765_000_000_000);
        let fail_cs = Arc::new(AtomicUsize::new(0));
        let fail_cs_c = Arc::clone(&fail_cs);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                if inm.is_some() {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Cached Rollup", "open", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if inm == Some("\"cr1\"") {
                    return not_modified("\"cr1\"", 4900);
                }
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({"check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if fail_cs_c.load(Ordering::SeqCst) == 0 {
                    return ok_json(
                        "\"cs1\"",
                        4900,
                        json!({"state": "failure", "total_count": 1, "statuses": [{"context": "ext", "state": "failure"}]}),
                    );
                }
                return Err(HttpError::Transient("500".into()));
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        // t=0: both sources confirmed.
        let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        // t=60s: Check Runs refreshes via 304 (valid until t=150s), Commit Statuses fails (valid until t=90s).
        fail_cs.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(60));
        let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);

        // t=95s (within ERROR_BACKOFF so no poll runs, just read-side projection!):
        // sync_combined drops Commit Statuses ONCE (Check Runs stays fresh until t=150s),
        // so subsequent reads reuse the cached surviving rollup without recomputation!
        clock.advance(Duration::from_secs(35));
        let cards = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(cards[0].total, 1);
        let now = clock.now();
        let mut state = lock(&poller.state);
        let slot = state.slots.get_mut(&mention.key).unwrap();
        let SlotKind::PullRequest(pr) = &mut slot.kind else {
            panic!("expected PR slot");
        };
        let cached = pr.combined.as_ref().expect("surviving combined rollup");
        assert!(cached.includes_check_runs);
        assert!(!cached.includes_commit_statuses);
        let before_ptr = cached.snapshot.jobs.as_ptr();
        let after = pr
            .sync_combined(slot.finished, now, STALE_ANSWER, false)
            .expect("cached surviving rollup");
        assert_eq!(
            after.jobs.as_ptr(),
            before_ptr,
            "after freshness transition, read-side sync_combined must reuse cached surviving rollup in place"
        );
    }

    #[test]
    fn seeded_property_state_machine_invariants_250_sequences() {
        // Deterministic xorshift64 over 250 randomized poll/pagination/quota/freshness/NoAuth/403
        // scenarios covering both PullRequests and WorkflowRuns.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for iter in 0..250u64 {
            let is_workflow = (next_u64() & 1) == 1;
            let clock = FakeClock::new(1_765_000_000_000 + iter * 10_000);
            let clock_c = clock.clone();

            // Pre-generate 6 deterministic step scripts per iteration.
            let mut scripts = Vec::new();
            for _ in 0..6 {
                scripts.push((next_u64(), next_u64(), next_u64(), next_u64()));
            }
            let step_idx = Arc::new(AtomicUsize::new(0));
            let step_idx_c = Arc::clone(&step_idx);
            let denied_cs_this_step = Arc::new(AtomicUsize::new(0));
            let denied_cs_this_step_c = Arc::clone(&denied_cs_this_step);
            let wf_meta_status_this_step = Arc::new(AtomicUsize::new(0));
            let wf_meta_status_this_step_c = Arc::clone(&wf_meta_status_this_step);
            let wf_jobs_failed_this_step = Arc::new(AtomicUsize::new(0));
            let wf_jobs_failed_this_step_c = Arc::clone(&wf_jobs_failed_this_step);

            let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
                let idx = step_idx_c.load(Ordering::SeqCst).min(scripts.len() - 1);
                let (r_meta, r_src1, r_src2, r_quota) = scripts[idx];
                // Advance clock by 0..=14s per request to exercise slow polls too.
                clock_c.advance(Duration::from_secs(r_quota % 15));
                let rem: u32 = match r_quota % 7 {
                    0 => 2499, // proactive primary quota reserve
                    1 => 2500,
                    _ => 4900,
                };
                let reset_secs = clock_c.unix_ms() / 1000 + 45;

                if path.contains("/pulls/") {
                    if r_meta % 11 == 0 {
                        return Err(HttpError::NoAuth);
                    }
                    if r_meta % 11 == 1 {
                        return Err(HttpError::Transient("net".into()));
                    }
                    let closed = (r_meta % 5) == 0;
                    let merged = closed && ((r_meta / 5) % 2 == 0);
                    let state_str = if closed { "closed" } else { "open" };
                    let sha = if (r_meta % 7) == 0 {
                        "bbbb2222"
                    } else {
                        "aaaa1111"
                    };
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some(format!("\"pm-{idx}\"")),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(rem),
                        rate_limit_reset_secs: Some(reset_secs),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&pr_body("Prop PR", state_str, merged, sha))
                            .unwrap(),
                    });
                }

                if path.contains("/check-runs") {
                    let is_page2 = path.contains("&page=2");
                    match r_src1 % 10 {
                        0 => return Err(HttpError::NoAuth),
                        1 => {
                            return Ok(HttpResponse {
                                status: 403,
                                etag: None,
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: b"{\"message\":\"Resource not accessible by integration\"}"
                                    .to_vec(),
                            });
                        }
                        2 => {
                            // Shifted overlapping pagination (ID 2 repeated, total_count=102).
                            if !is_page2 {
                                let runs: Vec<serde_json::Value> = (2..=101)
                                    .rev()
                                    .map(|id| json!({"id": id, "name": format!("j{id}"), "status": "completed", "conclusion": "success"}))
                                    .collect();
                                return ok_json(
                                    "\"cr-ov1\"",
                                    rem,
                                    json!({"total_count": 101, "check_runs": runs}),
                                );
                            }
                            return ok_json(
                                "\"cr-ov2\"",
                                rem,
                                json!({
                                    "total_count": 102,
                                    "check_runs": [
                                        {"id": 2, "name": "j2", "status": "completed", "conclusion": "success"},
                                        {"id": 1, "name": "j1", "status": "completed", "conclusion": "success"}
                                    ]
                                }),
                            );
                        }
                        3 => {
                            // Multi-page with page-2 HTTP 500.
                            if !is_page2 {
                                let runs: Vec<serde_json::Value> = (2..=101)
                                    .rev()
                                    .map(|id| json!({"id": id, "name": format!("j{id}"), "status": "completed", "conclusion": "success"}))
                                    .collect();
                                return ok_json(
                                    "\"cr-p1\"",
                                    rem,
                                    json!({"total_count": 101, "check_runs": runs}),
                                );
                            }
                            return Ok(HttpResponse {
                                status: 500,
                                etag: None,
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: b"{}".to_vec(),
                            });
                        }
                        4 if inm.is_some() => return not_modified(inm.unwrap(), rem),
                        5 => {
                            return Ok(HttpResponse {
                                status: 200,
                                etag: Some(format!("\"cr-ok-{idx}\"")),
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: serde_json::to_vec(&json!({
                                    "total_count": 1,
                                    "check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]
                                }))
                                .unwrap(),
                            });
                        }
                        6 => {
                            // Multi-page same-count latest-attempt replacement detected on page-1 revalidation.
                            if !is_page2 {
                                if inm == Some("\"cr-rep1\"") {
                                    let mut runs = vec![
                                        json!({"id": 102, "name": "j101", "status": "queued"}),
                                    ];
                                    runs.extend((2..=100).rev().map(|id| json!({"id": id, "name": format!("j{id}"), "status": "completed", "conclusion": "success"})));
                                    return ok_json(
                                        "\"cr-rep2\"",
                                        rem,
                                        json!({"total_count": 101, "check_runs": runs}),
                                    );
                                }
                                let runs: Vec<serde_json::Value> = (2..=101)
                                    .rev()
                                    .map(|id| json!({"id": id, "name": format!("j{id}"), "status": "completed", "conclusion": "success"}))
                                    .collect();
                                return ok_json(
                                    "\"cr-rep1\"",
                                    rem,
                                    json!({"total_count": 101, "check_runs": runs}),
                                );
                            }
                            return ok_json(
                                "\"cr-rep-p2\"",
                                rem,
                                json!({
                                    "total_count": 101,
                                    "check_runs": [{"id": 1, "name": "j1", "status": "completed", "conclusion": "success"}]
                                }),
                            );
                        }
                        _ => {
                            return Ok(HttpResponse {
                                status: 200,
                                etag: Some(format!("\"cr-run-{idx}\"")),
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: serde_json::to_vec(&json!({
                                    "total_count": 1,
                                    "check_runs": [{"id": 1, "name": "ci", "status": "in_progress"}]
                                }))
                                .unwrap(),
                            });
                        }
                    }
                }

                if path.contains("/status") {
                    match r_src2 % 7 {
                        0 => return Err(HttpError::NoAuth),
                        1 => {
                            denied_cs_this_step_c.store(1, Ordering::SeqCst);
                            return Ok(HttpResponse {
                                status: 403,
                                etag: None,
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: b"{\"message\":\"Resource not accessible by integration\"}"
                                    .to_vec(),
                            });
                        }
                        2 => {
                            return Ok(HttpResponse {
                                status: 429,
                                etag: None,
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(4900),
                                rate_limit_reset_secs: Some(reset_secs + 3000),
                                retry_after_secs: None,
                                date_ms: None,
                                body: b"{\"message\":\"You have exceeded a secondary rate limit\"}"
                                    .to_vec(),
                            });
                        }
                        3 => {
                            return Ok(HttpResponse {
                                status: 200,
                                etag: Some(format!("\"cs-f-{idx}\"")),
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: serde_json::to_vec(&json!({
                                    "state": "failure",
                                    "total_count": 1,
                                    "statuses": [{"context": "ext/gate", "state": "failure"}]
                                }))
                                .unwrap(),
                            });
                        }
                        4 => {
                            return Ok(HttpResponse {
                                status: 200,
                                etag: Some(format!("\"cs-p-{idx}\"")),
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: serde_json::to_vec(&json!({
                                    "state": "pending",
                                    "total_count": 1,
                                    "statuses": [{"context": "ext/gate", "state": "pending"}]
                                }))
                                .unwrap(),
                            });
                        }
                        _ => {
                            return Ok(HttpResponse {
                                status: 200,
                                etag: Some(format!("\"cs-ok-{idx}\"")),
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: serde_json::to_vec(&json!({
                                    "state": "success",
                                    "total_count": 0,
                                    "statuses": []
                                }))
                                .unwrap(),
                            });
                        }
                    }
                }

                if path.contains("/actions/runs/") && !path.contains("/jobs") {
                    if r_meta % 8 == 0 {
                        return Err(HttpError::NoAuth);
                    }
                    let (st, conc, tag) = match r_meta % 3 {
                        0 => ("in_progress", serde_json::Value::Null, 1usize),
                        1 => ("completed", json!("failure"), 2usize),
                        _ => ("completed", json!("success"), 3usize),
                    };
                    wf_meta_status_this_step_c.store(tag, Ordering::SeqCst);
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some(format!("\"rm-{idx}\"")),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(rem),
                        rate_limit_reset_secs: Some(reset_secs),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "name": "WF",
                            "display_title": "WF",
                            "status": st,
                            "conclusion": conc,
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }))
                        .unwrap(),
                    });
                }

                if path.contains("/jobs") {
                    match r_src1 % 5 {
                        0 => {
                            wf_jobs_failed_this_step_c.store(1, Ordering::SeqCst);
                            return Err(HttpError::NoAuth);
                        }
                        1 => {
                            wf_jobs_failed_this_step_c.store(1, Ordering::SeqCst);
                            return Ok(HttpResponse {
                                status: 403,
                                etag: None,
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: b"{\"message\":\"Resource not accessible by integration\"}"
                                    .to_vec(),
                            });
                        }
                        2 => {
                            wf_jobs_failed_this_step_c.store(1, Ordering::SeqCst);
                            return Err(HttpError::Transient("500".into()));
                        }
                        _ => {
                            let truncated_101 = (r_src1 % 5) == 4;
                            let st = if (r_src2 & 1) == 0 {
                                json!({"name": "j", "status": "completed", "conclusion": "success"})
                            } else {
                                json!({"name": "j", "status": "in_progress"})
                            };
                            let body = if truncated_101 {
                                json!({"total_count": 101, "jobs": [st]})
                            } else {
                                json!({"total_count": 1, "jobs": [st]})
                            };
                            return Ok(HttpResponse {
                                status: 200,
                                etag: Some(format!("\"rj-{idx}\"")),
                                rate_limit_limit: None,
                                rate_limit_remaining: Some(rem),
                                rate_limit_reset_secs: Some(reset_secs),
                                retry_after_secs: None,
                                date_ms: None,
                                body: serde_json::to_vec(&body).unwrap(),
                            });
                        }
                    }
                }
                panic!("unexpected path: {path}");
            });

            let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
            let mention = if is_workflow {
                Mention {
                    key: CheckKey::WorkflowRun {
                        repo: "o/r".into(),
                        run_id: iter + 1,
                    },
                    head_sha: None,
                    updated_ms: 1_765_000_000_000,
                    position: 1,
                }
            } else {
                Mention {
                    key: CheckKey::PullRequest {
                        repo: "o/r".into(),
                        number: iter + 1,
                    },
                    head_sha: None,
                    updated_ms: 1_765_000_000_000,
                    position: 1,
                }
            };

            for step in 0..6 {
                step_idx.store(step, Ordering::SeqCst);
                denied_cs_this_step.store(0, Ordering::SeqCst);
                wf_meta_status_this_step.store(0, Ordering::SeqCst);
                wf_jobs_failed_this_step.store(0, Ordering::SeqCst);

                let advance_secs = match (next_u64()) % 5 {
                    0 => 0,
                    1 => 30,
                    2 => 65,
                    3 => 95,
                    _ => 150,
                };
                clock.advance(Duration::from_secs(advance_secs));
                let (cards, _tally) =
                    poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
                assert_eq!(cards.len(), 1, "iter={iter} step={step}");
                let card = &cards[0];

                let state = lock(&poller.state);
                let slot = &state.slots[&mention.key];

                // Invariant 1: Never finish a PR when Check Runs is incomplete.
                if let SlotKind::PullRequest(pr) = &slot.kind {
                    if pr
                        .pr_meta
                        .data
                        .as_ref()
                        .and_then(|m| m.head_sha.as_deref())
                        .is_some_and(|sha| {
                            pr.check_runs
                                .payload_for(sha)
                                .is_some_and(CheckRunsPayload::is_truncated)
                        })
                    {
                        assert!(
                            !slot.finished,
                            "iter={iter} step={step}: PR must NEVER be finished with incomplete Check Runs"
                        );
                        assert_ne!(
                            card.status,
                            TranscriptCiCheckStatus::Passed,
                            "iter={iter} step={step}: incomplete Check Runs must NEVER report Passed: {card:?}"
                        );
                    }
                    // Invariant 2: Explicitly denied Commit Statuses must have no cached payload.
                    if denied_cs_this_step.load(Ordering::SeqCst) == 1 {
                        assert!(
                            !pr.commit_statuses.has_payload(),
                            "iter={iter} step={step}: denied Commit Statuses must clear stale payload even under quota pause"
                        );
                    }
                    // Invariant 3: Closed/merged PR must NEVER report Running/Queued.
                    if pr
                        .pr_meta
                        .data
                        .as_ref()
                        .is_some_and(PrMeta::is_closed_or_merged)
                    {
                        assert!(
                            !matches!(
                                card.status,
                                TranscriptCiCheckStatus::Running | TranscriptCiCheckStatus::Queued
                            ),
                            "iter={iter} step={step}: closed/merged PR must never report active status: {card:?}"
                        );
                    }
                    // Invariant 3b: Open PR must never keep a closed-PR settlement in `combined`.
                    if pr
                        .pr_meta
                        .data
                        .as_ref()
                        .is_some_and(|m| !m.is_closed_or_merged())
                    {
                        assert!(
                            pr.combined
                                .as_ref()
                                .is_none_or(|c| c.settled_for.is_none()),
                            "iter={iter} step={step}: open/reopened PR must never retain closed settlement"
                        );
                    }
                }

                // Invariant 4: For WorkflowRun, confirmed terminal failure in run_meta is
                // authoritative unless freshly observed `/jobs` supersede it (newer attempt or
                // active rerun job started after `run_meta` was fetched).
                if let SlotKind::WorkflowRun {
                    run_meta,
                    run_jobs,
                    max_seen_attempt,
                    ..
                } = &slot.kind
                {
                    let meta_superseded = run_meta
                        .data
                        .as_ref()
                        .is_some_and(|m| workflow_meta_superseded(m, *max_seen_attempt));
                    let jobs_supersede_meta = run_meta
                        .data
                        .as_ref()
                        .zip(slot.active_workflow_jobs(clock.now(), STALE_ANSWER))
                        .is_some_and(|(m, j)| workflow_jobs_supersede_meta(m, j));
                    if wf_meta_status_this_step.load(Ordering::SeqCst) == 2
                        && !meta_superseded
                        && (slot.finished || run_meta.is_fresh(clock.now(), STALE_ANSWER))
                        && run_meta.data.as_ref().is_some_and(|m| {
                            m.completed && m.status == TranscriptCiCheckStatus::Failed
                        })
                    {
                        if jobs_supersede_meta {
                            assert!(
                                matches!(
                                    card.status,
                                    TranscriptCiCheckStatus::Running
                                        | TranscriptCiCheckStatus::Queued
                                ),
                                "iter={iter} step={step}: superseding active rerun jobs must not be overridden to Failed: {card:?}"
                            );
                            assert!(
                                !slot.finished,
                                "iter={iter} step={step}: superseding active rerun jobs must keep workflow unfinished"
                            );
                        } else {
                            assert_eq!(
                                card.status,
                                TranscriptCiCheckStatus::Failed,
                                "iter={iter} step={step}: terminal workflow failure in run_meta must not be overridden by non-superseding jobs: {card:?}"
                            );
                        }
                    }
                    if wf_jobs_failed_this_step.load(Ordering::SeqCst) == 1
                        && !slot.finished
                        && !meta_superseded
                        && wf_meta_status_this_step.load(Ordering::SeqCst) == 2
                        && run_meta.is_fresh(clock.now(), STALE_ANSWER)
                        && run_jobs.fetched_at < run_meta.fetched_at
                    {
                        assert_eq!(
                            card.status,
                            TranscriptCiCheckStatus::Failed,
                            "iter={iter} step={step}: newer confirmed workflow failure must not be overridden by older jobs: {card:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn r2_p1_1_stale_dropped_source_never_finishes_merged_pr_under_quota_pause() {
        // Review [1] P1: At t=0 open PR has failed Check Run + pending external status.
        // At t=30 Check Runs returns HTTP 500, external status succeeds.
        // At t=95 PR metadata reports merged with remaining=2499 (pausing further requests)
        // after the failed Check Runs snapshot has expired. Must NOT mark finished=true
        // from the partial green rollup; after quota pause lifts it must recover Failed.
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if p < 2 {
                    if inm.is_some() {
                        return not_modified("\"p1-open\"", 4900);
                    }
                    return ok_json(
                        "\"p1-open\"",
                        4900,
                        pr_body("Stale Source PR", "open", false, "aaaa1111"),
                    );
                }
                if p == 2 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"p1-merged\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_140),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&pr_body(
                            "Stale Source PR",
                            "closed",
                            true,
                            "aaaa1111",
                        ))
                        .unwrap(),
                    });
                }
                return not_modified("\"p1-merged\"", 4900);
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if p == 1 {
                    return Ok(HttpResponse {
                        status: 500,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Internal Server Error\"}".to_vec(),
                    });
                }
                if p == 3 && inm == Some("\"cr-fail\"") {
                    return not_modified("\"cr-fail\"", 4900);
                }
                return ok_json(
                    "\"cr-fail\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "unit-tests",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if p == 0 {
                    return ok_json(
                        "\"cs-pend\"",
                        4900,
                        json!({
                            "state": "pending",
                            "total_count": 1,
                            "statuses": [{"context": "ext/gate", "state": "pending"}]
                        }),
                    );
                }
                if inm == Some("\"cs-ok\"") {
                    return not_modified("\"cs-ok\"", 4900);
                }
                return ok_json(
                    "\"cs-ok\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "ext/gate", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        // t=0: failed Check Run + pending external status.
        let p0 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);

        // t=30: Check Runs returns 500, external status succeeds.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p1 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p1[0].status, TranscriptCiCheckStatus::Failed);

        // t=95: Check Runs from t=0 has expired (>=90s); PR metadata reports merged with remaining=2499.
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p2 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert!(
            !lock(&poller.state).slots[&mention.key].finished,
            "merged PR must NOT finish when Check Runs was dropped/expired before metadata pause: {:?}",
            p2[0]
        );
        assert!(p2[0].rate_limited, "{:?}", p2[0]);

        // t=160 (after quota reset at t=140): Check Runs recovers and settles accurately as Failed.
        phase.store(3, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p3, tally3) = poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p3[0].status, TranscriptCiCheckStatus::Failed, "{:?}", p3[0]);
        assert_eq!(p3[0].failed, 1);
        assert!(lock(&poller.state).slots[&mention.key].finished);
        assert_eq!(tally3.unresolved, 0);
    }

    #[test]
    fn r2_p1_2_completed_101_job_workflow_uses_authoritative_run_meta_conclusion() {
        // Review [2] P1: Completed 101-job matrix workflow reports conclusion=failure;
        // page 1 of /jobs returns 100 passing jobs with total_count=101 and crosses
        // primary reserve (2500 -> 2499). Authoritative run_meta conclusion (Failed) must
        // win over partial page-1 jobs both immediately and at t=91s.
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/actions/runs/601" {
                return ok_json(
                    "\"r601\"",
                    2500,
                    json!({
                        "name": "Matrix CI",
                        "display_title": "Matrix CI",
                        "status": "completed",
                        "conclusion": "failure",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/601/jobs") {
                let jobs: Vec<serde_json::Value> = (1..=100)
                    .map(|i| {
                        json!({
                            "name": format!("matrix-{i:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return Ok(HttpResponse {
                    status: 200,
                    etag: Some("\"j601\"".into()),
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(2499),
                    rate_limit_reset_secs: Some(1_765_000_300),
                    retry_after_secs: None,
                    date_ms: None,
                    body: serde_json::to_vec(&json!({
                        "total_count": 101,
                        "jobs": jobs
                    }))
                    .unwrap(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 601,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        let first = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            first[0].status,
            TranscriptCiCheckStatus::Failed,
            "completed workflow run_meta conclusion=failure must override partial passing page-1 jobs: {:?}",
            first[0]
        );
        assert_eq!(first[0].total, 101, "{:?}", first[0]);
        assert!(lock(&poller.state).slots[&mention.key].finished);
        assert!(!first[0].rate_limited);

        // At t=91s: must still report Failed with zero extra GETs.
        clock.advance(Duration::from_secs(91));
        let later = poller.select_and_build(vec![mention], Some(0), 1_765_000_000_010);
        assert_eq!(
            later[0].status,
            TranscriptCiCheckStatus::Failed,
            "{:?}",
            later[0]
        );
        assert_eq!(later[0].total, 101);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn r2_p1_3_reopened_pr_invalidates_cached_closed_settlement_on_304_with_503_status() {
        // Review [3] P1: Unmerged PR closes while deploy check is in progress and
        // Commit Statuses returns 503. PR reopens on the same SHA, Check Runs returns
        // 304 for the still-running deploy, and Commit Statuses still returns 503.
        // Must report open/Running and tally.running == 1 at t=65 and t=130.
        let clock = FakeClock::new(1_765_000_000_000);
        let reopened = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reopened_c = Arc::clone(&reopened);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                if reopened_c.load(Ordering::SeqCst) {
                    if inm == Some("\"p1-open\"") {
                        return not_modified("\"p1-open\"", 4900);
                    }
                    return ok_json(
                        "\"p1-open\"",
                        4900,
                        pr_body("Reopened PR", "open", false, "aaaa1111"),
                    );
                }
                return ok_json(
                    "\"p1-closed\"",
                    4900,
                    pr_body("Reopened PR", "closed", false, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if inm == Some("\"cr1\"") {
                    return not_modified("\"cr1\"", 4900);
                }
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "deploy",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return Ok(HttpResponse {
                    status: 503,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        // t=0: Closed while deploy is in progress and /status returns 503.
        let (closed_cards, closed_tally) =
            poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(closed_cards[0].pr_state.as_deref(), Some("closed"));
        assert_eq!(closed_cards[0].status, TranscriptCiCheckStatus::Cancelled);
        assert_eq!(closed_tally.running, 0);
        assert!(!lock(&poller.state).slots[&mention.key].finished);

        // t=65: Reopened on same SHA; Check Runs returns 304, Commit Statuses still 503.
        reopened.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (open_65, tally_65) =
            poller.select_tallied(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(open_65[0].pr_state.as_deref(), Some("open"));
        assert_eq!(
            open_65[0].status,
            TranscriptCiCheckStatus::Running,
            "reopened PR must invalidate cached closed Cancelled settlement on 304: {:?}",
            open_65[0]
        );
        assert_eq!(open_65[0].running, 1);
        assert_eq!(tally_65.running, 1);

        // t=130: Successive 304 confirmation continues to report open/Running.
        clock.advance(Duration::from_secs(65));
        let (open_130, tally_130) =
            poller.select_tallied(vec![mention], Some(0), 1_765_000_000_010);
        assert_eq!(open_130[0].pr_state.as_deref(), Some("open"));
        assert_eq!(open_130[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(open_130[0].running, 1);
        assert_eq!(tally_130.running, 1);
    }

    #[test]
    fn r2_p1_4_closed_merged_pr_with_denied_status_settles_and_survives_cooldown() {
        // Review [4] P1: Fine-grained token reads merged PR + failed Check Run, while
        // /status consistently returns ordinary HTTP 403 (PermissionDenied). Must settle
        // after initial 3 GETs as Failed + finished=true, make zero extra GETs at t=30,
        // and retain Failed at t=121 during a process-wide cooldown triggered by another run.
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Denied Status Merged PR", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return Ok(HttpResponse {
                    status: 403,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                });
            }
            if path == "/repos/o/r/actions/runs/700" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr_mention = pr_mentions(1).pop().unwrap();
        let wf_mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 700,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_005,
            position: 2,
        };

        // t=0: initial 3 GETs settle Failed + finished=true.
        let p0 = poller.select_and_build(vec![pr_mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed, "{:?}", p0[0]);
        assert_eq!(p0[0].failed, 1);
        assert!(
            lock(&poller.state).slots[&pr_mention.key].finished,
            "merged PR with complete Check Runs and explicit 403 Commit Statuses must finish"
        );

        // t=30: zero extra GETs for the settled merged PR; another run triggers a 120s cooldown.
        clock.advance(Duration::from_secs(30));
        let p30 = poller.select_and_build(
            vec![pr_mention.clone(), wf_mention],
            Some(0),
            1_765_000_000_010,
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "merged PR must not re-poll at t=30 (only 1 GET for run 700 expected)"
        );
        let pr_card_30 = p30.iter().find(|c| c.pull_request == Some(1)).unwrap();
        assert_eq!(pr_card_30.status, TranscriptCiCheckStatus::Failed);

        // t=121 (during cooldown, past STALE_ANSWER): must still retain Failed with failed=1!
        clock.advance(Duration::from_secs(91));
        let p121 = poller.select_and_build(vec![pr_mention], Some(0), 1_765_000_000_010);
        assert_eq!(
            p121[0].status,
            TranscriptCiCheckStatus::Failed,
            "settled merged PR must retain Failed during cooldown at t=121: {:?}",
            p121[0]
        );
        assert_eq!(p121[0].failed, 1);
        assert!(!p121[0].rate_limited);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn r2_p1_5_concurrent_mention_during_incomplete_merged_poll_preserves_unfinished() {
        // Review [5] P1: User re-mentions PR while fetch is in flight; response reports
        // merge, Check Runs page 1 has 100 successes, page 2 returns HTTP 500 once,
        // Commit Statuses has pending merge gate. Must NOT overwrite finished=false or
        // record a permanent known_finished marker; retry must discover page-2 failure.
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(Mutex::new(release_rx));

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if p == 0 {
                    if let Some(tx) = lock(&entered_tx).take() {
                        let _ = tx.send(());
                    }
                    let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
                }
                if inm == Some("\"p1-merged\"") {
                    return not_modified("\"p1-merged\"", 4900);
                }
                return ok_json(
                    "\"p1-merged\"",
                    4900,
                    pr_body("Concurrent Mention Merged", "closed", true, "aaaa1111"),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                let runs: Vec<serde_json::Value> = (1..=100)
                    .map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    "\"cr-p1\"",
                    4900,
                    json!({"total_count": 101, "check_runs": runs}),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100&page=2" {
                if p == 0 {
                    return Ok(HttpResponse {
                        status: 500,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Internal Server Error\"}".to_vec(),
                    });
                }
                return ok_json(
                    "\"cr-p2\"",
                    4900,
                    json!({
                        "total_count": 101,
                        "check_runs": [{
                            "id": 101,
                            "name": "required-check",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gitmoot/merge-gate", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let m1 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };
        let m2 = Mention {
            key: m1.key.clone(),
            head_sha: None,
            updated_ms: 1_765_000_005_000,
            position: 3,
        };

        let poller_bg = Arc::clone(&poller);
        let m1_bg = m1.clone();
        let handle = std::thread::spawn(move || {
            poller_bg.select_tallied(vec![m1_bg], Some(0), 1_765_000_000_010)
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker entered /pulls/1");

        // Re-mention the PR while the fetch is in flight (bumps mention_generation).
        let _ = poller.list(
            std::slice::from_ref(&m2),
            &|_, _| true,
            &|_, _| false,
            false,
            Demand::Opened,
        );
        release_tx.send(()).expect("release worker");
        let _ = handle.join().expect("worker joined");

        // Poll 1 settled with incomplete page 2 -> MUST stay Unknown, finished=false, unresolved=1,
        // and NOT recorded in known_finished!
        let (after_p1, tally_p1) =
            poller.select_tallied(vec![m2.clone()], Some(0), 1_765_000_005_010);
        assert_eq!(after_p1[0].status, TranscriptCiCheckStatus::Unknown);
        assert!(
            !lock(&poller.state).slots[&m1.key].finished,
            "newer-mention merge must preserve finished=false from incomplete merged poll"
        );
        assert!(
            !lock(&poller.state).known_finished.is_finished_for(&m2),
            "incomplete merged poll must not record a permanent known_finished marker"
        );
        assert_eq!(tally_p1.unresolved, 1);
        let calls_after_p1 = calls.load(Ordering::SeqCst);

        // Retry after backoff (65s): page 2 succeeds and reveals the failed required check!
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (after_p2, tally_p2) = poller.select_tallied(vec![m2], Some(0), 1_765_000_005_010);
        assert!(
            calls.load(Ordering::SeqCst) > calls_after_p1,
            "must retry page 2 after backoff"
        );
        assert_eq!(
            after_p2[0].status,
            TranscriptCiCheckStatus::Failed,
            "{:?}",
            after_p2[0]
        );
        assert_eq!(after_p2[0].failed, 1);
        assert!(lock(&poller.state).slots[&m1.key].finished);
        assert_eq!(tally_p2.unresolved, 0);
    }

    #[test]
    fn r2_p1_6_multipage_check_runs_latest_attempt_replacement_revalidates_page1() {
        // Review [6] P1: 101-check PR returns successful IDs 101..=2 on page 1. Before
        // page 2, rerunning check 101 replaces ID 101 with queued ID 102 in latest-only
        // view; page 2 returns ID 1 with total_count=101. Page-1 revalidation detects
        // the mutation -> incomplete (Unknown, finished=false), retrying at t=30s to
        // observe queued ID 102, then finishing Passed once consistent (304).
        let clock = FakeClock::new(1_765_000_000_000);
        let page1_calls = Arc::new(AtomicUsize::new(0));
        let page1_calls_c = Arc::clone(&page1_calls);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);

        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm.is_some() {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Rerun Replacement PR", "open", false, "aaaa1111"),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100" {
                let n = page1_calls_c.fetch_add(1, Ordering::SeqCst);
                if p == 0 {
                    if n == 0 {
                        // Initial page 1: IDs 101..=2 all completed/success.
                        let runs: Vec<serde_json::Value> = (2..=101)
                            .rev()
                            .map(|id| {
                                json!({
                                    "id": id,
                                    "name": format!("job-{id:03}"),
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            })
                            .collect();
                        return ok_json(
                            "\"cr-p1-v1\"",
                            4900,
                            json!({"total_count": 101, "check_runs": runs}),
                        );
                    }
                    // Revalidation of page 1 after page 2: ID 101 was replaced by queued ID 102!
                    let mut runs: Vec<serde_json::Value> = vec![json!({
                        "id": 102,
                        "name": "job-101",
                        "status": "queued"
                    })];
                    runs.extend((2..=100).rev().map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    }));
                    return ok_json(
                        "\"cr-p1-v2\"",
                        4900,
                        json!({"total_count": 101, "check_runs": runs}),
                    );
                }
                if p == 1 {
                    // Steady snapshot with queued ID 102 (revalidation hits 304!).
                    if inm == Some("\"cr-p1-v2\"") {
                        return not_modified("\"cr-p1-v2\"", 4900);
                    }
                    let mut runs: Vec<serde_json::Value> = vec![json!({
                        "id": 102,
                        "name": "job-101",
                        "status": "queued"
                    })];
                    runs.extend((2..=100).rev().map(|id| {
                        json!({
                            "id": id,
                            "name": format!("job-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    }));
                    return ok_json(
                        "\"cr-p1-v2\"",
                        4900,
                        json!({"total_count": 101, "check_runs": runs}),
                    );
                }
                // Phase 2: ID 102 finished success; revalidation hits 304!
                if inm == Some("\"cr-p1-v3\"") {
                    return not_modified("\"cr-p1-v3\"", 4900);
                }
                let mut runs: Vec<serde_json::Value> = vec![json!({
                    "id": 102,
                    "name": "job-101",
                    "status": "completed",
                    "conclusion": "success"
                })];
                runs.extend((2..=100).rev().map(|id| {
                    json!({
                        "id": id,
                        "name": format!("job-{id:03}"),
                        "status": "completed",
                        "conclusion": "success"
                    })
                }));
                return ok_json(
                    "\"cr-p1-v3\"",
                    4900,
                    json!({"total_count": 101, "check_runs": runs}),
                );
            }
            if path == "/repos/o/r/commits/aaaa1111/check-runs?per_page=100&page=2" {
                return ok_json(
                    "\"cr-p2\"",
                    4900,
                    json!({
                        "total_count": 101,
                        "check_runs": [{
                            "id": 1,
                            "name": "job-001",
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({"state": "success", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = pr_mentions(1).pop().unwrap();

        // Poll 1: page 1 mutated mid-traversal (101 replaced by queued 102) -> MUST NOT report Passed or finish!
        let p0 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p0[0].status,
            TranscriptCiCheckStatus::Unknown,
            "mutated multi-page traversal must stay Unknown (not Passed): {:?}",
            p0[0]
        );
        assert!(
            !lock(&poller.state).slots[&mention.key].finished,
            "mutated multi-page traversal must not cache terminal finished=true"
        );

        // Poll 2 (t=30s): consistent traversal sees queued ID 102 -> Running, unfinished.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p1 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p1[0].status,
            TranscriptCiCheckStatus::Running,
            "{:?}",
            p1[0]
        );
        assert_eq!(p1[0].running, 1);
        assert!(!lock(&poller.state).slots[&mention.key].finished);

        // Poll 3 (t=60s): ID 102 completed success, consistent 304 revalidation -> Passed & finished!
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p2 = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p2[0].status, TranscriptCiCheckStatus::Passed, "{:?}", p2[0]);
        assert_eq!(p2[0].passed, 101);
        clock.advance(LATE_CHECK_GRACE);
        let _ = poller.select_and_build(vec![mention.clone()], Some(0), 1_765_000_000_010);
        assert!(lock(&poller.state).slots[&mention.key].finished);
    }

    #[test]
    fn r2_p1_7_long_running_actions_job_past_6h_mention_age_stays_listed_and_tallied() {
        // Review [7] P1: A self-hosted GitHub Actions job (WorkflowRun or active PR CheckRun)
        // is still running 7 hours after mention, and the user sends a new prompt just after
        // Herdr reconfirms it is in progress. Must stay listed and tallied (running == 1).
        let hour = 60 * 60 * 1000u64;
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let (client, _, _, _) = MockGitHub::build(|path, inm, _| {
            if path == "/repos/o/r/actions/runs/9001" {
                if inm.is_some() {
                    return not_modified("\"wf9001\"", 4900);
                }
                return ok_json(
                    "\"wf9001\"",
                    4900,
                    json!({
                        "name": "Self-Hosted Train",
                        "display_title": "Self-Hosted Train",
                        "status": "in_progress",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/9001/jobs") {
                if inm.is_some() {
                    return not_modified("\"wfj9001\"", 4900);
                }
                return ok_json(
                    "\"wfj9001\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{"name": "gpu-train", "status": "in_progress"}]
                    }),
                );
            }
            if path == "/repos/o/r/pulls/9002" {
                if inm.is_some() {
                    return not_modified("\"p9002\"", 4900);
                }
                return ok_json(
                    "\"p9002\"",
                    4900,
                    pr_body("Long Self-Hosted PR", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                if inm.is_some() {
                    return not_modified("\"cr9002\"", 4900);
                }
                return ok_json(
                    "\"cr9002\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{"id": 9002, "name": "self-hosted-job", "status": "in_progress"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                if inm.is_some() {
                    return not_modified("\"cs9002\"", 4900);
                }
                return ok_json(
                    "\"cs9002\"",
                    4900,
                    json!({"state": "success", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let wf_mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 9001,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };
        let pr_mention = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 9002,
            },
            head_sha: None,
            updated_ms: t0,
            position: 2,
        };

        // Reconfirmed running immediately before the new prompt at t0 + 7h.
        let (before, before_tally) = poller.select_tallied(
            vec![wf_mention.clone(), pr_mention.clone()],
            Some(0),
            t0 + 7 * hour,
        );
        assert_eq!(before.len(), 2);
        assert_eq!(before_tally.running, 2);

        // New user prompt arrives (position 10 > mention positions) at t0 + 7h!
        clock.advance(Duration::from_secs(5));
        let (after, after_tally) = poller.select_tallied(
            vec![wf_mention, pr_mention],
            Some(10),
            t0 + 7 * hour + 5_000,
        );
        assert_eq!(
            after.len(),
            2,
            "freshly confirmed running WorkflowRun and active CheckRun PR must NOT be dropped at 7h mention age: {after:?}"
        );
        assert_eq!(after_tally.running, 2);
    }

    #[test]
    fn r2_p2_8_secondary_rate_limit_quiet_interval_decays_before_next_429() {
        // Review [8] P2: After 60s and 120s secondary cooldowns and almost a day without
        // requests (no intervening clean poll!), a different PR's first 429 must start a
        // fresh 60s cooldown (NOT inherit streak=2 -> 240s).
        let clock = FakeClock::new(1_765_000_000_000);
        let (client, calls, _, _) = MockGitHub::build(|path, _, _| {
            if path == "/repos/o/r/pulls/1" || path == "/repos/o/r/pulls/2" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();
        let pr2 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 2,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_005,
            position: 2,
        };

        // 1st 429 on PR #1 -> 60s cooldown (streak = 1).
        let _ = poller.select_and_build(vec![pr1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(lock(&poller.state).secondary.streak, 1);

        // 2nd 429 on PR #1 at t=61s -> 120s cooldown (streak = 2).
        clock.advance(Duration::from_secs(61));
        let _ = poller.select_and_build(vec![pr1], Some(0), 1_765_000_000_010);
        assert_eq!(lock(&poller.state).secondary.streak, 2);

        // Wait almost a day (20 hours) with NO requests or clean polls, then PR #2 hits 429.
        clock.advance(Duration::from_secs(20 * 3600));
        let _ = poller.select_and_build(vec![pr2.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            lock(&poller.state).secondary.streak,
            1,
            "quiet interval must decay secondary streak BEFORE choosing next 429 cooldown"
        );
        let calls_after_pr2 = calls.load(Ordering::SeqCst);

        // At +59s: still paused (60s cooldown).
        clock.advance(Duration::from_secs(59));
        assert!(lock(&poller.state).is_rate_limited(clock.now()));

        // At +61s: pause MUST have lifted (would still be paused if 240s cooldown was chosen!).
        clock.advance(Duration::from_secs(2));
        assert!(
            !lock(&poller.state).is_rate_limited(clock.now()),
            "after quiet decay, first 429 must use 60s cooldown (not 240s)"
        );
        let _ = poller.select_and_build(vec![pr2], Some(0), 1_765_000_000_010);
        assert!(calls.load(Ordering::SeqCst) > calls_after_pr2);
    }

    #[test]
    fn r2_p2_9_earlier_turn_failed_plus_pending_never_resurrects_after_expiry_during_cooldown() {
        // Review [9] P2: Earlier-turn Failed-plus-pending PR (#1917) hidden while fresh
        // must NOT resurrect as Unknown with unresolved=1 at t=91s during a cooldown on
        // the same transcript.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let (client, _, _, _) = MockGitHub::build(|path, inm, _| {
            if path == "/repos/jerryfane/energy-finance-map/pulls/1917" {
                if inm.is_some() {
                    return not_modified("\"p1917\"", 4900);
                }
                return ok_json(
                    "\"p1917\"",
                    4900,
                    pr_body("PR 1917", "open", false, "dead1917"),
                );
            }
            if path.starts_with("/repos/jerryfane/energy-finance-map/commits/dead1917/check-runs") {
                return ok_json(
                    "\"cr1917\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{"id": 1, "name": "all-checks", "status": "completed", "conclusion": "failure"}]
                    }),
                );
            }
            if path.starts_with("/repos/jerryfane/energy-finance-map/commits/dead1917/status") {
                return ok_json(
                    "\"cs1917\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gitmoot/review-level", "state": "pending"}]
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/800" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1917 = Mention {
            key: CheckKey::PullRequest {
                repo: "jerryfane/energy-finance-map".into(),
                number: 1917,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };
        let wf800 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 800,
            },
            head_sha: None,
            updated_ms: t0 + 1_000,
            position: 2,
        };

        // t=0: confirmed Failed in newest turn.
        let (t0_cards, _) = poller.select_tallied(vec![pr1917.clone()], Some(0), t0 + 500);
        assert_eq!(t0_cards[0].status, TranscriptCiCheckStatus::Failed);

        // t=10s: new prompt moves PR #1917 to an earlier turn -> hidden, unresolved=0;
        // another run triggers a 120s process-wide cooldown.
        clock.advance(Duration::from_secs(10));
        let (t10_cards, t10_tally) =
            poller.select_tallied(vec![pr1917.clone(), wf800], Some(10), t0 + 10_000);
        assert!(
            !t10_cards.iter().any(|c| c.pull_request == Some(1917)),
            "fresh Failed PR #1917 must be hidden on earlier turn: {t10_cards:?}"
        );
        assert_eq!(t10_tally.running, 0);

        // t=91s (> STALE_ANSWER, during cooldown) on the SAME transcript:
        // MUST stay hidden (NOT resurrect as Unknown with unresolved=1!).
        clock.advance(Duration::from_secs(81));
        let (t91_cards, t91_tally) =
            poller.select_tallied(vec![pr1917.clone()], Some(10), t0 + 91_000);
        assert!(
            t91_cards.is_empty(),
            "earlier-turn Failed-plus-pending PR must NOT resurrect after expiry during cooldown: {t91_cards:?}"
        );
        assert_eq!(t91_tally.unresolved, 0);
        assert_eq!(t91_tally.running, 0);

        // Wire freshness is still preserved if PR #1917 IS in the newest turn at t=91s.
        let (newest_at_91, _) = poller.select_tallied(vec![pr1917], Some(0), t0 + 91_000);
        assert_eq!(newest_at_91.len(), 1);
        assert_eq!(newest_at_91[0].status, TranscriptCiCheckStatus::Unknown);
    }

    #[test]
    fn r3_p1_1_workflow_rerun_attempt_mismatch_projects_running_and_refreshes_meta() {
        // Review [1] P1: Rerun a failed GitHub Actions workflow between metadata GET
        // (run_attempt=1, status=completed, conclusion=failure) and jobs GET
        // (run_attempt=2, status=in_progress, crossing primary reserve 2500 -> 2499).
        // Must project Running (not stale Failed), stay finished=false, and refresh
        // metadata once cooldown lifts to report Passed when attempt 2 succeeds.
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/actions/runs/5001" {
                if p == 0 {
                    return ok_json(
                        "\"rm-a1\"",
                        2500,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "failure",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                if inm == Some("\"rm-a2\"") {
                    return not_modified("\"rm-a2\"", 4900);
                }
                return ok_json(
                    "\"rm-a2\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "run_attempt": 2,
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/5001/jobs") {
                if p == 0 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"rj-a2-run\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "total_count": 1,
                            "jobs": [{
                                "name": "test",
                                "run_attempt": 2,
                                "status": "in_progress"
                            }]
                        }))
                        .unwrap(),
                    });
                }
                return ok_json(
                    "\"rj-a2-pass\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "name": "test",
                            "run_attempt": 2,
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/5002" {
                return ok_json(
                    "\"rm-5002\"",
                    4900,
                    json!({
                        "name": "CI Unversioned",
                        "display_title": "CI Unversioned",
                        "status": "completed",
                        "conclusion": "failure",
                        "head_branch": "main",
                        "head_sha": "bbbb2222",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/5002/jobs") {
                return ok_json(
                    "\"rj-5002\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "name": "test",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let wf1 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 5001,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };
        let wf2 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 5002,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_001,
            position: 2,
        };

        // Poll 1: meta is attempt 1 completed/failure, jobs is attempt 2 in_progress (2499 remaining).
        let p0 = poller.select_and_build(vec![wf1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p0[0].status,
            TranscriptCiCheckStatus::Running,
            "attempt-2 active jobs must not be overridden by stale attempt-1 failed meta: {:?}",
            p0[0]
        );
        assert_eq!(p0[0].running, 1);
        assert!(
            !lock(&poller.state).slots[&wf1.key].finished,
            "attempt mismatch must keep workflow unfinished"
        );

        // Cooldown lifts at t=65s: attempt 2 completed/success -> Passed & finished!
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p1 = poller.select_and_build(vec![wf1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p1[0].status, TranscriptCiCheckStatus::Passed, "{:?}", p1[0]);
        assert_eq!(p1[0].passed, 1);
        assert!(lock(&poller.state).slots[&wf1.key].finished);

        // Missing run_attempt with completed meta + active job must also project Running and stay unfinished.
        let p2 = poller.select_and_build(vec![wf2.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p2[0].status,
            TranscriptCiCheckStatus::Running,
            "active jobs with missing run_attempt must override stale completed meta: {:?}",
            p2[0]
        );
        assert!(!lock(&poller.state).slots[&wf2.key].finished);
    }

    #[test]
    fn r3_p1_2_hidden_earlier_turn_open_pr_revalidates_new_sha_after_wanted_for() {
        // Review [2] P1: Open PR has failed check + pending external status -> new prompt
        // makes it an earlier-turn Held::Inactive item (hidden from UI). Collaborator
        // pushes a new SHA with running CI after WANTED_FOR expires without re-mentioning
        // the PR. Bounded revalidation must refresh PR meta, clear last_confirmed_inactive,
        // and surface the new running CI.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if p == 0 {
                    if inm == Some("\"p1-a\"") {
                        return not_modified("\"p1-a\"", 4900);
                    }
                    return ok_json(
                        "\"p1-a\"",
                        4900,
                        pr_body("Hidden Open PR", "open", false, "aaaa1111"),
                    );
                }
                if inm == Some("\"p1-b\"") {
                    return not_modified("\"p1-b\"", 4900);
                }
                return ok_json(
                    "\"p1-b\"",
                    4900,
                    pr_body("Hidden Open PR", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if inm == Some("\"cr-a\"") {
                    return not_modified("\"cr-a\"", 4900);
                }
                return ok_json(
                    "\"cr-a\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs-a\"") {
                    return not_modified("\"cs-a\"", 4900);
                }
                return ok_json(
                    "\"cs-a\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gitmoot/review-level", "state": "pending"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                return ok_json(
                    "\"cr-b\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 2,
                            "name": "ci",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs-b\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gitmoot/review-level", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // t=0: confirmed Failed + pending status in newest turn -> unfinished, last_confirmed_inactive=true.
        let (t0_cards, _) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 1_000);
        assert_eq!(t0_cards.len(), 1);
        assert_eq!(t0_cards[0].status, TranscriptCiCheckStatus::Failed);
        assert!(!lock(&poller.state).slots[&pr1.key].finished);

        // t=10s: new prompt makes PR #1 an earlier-turn Held::Inactive item (hidden).
        clock.advance(Duration::from_secs(10));
        let (t10_cards, t10_tally) =
            poller.select_tallied(vec![pr1.clone()], Some(10), t0 + 10_000);
        assert!(
            t10_cards.is_empty(),
            "must be hidden while Failed: {t10_cards:?}"
        );
        assert_eq!(t10_tally.running, 0);
        assert_eq!(t10_tally.unresolved, 0);

        // t=85s (past WANTED_FOR=60s and PR_META_REFRESH=60s): collaborator pushes bbbb2222
        // with running CI without anyone re-mentioning PR #1.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(75));
        let (t85_cards, t85_tally) = poller.select_tallied(vec![pr1], Some(10), t0 + 85_000);
        assert_eq!(
            t85_cards.len(),
            1,
            "hidden unfinished earlier-turn open PR must revalidate and surface new running SHA: {t85_cards:?}"
        );
        assert_eq!(t85_cards[0].head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(t85_cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(t85_tally.running, 1);
    }

    #[test]
    fn r3_p1_3_merged_pr_both_endpoints_permission_denied_recovers_after_token_replace() {
        // Review [3] P1: Fine-grained token reads merged PR metadata, but both Check Runs
        // and Commit Statuses return HTTP 403 PermissionDenied. Must NOT permanently settle
        // (finished=false, not in known_finished) so replacing the token after TTL recovers
        // the failed Check Run.
        let clock = FakeClock::new(1_765_000_000_000);
        let token_upgraded = Arc::new(AtomicUsize::new(0));
        let token_upgraded_c = Arc::clone(&token_upgraded);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let upgraded = token_upgraded_c.load(Ordering::SeqCst) != 0;
            if path == "/repos/o/r/pulls/1" {
                if inm == Some("\"p1\"") {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Both Denied Merged PR", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if !upgraded {
                    return Ok(HttpResponse {
                        status: 403,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                    });
                }
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !upgraded {
                    return Ok(HttpResponse {
                        status: 403,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                    });
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: both Check Runs and Commit Statuses return 403 -> Unknown, NOT finished, NOT in known_finished.
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Unknown);
        assert!(
            !lock(&poller.state).slots[&pr1.key].finished,
            "merged PR with BOTH endpoints 403 must NOT permanently settle as finished"
        );
        assert!(
            !lock(&poller.state).known_finished.is_finished_for(&pr1),
            "merged PR with BOTH endpoints 403 must NOT be recorded in known_finished"
        );
        assert_eq!(t0_tally.unresolved, 1);

        // t=15m5s (token cache TTL expired, user replaced token with read permissions): recovers Failed!
        token_upgraded.store(1, Ordering::SeqCst);
        clock.advance(TOKEN_TTL + Duration::from_secs(5));
        let (p1, t1_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p1[0].status,
            TranscriptCiCheckStatus::Failed,
            "replacing token must recover Failed Check Run: {:?}",
            p1[0]
        );
        assert_eq!(p1[0].failed, 1);
        assert!(lock(&poller.state).slots[&pr1.key].finished);
        assert_eq!(t1_tally.unresolved, 0);
    }

    #[test]
    fn r3_p1_4_merged_pr_over_100_commit_statuses_conclusive_aggregate_settles_and_survives_cooldown(
    ) {
        // Review [4] P1: Merged PR has 101 external status contexts; first 100 passed,
        // combined /status top-level state="failure" (101st failed). Must settle as Failed
        // with finished=true and survive a cooldown triggered by another run.
        // Also verify conclusive state="success" settles Passed, while truncated
        // state="pending" stays inconclusive (Unknown, finished=false).
        let clock = FakeClock::new(1_765_000_000_000);
        let passing_100: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                json!({
                    "context": format!("ctx-{i:03}"),
                    "state": "success",
                    "updated_at": "2026-12-10T10:00:00Z"
                })
            })
            .collect();
        let passing_100_a = passing_100.clone();
        let passing_100_b = passing_100.clone();
        let passing_100_c = passing_100;

        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 101 Status Fail", "closed", true, "aaaa1111"),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body("Merged 101 Status Pass", "closed", true, "bbbb2222"),
                );
            }
            if path == "/repos/o/r/pulls/3" {
                return ok_json(
                    "\"p3\"",
                    4900,
                    pr_body("Merged 101 Status Pending", "closed", true, "cccc3333"),
                );
            }
            if path.contains("/check-runs") {
                return ok_json(
                    "\"cr-empty\"",
                    4900,
                    json!({"total_count": 0, "check_runs": []}),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 101,
                        "statuses": passing_100_a
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 101,
                        "statuses": passing_100_b
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/cccc3333/status") {
                return ok_json(
                    "\"cs3\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 101,
                        "statuses": passing_100_c
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/701" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = pr_mentions(3);
        let pr1 = mentions[0].clone();
        let pr2 = mentions[1].clone();
        let pr3 = mentions[2].clone();
        let wf701 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 701,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_005,
            position: 4,
        };

        // t=0: PR #1 (101 statuses, state=failure) records durable merged failure
        // (unresolved=0) without prematurely freezing slot.finished=true on truncated detail.
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(p0[0].total, 101);
        assert_eq!(t0_tally.unresolved, 0);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(
                !slot.finished,
                "truncated failed Commit Statuses must keep slot.finished=false so visible polls can still refresh detail"
            );
            assert!(
                slot.has_confirmed_merged_failure(),
                "merged PR with conclusive aggregate state=failure over 101 statuses must record durable merged failure"
            );
        }

        // t=30s: run 701 (attempted=None) polls first and triggers 120s cooldown.
        clock.advance(Duration::from_secs(30));
        let _ = poller.select_and_build(vec![pr1.clone(), wf701], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // t=121s (past STALE_ANSWER, during cooldown): PR #1 retains Failed with unresolved=0!
        clock.advance(Duration::from_secs(91));
        let (p121, t121_tally) = poller.select_tallied(vec![pr1], Some(0), 1_765_000_000_010);
        assert_eq!(
            p121[0].status,
            TranscriptCiCheckStatus::Failed,
            "confirmed merged PR with 101 statuses must retain Failed during cooldown: {:?}",
            p121[0]
        );
        assert_eq!(t121_tally.unresolved, 0);
        assert!(!p121[0].rate_limited);

        // After cooldown lifts: check PR #2 (conclusive state=success -> Passed & finished)
        // and PR #3 (inconclusive truncated state=pending -> Unknown & unfinished).
        clock.advance(Duration::from_secs(60));
        let p_rest =
            poller.select_and_build(vec![pr2.clone(), pr3.clone()], Some(0), 1_765_000_000_010);
        let card2 = p_rest.iter().find(|c| c.pull_request == Some(2)).unwrap();
        let card3 = p_rest.iter().find(|c| c.pull_request == Some(3)).unwrap();
        assert_eq!(card2.status, TranscriptCiCheckStatus::Passed);
        assert!(lock(&poller.state).slots[&pr2.key].finished);
        assert_eq!(card3.status, TranscriptCiCheckStatus::Unknown);
        assert!(!lock(&poller.state).slots[&pr3.key].finished);
    }

    #[test]
    fn r4_p1_1_empty_workflow_jobs_does_not_settle_rerun_and_reconfirms_genuinely_empty() {
        // Round 3 [1] P1: Rerun a failed workflow between metadata GET (attempt 1,
        // completed/failure) and /jobs GET (queued rerun with no materialized jobs yet:
        // total_count=0, jobs=[], crossing quota reserve 2500 -> 2499). Must NOT settle on
        // the first empty /jobs response, must force_meta_refresh, and must surface Running
        // -> Passed after cooldown lifts. Also verify a genuinely 0-job terminal workflow
        // settles on a subsequent reconfirming poll.
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let saw_unconditional_meta_p1 = Arc::new(AtomicUsize::new(0));
        let saw_unconditional_meta_p1_c = Arc::clone(&saw_unconditional_meta_p1);

        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/actions/runs/6001" {
                if p == 0 {
                    return ok_json(
                        "\"rm-6001-a1\"",
                        2500,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "failure",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                if p == 1 {
                    if inm.is_none() {
                        saw_unconditional_meta_p1_c.fetch_add(1, Ordering::SeqCst);
                    }
                    return ok_json(
                        "\"rm-6001-a2-run\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 2,
                            "status": "in_progress",
                            "conclusion": null,
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                return ok_json(
                    "\"rm-6001-a2-pass\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "run_attempt": 2,
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/6001/jobs") {
                if p == 0 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"rj-6001-empty\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "total_count": 0,
                            "jobs": []
                        }))
                        .unwrap(),
                    });
                }
                if p == 1 {
                    return ok_json(
                        "\"rj-6001-a2-run\"",
                        4900,
                        json!({
                            "total_count": 1,
                            "jobs": [{
                                "name": "test",
                                "run_attempt": 2,
                                "status": "in_progress"
                            }]
                        }),
                    );
                }
                return ok_json(
                    "\"rj-6001-a2-pass\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "name": "test",
                            "run_attempt": 2,
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/6002" {
                return ok_json(
                    "\"rm-6002\"",
                    4900,
                    json!({
                        "name": "Broken Workflow",
                        "display_title": "Broken Workflow",
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "startup_failure",
                        "head_branch": "main",
                        "head_sha": "bbbb2222",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/6002/jobs") {
                return ok_json(
                    "\"rj-6002-empty\"",
                    4900,
                    json!({
                        "total_count": 0,
                        "jobs": []
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let wf1 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 6001,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };
        let wf2 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 6002,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_001,
            position: 2,
        };

        // Part A: Poll 1 sees completed/failure attempt 1 + empty /jobs crossing reserve (2499).
        let _ = poller.select_and_build(vec![wf1.clone()], Some(0), 1_765_000_000_010);
        assert!(
            !lock(&poller.state).slots[&wf1.key].finished,
            "first empty /jobs response must NOT settle a completed workflow attempt"
        );
        assert!(
            lock(&poller.state).slots[&wf1.key].force_meta_refresh,
            "first empty /jobs response must schedule force_meta_refresh"
        );

        // Cooldown lifts at t=65s: attempt 2 is Running.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p1 = poller.select_and_build(vec![wf1.clone()], Some(0), 1_765_000_000_010);
        assert!(
            saw_unconditional_meta_p1.load(Ordering::SeqCst) >= 1,
            "re-poll after empty /jobs must bypass cached meta ETag"
        );
        assert_eq!(
            p1[0].status,
            TranscriptCiCheckStatus::Running,
            "{:?}",
            p1[0]
        );
        assert_eq!(p1[0].running, 1);
        assert!(!lock(&poller.state).slots[&wf1.key].finished);

        // t=95s: attempt 2 completes with Passed -> finished=true.
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p2 = poller.select_and_build(vec![wf1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p2[0].status, TranscriptCiCheckStatus::Passed, "{:?}", p2[0]);
        assert!(lock(&poller.state).slots[&wf1.key].finished);

        // Part B: Genuinely 0-job terminal workflow under healthy quota confirms
        // via a post-jobs metadata reread, settles `finished = true`, and
        // retains its terminal `Failed` status without re-polling.
        let q1 = poller.select_and_build(vec![wf2.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(q1[0].status, TranscriptCiCheckStatus::Failed);
        assert!(
            lock(&poller.state).slots[&wf2.key].finished,
            "genuinely 0-job terminal workflow with healthy quota must settle via post-jobs metadata confirmation"
        );
        assert!(!lock(&poller.state).slots[&wf2.key].force_meta_refresh);
        clock.advance(Duration::from_secs(30));
        let q2 = poller.select_and_build(vec![wf2.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(q2[0].status, TranscriptCiCheckStatus::Failed);
        assert!(lock(&poller.state).slots[&wf2.key].finished);
    }

    #[test]
    fn r4_p1_2_stale_workflow_meta_refresh_cannot_revive_superseded_attempt() {
        // Round 3 [2] P1: Poll 1 sees failed attempt-1 meta + running attempt-2 jobs.
        // Poll 2 retries: GitHub still serves stale attempt-1 meta, and that response
        // crosses quota reserve (2500 -> 2499) so no /jobs GET follows. Must keep
        // projecting attempt-2 Running while jobs are fresh, degrade to Unknown (NEVER
        // stale attempt-1 Failed) if jobs age out, keep finished=false, and settle Passed
        // once attempt-2 meta+jobs arrive after cooldown.
        let clock = FakeClock::new(1_765_000_000_000);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);

        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/actions/runs/6003" {
                if p == 0 {
                    return ok_json(
                        "\"rm-6003-a1\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "failure",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                if p == 1 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"rm-6003-a1-stale\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_150),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "failure",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }))
                        .unwrap(),
                    });
                }
                return ok_json(
                    "\"rm-6003-a2-pass\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "run_attempt": 2,
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/6003/jobs") {
                if p == 0 {
                    return ok_json(
                        "\"rj-6003-a2-run\"",
                        4900,
                        json!({
                            "total_count": 1,
                            "jobs": [{
                                "name": "test",
                                "run_attempt": 2,
                                "status": "in_progress"
                            }]
                        }),
                    );
                }
                if p == 2 {
                    return ok_json(
                        "\"rj-6003-a2-pass\"",
                        4900,
                        json!({
                            "total_count": 1,
                            "jobs": [{
                                "name": "test",
                                "run_attempt": 2,
                                "status": "completed",
                                "conclusion": "success"
                            }]
                        }),
                    );
                }
                panic!("jobs endpoint must not be called when metadata crossed quota reserve (phase={p})");
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let wf = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 6003,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_000,
            position: 1,
        };

        // Poll 1 (t=0): meta=attempt 1 failed, jobs=attempt 2 running -> Running.
        let p0 = poller.select_and_build(vec![wf.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(p0[0].running, 1);
        assert!(!lock(&poller.state).slots[&wf.key].finished);

        // Poll 2 (t=30s): stale meta=attempt 1 failed crosses reserve (2499), no /jobs GET.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p1 = poller.select_and_build(vec![wf.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p1[0].status,
            TranscriptCiCheckStatus::Running,
            "stale attempt-1 metadata refresh must NOT drop fresh attempt-2 jobs or revive Failed: {:?}",
            p1[0]
        );
        assert_eq!(p1[0].running, 1);
        assert!(!lock(&poller.state).slots[&wf.key].finished);
        assert!(
            lock(&poller.state).slots[&wf.key].force_meta_refresh,
            "superseded attempt-1 metadata must keep force_meta_refresh=true"
        );
        assert!(
            !lock(&poller.state).slots[&wf.key].last_confirmed_inactive,
            "superseded attempt-1 metadata must NOT mark slot inactive"
        );

        // t=95s: attempt-2 jobs aged out (>= STALE_ANSWER=90s), while stale attempt-1 meta
        // fetched at t=30s is still within STALE_ANSWER (65s < 90s) during cooldown.
        // MUST degrade to Unknown, NEVER revive superseded attempt-1 Failed!
        clock.advance(Duration::from_secs(65));
        let p2 = poller.select_and_build(vec![wf.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p2[0].status,
            TranscriptCiCheckStatus::Unknown,
            "aged-out attempt-2 jobs must NOT fall back to superseded attempt-1 Failed meta: {:?}",
            p2[0]
        );
        assert!(!lock(&poller.state).slots[&wf.key].finished);

        // t=155s: cooldown lifts, attempt-2 completed/success arrives -> Passed & finished.
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(60));
        let p3 = poller.select_and_build(vec![wf.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(p3[0].status, TranscriptCiCheckStatus::Passed, "{:?}", p3[0]);
        assert!(lock(&poller.state).slots[&wf.key].finished);
    }

    #[test]
    fn r4_p1_3_hidden_revalidation_fair_lru_does_not_starve_sixth_pr() {
        // Round 3 [3] P1: 6 open failed+pending PRs are hidden on an earlier turn.
        // After WANTED_FOR expires, collaborator pushes a running SHA to the 6th (oldest)
        // PR while the other 5 stay unchanged. Fair LRU hidden revalidation must revalidate
        // the 6th PR within bounded ticks and surface it as Running.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if let Some(num_str) = path.strip_prefix("/repos/o/r/pulls/") {
                let n: u64 = num_str.parse().unwrap();
                if n == 1 && p >= 1 {
                    return ok_json(
                        "\"p1-b\"",
                        4900,
                        pr_body("PR 1 Updated", "open", false, "bbbb0001"),
                    );
                }
                let etag = format!("\"p{n}-a\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    pr_body(&format!("PR {n}"), "open", false, &format!("aaaa000{n}")),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb0001/check-runs") {
                return ok_json(
                    "\"cr-b1\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 999,
                            "name": "ci",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb0001/status") {
                return ok_json(
                    "\"cs-b1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gate", "state": "pending"}]
                    }),
                );
            }
            if path.contains("/check-runs") {
                let etag = format!("\"cr-{path}\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.contains("/status") {
                let etag = format!("\"cs-{path}\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gate", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        // PR #1 is the oldest mention (position 1); PR #6 is newest (position 6).
        let mentions: Vec<Mention> = (1..=6)
            .map(|n| Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: n,
                },
                head_sha: None,
                updated_ms: t0 + n * 100,
                position: n as usize,
            })
            .collect();

        // t=0: all 6 PRs polled in newest turn -> Failed + unfinished.
        let (t0_cards, _) = poller.select_tallied(mentions.clone(), Some(0), t0 + 1_000);
        assert_eq!(t0_cards.len(), MAX_CI_CHECKS);
        for n in 1..=6 {
            let key = CheckKey::PullRequest {
                repo: "o/r".into(),
                number: n,
            };
            assert!(
                !lock(&poller.state).slots[&key].finished,
                "PR #{n} must stay unfinished"
            );
        }

        // t=10s: new prompt hides all 6 PRs (earlier-turn Held::Inactive).
        clock.advance(Duration::from_secs(10));
        let (t10_cards, t10_tally) = poller.select_tallied(mentions.clone(), Some(10), t0 + 10_000);
        assert!(
            t10_cards.is_empty(),
            "all 6 Failed PRs must be hidden: {t10_cards:?}"
        );
        assert_eq!(t10_tally.running, 0);
        assert_eq!(t10_tally.unresolved, 0);

        // Collaborator pushes new running SHA to PR #1 (oldest mention).
        // Advance past WANTED_FOR (60s) and PR_META_REFRESH (60s).
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(75));

        // Tick 1 at t=85s: at most MAX_HIDDEN_REVALIDATIONS (5) hidden PRs polled (3 GETs each = 15).
        let before_tick1 = calls.load(Ordering::SeqCst);
        let (tick1_cards, tick1_tally) =
            poller.select_tallied(mentions.clone(), Some(10), t0 + 85_000);
        let tick1_gets = calls.load(Ordering::SeqCst) - before_tick1;
        assert!(
            tick1_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "tick 1 must respect MAX_HIDDEN_REVALIDATIONS bound, got {tick1_gets} GETs"
        );

        // Tick 2 at t=86s (or immediately if surfaced in tick 1): PR #1 must be revalidated
        // and surface as Running!
        let (surfaced_cards, surfaced_tally) =
            if tick1_cards.iter().any(|c| c.pull_request == Some(1)) {
                (tick1_cards, tick1_tally)
            } else {
                clock.advance(Duration::from_secs(1));
                poller.select_tallied(mentions, Some(10), t0 + 86_000)
            };
        assert_eq!(
            surfaced_cards.len(),
            1,
            "6th (oldest) hidden PR must NOT be starved and must surface within 2 ticks: {surfaced_cards:?}"
        );
        assert_eq!(surfaced_cards[0].pull_request, Some(1));
        assert_eq!(surfaced_cards[0].head_sha.as_deref(), Some("bbbb0001"));
        assert_eq!(surfaced_cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(surfaced_tally.running, 1);
    }

    #[test]
    fn r4_p1_4_unfinished_closed_hidden_pr_revalidates_and_discovers_reopen_new_sha() {
        // Round 3 [4] P1: Unmerged PR closes while Check Runs returns 503 (so finished==false),
        // while Commit Statuses returns Failed (so Held::Inactive on earlier turn -> hidden).
        // Must stay eligible for hidden revalidation (only slot.finished excluded) and discover
        // a later reopen + new running SHA!
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);

        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if p == 0 {
                    if inm == Some("\"p1-closed\"") {
                        return not_modified("\"p1-closed\"", 4900);
                    }
                    return ok_json(
                        "\"p1-closed\"",
                        4900,
                        pr_body("Closed Unfinished PR", "closed", false, "aaaa1111"),
                    );
                }
                return ok_json(
                    "\"p1-reopened\"",
                    4900,
                    pr_body("Reopened PR", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                return Ok(HttpResponse {
                    status: 503,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                });
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if inm == Some("\"cs-a\"") {
                    return not_modified("\"cs-a\"", 4900);
                }
                return ok_json(
                    "\"cs-a\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 1,
                        "statuses": [{"context": "legacy-ci", "state": "failure"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                return ok_json(
                    "\"cr-b\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 2,
                            "name": "ci",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs-b\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // t=0: PR #1 is Closed (unmerged), Check Runs 503, Commit Statuses Failed -> Failed & unfinished.
        let (t0_cards, _) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 1_000);
        assert_eq!(t0_cards.len(), 1);
        assert_eq!(t0_cards[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_cards[0].pr_state.as_deref(), Some("closed"));
        assert!(!lock(&poller.state).slots[&pr1.key].finished);

        // t=10s: new prompt moves PR #1 to earlier turn -> hidden Held::Inactive.
        clock.advance(Duration::from_secs(10));
        let (t10_cards, t10_tally) =
            poller.select_tallied(vec![pr1.clone()], Some(10), t0 + 10_000);
        assert!(
            t10_cards.is_empty(),
            "hidden closed unfinished PR must be hidden: {t10_cards:?}"
        );
        assert_eq!(t10_tally.running, 0);
        assert_eq!(t10_tally.unresolved, 0);

        // t=85s (past WANTED_FOR, PR_META_REFRESH, and error backoff): PR #1 reopens with
        // new SHA bbbb2222 and running CI!
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(75));
        let (t85_cards, t85_tally) = poller.select_tallied(vec![pr1], Some(10), t0 + 85_000);
        assert_eq!(
            t85_cards.len(),
            1,
            "unfinished closed hidden PR must revalidate and discover reopen + new running SHA: {t85_cards:?}"
        );
        assert_eq!(t85_cards[0].pr_state.as_deref(), Some("open"));
        assert_eq!(t85_cards[0].head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(t85_cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(t85_tally.running, 1);
    }

    #[test]
    fn r4_p1_5_merged_pr_failed_check_run_with_101_pending_statuses_settles_failed_and_survives_cooldown(
    ) {
        // Round 3 [5] P1: Merged PR has a fresh failed Check Run (FreshComplete, failed>0)
        // AND 101 external status contexts (100 passed on page 1 + 1 abandoned pending gate
        // on page 2 -> aggregate_state=pending, truncated=true -> Incomplete). Monotone
        // failure must settle cleanly as Failed (finished=true) and survive a cooldown
        // outlasting STALE_ANSWER, while a merged PR with passing Check Run + 101 pending
        // statuses must still NOT promote to Passed.
        let clock = FakeClock::new(1_765_000_000_000);
        let passing_100: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                json!({
                    "context": format!("ctx-{i:03}"),
                    "state": "success",
                    "updated_at": "2026-12-10T10:00:00Z"
                })
            })
            .collect();
        let passing_100_a = passing_100.clone();
        let passing_100_b = passing_100;

        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body(
                        "Merged Failed CR + 101 Pending CS",
                        "closed",
                        true,
                        "aaaa1111",
                    ),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body(
                        "Merged Passed CR + 101 Pending CS",
                        "closed",
                        true,
                        "bbbb2222",
                    ),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 101,
                        "statuses": passing_100_a
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                return ok_json(
                    "\"cr2\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 2,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 101,
                        "statuses": passing_100_b
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/702" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = pr_mentions(2);
        let pr1 = mentions[0].clone();
        let pr2 = mentions[1].clone();
        let wf702 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 702,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_005,
            position: 3,
        };

        // t=0: PR #1 (failed CR + 101 pending statuses) records durable merged failure
        // without prematurely freezing slot.finished=true while Commit Statuses is incomplete.
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(p0[0].failed, 1);
        assert_eq!(t0_tally.unresolved, 0);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(
                !slot.finished,
                "incomplete 101 pending statuses must keep slot.finished=false so visible polls can still refresh detail"
            );
            assert!(
                slot.has_confirmed_merged_failure(),
                "merged PR with fresh failed Check Run must record durable merged failure even with 101 pending statuses"
            );
        }

        // t=30s: run 702 (attempted=None) polls first and triggers 120s cooldown.
        clock.advance(Duration::from_secs(30));
        let _ = poller.select_and_build(vec![pr1.clone(), wf702], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // t=125s (past STALE_ANSWER=90s, during cooldown): PR #1 retains Failed with
        // unresolved=0, rate_limited=false, and expired incomplete detail cleared!
        clock.advance(Duration::from_secs(95));
        let (p125, t125_tally) = poller.select_tallied(vec![pr1], Some(0), 1_765_000_000_010);
        assert_eq!(
            p125[0].status,
            TranscriptCiCheckStatus::Failed,
            "durable merged failure must retain Failed across cooldown: {:?}",
            p125[0]
        );
        assert_eq!(t125_tally.unresolved, 0);
        assert!(!p125[0].rate_limited);
        assert_eq!(p125[0].failed, 0);
        assert!(p125[0].jobs.is_empty());

        // After cooldown lifts: control PR #2 (passed CR + 101 pending statuses) must NOT promote to Passed!
        clock.advance(Duration::from_secs(60));
        let p_ctrl = poller.select_and_build(vec![pr2.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p_ctrl[0].status,
            TranscriptCiCheckStatus::Unknown,
            "passing CR + truncated pending statuses must NOT promote to Passed: {:?}",
            p_ctrl[0]
        );
        assert!(!lock(&poller.state).slots[&pr2.key].finished);
    }

    #[test]
    fn r5_p1_1_second_empty_workflow_jobs_cannot_settle_rerun_across_quota_pauses() {
        // Round 4 [1] P1: Workflow cancelled before any jobs were created; 1st empty
        // /jobs GET crosses quota reserve. In the next quota window, rerun happens
        // between metadata GET (still attempt 1 cancelled) and /jobs GET (attempt 2
        // has no job rows yet, empty /jobs also crosses reserve). Must NOT settle on
        // the 2nd empty /jobs response and must discover attempt 2 after the 2nd
        // cooldown lifts.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let unconditional_meta_p1 = Arc::new(AtomicUsize::new(0));
        let unconditional_meta_p1_c = Arc::clone(&unconditional_meta_p1);

        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/actions/runs/6010" {
                if p == 0 {
                    return ok_json(
                        "\"rm-6010-a1\"",
                        2500,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "cancelled",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                if p == 1 {
                    if inm.is_none() {
                        unconditional_meta_p1_c.fetch_add(1, Ordering::SeqCst);
                    }
                    return ok_json(
                        "\"rm-6010-a1\"",
                        2500,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "cancelled",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                if p == 2 {
                    return ok_json(
                        "\"rm-6010-a2-run\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 2,
                            "status": "in_progress",
                            "conclusion": null,
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "pull_requests": []
                        }),
                    );
                }
                return ok_json(
                    "\"rm-6010-a2-pass\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "run_attempt": 2,
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/6010/jobs") {
                if p == 0 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"rj-6010-empty-1\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "total_count": 0,
                            "jobs": []
                        }))
                        .unwrap(),
                    });
                }
                if p == 1 {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"rj-6010-empty-2\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_125),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "total_count": 0,
                            "jobs": []
                        }))
                        .unwrap(),
                    });
                }
                if p == 2 {
                    return ok_json(
                        "\"rj-6010-a2-run\"",
                        4900,
                        json!({
                            "total_count": 1,
                            "jobs": [{
                                "name": "test",
                                "run_attempt": 2,
                                "status": "in_progress"
                            }]
                        }),
                    );
                }
                return ok_json(
                    "\"rj-6010-a2-pass\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "name": "test",
                            "run_attempt": 2,
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let wf = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 6010,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // Poll 1 (t=0): attempt 1 cancelled + 1st empty /jobs crossing reserve.
        let p0 = poller.select_and_build(vec![wf.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Cancelled);
        assert!(!lock(&poller.state).slots[&wf.key].finished);
        assert!(lock(&poller.state).slots[&wf.key].force_meta_refresh);

        // Poll 2 (t=65s): 1st cooldown lifts; rerun starts between meta GET and /jobs GET.
        // 2nd empty /jobs also crosses reserve -> MUST STILL NOT SETTLE!
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p1 = poller.select_and_build(vec![wf.clone()], Some(0), t0 + 65_000);
        assert!(
            unconditional_meta_p1.load(Ordering::SeqCst) >= 1,
            "confirmation poll must bypass cached meta ETag"
        );
        assert_eq!(p1[0].status, TranscriptCiCheckStatus::Cancelled);
        assert!(
            !lock(&poller.state).slots[&wf.key].finished,
            "second empty /jobs response carries no attempt identity and must NOT settle the workflow"
        );
        assert!(lock(&poller.state).slots[&wf.key].force_meta_refresh);

        // Poll 3 (t=130s): 2nd cooldown lifts -> discovers attempt 2 Running!
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p2 = poller.select_and_build(vec![wf.clone()], Some(0), t0 + 130_000);
        assert_eq!(
            p2[0].status,
            TranscriptCiCheckStatus::Running,
            "workflow must discover attempt 2 Running after 2nd empty /jobs pause: {:?}",
            p2[0]
        );
        assert_eq!(p2[0].running, 1);
        assert!(!lock(&poller.state).slots[&wf.key].finished);

        // Poll 4 (t=160s): attempt 2 completes Passed -> finished=true.
        phase.store(3, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let p3 = poller.select_and_build(vec![wf.clone()], Some(0), t0 + 160_000);
        assert_eq!(p3[0].status, TranscriptCiCheckStatus::Passed, "{:?}", p3[0]);
        assert!(lock(&poller.state).slots[&wf.key].finished);
    }

    #[test]
    fn r5_p1_2_quota_stopped_unmerged_closed_pr_stays_unfinished_and_discovers_reopen() {
        // Round 4 [2] P1: Unmerged Closed PR gets 1 failed Check Run that crosses the
        // quota reserve (2499), so Commit Statuses is not requested. New prompt hides
        // the PR; collaborator reopens it and pushes a running SHA before next view.
        // Must NOT permanently settle on the quota-stopped poll and must discover reopen.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);

        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if p == 0 {
                    return ok_json(
                        "\"p1-closed\"",
                        2500,
                        pr_body("Closed PR", "closed", false, "aaaa1111"),
                    );
                }
                return ok_json(
                    "\"p1-reopened\"",
                    4900,
                    pr_body("Reopened PR", "open", false, "bbbb2222"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                return Ok(HttpResponse {
                    status: 200,
                    etag: Some("\"cr-a-fail\"".into()),
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(2499),
                    rate_limit_reset_secs: Some(1_765_000_060),
                    retry_after_secs: None,
                    date_ms: None,
                    body: serde_json::to_vec(&json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }))
                    .unwrap(),
                });
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                panic!(
                    "commit statuses must not be requested after check-runs crossed quota reserve"
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                return ok_json(
                    "\"cr-b-run\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 2,
                            "name": "ci",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs-b\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // t=0: Unmerged Closed PR gets failed Check Run crossing reserve (no Commit Statuses).
        let (t0_cards, _) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 1_000);
        assert_eq!(t0_cards.len(), 1);
        assert_eq!(t0_cards[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_cards[0].pr_state.as_deref(), Some("closed"));
        assert!(
            !lock(&poller.state).slots[&pr1.key].finished,
            "quota-stopped unmerged Closed PR without Commit Statuses must NOT settle as finished"
        );

        // t=10s: new prompt hides PR #1 (earlier-turn Held::Inactive).
        clock.advance(Duration::from_secs(10));
        let (t10_cards, t10_tally) =
            poller.select_tallied(vec![pr1.clone()], Some(10), t0 + 10_000);
        assert!(
            t10_cards.is_empty(),
            "hidden PR must stay hidden: {t10_cards:?}"
        );
        assert_eq!(t10_tally.running, 0);

        // t=85s: quota window lifted, PR #1 reopened with running SHA bbbb2222.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(75));
        let (t85_cards, t85_tally) = poller.select_tallied(vec![pr1], Some(10), t0 + 85_000);
        assert_eq!(
            t85_cards.len(),
            1,
            "unmerged Closed PR must revalidate after quota lifts and surface reopen: {t85_cards:?}"
        );
        assert_eq!(t85_cards[0].pr_state.as_deref(), Some("open"));
        assert_eq!(t85_cards[0].head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(t85_cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(t85_tally.running, 1);
    }

    #[test]
    fn r5_p1_3_merged_pr_capped_501_check_runs_with_page1_failure_settles_and_survives_cooldown() {
        // Round 4 [3] P1: Merged PR has 501 distinct Check Runs (5-page cap), a failed
        // row on page 1, and 1 successful external status. Another tracked run triggers
        // a quota pause outlasting STALE_ANSWER. Must settle as Failed (finished=true)
        // and retain Failed through the cooldown, while a merged PR with 501 Check Runs
        // and NO observed failure on pages 1..=5 must NOT settle as Passed.
        let clock = FakeClock::new(1_765_000_000_000);

        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 501 CR Failing", "closed", true, "aaaa1111"),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body(
                        "Merged 501 CR All Passing Observed",
                        "closed",
                        true,
                        "bbbb2222",
                    ),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        let conclusion = if id == 1 { "failure" } else { "success" };
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": conclusion
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr2-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/703" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = pr_mentions(2);
        let pr1 = mentions[0].clone();
        let pr2 = mentions[1].clone();
        let wf703 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 703,
            },
            head_sha: None,
            updated_ms: 1_765_000_000_005,
            position: 3,
        };

        // t=0: PR #1 (501 Check Runs, 1 failed on page 1 + post-walk page-1 confirmation,
        // 1 passed status) -> Failed with durable merged failure (unresolved=0, finished=false)!
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(p0[0].failed, 1);
        assert_eq!(t0_tally.unresolved, 0);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(
                !slot.finished,
                "capped 501 Check Runs must keep slot.finished=false so visible polls can still refresh detail"
            );
            assert!(
                slot.has_confirmed_merged_failure(),
                "merged PR with valid 5-page capped Check Runs confirming a failure must record durable merged failure"
            );
        }

        // t=30s: run 703 (attempted=None) polls first and triggers 120s cooldown.
        clock.advance(Duration::from_secs(30));
        let _ = poller.select_and_build(vec![pr1.clone(), wf703], Some(0), 1_765_000_000_010);
        assert_eq!(calls.load(Ordering::SeqCst), 9);

        // t=125s (past STALE_ANSWER=90s, during cooldown): PR #1 retains Failed with
        // unresolved=0 and rate_limited=false!
        clock.advance(Duration::from_secs(95));
        let (p125, t125_tally) = poller.select_tallied(vec![pr1], Some(0), 1_765_000_000_010);
        assert_eq!(
            p125[0].status,
            TranscriptCiCheckStatus::Failed,
            "confirmed capped-Check-Runs failed merged PR must retain Failed across cooldown: {:?}",
            p125[0]
        );
        assert_eq!(t125_tally.unresolved, 0);
        assert!(!p125[0].rate_limited);

        // After cooldown lifts: control PR #2 (501 Check Runs, all 500 observed passing)
        // must NOT settle as Passed!
        clock.advance(Duration::from_secs(60));
        let p_ctrl = poller.select_and_build(vec![pr2.clone()], Some(0), 1_765_000_000_010);
        assert_eq!(
            p_ctrl[0].status,
            TranscriptCiCheckStatus::Unknown,
            "capped Check Runs with no observed failure must NOT settle as Passed: {:?}",
            p_ctrl[0]
        );
        assert!(!lock(&poller.state).slots[&pr2.key].finished);
    }

    #[test]
    fn r5_p3_hidden_revalidation_budget_never_exceeds_cap_across_rotations() {
        // Round 4 [4] P3: 6 hidden unfinished PRs viewed across rotations (t=85, 86,
        // 115, 116s). Hidden revalidation must NOT leak the visible-card `wanted` lease
        // so that at most MAX_HIDDEN_REVALIDATIONS (5) hidden PRs are ever polled on any
        // single view, while fair rotation still covers all 6.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let polled_prs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let polled_prs_c = Arc::clone(&polled_prs);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if let Some(num_str) = path.strip_prefix("/repos/o/r/pulls/") {
                let n: u64 = num_str.parse().unwrap();
                let etag = format!("\"p{n}-a\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    pr_body(&format!("PR {n}"), "open", false, &format!("aaaa000{n}")),
                );
            }
            if path.contains("/check-runs") {
                if let Some(sha) = path
                    .strip_prefix("/repos/o/r/commits/")
                    .and_then(|rest| rest.split('/').next())
                {
                    if let Some(n) = sha
                        .strip_prefix("aaaa000")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        lock(&polled_prs_c).push(n);
                    }
                }
                let etag = format!("\"cr-{path}\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.contains("/status") {
                let etag = format!("\"cs-{path}\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gate", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions: Vec<Mention> = (1..=6)
            .map(|n| Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: n,
                },
                head_sha: None,
                updated_ms: t0 + n * 100,
                position: n as usize,
            })
            .collect();

        // t=0: all 6 PRs polled in newest turn -> Failed + unfinished.
        let _ = poller.select_tallied(mentions.clone(), Some(0), t0 + 1_000);
        // t=10s: new prompt hides all 6 PRs.
        clock.advance(Duration::from_secs(10));
        let (t10_cards, _) = poller.select_tallied(mentions.clone(), Some(10), t0 + 10_000);
        assert!(t10_cards.is_empty());

        // t=85s: first hidden revalidation wave -> at most 5 PRs polled.
        clock.advance(Duration::from_secs(75));
        lock(&polled_prs).clear();
        let c0 = calls.load(Ordering::SeqCst);
        let _ = poller.select_tallied(mentions.clone(), Some(10), t0 + 85_000);
        let w1_gets = calls.load(Ordering::SeqCst) - c0;
        let w1_prs: HashSet<u64> = lock(&polled_prs).iter().copied().collect();
        assert!(
            w1_prs.len() <= MAX_HIDDEN_REVALIDATIONS && w1_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "t=85s wave exceeded budget: {} PRs / {w1_gets} GETs",
            w1_prs.len()
        );

        // t=86s: second tick covers the 6th PR without exceeding budget.
        clock.advance(Duration::from_secs(1));
        lock(&polled_prs).clear();
        let c1 = calls.load(Ordering::SeqCst);
        let _ = poller.select_tallied(mentions.clone(), Some(10), t0 + 86_000);
        let w2_gets = calls.load(Ordering::SeqCst) - c1;
        let w2_prs: HashSet<u64> = lock(&polled_prs).iter().copied().collect();
        assert!(
            w2_prs.len() <= MAX_HIDDEN_REVALIDATIONS && w2_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "t=86s wave exceeded budget: {} PRs / {w2_gets} GETs",
            w2_prs.len()
        );
        let covered_first_cycle: HashSet<u64> = w1_prs.union(&w2_prs).copied().collect();
        assert_eq!(
            covered_first_cycle.len(),
            6,
            "fair rotation must cover all 6 PRs across t=85s and t=86s: {covered_first_cycle:?}"
        );

        // t=116s (30s after both t=85s and t=86s -> all 6 PRs are refresh-ready simultaneously!):
        // MUST still poll at most MAX_HIDDEN_REVALIDATIONS (5) PRs, NOT all 6!
        clock.advance(Duration::from_secs(30));
        lock(&polled_prs).clear();
        let c2 = calls.load(Ordering::SeqCst);
        let _ = poller.select_tallied(mentions.clone(), Some(10), t0 + 116_000);
        let w3_gets = calls.load(Ordering::SeqCst) - c2;
        let w3_prs: HashSet<u64> = lock(&polled_prs).iter().copied().collect();
        assert!(
            w3_prs.len() <= MAX_HIDDEN_REVALIDATIONS && w3_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "t=116s wave must NOT leak wanted lease and poll >{MAX_HIDDEN_REVALIDATIONS} PRs: got {} PRs / {w3_gets} GETs",
            w3_prs.len()
        );

        // t=117s: remaining PR gets polled, completing fair rotation of all 6.
        clock.advance(Duration::from_secs(1));
        lock(&polled_prs).clear();
        let c3 = calls.load(Ordering::SeqCst);
        let _ = poller.select_tallied(mentions, Some(10), t0 + 117_000);
        let w4_gets = calls.load(Ordering::SeqCst) - c3;
        let w4_prs: HashSet<u64> = lock(&polled_prs).iter().copied().collect();
        assert!(
            w4_prs.len() <= MAX_HIDDEN_REVALIDATIONS && w4_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "t=117s wave exceeded budget: {} PRs / {w4_gets} GETs",
            w4_prs.len()
        );
        let covered_second_cycle: HashSet<u64> = w3_prs.union(&w4_prs).copied().collect();
        assert_eq!(
            covered_second_cycle.len(),
            6,
            "second rotation cycle must cover all 6 PRs: {covered_second_cycle:?}"
        );
    }

    #[test]
    fn r6_p1_1_cached_commit_statuses_cannot_settle_quota_stopped_unmerged_closed_pr() {
        // Round 5 [1] P1: Open PR viewed at t=0 caches same-SHA Commit Statuses
        // (success) while Check Runs is running. At t=65s (still within
        // STALE_ANSWER=90s), PR is Closed (unmerged); Check Runs returns Failed
        // and crosses quota reserve (2499), so Commit Statuses is NOT requested
        // in the closure poll. Must NOT finish using the cached t=0 Commit
        // Statuses, and must discover reopen + new running SHA at t=125s after
        // being hidden by a new prompt.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);

        let (client, _, _, _) = MockGitHub::build(move |path, _, _| {
            let p = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                return match p {
                    0 => ok_json(
                        "\"p1-open\"",
                        4900,
                        pr_body("Open PR", "open", false, "aaaa1111"),
                    ),
                    1 => ok_json(
                        "\"p1-closed\"",
                        2500,
                        pr_body("Closed PR", "closed", false, "aaaa1111"),
                    ),
                    _ => ok_json(
                        "\"p1-reopened\"",
                        4900,
                        pr_body("Reopened PR", "open", false, "bbbb2222"),
                    ),
                };
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if p == 0 {
                    return ok_json(
                        "\"cr-a-run\"",
                        4900,
                        json!({
                            "total_count": 1,
                            "check_runs": [{
                                "id": 1,
                                "name": "ci",
                                "status": "in_progress"
                            }]
                        }),
                    );
                }
                return Ok(HttpResponse {
                    status: 200,
                    etag: Some("\"cr-a-fail\"".into()),
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(2499),
                    rate_limit_reset_secs: Some(1_765_000_120),
                    retry_after_secs: None,
                    date_ms: None,
                    body: serde_json::to_vec(&json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }))
                    .unwrap(),
                });
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if p == 0 {
                    return ok_json(
                        "\"cs-a-ok\"",
                        4900,
                        json!({
                            "state": "success",
                            "total_count": 1,
                            "statuses": [{"context": "lint-status", "state": "success"}]
                        }),
                    );
                }
                panic!(
                    "commit statuses must not be requested after check-runs crossed quota reserve (phase={p})"
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                return ok_json(
                    "\"cr-b-run\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 2,
                            "name": "ci",
                            "status": "in_progress"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs-b\"",
                    4900,
                    json!({"state": "pending", "total_count": 0, "statuses": []}),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // t=0: Open PR with Running Check Runs + Success Commit Statuses (cached).
        let (p0, _) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 1_000);
        assert_eq!(p0.len(), 1);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Running);
        assert!(!lock(&poller.state).slots[&pr1.key].finished);

        // t=65s (within STALE_ANSWER=90s of t=0 Commit Statuses cache): PR is Closed
        // (unmerged), Check Runs returns Failed crossing quota reserve -> Commit Statuses
        // is skipped. Must NOT settle finished=true via the cached t=0 Commit Statuses!
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, _) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 65_000);
        assert_eq!(p65.len(), 1);
        assert_eq!(p65[0].pr_state.as_deref(), Some("closed"));
        assert_eq!(p65[0].status, TranscriptCiCheckStatus::Failed);
        assert!(
            !lock(&poller.state).slots[&pr1.key].finished,
            "quota-stopped unmerged Closed PR must NOT permanently finish from a cached earlier Commit Statuses response"
        );

        // t=70s: New prompt hides PR #1.
        clock.advance(Duration::from_secs(5));
        let (p70, tally70) = poller.select_tallied(vec![pr1.clone()], Some(10), t0 + 70_000);
        assert!(p70.is_empty(), "hidden PR must stay hidden: {p70:?}");
        assert_eq!(tally70.running, 0);

        // t=125s: Quota reset at t=120s; PR #1 reopened and pushed running SHA bbbb2222.
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(55));
        let (p125, tally125) = poller.select_tallied(vec![pr1], Some(10), t0 + 125_000);
        assert_eq!(
            p125.len(),
            1,
            "unmerged Closed PR must revalidate after quota reset and surface reopen + new SHA: {p125:?}"
        );
        assert_eq!(p125[0].pr_state.as_deref(), Some("open"));
        assert_eq!(p125[0].head_sha.as_deref(), Some("bbbb2222"));
        assert_eq!(p125[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(tally125.running, 1);
    }

    #[test]
    fn r6_p1_2_genuinely_cancelled_zero_job_workflow_settles_and_survives_cooldown() {
        // Round 5 [2] P1:
        // Part A: Workflow cancelled before any jobs were created; viewed at t=0 and
        // t=30s with healthy quota and no rerun. At t=31s another tracked run triggers
        // a 120s secondary pause. At t=126s (past STALE_ANSWER=90s during cooldown),
        // the cancelled 0-job workflow must still report Cancelled (finished=true,
        // rate_limited=false, 0 unresolved) and must NOT have reissued GETs at t=30s.
        // Part B: Mid-poll rerun under healthy quota (M1 attempt 1 Cancelled -> rerun
        // -> J1 empty -> post-jobs M2 attempt 2 Queued) must NOT settle and must
        // immediately surface Queued -> Passed.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let run6021_meta_calls = Arc::new(AtomicUsize::new(0));
        let run6021_meta_calls_c = Arc::clone(&run6021_meta_calls);
        let run6021_phase = Arc::new(AtomicUsize::new(0));
        let run6021_phase_c = Arc::clone(&run6021_phase);

        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/actions/runs/6020" {
                return ok_json(
                    "\"rm-6020-a1\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "cancelled",
                        "head_branch": "main",
                        "head_sha": "aaaa1111",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/6020/jobs") {
                return ok_json(
                    "\"rj-6020-empty\"",
                    4900,
                    json!({
                        "total_count": 0,
                        "jobs": []
                    }),
                );
            }
            if path == "/repos/o/r/actions/runs/704" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            if path == "/repos/o/r/actions/runs/6021" {
                let p = run6021_phase_c.load(Ordering::SeqCst);
                let n = run6021_meta_calls_c.fetch_add(1, Ordering::SeqCst);
                if p == 0 && n == 0 {
                    // M1 before rerun: attempt 1 Cancelled.
                    return ok_json(
                        "\"rm-6021-a1\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 1,
                            "status": "completed",
                            "conclusion": "cancelled",
                            "head_branch": "main",
                            "head_sha": "bbbb2222",
                            "pull_requests": []
                        }),
                    );
                }
                if p == 0 {
                    // M2 after empty /jobs: rerun started -> attempt 2 Queued!
                    return ok_json(
                        "\"rm-6021-a2-q\"",
                        4900,
                        json!({
                            "name": "CI",
                            "display_title": "CI",
                            "run_attempt": 2,
                            "status": "queued",
                            "conclusion": null,
                            "head_branch": "main",
                            "head_sha": "bbbb2222",
                            "pull_requests": []
                        }),
                    );
                }
                return ok_json(
                    "\"rm-6021-a2-pass\"",
                    4900,
                    json!({
                        "name": "CI",
                        "display_title": "CI",
                        "run_attempt": 2,
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "bbbb2222",
                        "pull_requests": []
                    }),
                );
            }
            if path.starts_with("/repos/o/r/actions/runs/6021/jobs") {
                let p = run6021_phase_c.load(Ordering::SeqCst);
                if p == 0 {
                    return ok_json(
                        "\"rj-6021-empty\"",
                        4900,
                        json!({
                            "total_count": 0,
                            "jobs": []
                        }),
                    );
                }
                return ok_json(
                    "\"rj-6021-a2-pass\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "name": "test",
                            "run_attempt": 2,
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let wf6020 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 6020,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };
        let wf704 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 704,
            },
            head_sha: None,
            updated_ms: t0 + 1,
            position: 2,
        };
        let wf6021 = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".into(),
                run_id: 6021,
            },
            head_sha: None,
            updated_ms: t0 + 2,
            position: 3,
        };

        // Part A, t=0: genuinely cancelled 0-job workflow confirms via post-jobs metadata reread.
        let (p0, t0_tally) = poller.select_tallied(vec![wf6020.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Cancelled);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(
            lock(&poller.state).slots[&wf6020.key].finished,
            "genuinely cancelled 0-job workflow under healthy quota must settle via post-jobs meta confirmation"
        );
        let calls_after_t0 = calls.load(Ordering::SeqCst);
        assert_eq!(
            calls_after_t0, 3,
            "expected M1 + J1 + post-jobs M2 confirmation GETs"
        );

        // t=30s: zero extra GETs for already-settled wf6020.
        clock.advance(Duration::from_secs(30));
        let (p30, t30_tally) = poller.select_tallied(vec![wf6020.clone()], Some(0), t0 + 30_000);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_after_t0,
            "settled 0-job cancelled workflow must issue 0 GETs at t=30s"
        );
        assert_eq!(p30[0].status, TranscriptCiCheckStatus::Cancelled);
        assert_eq!(t30_tally.unresolved, 0);

        // t=31s: another run triggers a 120s secondary pause.
        clock.advance(Duration::from_secs(1));
        let _ = poller.select_tallied(vec![wf6020.clone(), wf704], Some(0), t0 + 31_000);

        // t=126s (past STALE_ANSWER=90s, still in 120s cooldown): wf6020 keeps Cancelled!
        clock.advance(Duration::from_secs(95));
        let (p126, t126_tally) = poller.select_tallied(vec![wf6020], Some(0), t0 + 126_000);
        assert_eq!(
            p126[0].status,
            TranscriptCiCheckStatus::Cancelled,
            "settled 0-job cancelled workflow must retain Cancelled during cooldown: {:?}",
            p126[0]
        );
        assert!(!p126[0].rate_limited);
        assert_eq!(t126_tally.unresolved, 0);

        // Part B (after cooldown lifts at t=155s): mid-poll rerun under healthy quota
        // (M1 attempt 1 Cancelled -> J1 empty -> M2 attempt 2 Queued) must NOT settle!
        clock.advance(Duration::from_secs(30));
        let (q0, _) = poller.select_tallied(vec![wf6021.clone()], Some(0), t0 + 156_000);
        assert_eq!(
            q0[0].status,
            TranscriptCiCheckStatus::Queued,
            "post-jobs M2 showing attempt 2 Queued must surface Queued immediately: {:?}",
            q0[0]
        );
        assert!(
            !lock(&poller.state).slots[&wf6021.key].finished,
            "mid-poll rerun detected by post-jobs M2 must NOT settle"
        );
        assert!(lock(&poller.state).slots[&wf6021.key].force_meta_refresh);

        // Next poll: attempt 2 finishes Passed -> settles finished=true.
        run6021_phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let (q1, _) = poller.select_tallied(vec![wf6021.clone()], Some(0), t0 + 186_000);
        assert_eq!(q1[0].status, TranscriptCiCheckStatus::Passed);
        assert!(lock(&poller.state).slots[&wf6021.key].finished);
    }

    #[test]
    fn r6_p1_3_capped_check_runs_replaced_page1_failure_stays_provisional_and_repolls() {
        // Round 5 [3] P1: Merged PR has 501 latest Check Runs. Page 1 initially
        // includes a failed check (id=1); between page 1 and page 2, a successful
        // rerun replaces it on page 1 (id=1001, success) without changing total_count
        // (501) or pages 2..=5. Commit Statuses crosses quota reserve (2499).
        // Must NOT mark FreshCapped or permanently settle stale Failed, and must
        // re-poll after quota reset.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let page1_reads = Arc::new(AtomicUsize::new(0));
        let page1_reads_c = Arc::clone(&page1_reads);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 501 CR Replaced Failure", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 {
                    let read_num = page1_reads_c.fetch_add(1, Ordering::SeqCst);
                    if read_num == 0 {
                        // First read: id=1 is Failed.
                        let runs: Vec<serde_json::Value> = (1..=100)
                            .map(|id| {
                                let conclusion = if id == 1 { "failure" } else { "success" };
                                json!({
                                    "id": id,
                                    "name": format!("check-{id:03}"),
                                    "status": "completed",
                                    "conclusion": conclusion
                                })
                            })
                            .collect();
                        return ok_json(
                            "\"cr1-p1-fail\"",
                            4900,
                            json!({
                                "total_count": 501,
                                "check_runs": runs
                            }),
                        );
                    }
                    // Subsequent reads (confirmation re-fetch & post-reset poll):
                    // rerun replaced id=1 with passing id=1001; ETag changed so inm won't match.
                    assert_ne!(
                        inm,
                        Some("\"cr1-p1-pass\""),
                        "unexpected matching ETag for mutated page 1"
                    );
                    let runs: Vec<serde_json::Value> = (1..=100)
                        .map(|i| {
                            let id = if i == 1 { 1001 } else { i };
                            json!({
                                "id": id,
                                "name": format!("check-{i:03}"),
                                "status": "completed",
                                "conclusion": "success"
                            })
                        })
                        .collect();
                    return ok_json(
                        "\"cr1-p1-pass\"",
                        4900,
                        json!({
                            "total_count": 501,
                            "check_runs": runs
                        }),
                    );
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !after_reset_c.load(Ordering::SeqCst) {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "success",
                            "total_count": 1,
                            "statuses": [{"context": "external", "state": "success"}]
                        }))
                        .unwrap(),
                    });
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: Page-1 failure was replaced between page 1 and page 2; Commit Statuses
        // crosses quota reserve (2499). Confirmation re-fetch of page 1 must detect
        // the replacement and refuse to mark FreshCapped / finished=true!
        let _ = poller.select_and_build(vec![pr1.clone()], Some(0), t0 + 10);
        assert!(
            !lock(&poller.state).slots[&pr1.key].finished,
            "capped Check Runs traversal must NOT settle a replaced page-1 failure as finished"
        );
        let calls_before_reset = calls.load(Ordering::SeqCst);

        // t=65s: Quota resets -> must re-poll cleanly and no longer report stale Failed!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let p65 = poller.select_and_build(vec![pr1.clone()], Some(0), t0 + 65_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_before_reset,
            "slot must re-poll after quota reset once page-1 failure was not confirmed"
        );
        assert_eq!(
            p65[0].status,
            TranscriptCiCheckStatus::Unknown,
            "after re-poll with 500 passing / 501 total, status must NOT stay stale Failed: {:?}",
            p65[0]
        );
        assert!(!lock(&poller.state).slots[&pr1.key].finished);
    }

    #[test]
    fn r6_p3_hidden_slots_with_unexpired_prior_visible_lease_respect_budget() {
        // Round 5 [4] P3: Poll 6 unfinished PRs visible at t=0. At t=10s hide all 6
        // with a new prompt. Revisit at t=35s when all 6 are refresh-ready (>=25s)
        // AND their prior t=0 visible `wanted` leases (<60s) are still unexpired.
        // Must poll at most MAX_HIDDEN_REVALIDATIONS (5) PRs at t=35s, NOT all 6!
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let polled_prs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let polled_prs_c = Arc::clone(&polled_prs);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if let Some(num_str) = path.strip_prefix("/repos/o/r/pulls/") {
                let n: u64 = num_str.parse().unwrap();
                let etag = format!("\"p{n}-a\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    pr_body(&format!("PR {n}"), "open", false, &format!("aaaa000{n}")),
                );
            }
            if path.contains("/check-runs") {
                if let Some(sha) = path
                    .strip_prefix("/repos/o/r/commits/")
                    .and_then(|rest| rest.split('/').next())
                {
                    if let Some(n) = sha
                        .strip_prefix("aaaa000")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        lock(&polled_prs_c).push(n);
                    }
                }
                let etag = format!("\"cr-{path}\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "failure"
                        }]
                    }),
                );
            }
            if path.contains("/status") {
                let etag = format!("\"cs-{path}\"");
                if inm == Some(etag.as_str()) {
                    return not_modified(&etag, 4900);
                }
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "state": "pending",
                        "total_count": 1,
                        "statuses": [{"context": "gate", "state": "pending"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions: Vec<Mention> = (1..=6)
            .map(|n| Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".into(),
                    number: n,
                },
                head_sha: None,
                updated_ms: t0 + n * 100,
                position: n as usize,
            })
            .collect();

        // t=0: all 6 PRs visible in newest turn -> Failed + unfinished, wanted=t0.
        let _ = poller.select_tallied(mentions.clone(), Some(0), t0 + 1_000);

        // t=10s: new prompt hides all 6 PRs.
        clock.advance(Duration::from_secs(10));
        let (t10_cards, _) = poller.select_tallied(mentions.clone(), Some(10), t0 + 10_000);
        assert!(t10_cards.is_empty());

        // t=35s: all 6 are refresh-ready (>=25s) while t=0 visible leases (<60s)
        // are still unexpired. Hidden revalidation budget MUST cap at 5 PRs!
        clock.advance(Duration::from_secs(25));
        lock(&polled_prs).clear();
        let c0 = calls.load(Ordering::SeqCst);
        let (t35_cards, _) = poller.select_tallied(mentions.clone(), Some(10), t0 + 35_000);
        assert!(t35_cards.is_empty());
        let w1_gets = calls.load(Ordering::SeqCst) - c0;
        let w1_prs: HashSet<u64> = lock(&polled_prs).iter().copied().collect();
        assert!(
            w1_prs.len() <= MAX_HIDDEN_REVALIDATIONS && w1_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "t=35s hidden view must NOT bypass MAX_HIDDEN_REVALIDATIONS ({MAX_HIDDEN_REVALIDATIONS}) via unexpired prior visible lease: got {} PRs / {w1_gets} GETs",
            w1_prs.len()
        );

        // t=36s: second tick polls the 6th PR via fair LRU without exceeding cap.
        clock.advance(Duration::from_secs(1));
        lock(&polled_prs).clear();
        let c1 = calls.load(Ordering::SeqCst);
        let _ = poller.select_tallied(mentions, Some(10), t0 + 36_000);
        let w2_gets = calls.load(Ordering::SeqCst) - c1;
        let w2_prs: HashSet<u64> = lock(&polled_prs).iter().copied().collect();
        assert!(
            w2_prs.len() <= MAX_HIDDEN_REVALIDATIONS && w2_gets <= MAX_HIDDEN_REVALIDATIONS * 3,
            "t=36s wave exceeded budget: {} PRs / {w2_gets} GETs",
            w2_prs.len()
        );
        let covered: HashSet<u64> = w1_prs.union(&w2_prs).copied().collect();
        assert_eq!(
            covered.len(),
            6,
            "fair LRU must cover all 6 PRs across t=35s and t=36s: {covered:?}"
        );
    }

    #[test]
    fn r7_p1_1_capped_revalidation_rejects_page_where_one_of_two_failures_changed() {
        // Round 6 [1] P1: Merged PR has 501 latest Check Runs and TWO failures (A=id 1,
        // B=id 2) on page 1. While fetching pages 2..=5, a successful rerun replaces A
        // on page 1 (id=1001, success) while B (id=2) remains failed. Post-walk
        // revalidation GET of page 1 returns 200 with A passed and B failed, and Commit
        // Statuses crosses the quota reserve (2499). Must NOT accept the mutated page 1
        // as FreshCapped or permanently settle stale failed=2; must stay provisional
        // and repoll cleanly after quota reset to settle failed=1.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let page1_reads = Arc::new(AtomicUsize::new(0));
        let page1_reads_c = Arc::clone(&page1_reads);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body(
                        "Merged 501 CR Two Failures One Replaced",
                        "closed",
                        true,
                        "aaaa1111",
                    ),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 {
                    let read_num = page1_reads_c.fetch_add(1, Ordering::SeqCst);
                    if read_num == 0 {
                        // Initial walk: BOTH id=1 (A) and id=2 (B) are Failed.
                        let runs: Vec<serde_json::Value> = (1..=100)
                            .map(|id| {
                                let conclusion = if id == 1 || id == 2 {
                                    "failure"
                                } else {
                                    "success"
                                };
                                json!({
                                    "id": id,
                                    "name": format!("check-{id:03}"),
                                    "status": "completed",
                                    "conclusion": conclusion
                                })
                            })
                            .collect();
                        return ok_json(
                            "\"cr1-p1-two-fail\"",
                            4900,
                            json!({
                                "total_count": 501,
                                "check_runs": runs
                            }),
                        );
                    }
                    // Subsequent reads (revalidation after walk 1 & post-reset walk 2):
                    // rerun replaced A (id=1 -> id=1001, success) while B (id=2) stays failed.
                    if inm == Some("\"cr1-p1-one-fail\"") {
                        return not_modified("\"cr1-p1-one-fail\"", 4900);
                    }
                    let runs: Vec<serde_json::Value> = (1..=100)
                        .map(|i| {
                            let (id, conclusion) = match i {
                                1 => (1001, "success"),
                                2 => (2, "failure"),
                                _ => (i, "success"),
                            };
                            json!({
                                "id": id,
                                "name": format!("check-{i:03}"),
                                "status": "completed",
                                "conclusion": conclusion
                            })
                        })
                        .collect();
                    return ok_json(
                        "\"cr1-p1-one-fail\"",
                        4900,
                        json!({
                            "total_count": 501,
                            "check_runs": runs
                        }),
                    );
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !after_reset_c.load(Ordering::SeqCst) {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "success",
                            "total_count": 1,
                            "statuses": [{"context": "external", "state": "success"}]
                        }))
                        .unwrap(),
                    });
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: Page-1 had A+B failed; A was replaced with passing id=1001 before
        // post-walk revalidation while B stayed failed. Commit Statuses crosses quota
        // reserve (2499). Must NOT confirm FreshCapped, durable merged failure, or finished!
        let _ = poller.select_and_build(vec![pr1.clone()], Some(0), t0 + 10);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(
                !slot.finished && !slot.has_confirmed_merged_failure(),
                "capped Check Runs revalidation must reject a mutated page 1 even when another failure remains"
            );
        }
        let calls_before_reset = calls.load(Ordering::SeqCst);

        // t=65s: Quota resets -> must repoll cleanly, see unchanged page 1 (304 on
        // revalidation), report accurate failed=1, and confirm durable merged failure!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, t65_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 65_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_before_reset,
            "slot must repoll after quota reset once mutated page-1 was rejected"
        );
        assert_eq!(p65[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(
            p65[0].failed, 1,
            "after repoll, must report accurate failed=1 instead of stale failed=2: {:?}",
            p65[0]
        );
        assert_eq!(t65_tally.unresolved, 0);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(!slot.finished);
            assert!(
                slot.has_confirmed_merged_failure(),
                "unchanged capped page-1 failure must record durable merged failure on the consistent repoll"
            );
        }
    }

    #[test]
    fn r7_p1_2_capped_revalidation_503_does_not_veto_commit_statuses_failure_settlement() {
        // Round 6 [2] P1: Merged PR #1 has 501 latest Check Runs with a failure on page 1.
        // All 5 pages return 200, the optional post-walk page-1 confirmation GET returns
        // 503, and Commit Statuses returns a complete 200 failure. At t=25s another tracked
        // PR triggers a 120s secondary pause; at t=95s PR #1 must remain settled Failed
        // (rate_limited=false, unresolved=0) rather than degrading to Unknown!
        // Control PR #2 has the same 501 Check Runs + 503 optional revalidation, but a
        // passing Commit Statuses: Check Runs must stay Incomplete (capped=false) and PR #2
        // must NOT settle!
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let pr1_p1_reads = Arc::new(AtomicUsize::new(0));
        let pr1_p1_reads_c = Arc::clone(&pr1_p1_reads);
        let pr2_p1_reads = Arc::new(AtomicUsize::new(0));
        let pr2_p1_reads_c = Arc::clone(&pr2_p1_reads);

        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body(
                        "Merged 501 CR Reval 503 + CS Failed",
                        "closed",
                        true,
                        "aaaa1111",
                    ),
                );
            }
            if path == "/repos/o/r/pulls/2" {
                return ok_json(
                    "\"p2\"",
                    4900,
                    pr_body(
                        "Merged 501 CR Reval 503 + CS Passed",
                        "closed",
                        true,
                        "bbbb2222",
                    ),
                );
            }
            if path == "/repos/o/r/pulls/3" {
                return Ok(HttpResponse {
                    status: 429,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: Some(120),
                    date_ms: None,
                    body: b"{\"message\":\"You have exceeded a secondary rate limit\"}".to_vec(),
                });
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 && pr1_p1_reads_c.fetch_add(1, Ordering::SeqCst) > 0 {
                    // Optional post-walk confirmation GET returns non-throttling 503.
                    return Ok(HttpResponse {
                        status: 503,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                    });
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        let conclusion = if id == 1 { "failure" } else { "success" };
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": conclusion
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 1,
                        "statuses": [{"context": "external-gate", "state": "failure"}]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 && pr2_p1_reads_c.fetch_add(1, Ordering::SeqCst) > 0 {
                    return Ok(HttpResponse {
                        status: 503,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                    });
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        let conclusion = if id == 1 { "failure" } else { "success" };
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": conclusion
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr2-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/bbbb2222/status") {
                return ok_json(
                    "\"cs2\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external-gate", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions = pr_mentions(3);
        let pr1 = mentions[0].clone();
        let pr2 = mentions[1].clone();
        let pr3 = mentions[2].clone();

        // t=0: PR #1 fetches meta + 5 check-runs pages (200) + optional reval (503) +
        // commit statuses (200 failure) = 8 GETs. Must settle via Commit Statuses failure
        // while keeping Check Runs payload `capped == false`!
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_tally.unresolved, 0);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(
                !slot.finished,
                "503-rejected Check Runs must keep slot.finished=false so detail can still refresh when quota is healthy"
            );
            assert!(
                slot.has_confirmed_merged_failure(),
                "503 on optional capped revalidation must NOT veto durable merged failure from independently confirmed Commit Statuses"
            );
            if let SlotKind::PullRequest(pr) = &slot.kind {
                let cr_payload = pr.check_runs.payload_for("aaaa1111").unwrap();
                assert!(
                    !cr_payload.capped,
                    "Check Runs must stay capped=false (Incomplete) when optional revalidation returns 503"
                );
            } else {
                panic!("expected PullRequest slot");
            }
        }

        // t=25s: PR #3 triggers a 120s secondary pause; PR #1 makes zero extra GETs.
        clock.advance(Duration::from_secs(25));
        let _ = poller.select_tallied(vec![pr1.clone(), pr3], Some(0), t0 + 25_000);
        assert_eq!(calls.load(Ordering::SeqCst), 9);

        // t=95s (past STALE_ANSWER=90s, during the 120s pause): PR #1 must remain Failed
        // with rate_limited=false and unresolved=0!
        clock.advance(Duration::from_secs(70));
        let (p95, t95_tally) = poller.select_tallied(vec![pr1], Some(0), t0 + 95_000);
        assert_eq!(
            p95[0].status,
            TranscriptCiCheckStatus::Failed,
            "settled PR #1 must NOT degrade to Unknown during secondary pause: {:?}",
            p95[0]
        );
        assert!(!p95[0].rate_limited);
        assert_eq!(t95_tally.unresolved, 0);

        // t=150s (after secondary pause lifts): control PR #2 (503 optional revalidation +
        // passing Commit Statuses) must NOT settle because Check Runs is Incomplete and
        // Commit Statuses did not confirm Failed!
        clock.advance(Duration::from_secs(55));
        let _ = poller.select_tallied(vec![pr2.clone()], Some(0), t0 + 150_000);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr2.key];
            assert!(
                !slot.finished && !slot.has_confirmed_merged_failure(),
                "PR #2 with 503 optional revalidation and passing Commit Statuses must NOT settle"
            );
        }
    }

    #[test]
    fn r8_p1_1_confirmed_capped_page1_does_not_freeze_unchecked_page2_queued_check() {
        // Round 7 [1] P1: Merged PR has 501 latest Check Runs. Page 1 has stable
        // failure B (id=1); page 2 initially returns queued check A (id=101), which
        // turns Failed during the walk. Post-walk page-1 revalidation returns 304
        // (unchanged), and Commit Statuses passes while crossing the quota reserve
        // (2499). The confirmed capped page-1 failure must NOT freeze slot.finished=true:
        // once quota resets at t=65s, a visible poll must repoll and report BOTH A and B
        // failed (failed=2, skipped=0).
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let page2_reads = Arc::new(AtomicUsize::new(0));
        let page2_reads_c = Arc::clone(&page2_reads);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body(
                        "Merged 501 CR Stable P1 Fail + P2 Queued->Fail",
                        "closed",
                        true,
                        "aaaa1111",
                    ),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 {
                    if inm == Some("\"cr1-p1\"") {
                        return not_modified("\"cr1-p1\"", 4900);
                    }
                    let runs: Vec<serde_json::Value> = (1..=100)
                        .map(|id| {
                            if id == 1 {
                                json!({
                                    "id": id,
                                    "name": "check-b",
                                    "status": "completed",
                                    "conclusion": "failure"
                                })
                            } else {
                                json!({
                                    "id": id,
                                    "name": format!("check-{id:03}"),
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            }
                        })
                        .collect();
                    return ok_json(
                        "\"cr1-p1\"",
                        4900,
                        json!({
                            "total_count": 501,
                            "check_runs": runs
                        }),
                    );
                }
                if page == 2 {
                    let read_num = page2_reads_c.fetch_add(1, Ordering::SeqCst);
                    let runs: Vec<serde_json::Value> = (101..=200)
                        .map(|id| {
                            if id == 101 && read_num == 0 {
                                json!({
                                    "id": id,
                                    "name": "check-a",
                                    "status": "queued",
                                    "conclusion": null
                                })
                            } else if id == 101 {
                                json!({
                                    "id": id,
                                    "name": "check-a",
                                    "status": "completed",
                                    "conclusion": "failure"
                                })
                            } else {
                                json!({
                                    "id": id,
                                    "name": format!("check-{id:03}"),
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            }
                        })
                        .collect();
                    return ok_json(
                        if read_num == 0 {
                            "\"cr1-p2-queued\""
                        } else {
                            "\"cr1-p2-failed\""
                        },
                        4900,
                        json!({
                            "total_count": 501,
                            "check_runs": runs
                        }),
                    );
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !after_reset_c.load(Ordering::SeqCst) {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "success",
                            "total_count": 1,
                            "statuses": [{"context": "external", "state": "success"}]
                        }))
                        .unwrap(),
                    });
                }
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: Page-1 revalidation returns 304 (unchanged), Commit Statuses passes and
        // crosses quota reserve (2499). Reports Failed (failed=1, skipped=1), unresolved=0.
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(p0[0].failed, 1);
        assert_eq!(p0[0].skipped, 1);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(!p0[0].rate_limited);
        let calls_before_reset = calls.load(Ordering::SeqCst);

        // t=65s: Quota resets -> visible PR MUST repoll and update page-2 check A from
        // cancelled/skipped to Failed (failed=2, skipped=0)!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, t65_tally) = poller.select_tallied(vec![pr1], Some(0), t0 + 65_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_before_reset,
            "capped merged PR must still repoll when visible and quota is healthy"
        );
        assert_eq!(p65[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(
            p65[0].failed, 2,
            "repoll must surface page-2 check A turning Failed alongside B: {:?}",
            p65[0]
        );
        assert_eq!(
            p65[0].skipped, 0,
            "repoll must clear stale cancelled/skipped count for check A: {:?}",
            p65[0]
        );
        assert!(
            p65[0]
                .jobs
                .iter()
                .any(|j| j.name == "check-a" && j.status == TranscriptCiCheckStatus::Failed)
                && p65[0]
                    .jobs
                    .iter()
                    .any(|j| j.name == "check-b" && j.status == TranscriptCiCheckStatus::Failed),
            "both check-a and check-b must appear as Failed: {:?}",
            p65[0].jobs
        );
        assert_eq!(t65_tally.unresolved, 0);
    }

    #[test]
    fn r8_p1_2_independent_status_failure_does_not_pin_503_rejected_check_runs_detail() {
        // Round 7 [2] P1: Merged PR has 501 latest Check Runs where page-1 failure A
        // (id=1) is superseded during the walk by a passing rerun (id=1001). Post-walk
        // page-1 revalidation returns 503 (so Check Runs is Incomplete), while complete
        // Commit Statuses reports an external failure and crosses the quota reserve (2499).
        // The independent Commit Statuses failure must NOT freeze slot.finished=true and
        // pin the 503-rejected Check Runs detail: at t=65s after reset, a visible poll
        // must repoll and report ONLY the external failure (failed=1).
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let page1_reads = Arc::new(AtomicUsize::new(0));
        let page1_reads_c = Arc::clone(&page1_reads);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body(
                        "Merged 501 CR Superseded + Reval 503 + CS Failed",
                        "closed",
                        true,
                        "aaaa1111",
                    ),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 {
                    let read_num = page1_reads_c.fetch_add(1, Ordering::SeqCst);
                    if read_num == 0 {
                        // Initial walk: check-a (id=1) is Failed before being superseded.
                        let runs: Vec<serde_json::Value> = (1..=100)
                            .map(|id| {
                                if id == 1 {
                                    json!({
                                        "id": id,
                                        "name": "check-a",
                                        "status": "completed",
                                        "conclusion": "failure"
                                    })
                                } else {
                                    json!({
                                        "id": id,
                                        "name": format!("check-{id:03}"),
                                        "status": "completed",
                                        "conclusion": "success"
                                    })
                                }
                            })
                            .collect();
                        return ok_json(
                            "\"cr1-p1-stale\"",
                            4900,
                            json!({
                                "total_count": 501,
                                "check_runs": runs
                            }),
                        );
                    }
                    if read_num == 1 {
                        // Post-walk revalidation returns non-throttling 503.
                        return Ok(HttpResponse {
                            status: 503,
                            etag: None,
                            rate_limit_limit: None,
                            rate_limit_remaining: Some(4900),
                            rate_limit_reset_secs: Some(2_000_000_000),
                            retry_after_secs: None,
                            date_ms: None,
                            body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                        });
                    }
                    // Post-reset walk: check-a was superseded by passing id=1001.
                    let runs: Vec<serde_json::Value> = (1..=100)
                        .map(|i| {
                            if i == 1 {
                                json!({
                                    "id": 1001,
                                    "name": "check-a",
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            } else {
                                json!({
                                    "id": i,
                                    "name": format!("check-{i:03}"),
                                    "status": "completed",
                                    "conclusion": "success"
                                })
                            }
                        })
                        .collect();
                    return ok_json(
                        "\"cr1-p1-pass\"",
                        4900,
                        json!({
                            "total_count": 501,
                            "check_runs": runs
                        }),
                    );
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": "success"
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !after_reset_c.load(Ordering::SeqCst) {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "failure",
                            "total_count": 1,
                            "statuses": [{"context": "external-gate", "state": "failure"}]
                        }))
                        .unwrap(),
                    });
                }
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 1,
                        "statuses": [{"context": "external-gate", "state": "failure"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: Check Runs reval returns 503; Commit Statuses reports external failure and
        // crosses quota reserve (2499). Aggregate outcome is durably Failed (unresolved=0).
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(!p0[0].rate_limited);
        let calls_before_reset = calls.load(Ordering::SeqCst);

        // t=65s: Quota resets -> visible PR MUST repoll and drop superseded Check Run A,
        // reporting ONLY the external failure (failed=1)!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, t65_tally) = poller.select_tallied(vec![pr1], Some(0), t0 + 65_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_before_reset,
            "merged PR with 503-rejected Check Runs must repoll when visible and quota is healthy"
        );
        assert_eq!(p65[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(
            p65[0].failed, 1,
            "repoll must drop superseded Check Run A and report only external failure: {:?}",
            p65[0]
        );
        assert!(
            p65[0]
                .jobs
                .iter()
                .any(|j| j.name == "external-gate" && j.status == TranscriptCiCheckStatus::Failed),
            "external-gate must remain Failed: {:?}",
            p65[0].jobs
        );
        assert!(
            !p65[0]
                .jobs
                .iter()
                .any(|j| j.name == "check-a" && j.status == TranscriptCiCheckStatus::Failed),
            "superseded Check Run A must no longer appear as Failed: {:?}",
            p65[0].jobs
        );
        assert_eq!(t65_tally.unresolved, 0);
    }

    #[test]
    fn r8_p1_3_confirmed_merged_failure_excluded_from_hidden_revalidation() {
        // A merged PR with a confirmed durable failure (501 capped Check Runs with
        // unchanged page-1 failure) keeps slot.finished=false so visible views can
        // still refresh detail, but once hidden behind a newer prompt it must NOT
        // consume hidden revalidation budget.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 501 CR Hidden Exclusion", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 && inm == Some("\"cr1-p1\"") {
                    return not_modified("\"cr1-p1\"", 4900);
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        let conclusion = if id == 1 { "failure" } else { "success" };
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": conclusion
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: visible poll confirms durable merged failure (finished=false).
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(!lock(&poller.state).slots[&pr1.key].finished);
        assert!(lock(&poller.state).slots[&pr1.key].has_confirmed_merged_failure());
        let calls_after_initial = calls.load(Ordering::SeqCst);

        // t=35s: hide behind a newer prompt (position 10). Even though refresh_interval
        // (25s) elapsed and slot.finished==false, hidden revalidation must skip it (0 GETs).
        clock.advance(Duration::from_secs(35));
        let (hidden_cards, hidden_tally) = poller.select_tallied(vec![pr1], Some(10), t0 + 35_000);
        assert!(hidden_cards.is_empty());
        assert_eq!(hidden_tally.unresolved, 0);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            calls_after_initial,
            "confirmed merged failure must NOT waste hidden revalidation budget"
        );
    }

    #[test]
    fn r9_p1_1_fresh_passing_snapshot_clears_confirmed_merged_failure() {
        // Round 8 [1] P1: Merged PR has Check Runs 503 + Commit Status failure crossing
        // quota reserve (sets confirmed_merged_failure). Before reset, external service
        // posts success to the same context on the same SHA. Next visible poll gets 1
        // passing Check Run + replacement passing Commit Status -> MUST clear
        // confirmed_merged_failure and report Passed (passed=2, failed=0), NOT freeze
        // Failed with passed=2, failed=0.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let recovered = after_reset_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm == Some("\"p1\"") {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged Status Recovers", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if !recovered {
                    return Ok(HttpResponse {
                        status: 503,
                        etag: None,
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(4900),
                        rate_limit_reset_secs: Some(2_000_000_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                    });
                }
                return ok_json(
                    "\"cr1-pass\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !recovered {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1-fail\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "failure",
                            "total_count": 1,
                            "statuses": [{"context": "external-gate", "state": "failure"}]
                        }))
                        .unwrap(),
                    });
                }
                return ok_json(
                    "\"cs1-pass\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external-gate", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: Check Runs 503 + Commit Status failure crossing reserve -> confirmed_merged_failure.
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(lock(&poller.state).slots[&pr1.key].has_confirmed_merged_failure());
        assert!(!lock(&poller.state).slots[&pr1.key].finished);

        // t=65s: Quota resets; Check Runs returns 1 passing check and Commit Status returns
        // replacement success on the same SHA -> MUST clear confirmed_merged_failure and show Passed!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, t65_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 65_000);
        assert_eq!(
            p65[0].status,
            TranscriptCiCheckStatus::Passed,
            "fresh complete passing snapshot must clear previously confirmed failure: {:?}",
            p65[0]
        );
        assert_eq!(p65[0].passed, 2);
        assert_eq!(p65[0].failed, 0);
        assert_eq!(t65_tally.unresolved, 0);
        assert!(!p65[0].rate_limited);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(slot.finished);
            assert!(
                !slot.has_confirmed_merged_failure(),
                "confirmed_merged_failure must be cleared once fresh authoritative snapshot passes"
            );
        }
    }

    #[test]
    fn r9_p1_2_fresh_aggregate_only_failed_commit_statuses_does_not_freeze_truncated_detail() {
        // Round 8 [2] P1: Merged PR has 1 successful Check Run and 101 Commit Status contexts:
        // GitHub returns aggregate state="failure" + first 100 contexts (99 success, 1 pending),
        // crossing quota reserve (2499). Pending context posts failure before reset. Must NOT set
        // slot.finished=true via FreshAggregateOnly; must keep confirmed_merged_failure (Failed,
        // unresolved=0) and repoll after reset to update failed=0,skipped=1 -> failed=1,skipped=0.
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let recovered = after_reset_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm == Some("\"p1\"") {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 101 CS Pending->Fail", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                if inm == Some("\"cr1\"") {
                    return not_modified("\"cr1\"", 4900);
                }
                return ok_json(
                    "\"cr1\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": "success"
                        }]
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                let statuses: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let st = if i == 0 {
                            if recovered {
                                "failure"
                            } else {
                                "pending"
                            }
                        } else {
                            "success"
                        };
                        json!({
                            "context": format!("ctx-{i:03}"),
                            "state": st,
                            "updated_at": "2026-12-10T10:00:00Z"
                        })
                    })
                    .collect();
                if !recovered {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1-pending\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "failure",
                            "total_count": 101,
                            "statuses": statuses
                        }))
                        .unwrap(),
                    });
                }
                return ok_json(
                    "\"cs1-failed\"",
                    4900,
                    json!({
                        "state": "failure",
                        "total_count": 101,
                        "statuses": statuses
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: failed aggregate + 1 pending in first 100 statuses, crosses reserve (2499).
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(p0[0].failed, 0);
        assert_eq!(p0[0].skipped, 1);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(!p0[0].rate_limited);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(
                !slot.finished,
                "truncated failed Commit Statuses must NOT freeze slot.finished=true"
            );
            assert!(slot.has_confirmed_merged_failure());
        }
        let calls_before_reset = calls.load(Ordering::SeqCst);

        // t=65s: Quota resets -> visible poll MUST repoll and update ctx-000 to Failed
        // (failed=1, skipped=0)!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, t65_tally) = poller.select_tallied(vec![pr1], Some(0), t0 + 65_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_before_reset,
            "truncated failed Commit Statuses must repoll when visible under healthy quota"
        );
        assert_eq!(p65[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(
            p65[0].failed, 1,
            "repoll must surface pending status turning failure: {:?}",
            p65[0]
        );
        assert_eq!(
            p65[0].skipped, 0,
            "repoll must clear stale cancelled/skipped count: {:?}",
            p65[0]
        );
        assert_eq!(t65_tally.unresolved, 0);
    }

    #[test]
    fn r9_p1_3_unchanged_page1_does_not_freeze_false_passed_from_queued_page2_check_run() {
        // Round 8 [3] P1: Merged PR has 101 Check Runs: 100 passed on page 1 and 1 queued on
        // page 2. Page-1 revalidation returns 304 and passing Commit Statuses crosses quota
        // reserve (2499). Page-2 check completes with failure before t=65s without changing
        // page 1 or total_count. Must NOT freeze slot.finished=true as Passed while page 2
        // had an active/queued Check Run; next visible poll at t=65s must discover Failed!
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let after_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after_reset_c = Arc::clone(&after_reset);

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            let page2_failed = after_reset_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm == Some("\"p1\"") {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 101 CR Queued P2->Fail", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 {
                    if inm == Some("\"cr1-p1\"") {
                        return not_modified("\"cr1-p1\"", 4900);
                    }
                    let runs: Vec<serde_json::Value> = (1..=100)
                        .map(|id| {
                            json!({
                                "id": id,
                                "name": format!("check-{id:03}"),
                                "status": "completed",
                                "conclusion": "success"
                            })
                        })
                        .collect();
                    return ok_json(
                        "\"cr1-p1\"",
                        4900,
                        json!({
                            "total_count": 101,
                            "check_runs": runs
                        }),
                    );
                }
                if page == 2 {
                    let run = if page2_failed {
                        json!({
                            "id": 101,
                            "name": "check-101",
                            "status": "completed",
                            "conclusion": "failure"
                        })
                    } else {
                        json!({
                            "id": 101,
                            "name": "check-101",
                            "status": "queued",
                            "conclusion": null
                        })
                    };
                    return ok_json(
                        if page2_failed {
                            "\"cr1-p2-fail\""
                        } else {
                            "\"cr1-p2-queued\""
                        },
                        4900,
                        json!({
                            "total_count": 101,
                            "check_runs": [run]
                        }),
                    );
                }
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                if !page2_failed {
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some("\"cs1\"".into()),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(2499),
                        rate_limit_reset_secs: Some(1_765_000_060),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "state": "success",
                            "total_count": 1,
                            "statuses": [{"context": "external", "state": "success"}]
                        }))
                        .unwrap(),
                    });
                }
                if inm == Some("\"cs1\"") {
                    return not_modified("\"cs1\"", 4900);
                }
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        // t=0: Page 1 (100 passed) + Page 2 (1 queued) + Page-1 revalidation 304 + CS pass
        // crossing reserve. Visually cancels queued row (running=0), MUST NOT freeze finished=true!
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].running, 0);
        assert_eq!(t0_tally.running, 0);
        assert!(
            !lock(&poller.state).slots[&pr1.key].finished,
            "merged PR with queued Check Run on page 2 must NOT freeze slot.finished=true"
        );
        let calls_before_reset = calls.load(Ordering::SeqCst);

        // t=65s: Quota resets; page-2 check completed as failure -> visible poll MUST repoll,
        // discover Failed (failed=1, skipped=0), and now settle finished=true!
        after_reset.store(true, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p65, t65_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 65_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_before_reset,
            "merged PR with previously queued page-2 Check Run must repoll after reset"
        );
        assert_eq!(
            p65[0].status,
            TranscriptCiCheckStatus::Failed,
            "repoll must discover page-2 check-101 failure instead of freezing Passed: {:?}",
            p65[0]
        );
        assert_eq!(p65[0].failed, 1);
        assert_eq!(p65[0].skipped, 0);
        assert_eq!(t65_tally.unresolved, 0);
        assert!(lock(&poller.state).slots[&pr1.key].finished);
    }

    #[test]
    fn r9_p2_4_lru_eviction_remembers_confirmed_merged_failure_for_earlier_turn_without_suppressing_visible_refresh(
    ) {
        // Round 8 [4] P2: Confirm merged failure from 501 capped Check Runs under healthy
        // quota. After its wanted lease expires, fill cache with CACHED_CHECKS + 1 (513)
        // other distinct CI keys, with the last poll starting a quota pause. While paused,
        // view PR #1 behind a newer prompt within the 6-hour listing window -> MUST stay
        // hidden (0 cards, unresolved=0) instead of relisting as Unknown/rate_limited!
        // Afterwards, once quota resets and PR #1 is viewed in the newest turn, it MUST
        // still repoll and refresh detail (bounded history never suppresses visible refresh).
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let total_fillers = CACHED_CHECKS as u64 + 1;
        let last_filler_run = 10_000 + total_fillers;

        let (client, calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if path == "/repos/o/r/pulls/1" {
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged 501 CR Evicted", "closed", true, "aaaa1111"),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/check-runs") {
                let page: u64 = path
                    .split("&page=")
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                if page == 1 && inm == Some("\"cr1-p1\"") {
                    return not_modified("\"cr1-p1\"", 4900);
                }
                let base = (page - 1) * 100 + 1;
                let runs: Vec<serde_json::Value> = (0..100)
                    .map(|i| {
                        let id = base + i;
                        let conclusion = if id == 1 { "failure" } else { "success" };
                        json!({
                            "id": id,
                            "name": format!("check-{id:03}"),
                            "status": "completed",
                            "conclusion": conclusion
                        })
                    })
                    .collect();
                return ok_json(
                    &format!("\"cr1-p{page}\""),
                    4900,
                    json!({
                        "total_count": 501,
                        "check_runs": runs
                    }),
                );
            }
            if path.starts_with("/repos/o/r/commits/aaaa1111/status") {
                return ok_json(
                    "\"cs1\"",
                    4900,
                    json!({
                        "state": "success",
                        "total_count": 1,
                        "statuses": [{"context": "external", "state": "success"}]
                    }),
                );
            }
            if let Some(rest) = path.strip_prefix("/repos/o/r/actions/runs/") {
                if let Some(id_str) = rest.strip_suffix("/jobs?per_page=100") {
                    let run_id: u64 = id_str.parse().unwrap();
                    let remaining = if run_id == last_filler_run {
                        2499
                    } else {
                        4900
                    };
                    return Ok(HttpResponse {
                        status: 200,
                        etag: Some(format!("\"j-{run_id}\"")),
                        rate_limit_limit: None,
                        rate_limit_remaining: Some(remaining),
                        rate_limit_reset_secs: Some(1_765_001_000),
                        retry_after_secs: None,
                        date_ms: None,
                        body: serde_json::to_vec(&json!({
                            "total_count": 1,
                            "jobs": [{
                                "name": "build",
                                "run_attempt": 1,
                                "status": "completed",
                                "conclusion": "success"
                            }]
                        }))
                        .unwrap(),
                    });
                }
                let run_id: u64 = rest.parse().unwrap();
                return ok_json(
                    &format!("\"r-{run_id}\""),
                    4900,
                    json!({
                        "name": format!("Filler {run_id}"),
                        "display_title": format!("Filler {run_id}"),
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "success",
                        "head_branch": "main",
                        "head_sha": "bbbb2222",
                        "pull_requests": []
                    }),
                );
            }
            panic!("unexpected path: {path}");
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        lock(&poller.state).budget.unmetered = true;
        let pr1 = Mention {
            key: CheckKey::PullRequest {
                repo: "o/r".into(),
                number: 1,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // t=0: Confirm merged failure from 501 capped Check Runs under healthy quota.
        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(lock(&poller.state).slots[&pr1.key].has_confirmed_merged_failure());
        assert!(!lock(&poller.state).slots[&pr1.key].finished);

        // Expire PR #1's wanted lease so it becomes evictable.
        clock.advance(WANTED_FOR + Duration::from_secs(5));

        // Fill cache with 513 distinct completed WorkflowRun keys; last poll crosses quota
        // reserve (2499) and starts a quota pause, evicting PR #1 from `slots`.
        for i in 1..=total_fillers {
            let wf = Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".into(),
                    run_id: 10_000 + i,
                },
                head_sha: None,
                updated_ms: t0 + 1_000 + i,
                position: 2,
            };
            let _ = poller.select_tallied(vec![wf], Some(0), t0 + 200_000);
        }
        assert!(
            !lock(&poller.state).slots.contains_key(&pr1.key),
            "PR #1 must have been evicted from slots after {total_fillers} newer settled keys"
        );
        assert!(
            lock(&poller.state).is_rate_limited(clock.now()),
            "last filler poll must have started a quota pause"
        );
        let calls_after_eviction = calls.load(Ordering::SeqCst);

        // While paused, view PR #1 behind a newer prompt (position 10) within the 6h window:
        // MUST NOT relist as Unknown (rate_limited=true, unresolved=1)!
        let (hidden_cards, hidden_tally) =
            poller.select_tallied(vec![pr1.clone()], Some(10), t0 + 250_000);
        assert!(
            hidden_cards.is_empty(),
            "evicted confirmed merged failure behind newer prompt must stay hidden during pause: {hidden_cards:?}"
        );
        assert_eq!(
            hidden_tally.unresolved, 0,
            "evicted confirmed merged failure must not become unresolved=1 during pause: {hidden_tally:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_eviction);

        // Still paused: a newest-turn view inserts a blank replacement slot (no fetch).
        // The next earlier-turn view MUST keep honoring the remembered outcome instead of
        // relisting the blank slot as Unknown with unresolved=1.
        let _ = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 260_000);
        assert!(lock(&poller.state).slots.contains_key(&pr1.key));
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_eviction);
        let (replaced_cards, replaced_tally) =
            poller.select_tallied(vec![pr1.clone()], Some(10), t0 + 270_000);
        assert!(
            replaced_cards.is_empty(),
            "blank replacement slot must not mask the remembered evicted outcome: {replaced_cards:?}"
        );
        assert_eq!(
            replaced_tally.unresolved, 0,
            "blank replacement slot must not turn the remembered outcome unresolved: {replaced_tally:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_eviction);

        // After quota resets, viewing PR #1 in the newest turn (visible!) MUST still repoll
        // and refresh detail instead of being suppressed by bounded history.
        clock.advance(Duration::from_secs(1_000));
        let (visible_cards, visible_tally) =
            poller.select_tallied(vec![pr1], Some(0), t0 + 1_250_000);
        assert!(
            calls.load(Ordering::SeqCst) > calls_after_eviction,
            "viewing evicted confirmed merged failure in newest turn must still refresh detail"
        );
        assert_eq!(visible_cards.len(), 1);
        assert_eq!(visible_cards[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(visible_cards[0].failed, 1);
        assert_eq!(visible_tally.unresolved, 0);
    }

    /// Merged PR whose failure is proved by one source while the other source
    /// errors. The proving source then temporarily answers an explicit 403
    /// permission denial while the other source passes; once permission is
    /// restored the proving source still reports the failure.
    fn assert_denied_proving_source_keeps_merged_failure(proving_check_runs: bool) {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        // 0: proving source fails, other source 503. 1: proving source 403,
        // other source passes. 2: proving source fails again, other passes.
        let phase = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let (client, _, _, _) = MockGitHub::build(move |path, inm, _| {
            let phase = phase_c.load(Ordering::SeqCst);
            if path == "/repos/o/r/pulls/1" {
                if inm == Some("\"p1\"") {
                    return not_modified("\"p1\"", 4900);
                }
                return ok_json(
                    "\"p1\"",
                    4900,
                    pr_body("Merged Denied Proof", "closed", true, "aaaa1111"),
                );
            }
            let check_runs = path.starts_with("/repos/o/r/commits/aaaa1111/check-runs");
            let statuses = path.starts_with("/repos/o/r/commits/aaaa1111/status");
            if !check_runs && !statuses {
                panic!("unexpected path: {path}");
            }
            let proving = check_runs == proving_check_runs;
            if proving && phase == 1 {
                return Ok(HttpResponse {
                    status: 403,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Resource not accessible by integration\"}".to_vec(),
                });
            }
            if !proving && phase == 0 {
                return Ok(HttpResponse {
                    status: 503,
                    etag: None,
                    rate_limit_limit: None,
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: Some(2_000_000_000),
                    retry_after_secs: None,
                    date_ms: None,
                    body: b"{\"message\":\"Service Unavailable\"}".to_vec(),
                });
            }
            let state = if proving { "failure" } else { "success" };
            if check_runs {
                return ok_json(
                    &format!("\"cr-{state}\""),
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "completed",
                            "conclusion": state
                        }]
                    }),
                );
            }
            ok_json(
                &format!("\"cs-{state}\""),
                4900,
                json!({
                    "state": state,
                    "total_count": 1,
                    "statuses": [{"context": "external-gate", "state": state}]
                }),
            )
        });

        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let pr1 = pr_mentions(1).pop().unwrap();

        let (p0, t0_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 10);
        assert_eq!(p0[0].status, TranscriptCiCheckStatus::Failed);
        assert_eq!(t0_tally.unresolved, 0);
        assert!(lock(&poller.state).slots[&pr1.key].has_confirmed_merged_failure());
        assert!(!lock(&poller.state).slots[&pr1.key].finished);

        // The proving source is now only denied: that says nothing about its
        // outcome, so the failure must survive and the PR must not settle.
        phase.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p1, t1_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 65_000);
        assert_eq!(
            p1[0].status,
            TranscriptCiCheckStatus::Failed,
            "denial of the proving source must not clear the merged failure: {:?}",
            p1[0]
        );
        assert_eq!(t1_tally.unresolved, 0);
        {
            let state = lock(&poller.state);
            let slot = &state.slots[&pr1.key];
            assert!(slot.has_confirmed_merged_failure());
            assert!(
                !slot.finished,
                "denial of the proving source must not settle the merged PR"
            );
        }

        // Permission restored: the proving source still fails -> refreshed
        // complete detail settles as Failed.
        phase.store(2, Ordering::SeqCst);
        clock.advance(Duration::from_secs(65));
        let (p2, t2_tally) = poller.select_tallied(vec![pr1.clone()], Some(0), t0 + 130_000);
        assert_eq!(p2[0].status, TranscriptCiCheckStatus::Failed, "{:?}", p2[0]);
        assert_eq!(p2[0].failed, 1);
        assert_eq!(p2[0].passed, 1);
        assert_eq!(t2_tally.unresolved, 0);
        assert!(lock(&poller.state).slots[&pr1.key].finished);
    }

    #[test]
    fn denied_commit_statuses_never_clear_merged_failure_they_proved() {
        assert_denied_proving_source_keeps_merged_failure(false);
    }

    #[test]
    fn denied_check_runs_never_clear_merged_failure_they_proved() {
        assert_denied_proving_source_keeps_merged_failure(true);
    }

    #[test]
    fn budget_100_wanted_running_workflows_one_hour_caps_paid_total_and_keeps_recent_fresh() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let paid_calls = Arc::new(AtomicUsize::new(0));
        let paid_c = Arc::clone(&paid_calls);
        let hot_refresh_secs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let hot_c = Arc::clone(&hot_refresh_secs);
        let clock_c = Arc::clone(&clock);
        let (client, total_calls, _, _) = MockGitHub::build(move |path, _, n| {
            paid_c.fetch_add(1, Ordering::SeqCst);
            let elapsed_secs = (clock_c.unix_ms() - t0) / 1000;
            if path == "/repos/o/r/actions/runs/100" {
                lock(&hot_c).push(elapsed_secs);
            }
            let etag = format!("\"v{n}\"");
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "build",
                            "status": "in_progress",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                &etag,
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/100",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));

        let mentions: Vec<Mention> = (1..=100u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            })
            .collect();

        let mut paid_after_first_min = 0usize;
        for step in 0..=240u64 {
            if step > 0 {
                clock.advance(Duration::from_secs(15));
            }
            let now_ms = clock.unix_ms();
            for m in &mentions[..99] {
                let _ = poller.select_tallied_background(vec![m.clone()], Some(0), now_ms);
            }
            // Most recently opened session (run 100).
            let hot_cards = poller.select_and_build(vec![mentions[99].clone()], Some(0), now_ms);
            assert_eq!(hot_cards.len(), 1);
            if step == 4 {
                paid_after_first_min = paid_calls.load(Ordering::SeqCst);
            }
        }

        let paid = paid_calls.load(Ordering::SeqCst);
        let total = total_calls.load(Ordering::SeqCst);
        assert!(
            paid <= MAX_PAID_PER_HOUR,
            "paid calls over 1h must be <= {MAX_PAID_PER_HOUR}, got {paid}"
        );
        assert!(
            total <= MAX_TOTAL_PER_HOUR,
            "total calls over 1h must be <= {MAX_TOTAL_PER_HOUR}, got {total}"
        );
        let first_minute = (PAID_BURST + 60.0 * PAID_REFILL_PER_SEC) as usize;
        assert!(
            paid_after_first_min <= first_minute,
            "paid calls in first minute should be paced (<= {first_minute}), got {paid_after_first_min}"
        );

        let hot_times = lock(&hot_refresh_secs).clone();
        assert!(
            hot_times.len() >= 50,
            "most recently opened session should stay fresh across the hour, got {} refreshes",
            hot_times.len()
        );
        let max_gap = hot_times
            .windows(2)
            .map(|w| w[1].saturating_sub(w[0]))
            .max()
            .unwrap_or(u64::MAX);
        assert!(
            max_gap <= 60,
            "most recently opened session must be refreshed within 60s, max gap was {max_gap}s"
        );
    }

    #[test]
    fn budget_free_304_calls_do_not_spend_paid_quota_but_cap_total_rate() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let paid_calls = Arc::new(AtomicUsize::new(0));
        let paid_c = Arc::clone(&paid_calls);
        let free_calls = Arc::new(AtomicUsize::new(0));
        let free_c = Arc::clone(&free_calls);
        let (client, total_calls, _, _) = MockGitHub::build(move |path, inm, _| {
            if inm.is_some() {
                free_c.fetch_add(1, Ordering::SeqCst);
                return not_modified("\"same\"", 4900);
            }
            paid_c.fetch_add(1, Ordering::SeqCst);
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    "\"same\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "build",
                            "status": "in_progress",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                "\"same\"",
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/1",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mentions: Vec<Mention> = (1..=40u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            })
            .collect();

        // Simulate 10 minutes in 10s steps.
        for step in 0..=60u64 {
            if step > 0 {
                clock.advance(Duration::from_secs(10));
            }
            let now_ms = clock.unix_ms();
            for m in &mentions {
                let _ = poller.select_tallied_background(vec![m.clone()], Some(0), now_ms);
            }
        }

        let paid = paid_calls.load(Ordering::SeqCst);
        let free = free_calls.load(Ordering::SeqCst);
        let total = total_calls.load(Ordering::SeqCst);
        assert!(free > 0, "expected 304 conditional refreshes, got 0");
        assert!(
            paid <= 40,
            "initial 200s only (304s must not spend paid quota), got {paid} paid"
        );
        assert!(
            total <= MAX_TOTAL_PER_MINUTE * 11,
            "total calls over 10m must stay within 30/min cap, got {total}"
        );
        let recorded_paid = lock(&poller.state).budget.paid_hour.len();
        assert_eq!(recorded_paid, paid, "304s must not be counted in paid_hour");
    }

    #[test]
    fn rate_limit_pauses_below_half_of_limit_and_resumes_after_reset() {
        let raw = b"HTTP/1.1 200 OK\r\nX-RateLimit-Limit: 5000\r\nX-RateLimit-Remaining: 2499\r\nX-RateLimit-Reset: 1765000600\r\n\r\n{}";
        let parsed = parse_http_response(raw).expect("parse headers");
        assert_eq!(parsed.rate_limit_limit, Some(5000));
        assert_eq!(parsed.rate_limit_remaining, Some(2499));

        let t0 = 1_765_000_000_000u64;
        let reset_secs = t0 / 1000 + 300;
        let clock = FakeClock::new(t0);
        let remaining_now = Arc::new(AtomicU64::new(2500));
        let rem_c = Arc::clone(&remaining_now);
        let (client, calls, _, _) = MockGitHub::build(move |path, _, n| {
            let rem = rem_c.load(Ordering::SeqCst) as u32;
            let body = if path.ends_with("/jobs?per_page=100") {
                json!({
                    "total_count": 1,
                    "jobs": [{"id": 1, "name": "test", "status": "in_progress", "run_attempt": 1}]
                })
            } else {
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/7",
                    "updated_at": "2026-01-01T00:00:00Z"
                })
            };
            Ok(HttpResponse {
                status: 200,
                etag: Some(format!("\"e{n}\"")),
                rate_limit_limit: Some(5000),
                rate_limit_remaining: Some(rem),
                rate_limit_reset_secs: Some(reset_secs),
                retry_after_secs: None,
                date_ms: None,
                body: body.to_string().into_bytes(),
            })
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".to_owned(),
                run_id: 7,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // At exactly half (2500 / 5000): allowed, not paused.
        let c1 = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(c1[0].status, TranscriptCiCheckStatus::Running);
        assert!(!c1[0].rate_limited);
        let calls_at_half = calls.load(Ordering::SeqCst);
        assert_eq!(calls_at_half, 2);

        // Drop below half (2499 / 5000): pauses until reset.
        remaining_now.store(2499, Ordering::SeqCst);
        clock.advance(Duration::from_secs(30));
        let c2 = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(c2[0].status, TranscriptCiCheckStatus::Running);
        assert!(c2[0].rate_limited);
        let calls_when_paused = calls.load(Ordering::SeqCst);
        let fetched_before_pause = c2[0].fetched_ms;

        // Still before reset (+60s): 0 calls, honest age kept.
        clock.advance(Duration::from_secs(60));
        let c3 = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(calls.load(Ordering::SeqCst), calls_when_paused);
        assert!(c3[0].rate_limited);
        assert_eq!(c3[0].fetched_ms, fetched_before_pause);

        // Past STALE_ANSWER while still paused (+40s => 100s since last confirm):
        // degrades to Unknown instead of pretending it's still running or finished.
        clock.advance(Duration::from_secs(40));
        let c4 = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(calls.load(Ordering::SeqCst), calls_when_paused);
        assert_eq!(c4[0].status, TranscriptCiCheckStatus::Unknown);
        assert!(c4[0].rate_limited);

        // After reset (+200s => t0 + 330s > reset_secs): resumes polling!
        remaining_now.store(5000, Ordering::SeqCst);
        clock.advance(Duration::from_secs(200));
        let c5 = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert!(calls.load(Ordering::SeqCst) > calls_when_paused);
        assert_eq!(c5[0].status, TranscriptCiCheckStatus::Running);
        assert!(!c5[0].rate_limited);
    }

    #[test]
    fn finished_workflow_is_never_fetched_again() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let (client, calls, _, _) = MockGitHub::build(move |path, _, _| {
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    "\"j-done\"",
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "test",
                            "status": "completed",
                            "conclusion": "success",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                "\"r-done\"",
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "completed",
                    "conclusion": "success",
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/55",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".to_owned(),
                run_id: 55,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        let c1 = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(c1[0].status, TranscriptCiCheckStatus::Passed);
        let calls_after_finish = calls.load(Ordering::SeqCst);
        assert_eq!(calls_after_finish, 2);

        for _ in 0..20 {
            clock.advance(Duration::from_secs(180));
            let c = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
            assert_eq!(c[0].status, TranscriptCiCheckStatus::Passed);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                calls_after_finish,
                "finished workflow must never be fetched again"
            );
        }
    }

    #[test]
    fn background_only_running_workflow_skips_jobs_until_opened() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let (client, calls, _, paths) = MockGitHub::build(move |path, _, n| {
            let etag = format!("\"e{n}\"");
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "build",
                            "status": "in_progress",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                &etag,
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/88",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));
        let mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".to_owned(),
                run_id: 88,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };

        // Background-only probe: 1 call (/runs/88), skips /jobs while running.
        let (_, tally) =
            poller.select_tallied_background(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(tally.running, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            !lock(&paths).iter().any(|(p, _)| p.contains("/jobs")),
            "background-only running workflow must skip /jobs: {:?}",
            lock(&paths)
        );

        // Once opened interactively: fetches /jobs as well.
        clock.advance(Duration::from_secs(30));
        let cards = poller.select_and_build(vec![mention.clone()], Some(0), clock.unix_ms());
        assert_eq!(cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(cards[0].jobs.len(), 1);
        assert!(lock(&paths).iter().any(|(p, _)| p.contains("/jobs")));
    }

    #[test]
    fn non_hot_running_checks_stay_running_and_counted_with_eight_plus_wanted() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let fail_all = Arc::new(AtomicUsize::new(0));
        let fail_c = Arc::clone(&fail_all);
        let (client, _, _, _) = MockGitHub::build(move |path, _, n| {
            if fail_c.load(Ordering::SeqCst) != 0 {
                return Ok(HttpResponse {
                    status: 500,
                    etag: None,
                    rate_limit_limit: Some(5000),
                    rate_limit_remaining: Some(4900),
                    rate_limit_reset_secs: None,
                    retry_after_secs: None,
                    date_ms: None,
                    body: Vec::new(),
                });
            }
            let etag = format!("\"e{n}\"");
            if path.contains("/pulls/") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "title": "PR",
                        "state": "open",
                        "draft": false,
                        "merged": false,
                        "head": { "ref": "feat", "sha": "deadbeef0001" },
                        "html_url": "https://github.com/o/r/pull/1"
                    }),
                );
            }
            if path.contains("/check-runs") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "check_runs": [{
                            "id": 1,
                            "name": "ci",
                            "status": "in_progress",
                            "conclusion": null,
                            "html_url": "https://github.com/o/r/runs/1"
                        }]
                    }),
                );
            }
            if path.contains("/status") {
                return ok_json(
                    &etag,
                    4900,
                    json!({ "state": "pending", "total_count": 0, "statuses": [] }),
                );
            }
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "build",
                            "status": "in_progress",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                &etag,
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/1",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));

        // 10 active wanted checks: 5 workflow runs + 5 open PRs -> scaled
        // refresh interval = 120s (> STALE_ANSWER = 90s).
        let hot_mention = Mention {
            key: CheckKey::WorkflowRun {
                repo: "o/r".to_owned(),
                run_id: 1,
            },
            head_sha: None,
            updated_ms: t0,
            position: 1,
        };
        let bg_runs: Vec<Mention> = (2..=5u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            })
            .collect();
        let bg_prs: Vec<Mention> = (1..=5u64)
            .map(|number| Mention {
                key: CheckKey::PullRequest {
                    repo: "o/r".to_owned(),
                    number,
                },
                head_sha: Some("deadbeef0001".to_owned()),
                updated_ms: t0,
                position: 1,
            })
            .collect();

        // Initial poll at t=0.
        let _ = poller.select_and_build(vec![hot_mention.clone()], Some(0), clock.unix_ms());
        for m in bg_runs.iter().chain(bg_prs.iter()) {
            let (_, tally) =
                poller.select_tallied_background(vec![m.clone()], Some(0), clock.unix_ms());
            assert_eq!(tally.running, 1);
            assert_eq!(tally.unresolved, 0);
        }

        // Advance in 15s ticks across STALE_ANSWER (90s) up to 105s (still
        // inside the 120s scaled refresh interval): every non-hot running
        // check (both workflow run and PR) must stay Running and counted.
        for _ in 0..7 {
            clock.advance(Duration::from_secs(15));
            let now_ms = clock.unix_ms();
            let hot_cards = poller.select_and_build(vec![hot_mention.clone()], Some(0), now_ms);
            assert_eq!(hot_cards[0].status, TranscriptCiCheckStatus::Running);
            for m in bg_runs.iter().chain(bg_prs.iter()) {
                let (cards, tally) =
                    poller.select_tallied_background(vec![m.clone()], Some(0), now_ms);
                assert_eq!(
                    cards[0].status,
                    TranscriptCiCheckStatus::Running,
                    "non-hot check {:?} must not turn Unknown inside its scaled interval",
                    m.key
                );
                assert_eq!(
                    tally.running, 1,
                    "non-hot check {:?} must stay counted as running",
                    m.key
                );
                assert_eq!(tally.unresolved, 0);
            }
        }

        // Once GitHub actually starts failing past `scaled_interval + margin`
        // (120s + 45s = 165s), the unconfirmed answer degrades honestly to
        // Unknown with unresolved = 1.
        fail_all.store(1, Ordering::SeqCst);
        clock.advance(Duration::from_secs(75)); // t = 180s > 165s since t=0
        let (cards, tally) =
            poller.select_tallied_background(vec![bg_runs[0].clone()], Some(0), clock.unix_ms());
        assert_eq!(cards[0].status, TranscriptCiCheckStatus::Unknown);
        assert_eq!(tally.running, 0);
        assert_eq!(tally.unresolved, 1);
    }

    #[test]
    fn opened_page_keeps_displayed_checks_hot_not_oldest_beyond_cap() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let (client, _, _, paths) = MockGitHub::build(move |path, _, n| {
            let etag = format!("\"e{n}\"");
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "build",
                            "status": "in_progress",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                &etag,
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/1",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));

        // 7 running workflow runs on the opened page (run 7 newest .. run 1
        // oldest; runs 7..=3 are the MAX_CI_CHECKS=5 displayed cards, runs 2
        // and 1 are past the cap) plus 3 background runs (10 active total,
        // scaled interval = 120s).
        let page_mentions: Vec<Mention> = (1..=7u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0 + run_id * 1000,
                position: run_id as usize,
            })
            .collect();
        let bg_mentions: Vec<Mention> = (8..=10u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            })
            .collect();

        let (cards, tally) = poller.select_tallied(page_mentions.clone(), Some(0), t0 + 10_000);
        assert_eq!(cards.len(), MAX_CI_CHECKS);
        assert_eq!(tally.running, 7);
        for m in &bg_mentions {
            let _ = poller.select_tallied_background(vec![m.clone()], Some(0), t0 + 10_000);
        }

        // Checks past MAX_CI_CHECKS (runs 1 and 2) must NOT have fetched /jobs.
        {
            let recorded = lock(&paths);
            for hidden_id in [1u64, 2] {
                let jobs_path = format!("/repos/o/r/actions/runs/{hidden_id}/jobs");
                assert!(
                    !recorded.iter().any(|(p, _)| p.starts_with(&jobs_path)),
                    "non-displayed check run {hidden_id} must not fetch /jobs: {recorded:?}"
                );
            }
        }
        lock(&paths).clear();

        // After 30s (>= STATUS_REFRESH 25s, < scaled_refresh_interval(10) 120s):
        // every displayed check (runs 7..=3) must refresh, while runs 1 and 2
        // (past MAX_CI_CHECKS) must stay on the slow scaled interval.
        clock.advance(Duration::from_secs(30));
        let (cards2, tally2) = poller.select_tallied(page_mentions, Some(0), t0 + 40_000);
        assert_eq!(cards2.len(), MAX_CI_CHECKS);
        assert_eq!(tally2.running, 7);

        let recorded = lock(&paths).clone();
        for shown_id in 3..=7u64 {
            let run_path = format!("/repos/o/r/actions/runs/{shown_id}");
            assert!(
                recorded.iter().any(|(p, _)| p == &run_path),
                "displayed check run {shown_id} must stay hot at 30s: {recorded:?}"
            );
        }
        for hidden_id in [1u64, 2] {
            let run_path = format!("/repos/o/r/actions/runs/{hidden_id}");
            assert!(
                !recorded.iter().any(|(p, _)| p == &run_path),
                "non-displayed check run {hidden_id} must not be hot at 30s: {recorded:?}"
            );
        }
    }

    #[test]
    fn background_followed_workflow_fetches_jobs_promptly_when_opened() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let (client, _, _, paths) = MockGitHub::build(move |path, _, n| {
            let etag = format!("\"e{n}\"");
            if path.ends_with("/jobs?per_page=100") {
                return ok_json(
                    &etag,
                    4900,
                    json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 1,
                            "name": "build",
                            "status": "in_progress",
                            "run_attempt": 1
                        }]
                    }),
                );
            }
            ok_json(
                &etag,
                4900,
                json!({
                    "name": "CI",
                    "head_branch": "main",
                    "head_sha": "aaaa1111",
                    "run_attempt": 1,
                    "status": "in_progress",
                    "conclusion": null,
                    "event": "push",
                    "pull_requests": [],
                    "html_url": "https://github.com/o/r/actions/runs/88",
                    "updated_at": "2026-01-01T00:00:00Z"
                }),
            )
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));

        // 10 background-followed workflows (scaled interval = 120s).
        let mentions: Vec<Mention> = (81..=90u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            })
            .collect();
        for m in &mentions {
            let (_, tally) =
                poller.select_tallied_background(vec![m.clone()], Some(0), clock.unix_ms());
            assert_eq!(tally.running, 1);
        }
        assert!(
            !lock(&paths).iter().any(|(p, _)| p.contains("/jobs")),
            "background-only polling must skip /jobs"
        );

        // Only 5s later (well below both STATUS_REFRESH=25s and scaled=120s),
        // the user opens run 88's page: it must fetch /jobs immediately!
        clock.advance(Duration::from_secs(5));
        let cards = poller.select_and_build(vec![mentions[7].clone()], Some(0), clock.unix_ms());
        assert_eq!(cards[0].status, TranscriptCiCheckStatus::Running);
        assert_eq!(
            cards[0].jobs.len(),
            1,
            "opening a background-followed workflow must fetch /jobs promptly"
        );
        assert!(lock(&paths)
            .iter()
            .any(|(p, _)| p.starts_with("/repos/o/r/actions/runs/88/jobs")));
    }

    #[test]
    fn an_open_check_that_was_never_answered_is_asked_before_the_background() {
        let asked = Instant::now();
        let now = asked + STALE_ANSWER;
        let slot = |run_id| {
            let mention = Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: 0,
                position: 0,
            };
            let mut slot = CheckSlot::new(&mention.key, &mention, now);
            slot.attempted = Some(asked);
            slot
        };
        // The first request for the open page's check failed.
        let mut open = slot(1);
        open.opened_at = Some(now);
        open.opened_seq = 7;
        // Its jobs are not what puts it first.
        open.jobs_skipped_for_background = false;
        let never_answered = slot(2);
        let mut expired = slot(3);
        expired.confirmed = Some(asked);

        let summary = ActiveWantedSummary {
            active_wanted: 3,
            hottest_open_seq: Some(7),
            hot_count: 1,
        };
        for background in [&never_answered, &expired] {
            assert!(summary.pick_key(now, &open) < summary.pick_key(now, background));
        }
    }

    #[test]
    fn five_hot_changing_workflows_do_not_starve_background_checks() {
        let t0 = 1_765_000_000_000u64;
        let clock = FakeClock::new(t0);
        let hot_refreshes: Arc<Mutex<HashMap<u64, Vec<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let hot_refreshes_c = Arc::clone(&hot_refreshes);
        let clock_c = Arc::clone(&clock);

        let (client, _, _, _) = MockGitHub::build(move |path, inm, n| {
            let elapsed_secs = (clock_c.unix_ms() - t0) / 1000;
            if let Some(rest) = path.strip_prefix("/repos/o/r/actions/runs/") {
                if let Some(id_str) = rest.strip_suffix("/jobs?per_page=100") {
                    if let Ok(run_id) = id_str.parse::<u64>() {
                        lock(&hot_refreshes_c)
                            .entry(run_id)
                            .or_default()
                            .push(elapsed_secs);
                    }
                    let etag = format!("\"jobs-{n}\"");
                    return ok_json(
                        &etag,
                        4900,
                        json!({
                            "total_count": 1,
                            "jobs": [{
                                "id": 1,
                                "name": "build",
                                "status": "in_progress",
                                "run_attempt": 1
                            }]
                        }),
                    );
                }
                if let Ok(run_id) = rest.parse::<u64>() {
                    // Hot runs (1..=5) return 304 on run meta + 200 on /jobs
                    // (2 calls/poll, 1 paid). Background runs (101..=105)
                    // return 200 paid on run meta (worst-case paid bg).
                    if run_id <= 5 && inm.is_some() {
                        return not_modified("\"hot-meta\"", 4900);
                    }
                    let etag = if run_id <= 5 {
                        "\"hot-meta\"".to_owned()
                    } else {
                        format!("\"bg-{run_id}-{n}\"")
                    };
                    return ok_json(
                        &etag,
                        4900,
                        json!({
                            "name": "CI",
                            "head_branch": "main",
                            "head_sha": "aaaa1111",
                            "run_attempt": 1,
                            "status": "in_progress",
                            "conclusion": null,
                            "event": "push",
                            "pull_requests": [],
                            "html_url": format!("https://github.com/o/r/actions/runs/{run_id}"),
                            "updated_at": "2026-01-01T00:00:00Z"
                        }),
                    );
                }
            }
            panic!("unexpected GitHub path: {path}");
        });
        let poller = Arc::new(CiPoller::new(client, clock.clone(), false));

        let hot_mentions: Vec<Mention> = (1..=5u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0 + run_id * 1000,
                position: run_id as usize,
            })
            .collect();
        let bg_mentions: Vec<Mention> = (101..=105u64)
            .map(|run_id| Mention {
                key: CheckKey::WorkflowRun {
                    repo: "o/r".to_owned(),
                    run_id,
                },
                head_sha: None,
                updated_ms: t0,
                position: 1,
            })
            .collect();

        // The last background run is first listed when the burst is long used up, and must
        // have an answer a minute later.
        let late_from = |idx: usize| if idx == 4 { 120u64 } else { 0 };

        // Simulate 35 minutes (2100s) in 5s steps with the real metered budget.
        for step in 0..=420u64 {
            if step > 0 {
                clock.advance(Duration::from_secs(5));
            }
            let now_ms = clock.unix_ms();
            let (hot_cards, hot_tally) =
                poller.select_tallied(hot_mentions.clone(), Some(0), now_ms);
            assert_eq!(hot_cards.len(), MAX_CI_CHECKS);
            assert_eq!(
                hot_tally.running,
                5,
                "step {step} ({}s): hot checks must stay running",
                step * 5
            );
            assert_eq!(
                hot_tally.unresolved,
                0,
                "step {step} ({}s): hot checks must not degrade to unknown",
                step * 5
            );
            for (idx, m) in bg_mentions.iter().enumerate() {
                if step < late_from(idx) {
                    continue;
                }
                let (bg_cards, bg_tally) =
                    poller.select_tallied_background(vec![m.clone()], Some(0), now_ms);
                if idx == 4 && step < late_from(idx) + 12 {
                    continue;
                }
                assert_eq!(
                    bg_cards[0].status,
                    TranscriptCiCheckStatus::Running,
                    "step {step} ({}s): background run {} passed its validity window",
                    step * 5,
                    101 + idx
                );
                assert_eq!(
                    bg_tally.running,
                    1,
                    "step {step} ({}s): background run {} must report 1 running check",
                    step * 5,
                    101 + idx
                );
                assert_eq!(
                    bg_tally.unresolved,
                    0,
                    "step {step} ({}s): background run {} must not be unresolved",
                    step * 5,
                    101 + idx
                );
            }
        }

        let recorded = lock(&hot_refreshes);
        for run_id in 1..=5u64 {
            let times = recorded
                .get(&run_id)
                .expect("hot run must have been refreshed");
            assert!(
                times.len() >= 30,
                "hot run {run_id} should refresh regularly over 35m, got {}",
                times.len()
            );
            let max_gap = times
                .windows(2)
                .map(|w| w[1].saturating_sub(w[0]))
                .max()
                .unwrap_or(u64::MAX);
            assert!(
                max_gap <= 75,
                "hot run {run_id} max refresh gap {max_gap}s exceeded 75s bound (STALE_ANSWER = 90s)"
            );
        }
    }
}
