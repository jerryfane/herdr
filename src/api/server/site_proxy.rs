//! Server-side local loopback site proxy (`herdr#1056`).
//!
//! Serves `site.list`, `site.open_port`, `site.http`, `site.http.stream`,
//! `site.ws.open`, and `site.close` on API worker threads. Process and socket
//! discovery never runs on the app main loop, and background polling runs only
//! while at least one client subscribes to `site.list_changed`.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;

use crate::api::event_hub::EventHub;
use crate::api::schema::{
    ErrorBody, ErrorResponse, EventData, EventEnvelope, EventKind, Method, Request, ResponseResult,
    SiteCloseParams, SiteHeader, SiteHttpParams, SiteHttpResponse, SiteHttpStreamEvent,
    SiteHttpStreamInput, SiteHttpStreamParams, SiteInfo, SiteListParams, SiteOpenPortParams,
    SitePaneQueryParams, SitePaneTarget, SiteScheme, SiteSource, SiteWsFrame, SiteWsOpenParams,
    SuccessResponse,
};
use crate::api::transport::ApiStream;
use crate::api::ApiRequestSender;
use crate::platform::{self, LoopbackListener, PaneSiteQuery};

use super::stream_read::{begin_channel_reads, end_channel_reads, LineReader};
use super::{
    dispatch_to_app_with_timeout, error_response_json, write_json_line,
    write_json_line_allow_disconnect, APP_RESPONSE_TIMEOUT,
};

const MAX_HTTP_PER_PANE: usize = 16;
const MAX_HTTP_PER_SERVER: usize = 64;
const MAX_WS_PER_PANE: usize = 4;
const MAX_WS_PER_SERVER: usize = 16;
/// Server-wide aggregate cap on buffered in-flight request/response bodies
/// across all concurrent `site.http` / `site.http.stream` calls (audit #5).
const MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;

const MAX_REQUEST_BODY_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_HTTP_MAX_BODY_BYTES: usize = 1024 * 1024;
const HARD_HTTP_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_STREAM_MAX_BODY_BYTES: usize = 25 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_WS_LINE_BYTES: usize = 6 * 1024 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_TRAILER_LINES: usize = 64;
const MAX_TRAILER_BYTES: usize = 16 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_REQ_BODY_TIMEOUT: Duration = Duration::from_secs(60);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const WS_POLL_STEP: Duration = Duration::from_millis(100);
const WS_REVERIFY_INTERVAL: Duration = Duration::from_secs(1);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Copy)]
struct ProxyTimeouts {
    connect: Duration,
    header_total: Duration,
    http_body_total: Duration,
    stream_req_body_total: Duration,
    ws_idle: Duration,
    ws_reverify: Duration,
    poll_step: Duration,
}

impl Default for ProxyTimeouts {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            header_total: HEADER_READ_TIMEOUT,
            http_body_total: HTTP_BODY_TIMEOUT,
            stream_req_body_total: STREAM_REQ_BODY_TIMEOUT,
            ws_idle: WS_IDLE_TIMEOUT,
            ws_reverify: WS_REVERIFY_INTERVAL,
            poll_step: WS_POLL_STEP,
        }
    }
}

/// Live revocation/authorization check called on active streams.
/// Returns `Some((code, message))` to terminate the tunnel immediately.
pub(crate) type SiteStreamGuard<'a> = &'a mut dyn FnMut(bool) -> Option<(String, String)>;

#[derive(Debug, Clone)]
struct SiteRecord {
    id: String,
    pane_id: String,
    addr: IpAddr,
    port: u16,
    pid: Option<u32>,
    start_time_token: Option<u64>,
    process: Option<String>,
    started_unix_ms: u64,
    source: SiteSource,
}

impl SiteRecord {
    fn to_info(&self) -> SiteInfo {
        SiteInfo {
            id: self.id.clone(),
            pane_id: self.pane_id.clone(),
            port: self.port,
            scheme: SiteScheme::Http,
            host_label: format!("localhost:{}", self.port),
            pid: self.pid,
            process: self.process.clone(),
            started_unix_ms: self.started_unix_ms,
            source: self.source,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SiteKey {
    Discovered {
        pane_id: String,
        pid: u32,
        start_time_token: u64,
        addr: IpAddr,
        port: u16,
    },
    OwnerPort {
        pane_id: String,
        port: u16,
    },
}

#[derive(Default)]
struct RegistryState {
    revision: u64,
    by_id: HashMap<String, SiteRecord>,
    id_by_key: HashMap<SiteKey, String>,
    owner_ports: HashMap<(String, u16), String>,
    tunnels: HashMap<String, Vec<Arc<AtomicBool>>>,
    http_per_pane: HashMap<String, usize>,
    http_total: usize,
    ws_per_pane: HashMap<String, usize>,
    ws_total: usize,
    inflight_body_bytes: usize,
}

pub(crate) struct SiteRegistry {
    state: Mutex<RegistryState>,
    max_inflight_body_bytes: usize,
}

/// Ports herdr itself listens on. No site may ever be one of them.
fn herdr_ports() -> std::collections::HashSet<u16> {
    let ports = platform::own_listening_ports();
    #[cfg(test)]
    let ports = &ports - &TEST_SITE_PORTS.lock().unwrap();
    ports
}

/// Ports of the pretend sites tests serve from herdr's own process.
#[cfg(test)]
static TEST_SITE_PORTS: LazyLock<Mutex<std::collections::HashSet<u16>>> =
    LazyLock::new(Default::default);

/// A listener that stands for a site of another process.
#[cfg(test)]
pub(crate) fn test_site_listener() -> std::net::TcpListener {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a pretend site");
    let port = listener.local_addr().unwrap().port();
    TEST_SITE_PORTS.lock().unwrap().insert(port);
    listener
}

static GLOBAL_REGISTRY: LazyLock<SiteRegistry> = LazyLock::new(SiteRegistry::new);

pub(crate) fn global_registry() -> &'static SiteRegistry {
    &GLOBAL_REGISTRY
}

impl SiteRegistry {
    pub(crate) fn new() -> Self {
        Self::with_max_inflight_body_bytes(MAX_INFLIGHT_BODY_BYTES)
    }

    fn with_max_inflight_body_bytes(max_inflight_body_bytes: usize) -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
            max_inflight_body_bytes,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RegistryState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn next_site_id() -> String {
        let mut bytes = [0u8; 16];
        if getrandom::getrandom(&mut bytes).is_err() {
            static FALLBACK: AtomicU64 = AtomicU64::new(1);
            let n = FALLBACK.fetch_add(1, Ordering::Relaxed);
            return format!("site_{n:032x}");
        }
        let mut out = String::with_capacity(5 + 32);
        out.push_str("site_");
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Reconcile discovered listeners for `pane_id`, keeping stable IDs for
    /// still-live listeners and invalidating departed ones (and cancelling their
    /// active tunnels).
    fn sync_pane_discovered(
        &self,
        pane_id: &str,
        listeners: Vec<LoopbackListener>,
    ) -> (Vec<SiteInfo>, u64) {
        let now = now_unix_ms();
        let mut guard = self.lock();
        let mut live_keys = HashSet::new();
        let mut changed = false;

        for listener in listeners {
            if !listener.addr.is_loopback() || listener.port == 0 {
                continue;
            }
            let key = SiteKey::Discovered {
                pane_id: pane_id.to_string(),
                pid: listener.pid,
                start_time_token: listener.start_time_token,
                addr: listener.addr,
                port: listener.port,
            };
            live_keys.insert(key.clone());
            if let Some(existing_id) = guard.id_by_key.get(&key).cloned() {
                if let Some(rec) = guard.by_id.get_mut(&existing_id) {
                    rec.process = listener.process_name;
                    rec.source = listener.source;
                }
            } else {
                let id = Self::next_site_id();
                let record = SiteRecord {
                    id: id.clone(),
                    pane_id: pane_id.to_string(),
                    addr: listener.addr,
                    port: listener.port,
                    pid: Some(listener.pid),
                    start_time_token: Some(listener.start_time_token),
                    process: listener.process_name,
                    started_unix_ms: now,
                    source: listener.source,
                };
                guard.by_id.insert(id.clone(), record);
                guard.id_by_key.insert(key, id);
                changed = true;
            }
        }

        // Remove stale discovered entries for this pane.
        let stale_keys: Vec<(SiteKey, String)> = guard
            .id_by_key
            .iter()
            .filter_map(|(k, id)| match k {
                SiteKey::Discovered { pane_id: p, .. }
                    if p == pane_id && !live_keys.contains(k) =>
                {
                    Some((k.clone(), id.clone()))
                }
                _ => None,
            })
            .collect();
        for (key, id) in stale_keys {
            guard.id_by_key.remove(&key);
            guard.by_id.remove(&id);
            cancel_tunnels_locked(&mut guard, &id);
            changed = true;
        }

        if changed {
            guard.revision = guard.revision.saturating_add(1);
        }

        let mut sites: Vec<SiteInfo> = guard
            .by_id
            .values()
            .filter(|rec| rec.pane_id == pane_id)
            .map(SiteRecord::to_info)
            .collect();
        sites.sort_by_key(|s| (s.port, s.pid.unwrap_or(0)));
        (sites, guard.revision)
    }

    pub(crate) fn open_owner_port(
        &self,
        pane_id: &str,
        port: u16,
    ) -> Result<(SiteInfo, u64), (&'static str, String)> {
        if port == 0 {
            return Err(("site_port_forbidden", "port 0 is not allowed".into()));
        }
        if herdr_ports().contains(&port) {
            return Err((
                "site_port_forbidden",
                format!("port {port} belongs to herdr itself and cannot be opened"),
            ));
        }
        let mut guard = self.lock();
        if let Some(existing_id) = guard.owner_ports.get(&(pane_id.to_string(), port)).cloned() {
            if let Some(rec) = guard.by_id.get(&existing_id) {
                return Ok((rec.to_info(), guard.revision));
            }
        }
        let id = Self::next_site_id();
        let rec = SiteRecord {
            id: id.clone(),
            pane_id: pane_id.to_string(),
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            pid: None,
            start_time_token: None,
            process: None,
            started_unix_ms: now_unix_ms(),
            source: SiteSource::OwnerPort,
        };
        let info = rec.to_info();
        guard.by_id.insert(id.clone(), rec);
        guard.id_by_key.insert(
            SiteKey::OwnerPort {
                pane_id: pane_id.to_string(),
                port,
            },
            id.clone(),
        );
        guard.owner_ports.insert((pane_id.to_string(), port), id);
        guard.revision = guard.revision.saturating_add(1);
        Ok((info, guard.revision))
    }

    pub(crate) fn close_site(&self, pane_id: &str, site_id: &str) -> u64 {
        let mut guard = self.lock();
        let belongs = guard
            .by_id
            .get(site_id)
            .is_some_and(|rec| rec.pane_id == pane_id);
        let closed = if belongs {
            cancel_tunnels_locked(&mut guard, site_id)
        } else {
            0
        };
        if let Some(rec) = guard.by_id.get(site_id).cloned() {
            if rec.pane_id == pane_id && rec.source == SiteSource::OwnerPort {
                guard.by_id.remove(site_id);
                guard.owner_ports.remove(&(pane_id.to_string(), rec.port));
                guard.id_by_key.remove(&SiteKey::OwnerPort {
                    pane_id: pane_id.to_string(),
                    port: rec.port,
                });
                guard.revision = guard.revision.saturating_add(1);
            }
        }
        closed
    }

    /// Remove all site records (discovered and `owner_port`) for `pane_id` and
    /// cancel all active HTTP/WS tunnels for that pane.
    pub(crate) fn close_pane(&self, pane_id: &str) -> u64 {
        let mut guard = self.lock();
        let site_ids: Vec<String> = guard
            .by_id
            .iter()
            .filter(|(_, rec)| rec.pane_id == pane_id)
            .map(|(id, _)| id.clone())
            .collect();
        let mut closed = 0u64;
        let mut removed_any = false;
        for site_id in site_ids {
            if let Some(rec) = guard.by_id.remove(&site_id) {
                removed_any = true;
                if let (Some(pid), Some(start)) = (rec.pid, rec.start_time_token) {
                    guard.id_by_key.remove(&SiteKey::Discovered {
                        pane_id: rec.pane_id.clone(),
                        pid,
                        start_time_token: start,
                        addr: rec.addr,
                        port: rec.port,
                    });
                }
                if rec.source == SiteSource::OwnerPort {
                    guard.owner_ports.remove(&(rec.pane_id.clone(), rec.port));
                    guard.id_by_key.remove(&SiteKey::OwnerPort {
                        pane_id: rec.pane_id,
                        port: rec.port,
                    });
                }
            }
            closed += cancel_tunnels_locked(&mut guard, &site_id);
        }
        let prev_owner_len = guard.owner_ports.len();
        guard.owner_ports.retain(|(p, _), _| p != pane_id);
        let prev_key_len = guard.id_by_key.len();
        guard.id_by_key.retain(|k, _| match k {
            SiteKey::Discovered { pane_id: p, .. } | SiteKey::OwnerPort { pane_id: p, .. } => {
                p != pane_id
            }
        });
        if removed_any
            || guard.owner_ports.len() != prev_owner_len
            || guard.id_by_key.len() != prev_key_len
        {
            guard.revision = guard.revision.saturating_add(1);
        }
        closed
    }

    fn lookup_site(&self, pane_id: &str, site_id: &str) -> Option<SiteRecord> {
        let guard = self.lock();
        guard
            .by_id
            .get(site_id)
            .filter(|rec| rec.pane_id == pane_id)
            .cloned()
    }

    fn invalidate_site(&self, site_id: &str) {
        let mut guard = self.lock();
        if let Some(rec) = guard.by_id.remove(site_id) {
            if let (Some(pid), Some(start)) = (rec.pid, rec.start_time_token) {
                guard.id_by_key.remove(&SiteKey::Discovered {
                    pane_id: rec.pane_id.clone(),
                    pid,
                    start_time_token: start,
                    addr: rec.addr,
                    port: rec.port,
                });
            }
            if rec.source == SiteSource::OwnerPort {
                guard.owner_ports.remove(&(rec.pane_id, rec.port));
            }
            cancel_tunnels_locked(&mut guard, site_id);
            guard.revision = guard.revision.saturating_add(1);
        }
    }

    fn acquire_tunnel(
        &self,
        pane_id: &str,
        site_id: &str,
        is_ws: bool,
    ) -> Result<TunnelLease<'_>, (&'static str, String)> {
        let mut guard = self.lock();
        if is_ws {
            let pane_count = guard.ws_per_pane.get(pane_id).copied().unwrap_or(0);
            if pane_count >= MAX_WS_PER_PANE || guard.ws_total >= MAX_WS_PER_SERVER {
                return Err((
                    "site_limit_exceeded",
                    "too many concurrent WebSocket tunnels for this site".into(),
                ));
            }
            *guard.ws_per_pane.entry(pane_id.to_string()).or_insert(0) += 1;
            guard.ws_total += 1;
        } else {
            let pane_count = guard.http_per_pane.get(pane_id).copied().unwrap_or(0);
            if pane_count >= MAX_HTTP_PER_PANE || guard.http_total >= MAX_HTTP_PER_SERVER {
                return Err((
                    "site_limit_exceeded",
                    "too many concurrent HTTP requests for this site".into(),
                ));
            }
            *guard.http_per_pane.entry(pane_id.to_string()).or_insert(0) += 1;
            guard.http_total += 1;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        guard
            .tunnels
            .entry(site_id.to_string())
            .or_default()
            .push(cancel.clone());
        Ok(TunnelLease {
            registry: self,
            pane_id: pane_id.to_string(),
            site_id: site_id.to_string(),
            is_ws,
            cancel,
        })
    }

    fn reserve_body_bytes(
        &self,
        bytes: usize,
    ) -> Result<BodyMemoryLease<'_>, (&'static str, String)> {
        let mut guard = self.lock();
        if guard.inflight_body_bytes.saturating_add(bytes) > self.max_inflight_body_bytes {
            return Err((
                "site_limit_exceeded",
                "aggregate in-flight site proxy memory cap reached".into(),
            ));
        }
        guard.inflight_body_bytes += bytes;
        Ok(BodyMemoryLease {
            registry: self,
            bytes,
        })
    }
}

struct BodyMemoryLease<'a> {
    registry: &'a SiteRegistry,
    bytes: usize,
}

impl BodyMemoryLease<'_> {
    fn grow(&mut self, additional: usize) -> Result<(), (&'static str, String)> {
        if additional == 0 {
            return Ok(());
        }
        let mut guard = self.registry.lock();
        if guard.inflight_body_bytes.saturating_add(additional)
            > self.registry.max_inflight_body_bytes
        {
            return Err((
                "site_limit_exceeded",
                "aggregate in-flight site proxy memory cap reached".into(),
            ));
        }
        guard.inflight_body_bytes += additional;
        self.bytes = self.bytes.saturating_add(additional);
        Ok(())
    }
}

impl Drop for BodyMemoryLease<'_> {
    fn drop(&mut self) {
        let mut guard = self.registry.lock();
        guard.inflight_body_bytes = guard.inflight_body_bytes.saturating_sub(self.bytes);
    }
}

fn cancel_tunnels_locked(state: &mut RegistryState, site_id: &str) -> u64 {
    let Some(list) = state.tunnels.remove(site_id) else {
        return 0;
    };
    let mut count = 0u64;
    for flag in list {
        if !flag.swap(true, Ordering::SeqCst) {
            count += 1;
        }
    }
    count
}

struct TunnelLease<'a> {
    registry: &'a SiteRegistry,
    pane_id: String,
    site_id: String,
    is_ws: bool,
    cancel: Arc<AtomicBool>,
}

impl TunnelLease<'_> {
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

impl Drop for TunnelLease<'_> {
    fn drop(&mut self) {
        let mut guard = self.registry.lock();
        if self.is_ws {
            if let Some(count) = guard.ws_per_pane.get_mut(&self.pane_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.ws_per_pane.remove(&self.pane_id);
                }
            }
            guard.ws_total = guard.ws_total.saturating_sub(1);
        } else {
            if let Some(count) = guard.http_per_pane.get_mut(&self.pane_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.http_per_pane.remove(&self.pane_id);
                }
            }
            guard.http_total = guard.http_total.saturating_sub(1);
        }
        if let Some(list) = guard.tunnels.get_mut(&self.site_id) {
            list.retain(|f| !Arc::ptr_eq(f, &self.cancel));
            if list.is_empty() {
                guard.tunnels.remove(&self.site_id);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Zero-idle-work background watcher for `site.list_changed`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum WatchFilter {
    None,
    All,
    Only(HashSet<String>),
}

#[derive(Default)]
struct WatchInterestState {
    all_panes: usize,
    by_pane: HashMap<String, usize>,
}

impl WatchInterestState {
    fn add(&mut self, pane_id: Option<&str>) {
        match pane_id {
            Some(p) => *self.by_pane.entry(p.to_string()).or_insert(0) += 1,
            None => self.all_panes += 1,
        }
    }

    fn remove(&mut self, pane_id: Option<&str>) {
        match pane_id {
            Some(p) => {
                if let Some(count) = self.by_pane.get_mut(p) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.by_pane.remove(p);
                    }
                }
            }
            None => self.all_panes = self.all_panes.saturating_sub(1),
        }
    }

    fn filter(&self) -> WatchFilter {
        if self.all_panes > 0 {
            WatchFilter::All
        } else if self.by_pane.is_empty() {
            WatchFilter::None
        } else {
            WatchFilter::Only(self.by_pane.keys().cloned().collect())
        }
    }
}

static SITE_WATCH_SUBSCRIBERS: AtomicUsize = AtomicUsize::new(0);
static SITE_WATCH_STATE: LazyLock<Mutex<WatchInterestState>> =
    LazyLock::new(|| Mutex::new(WatchInterestState::default()));
static WATCHER_WAKE: LazyLock<(Mutex<bool>, Condvar)> =
    LazyLock::new(|| (Mutex::new(false), Condvar::new()));
static WATCHER_STARTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn site_watch_subscribed() -> bool {
    SITE_WATCH_SUBSCRIBERS.load(Ordering::Relaxed) > 0
}

fn current_watch_filter() -> WatchFilter {
    SITE_WATCH_STATE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .filter()
}

pub(crate) struct SiteWatchInterest {
    pane_id: Option<String>,
}

impl SiteWatchInterest {
    pub(crate) fn new(pane_id: Option<String>) -> Self {
        {
            let mut state = SITE_WATCH_STATE.lock().unwrap_or_else(|p| p.into_inner());
            state.add(pane_id.as_deref());
        }
        SITE_WATCH_SUBSCRIBERS.fetch_add(1, Ordering::SeqCst);
        let (lock, cvar) = &*WATCHER_WAKE;
        let mut active = lock.lock().unwrap_or_else(|p| p.into_inner());
        *active = true;
        cvar.notify_all();
        Self { pane_id }
    }
}

impl Drop for SiteWatchInterest {
    fn drop(&mut self) {
        {
            let mut state = SITE_WATCH_STATE.lock().unwrap_or_else(|p| p.into_inner());
            state.remove(self.pane_id.as_deref());
        }
        SITE_WATCH_SUBSCRIBERS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Scans `targets` against `registry` using a single batch discovery snapshot
/// instead of scanning the OS process/socket table once per pane.
fn scan_panes_once<F>(
    registry: &SiteRegistry,
    targets: &[SitePaneTarget],
    socket_path: &str,
    mut discover_batch: F,
) -> Vec<(String, Vec<SiteInfo>, u64)>
where
    F: FnMut(&[PaneSiteQuery<'_>]) -> Vec<Vec<LoopbackListener>>,
{
    if targets.is_empty() {
        return Vec::new();
    }
    let queries: Vec<PaneSiteQuery<'_>> = targets
        .iter()
        .map(|target| PaneSiteQuery {
            pane_root_pid: target.shell_pid,
            site_token: target.site_token.as_deref(),
            socket_path: Some(socket_path),
        })
        .collect();
    let discovered_per_pane = discover_batch(&queries);
    let mut out = Vec::with_capacity(targets.len());
    let mut iter = discovered_per_pane.into_iter();
    for target in targets {
        let discovered = iter.next().unwrap_or_default();
        let (sites, revision) = registry.sync_pane_discovered(&target.pane_id, discovered);
        out.push((target.pane_id.clone(), sites, revision));
    }
    out
}

fn filter_targets_for_watch(
    targets: Vec<SitePaneTarget>,
    filter: &WatchFilter,
) -> Vec<SitePaneTarget> {
    match filter {
        WatchFilter::None => Vec::new(),
        WatchFilter::All => targets,
        WatchFilter::Only(panes) => targets
            .into_iter()
            .filter(|t| panes.contains(&t.pane_id))
            .collect(),
    }
}

pub(crate) fn ensure_site_watcher_started(
    api_tx: ApiRequestSender,
    event_hub: EventHub,
    running: Arc<AtomicBool>,
) {
    if WATCHER_STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let _ = crate::thread_spawn::spawn_named("site-watcher", move || {
        let mut last_snapshots: HashMap<String, Vec<(u16, Option<u32>, SiteSource)>> =
            HashMap::new();
        while running.load(Ordering::Relaxed) {
            let filter = current_watch_filter();
            if filter == WatchFilter::None {
                // Park completely when nobody has a browser tab open: ZERO scans.
                let (lock, cvar) = &*WATCHER_WAKE;
                let mut active = lock.lock().unwrap_or_else(|p| p.into_inner());
                while !site_watch_subscribed() && running.load(Ordering::Relaxed) {
                    *active = false;
                    let (guard, _) = cvar
                        .wait_timeout(active, Duration::from_secs(5))
                        .unwrap_or_else(|p| p.into_inner());
                    active = guard;
                }
                continue;
            }

            if let Ok(targets) = query_pane_targets(&api_tx, None) {
                let targets = filter_targets_for_watch(targets, &filter);
                let socket_path = crate::api::socket_path().to_string_lossy().into_owned();
                let scanned = scan_panes_once(
                    global_registry(),
                    &targets,
                    &socket_path,
                    platform::discover_panes_loopback_listeners,
                );
                for (pane_id, sites, revision) in scanned {
                    let sig: Vec<(u16, Option<u32>, SiteSource)> =
                        sites.iter().map(|s| (s.port, s.pid, s.source)).collect();
                    let changed = last_snapshots.get(&pane_id) != Some(&sig);
                    if changed {
                        let had_prev = last_snapshots.insert(pane_id.clone(), sig).is_some();
                        if had_prev {
                            event_hub.push(EventEnvelope {
                                event: EventKind::SiteListChanged,
                                data: EventData::SiteListChanged { pane_id, revision },
                            });
                        }
                    }
                }
            }

            std::thread::sleep(WATCH_POLL_INTERVAL);
        }
        WATCHER_STARTED.store(false, Ordering::SeqCst);
    });
}

// ---------------------------------------------------------------------------
// Public API handlers
// ---------------------------------------------------------------------------

pub(crate) fn handle_site_list(
    request_id: String,
    params: SiteListParams,
    api_tx: &ApiRequestSender,
) -> String {
    let targets = match query_pane_targets(api_tx, params.target.as_deref()) {
        Ok(targets) => targets,
        Err((code, msg)) => return error_response_json(request_id, code, msg),
    };
    let socket_path = crate::api::socket_path().to_string_lossy().into_owned();
    let scanned = scan_panes_once(
        global_registry(),
        &targets,
        &socket_path,
        platform::discover_panes_loopback_listeners,
    );
    let mut all_sites = Vec::new();
    let mut revision = 0u64;
    for (_, sites, rev) in scanned {
        all_sites.extend(sites);
        revision = revision.max(rev);
    }
    serde_json::to_string(&SuccessResponse {
        id: request_id,
        result: ResponseResult::Sites {
            sites: all_sites,
            revision,
        },
    })
    .unwrap_or_else(|_| "{}".to_string())
}

pub(crate) fn handle_site_open_port(
    request_id: String,
    params: SiteOpenPortParams,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
) -> String {
    let targets = match query_pane_targets(api_tx, Some(&params.pane_id)) {
        Ok(targets) if !targets.is_empty() => targets,
        Ok(_) => {
            return error_response_json(request_id, "pane_not_found", "pane not found".to_string())
        }
        Err((code, msg)) => return error_response_json(request_id, code, msg),
    };
    let pane_id = &targets[0].pane_id;
    match global_registry().open_owner_port(pane_id, params.port) {
        Ok((site, revision)) => {
            event_hub.push(EventEnvelope {
                event: EventKind::SiteListChanged,
                data: EventData::SiteListChanged {
                    pane_id: pane_id.clone(),
                    revision,
                },
            });
            serde_json::to_string(&SuccessResponse {
                id: request_id,
                result: ResponseResult::SiteOpened { site, revision },
            })
            .unwrap_or_else(|_| "{}".to_string())
        }
        Err((code, msg)) => error_response_json(request_id, code, msg),
    }
}

pub(crate) fn handle_site_close(
    request_id: String,
    params: SiteCloseParams,
    event_hub: &EventHub,
) -> String {
    let closed_tunnels = global_registry().close_site(&params.pane_id, &params.site_id);
    let rev = global_registry().lock().revision;
    event_hub.push(EventEnvelope {
        event: EventKind::SiteListChanged,
        data: EventData::SiteListChanged {
            pane_id: params.pane_id,
            revision: rev,
        },
    });
    serde_json::to_string(&SuccessResponse {
        id: request_id,
        result: ResponseResult::SiteClosed { closed_tunnels },
    })
    .unwrap_or_else(|_| "{}".to_string())
}

pub(crate) fn handle_site_http(
    request_id: String,
    params: SiteHttpParams,
    api_tx: &ApiRequestSender,
    running: &AtomicBool,
    mut guard: Option<SiteStreamGuard<'_>>,
) -> String {
    match execute_site_http_with_timeouts(
        global_registry(),
        &params,
        |pane_id| query_single_pane(api_tx, pane_id),
        running,
        &mut guard,
        ProxyTimeouts::default(),
    ) {
        Ok(resp) => serde_json::to_string(&SuccessResponse {
            id: request_id,
            result: ResponseResult::SiteHttp(resp),
        })
        .unwrap_or_else(|_| "{}".to_string()),
        Err((code, msg)) => error_response_json(request_id, code, msg),
    }
}

pub(crate) fn serve_site_http_stream(
    mut stream: ApiStream,
    request_id: String,
    params: SiteHttpStreamParams,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    guard: Option<SiteStreamGuard<'_>>,
) -> std::io::Result<()> {
    serve_site_http_stream_ref(&mut stream, request_id, params, api_tx, running, guard)
}

pub(crate) fn serve_site_http_stream_ref(
    stream: &mut ApiStream,
    request_id: String,
    params: SiteHttpStreamParams,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    mut guard: Option<SiteStreamGuard<'_>>,
) -> std::io::Result<()> {
    serve_site_http_stream_with(
        global_registry(),
        stream,
        request_id,
        params,
        |pane_id| query_single_pane(api_tx, pane_id),
        running,
        &mut guard,
    )
}

pub(crate) fn serve_site_ws(
    mut stream: ApiStream,
    request_id: String,
    params: SiteWsOpenParams,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    guard: Option<SiteStreamGuard<'_>>,
) -> std::io::Result<()> {
    serve_site_ws_ref(&mut stream, request_id, params, api_tx, running, guard)
}

pub(crate) fn serve_site_ws_ref(
    stream: &mut ApiStream,
    request_id: String,
    params: SiteWsOpenParams,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    mut guard: Option<SiteStreamGuard<'_>>,
) -> std::io::Result<()> {
    serve_site_ws_with(
        global_registry(),
        stream,
        request_id,
        params,
        |pane_id| query_single_pane(api_tx, pane_id),
        running,
        &mut guard,
    )
}

// ---------------------------------------------------------------------------
// Core proxy logic (testable without an app loop)
// ---------------------------------------------------------------------------

fn query_pane_targets(
    api_tx: &ApiRequestSender,
    target: Option<&str>,
) -> Result<Vec<SitePaneTarget>, (&'static str, String)> {
    let raw = dispatch_to_app_with_timeout(
        Request {
            id: "site:pane_query".into(),
            method: Method::SitePaneQuery(SitePaneQueryParams {
                target: target.map(str::to_string),
            }),
        },
        api_tx,
        Some(APP_RESPONSE_TIMEOUT),
    );
    if let Ok(SuccessResponse {
        result: ResponseResult::SitePaneTargets { panes },
        ..
    }) = serde_json::from_str::<SuccessResponse>(&raw)
    {
        return Ok(panes);
    }
    if let Ok(err) = serde_json::from_str::<ErrorResponse>(&raw) {
        let code = match err.error.code.as_str() {
            "pane_not_found" => "pane_not_found",
            "agent_not_found" => "agent_not_found",
            _ => "site_upstream_failed",
        };
        return Err((code, err.error.message));
    }
    Err((
        "site_upstream_failed",
        "failed to resolve target pane".into(),
    ))
}

fn query_single_pane(
    api_tx: &ApiRequestSender,
    pane_id: &str,
) -> Result<SitePaneTarget, (&'static str, String)> {
    let panes = query_pane_targets(api_tx, Some(pane_id))?;
    panes
        .into_iter()
        .next()
        .ok_or(("pane_not_found", "pane not found".into()))
}

fn reverify_and_connect<F>(
    registry: &SiteRegistry,
    pane_id: &str,
    site_id: &str,
    pane_lookup: &F,
    connect_timeout: Duration,
) -> Result<(SiteRecord, TcpStream), (&'static str, String)>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    let Some(record) = registry.lookup_site(pane_id, site_id) else {
        return Err(("site_not_found", "site not found".into()));
    };
    if !record.addr.is_loopback() || record.port == 0 {
        registry.invalidate_site(site_id);
        return Err(("site_not_found", "site target is not loopback".into()));
    }
    if herdr_ports().contains(&record.port) {
        registry.invalidate_site(site_id);
        return Err((
            "site_port_forbidden",
            "target port belongs to herdr itself".into(),
        ));
    }

    let pane = pane_lookup(pane_id)?;
    if record.source != SiteSource::OwnerPort {
        let (Some(pid), Some(start_token)) = (record.pid, record.start_time_token) else {
            registry.invalidate_site(site_id);
            return Err(("site_not_found", "site ownership metadata missing".into()));
        };
        let socket_path = crate::api::socket_path().to_string_lossy().into_owned();
        let query = PaneSiteQuery {
            pane_root_pid: pane.shell_pid,
            site_token: pane.site_token.as_deref(),
            socket_path: Some(socket_path.as_str()),
        };
        if !platform::verify_loopback_listener(&query, pid, start_token, record.addr, record.port) {
            registry.invalidate_site(site_id);
            return Err((
                "site_not_found",
                "site process exited or no longer owns this port".into(),
            ));
        }
    }

    // Dial numeric loopback IP directly; never perform DNS resolution.
    let sock_addr = SocketAddr::new(record.addr, record.port);
    let upstream = TcpStream::connect_timeout(&sock_addr, connect_timeout).map_err(|err| {
        if err.kind() == std::io::ErrorKind::TimedOut {
            (
                "site_upstream_timeout",
                "connect to local site timed out".into(),
            )
        } else {
            (
                "site_upstream_failed",
                format!("failed to connect to local site: {err}"),
            )
        }
    })?;
    Ok((record, upstream))
}

fn validate_http_method(method: &str) -> Result<&str, (&'static str, String)> {
    let trimmed = method.trim();
    if trimmed.is_empty()
        || trimmed.len() > 24
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(("invalid_request", "invalid HTTP method".into()));
    }
    Ok(trimmed)
}

fn validate_http_path(path: &str) -> Result<&str, (&'static str, String)> {
    if !path.starts_with('/') || path.len() > 8192 || path.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err((
            "invalid_request",
            "HTTP path must start with '/' and contain no control characters or spaces".into(),
        ));
    }
    Ok(path)
}

fn is_hop_by_hop_or_forbidden_req_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Validates RFC 7230 header names (strict token bytes) and values (no CR, LF,
/// NUL, or other ASCII control bytes except HTAB) in both request and response
/// directions before any strip-list check.
fn header_safe(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && value.len() <= 16 * 1024
        && name.bytes().all(is_http_token_byte)
        && value
            .bytes()
            .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn write_http_request(
    upstream: &mut TcpStream,
    method: &str,
    path: &str,
    port: u16,
    headers: &[SiteHeader],
    body: &[u8],
) -> Result<(), (&'static str, String)> {
    let mut head = String::with_capacity(256);
    head.push_str(method);
    head.push(' ');
    head.push_str(path);
    head.push_str(" HTTP/1.1\r\n");
    head.push_str(&format!("Host: localhost:{port}\r\n"));
    head.push_str("Connection: close\r\n");
    for h in headers {
        if !header_safe(&h.name, &h.value) {
            continue;
        }
        let lower = h.name.to_ascii_lowercase();
        if is_hop_by_hop_or_forbidden_req_header(&lower) {
            continue;
        }
        head.push_str(&h.name);
        head.push_str(": ");
        head.push_str(&h.value);
        head.push_str("\r\n");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");

    upstream
        .set_write_timeout(Some(HEADER_READ_TIMEOUT))
        .map_err(|e| ("site_upstream_failed", e.to_string()))?;
    upstream
        .write_all(head.as_bytes())
        .and_then(|()| upstream.write_all(body))
        .and_then(|()| upstream.flush())
        .map_err(|e| {
            (
                "site_upstream_failed",
                format!("write to local site failed: {e}"),
            )
        })
}

struct ParsedResponseHead {
    status: u16,
    headers: Vec<SiteHeader>,
    external_redirect: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

fn read_http_response_head(
    reader: &mut BufReader<TcpStream>,
    port: u16,
    cancel: &AtomicBool,
    running: &AtomicBool,
    guard: &mut Option<SiteStreamGuard<'_>>,
    header_timeout: Duration,
    poll_step: Duration,
) -> Result<ParsedResponseHead, (&'static str, String)> {
    let deadline = Instant::now() + header_timeout;
    let step = poll_step.min(header_timeout).max(Duration::from_millis(10));
    let _ = reader.get_ref().set_read_timeout(Some(step));
    let mut remaining_header_bytes = MAX_RESPONSE_HEADER_BYTES;
    let mut line = String::new();

    // Status line (bounded before allocating)
    let n = read_bounded_line_polling(
        reader,
        &mut line,
        remaining_header_bytes,
        cancel,
        running,
        guard,
        Some(deadline),
        "timed out waiting for response headers",
        "response headers exceeded 64 KiB",
    )?;
    if n == 0 {
        return Err((
            "site_upstream_failed",
            "upstream closed before sending headers".into(),
        ));
    }
    remaining_header_bytes = remaining_header_bytes.saturating_sub(n);
    let mut parts = line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let status_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err((
            "site_upstream_failed",
            "upstream did not speak HTTP/1.x".into(),
        ));
    }
    let status = status_str
        .parse::<u16>()
        .map_err(|_| ("site_upstream_failed", "invalid HTTP status code".into()))?;

    let mut headers = Vec::new();
    let mut content_length = None;
    let mut saw_content_length = false;
    let mut saw_transfer_encoding = false;
    let mut chunked = false;
    let mut external_redirect = None;

    loop {
        line.clear();
        let n = read_bounded_line_polling(
            reader,
            &mut line,
            remaining_header_bytes,
            cancel,
            running,
            guard,
            Some(deadline),
            "timed out reading response headers",
            "response headers exceeded 64 KiB",
        )?;
        if n == 0 {
            break;
        }
        remaining_header_bytes = remaining_header_bytes.saturating_sub(n);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            continue;
        };
        let name_trimmed = name.trim();
        let val_trimmed = val.trim();
        // Validate header name & value strictly BEFORE strip/framing checks (audit #3).
        if !header_safe(name_trimmed, val_trimmed) {
            return Err((
                "site_upstream_failed",
                "upstream sent invalid HTTP header name or value".into(),
            ));
        }
        let lower = name_trimmed.to_ascii_lowercase();
        if lower == "content-length" {
            if saw_content_length {
                return Err((
                    "site_upstream_failed",
                    "upstream sent duplicate Content-Length headers".into(),
                ));
            }
            saw_content_length = true;
            let len = val_trimmed.parse::<u64>().map_err(|_| {
                (
                    "site_upstream_failed",
                    "upstream sent invalid Content-Length header".into(),
                )
            })?;
            content_length = Some(len);
        } else if lower == "transfer-encoding" {
            if saw_transfer_encoding {
                return Err((
                    "site_upstream_failed",
                    "upstream sent duplicate Transfer-Encoding headers".into(),
                ));
            }
            saw_transfer_encoding = true;
            if val_trimmed.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err((
                    "site_upstream_failed",
                    "upstream sent unsupported Transfer-Encoding header".into(),
                ));
            }
            continue;
        } else if matches!(lower.as_str(), "connection" | "keep-alive") {
            continue;
        }

        if (300..=399).contains(&status) && lower == "location" {
            match rewrite_redirect_location(val_trimmed, port) {
                RedirectOutcome::SameSite(rewritten) => {
                    headers.push(SiteHeader {
                        name: name_trimmed.to_string(),
                        value: rewritten,
                    });
                }
                RedirectOutcome::External(ext) => {
                    external_redirect = Some(ext);
                }
                RedirectOutcome::Blocked => {
                    // Non-http(s) scheme (e.g. herdr://, javascript:, file://) is dropped.
                }
            }
            continue;
        }

        headers.push(SiteHeader {
            name: name_trimmed.to_string(),
            value: val_trimmed.to_string(),
        });
    }

    if saw_content_length && saw_transfer_encoding {
        return Err((
            "site_upstream_failed",
            "upstream sent conflicting Content-Length and Transfer-Encoding headers".into(),
        ));
    }

    Ok(ParsedResponseHead {
        status,
        headers,
        external_redirect,
        content_length,
        chunked,
    })
}

enum RedirectOutcome {
    SameSite(String),
    External(String),
    Blocked,
}

fn is_safe_same_site_relative_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && !path.starts_with("/\\")
}

/// Never follow 3xx redirects. Same-site redirects to `localhost:<port>`,
/// `127.0.0.1:<port>`, or `[::1]:<port>` are rewritten to a relative path;
/// cross-origin `http://` / `https://` URLs are returned as `External`; any
/// other scheme (`herdr://`, `javascript:`, `file://`, `tel:`, `//evil`,
/// `/\evil`) is blocked so clients never open custom URL schemes or open
/// redirects (audit #4, attack #11).
fn rewrite_redirect_location(location: &str, port: u16) -> RedirectOutcome {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return RedirectOutcome::Blocked;
    }
    if trimmed.starts_with('/') {
        return if is_safe_same_site_relative_path(trimmed) {
            RedirectOutcome::SameSite(trimmed.to_string())
        } else {
            RedirectOutcome::Blocked
        };
    }
    let lower = trimmed.to_ascii_lowercase();
    let prefixes = [
        format!("http://localhost:{port}"),
        format!("http://127.0.0.1:{port}"),
        format!("http://[::1]:{port}"),
    ];
    for prefix in &prefixes {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.is_empty() {
                return RedirectOutcome::SameSite("/".to_string());
            }
            if rest.starts_with('\\') {
                return RedirectOutcome::Blocked;
            }
            if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#') {
                let original_rest = &trimmed[prefix.len()..];
                let normalized = if original_rest.starts_with('/') {
                    original_rest.to_string()
                } else {
                    format!("/{original_rest}")
                };
                return if is_safe_same_site_relative_path(&normalized) {
                    RedirectOutcome::SameSite(normalized)
                } else {
                    RedirectOutcome::Blocked
                };
            }
        }
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        RedirectOutcome::External(trimmed.to_string())
    } else {
        RedirectOutcome::Blocked
    }
}

fn effective_stream_max_body_bytes(
    download: bool,
    requested: Option<u64>,
    default_cap: u64,
) -> Option<u64> {
    if download {
        requested
    } else {
        Some(requested.unwrap_or(default_cap).min(default_cap))
    }
}

fn response_has_no_body(method: &str, status: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
}

#[cfg(test)]
fn execute_site_http<F>(
    registry: &SiteRegistry,
    params: &SiteHttpParams,
    pane_lookup: F,
) -> Result<SiteHttpResponse, (&'static str, String)>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    let running = AtomicBool::new(true);
    let mut no_guard: Option<SiteStreamGuard<'_>> = None;
    execute_site_http_with_timeouts(
        registry,
        params,
        pane_lookup,
        &running,
        &mut no_guard,
        ProxyTimeouts::default(),
    )
}

fn execute_site_http_with_timeouts<F>(
    registry: &SiteRegistry,
    params: &SiteHttpParams,
    pane_lookup: F,
    running: &AtomicBool,
    guard: &mut Option<SiteStreamGuard<'_>>,
    timeouts: ProxyTimeouts,
) -> Result<SiteHttpResponse, (&'static str, String)>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    let method = validate_http_method(&params.method)?;
    let path = validate_http_path(&params.path)?;
    let req_body = match &params.body_base64 {
        Some(b64) if !b64.is_empty() => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| ("invalid_request", "invalid body_base64".into()))?;
            if decoded.len() > MAX_REQUEST_BODY_BYTES {
                return Err(("site_body_too_large", "request body exceeds 10 MiB".into()));
            }
            decoded
        }
        _ => Vec::new(),
    };
    let max_body = params
        .max_body_bytes
        .map(|n| usize::try_from(n).unwrap_or(HARD_HTTP_MAX_BODY_BYTES))
        .unwrap_or(DEFAULT_HTTP_MAX_BODY_BYTES)
        .min(HARD_HTTP_MAX_BODY_BYTES);

    let _mem_lease = registry.reserve_body_bytes(req_body.len().saturating_add(max_body))?;
    let lease = registry.acquire_tunnel(&params.pane_id, &params.site_id, false)?;
    let (record, mut upstream) = reverify_and_connect(
        registry,
        &params.pane_id,
        &params.site_id,
        &pane_lookup,
        timeouts.connect,
    )?;
    write_http_request(
        &mut upstream,
        method,
        path,
        record.port,
        &params.headers,
        &req_body,
    )?;

    let mut reader = BufReader::new(upstream);
    let head = read_http_response_head(
        &mut reader,
        record.port,
        &lease.cancel,
        running,
        guard,
        timeouts.header_total,
        timeouts.poll_step,
    )?;
    let mut body = Vec::new();
    let mut truncated = false;

    if !response_has_no_body(method, head.status) {
        let body_deadline = Instant::now() + timeouts.http_body_total;
        let step = timeouts
            .poll_step
            .min(timeouts.http_body_total)
            .max(Duration::from_millis(10));
        let _ = reader.get_ref().set_read_timeout(Some(step));
        let mut emit = |chunk: &[u8]| -> Result<bool, (&'static str, String)> {
            let remaining = max_body.saturating_sub(body.len());
            if chunk.len() > remaining {
                body.extend_from_slice(&chunk[..remaining]);
                truncated = true;
                return Ok(false);
            }
            body.extend_from_slice(chunk);
            Ok(true)
        };
        stream_http_body_inner(
            &mut reader,
            head.chunked,
            head.content_length,
            &lease.cancel,
            running,
            guard,
            Some(body_deadline),
            &mut emit,
        )?;
    }

    Ok(SiteHttpResponse {
        status: head.status,
        headers: head.headers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(&body),
        truncated,
        external_redirect: head.external_redirect,
    })
}

fn serve_site_http_stream_with<F>(
    registry: &SiteRegistry,
    stream: &mut ApiStream,
    request_id: String,
    params: SiteHttpStreamParams,
    pane_lookup: F,
    running: &Arc<AtomicBool>,
    guard: &mut Option<SiteStreamGuard<'_>>,
) -> std::io::Result<()>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    serve_site_http_stream_with_timeouts(
        registry,
        stream,
        request_id,
        params,
        pane_lookup,
        running,
        guard,
        ProxyTimeouts::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_site_http_stream_with_timeouts<F>(
    registry: &SiteRegistry,
    stream: &mut ApiStream,
    request_id: String,
    params: SiteHttpStreamParams,
    pane_lookup: F,
    running: &Arc<AtomicBool>,
    guard: &mut Option<SiteStreamGuard<'_>>,
    timeouts: ProxyTimeouts,
) -> std::io::Result<()>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    let method = match validate_http_method(&params.method) {
        Ok(m) => m,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };
    let path = match validate_http_path(&params.path) {
        Ok(p) => p,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };

    // Verify site_id and acquire tunnel + incremental memory leases BEFORE
    // reading any `stream_body` chunks so clients cannot bypass concurrency or
    // aggregate memory caps (attack #5).
    if registry
        .lookup_site(&params.pane_id, &params.site_id)
        .is_none()
    {
        return write_json_line(
            stream,
            &site_error_resp(request_id, "site_not_found", "site not found"),
        );
    }
    let lease = match registry.acquire_tunnel(&params.pane_id, &params.site_id, false) {
        Ok(l) => l,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };
    let mut mem_lease = match registry.reserve_body_bytes(0) {
        Ok(m) => m,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };

    let mut req_body = Vec::new();
    if params.stream_body {
        let mut line_reader = LineReader::new();
        let read_mode = begin_channel_reads(stream)?;
        let active_flag = Arc::new(AtomicBool::new(true));
        let req_body_deadline = Instant::now() + timeouts.stream_req_body_total;
        loop {
            if !running.load(Ordering::Relaxed) || lease.is_cancelled() {
                end_channel_reads(stream, read_mode);
                return write_json_line(
                    stream,
                    &site_error_resp(request_id, "site_closed", "site closed"),
                );
            }
            if Instant::now() >= req_body_deadline {
                end_channel_reads(stream, read_mode);
                return write_json_line(
                    stream,
                    &site_error_resp(
                        request_id,
                        "site_upstream_timeout",
                        "timed out reading request body",
                    ),
                );
            }
            if let Some(check) = guard.as_mut() {
                if let Some((code, msg)) = check(false) {
                    end_channel_reads(stream, read_mode);
                    return write_json_line(stream, &site_error_resp(request_id, code, msg));
                }
            }
            let remaining_wait = req_body_deadline.saturating_duration_since(Instant::now());
            let step = timeouts
                .poll_step
                .min(remaining_wait)
                .max(Duration::from_millis(10));
            match line_reader.read_line_guarded(
                stream,
                read_mode,
                running,
                &active_flag,
                MAX_WS_LINE_BYTES,
                step,
                remaining_wait.max(Duration::from_millis(10)),
                Some(remaining_wait.max(Duration::from_millis(10))),
                "site.http.stream body",
                &mut || !lease.is_cancelled(),
            ) {
                Ok(Some(line)) => {
                    let frame: SiteHttpStreamInput = match serde_json::from_str(&line) {
                        Ok(f) => f,
                        Err(_) => {
                            end_channel_reads(stream, read_mode);
                            return write_json_line(
                                stream,
                                &site_error_resp(
                                    request_id,
                                    "invalid_request",
                                    "invalid stream body frame",
                                ),
                            );
                        }
                    };
                    match frame {
                        SiteHttpStreamInput::Chunk { data_base64 } => {
                            let bytes = match base64::engine::general_purpose::STANDARD
                                .decode(&data_base64)
                            {
                                Ok(b) => b,
                                Err(_) => {
                                    end_channel_reads(stream, read_mode);
                                    return write_json_line(
                                        stream,
                                        &site_error_resp(
                                            request_id,
                                            "invalid_request",
                                            "invalid chunk base64",
                                        ),
                                    );
                                }
                            };
                            if req_body.len().saturating_add(bytes.len()) > MAX_REQUEST_BODY_BYTES {
                                end_channel_reads(stream, read_mode);
                                return write_json_line(
                                    stream,
                                    &site_error_resp(
                                        request_id,
                                        "site_body_too_large",
                                        "request body exceeds 10 MiB",
                                    ),
                                );
                            }
                            if let Err((code, msg)) = mem_lease.grow(bytes.len()) {
                                end_channel_reads(stream, read_mode);
                                return write_json_line(
                                    stream,
                                    &site_error_resp(request_id, code, msg),
                                );
                            }
                            req_body.extend_from_slice(&bytes);
                        }
                        SiteHttpStreamInput::End {} => break,
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    end_channel_reads(stream, read_mode);
                    return write_json_line(
                        stream,
                        &site_error_resp(
                            request_id,
                            "site_upstream_timeout",
                            "timed out reading request body",
                        ),
                    );
                }
            }
        }
        end_channel_reads(stream, read_mode);
    } else if let Some(b64) = &params.body_base64 {
        if !b64.is_empty() {
            match base64::engine::general_purpose::STANDARD.decode(b64) {
                Ok(bytes) if bytes.len() <= MAX_REQUEST_BODY_BYTES => {
                    if let Err((code, msg)) = mem_lease.grow(bytes.len()) {
                        return write_json_line(stream, &site_error_resp(request_id, code, msg));
                    }
                    req_body = bytes;
                }
                Ok(_) => {
                    return write_json_line(
                        stream,
                        &site_error_resp(
                            request_id,
                            "site_body_too_large",
                            "request body exceeds 10 MiB",
                        ),
                    );
                }
                Err(_) => {
                    return write_json_line(
                        stream,
                        &site_error_resp(request_id, "invalid_request", "invalid body_base64"),
                    );
                }
            }
        }
    }

    let (record, mut upstream) = match reverify_and_connect(
        registry,
        &params.pane_id,
        &params.site_id,
        &pane_lookup,
        timeouts.connect,
    ) {
        Ok(pair) => pair,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };

    if let Err((code, msg)) = write_http_request(
        &mut upstream,
        method,
        path,
        record.port,
        &params.headers,
        &req_body,
    ) {
        return write_json_line(stream, &site_error_resp(request_id, code, msg));
    }

    let mut reader = BufReader::new(upstream);
    let head = match read_http_response_head(
        &mut reader,
        record.port,
        &lease.cancel,
        running,
        guard,
        timeouts.header_total,
        timeouts.poll_step,
    ) {
        Ok(h) => h,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };

    write_json_line(
        stream,
        &SuccessResponse {
            id: request_id,
            result: ResponseResult::SiteHttpStreamOpened {
                status: head.status,
                headers: head.headers,
                external_redirect: head.external_redirect,
            },
        },
    )?;

    // User-initiated download (`download: true`) has no 25 MiB cap (spec §8.8).
    // Non-download streams are always clamped to DEFAULT_STREAM_MAX_BODY_BYTES (attack #12).
    let max_bytes: Option<u64> = effective_stream_max_body_bytes(
        params.download,
        params.max_body_bytes,
        DEFAULT_STREAM_MAX_BODY_BYTES as u64,
    );

    let mut bytes_sent: u64 = 0;
    let mut truncated = false;

    if !response_has_no_body(method, head.status) {
        // Short read timeout so we can observe cancellation / revocation even
        // during slow SSE streams.
        let _ = reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(250)));
        let mut emit = |chunk: &[u8]| -> Result<bool, (&'static str, String)> {
            if !running.load(Ordering::Relaxed) || lease.is_cancelled() {
                return Err(("site_closed", "site closed".into()));
            }
            let slice = if let Some(cap) = max_bytes {
                let rem = cap.saturating_sub(bytes_sent) as usize;
                if chunk.len() > rem {
                    truncated = true;
                    &chunk[..rem]
                } else {
                    chunk
                }
            } else {
                chunk
            };
            if !slice.is_empty() {
                let evt = SiteHttpStreamEvent::Chunk {
                    data_base64: base64::engine::general_purpose::STANDARD.encode(slice),
                };
                write_json_line_allow_disconnect(stream, &evt)
                    .map_err(|e| ("site_closed", e.to_string()))?;
                bytes_sent = bytes_sent.saturating_add(slice.len() as u64);
            }
            Ok(!truncated)
        };

        if let Err((code, msg)) = stream_http_body_inner(
            &mut reader,
            head.chunked,
            head.content_length,
            &lease.cancel,
            running,
            guard,
            None,
            &mut emit,
        ) {
            let _ = write_json_line_allow_disconnect(
                stream,
                &SiteHttpStreamEvent::Error {
                    error: ErrorBody {
                        code: code.into(),
                        message: msg,
                    },
                },
            );
            return Ok(());
        }
    }

    let _ = write_json_line_allow_disconnect(
        stream,
        &SiteHttpStreamEvent::End {
            bytes_sent,
            truncated,
        },
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_http_body_inner<F>(
    reader: &mut BufReader<TcpStream>,
    chunked: bool,
    content_length: Option<u64>,
    cancel: &AtomicBool,
    running: &AtomicBool,
    guard: &mut Option<SiteStreamGuard<'_>>,
    deadline: Option<Instant>,
    emit: &mut F,
) -> Result<(), (&'static str, String)>
where
    F: FnMut(&[u8]) -> Result<bool, (&'static str, String)>,
{
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    if chunked {
        let mut size_line = String::new();
        loop {
            size_line.clear();
            let n = read_bounded_line_polling(
                reader,
                &mut size_line,
                MAX_CHUNK_LINE_BYTES,
                cancel,
                running,
                guard,
                deadline,
                "timed out reading chunked response",
                "chunk size line exceeded 4 KiB",
            )?;
            if n == 0 {
                break;
            }
            let size_hex = size_line
                .trim_end_matches(['\r', '\n'])
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let mut remaining = u64::from_str_radix(size_hex, 16)
                .map_err(|_| ("site_upstream_failed", "invalid chunked encoding".into()))?;
            if remaining == 0 {
                // Consume trailing headers/CRLF within bounded line and byte budgets.
                let mut trailer_lines = 0usize;
                let mut trailer_bytes = 0usize;
                loop {
                    size_line.clear();
                    let remaining_trailer_bytes = MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                    let line_cap = MAX_CHUNK_LINE_BYTES.min(remaining_trailer_bytes);
                    let n = read_bounded_line_polling(
                        reader,
                        &mut size_line,
                        line_cap,
                        cancel,
                        running,
                        guard,
                        deadline,
                        "timed out reading chunked trailers",
                        "chunked trailers exceeded limit",
                    )?;
                    if n == 0 || size_line.trim_end_matches(['\r', '\n']).is_empty() {
                        break;
                    }
                    trailer_lines += 1;
                    trailer_bytes = trailer_bytes.saturating_add(n);
                    if trailer_lines > MAX_TRAILER_LINES {
                        return Err((
                            "site_upstream_failed",
                            "chunked trailers exceeded limit".into(),
                        ));
                    }
                }
                break;
            }
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                let read =
                    read_polling(reader, &mut buf[..want], cancel, running, guard, deadline)?;
                if read == 0 {
                    return Err((
                        "site_upstream_failed",
                        "unexpected EOF in chunked body".into(),
                    ));
                }
                remaining -= read as u64;
                if !emit(&buf[..read])? {
                    return Ok(());
                }
            }
            // Trailing CRLF after chunk payload (bounded).
            size_line.clear();
            let _ = read_bounded_line_polling(
                reader,
                &mut size_line,
                MAX_CHUNK_LINE_BYTES,
                cancel,
                running,
                guard,
                deadline,
                "timed out reading chunk terminator",
                "chunk terminator exceeded 4 KiB",
            )?;
        }
        return Ok(());
    }

    if let Some(mut remaining) = content_length {
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let read = read_polling(reader, &mut buf[..want], cancel, running, guard, deadline)?;
            if read == 0 {
                break;
            }
            remaining -= read as u64;
            if !emit(&buf[..read])? {
                return Ok(());
            }
        }
        return Ok(());
    }

    loop {
        let read = read_polling(reader, &mut buf, cancel, running, guard, deadline)?;
        if read == 0 {
            break;
        }
        if !emit(&buf[..read])? {
            return Ok(());
        }
    }
    Ok(())
}

fn check_stream_alive(
    cancel: &AtomicBool,
    running: &AtomicBool,
    guard: &mut Option<SiteStreamGuard<'_>>,
) -> Result<(), (&'static str, String)> {
    if !running.load(Ordering::Relaxed) || cancel.load(Ordering::SeqCst) {
        return Err(("site_closed", "site closed".into()));
    }
    if let Some(check) = guard.as_mut() {
        if let Some((code, msg)) = check(false) {
            return Err((
                if code == "guest_revoked" {
                    "guest_revoked"
                } else {
                    "site_closed"
                },
                msg,
            ));
        }
    }
    Ok(())
}

fn read_polling(
    reader: &mut BufReader<TcpStream>,
    buf: &mut [u8],
    cancel: &AtomicBool,
    running: &AtomicBool,
    guard: &mut Option<SiteStreamGuard<'_>>,
    deadline: Option<Instant>,
) -> Result<usize, (&'static str, String)> {
    loop {
        check_stream_alive(cancel, running, guard)?;
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err((
                    "site_upstream_timeout",
                    "timed out reading response body".into(),
                ));
            }
        }
        match reader.read(buf) {
            Ok(n) => {
                // A guest revoked while this waited must not get these bytes.
                check_stream_alive(cancel, running, guard)?;
                return Ok(n);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(("site_upstream_failed", e.to_string())),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn read_bounded_line_polling(
    reader: &mut BufReader<TcpStream>,
    out: &mut String,
    max_bytes: usize,
    cancel: &AtomicBool,
    running: &AtomicBool,
    guard: &mut Option<SiteStreamGuard<'_>>,
    deadline: Option<Instant>,
    timeout_msg: &str,
    overflow_msg: &str,
) -> Result<usize, (&'static str, String)> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        check_stream_alive(cancel, running, guard)?;
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(("site_upstream_timeout", timeout_msg.into()));
            }
        }
        match reader.fill_buf() {
            Ok([]) => break,
            Ok(avail) => {
                if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
                    let take = nl_pos + 1;
                    if total.saturating_add(take) > max_bytes {
                        return Err(("site_upstream_failed", overflow_msg.into()));
                    }
                    buf.extend_from_slice(&avail[..take]);
                    total += take;
                    reader.consume(take);
                    break;
                }
                let take = avail.len();
                if total.saturating_add(take) > max_bytes {
                    return Err(("site_upstream_failed", overflow_msg.into()));
                }
                buf.extend_from_slice(avail);
                total += take;
                reader.consume(take);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(("site_upstream_failed", e.to_string())),
        }
    }
    let text = String::from_utf8(buf).map_err(|_| {
        (
            "site_upstream_failed",
            "upstream sent non-UTF-8 HTTP framing line".into(),
        )
    })?;
    out.push_str(&text);
    Ok(total)
}

// ---------------------------------------------------------------------------
// RFC 6455 WebSocket proxy (`site.ws.open`)
// ---------------------------------------------------------------------------

fn serve_site_ws_with<F>(
    registry: &SiteRegistry,
    stream: &mut ApiStream,
    request_id: String,
    params: SiteWsOpenParams,
    pane_lookup: F,
    running: &Arc<AtomicBool>,
    guard: &mut Option<SiteStreamGuard<'_>>,
) -> std::io::Result<()>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    serve_site_ws_with_timeouts(
        registry,
        stream,
        request_id,
        params,
        pane_lookup,
        running,
        guard,
        ProxyTimeouts::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_site_ws_with_timeouts<F>(
    registry: &SiteRegistry,
    stream: &mut ApiStream,
    request_id: String,
    params: SiteWsOpenParams,
    pane_lookup: F,
    running: &Arc<AtomicBool>,
    guard: &mut Option<SiteStreamGuard<'_>>,
    timeouts: ProxyTimeouts,
) -> std::io::Result<()>
where
    F: Fn(&str) -> Result<SitePaneTarget, (&'static str, String)>,
{
    let path = match validate_http_path(&params.path) {
        Ok(p) => p,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };
    let lease = match registry.acquire_tunnel(&params.pane_id, &params.site_id, true) {
        Ok(l) => l,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };
    let (record, mut upstream) = match reverify_and_connect(
        registry,
        &params.pane_id,
        &params.site_id,
        &pane_lookup,
        timeouts.connect,
    ) {
        Ok(pair) => pair,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };

    // Perform RFC 6455 client upgrade handshake.
    let mut key_bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let expected_accept = ws_accept_key(&ws_key);

    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost:{port}\r\n\
         Origin: http://localhost:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        port = record.port
    );
    if !params.subprotocols.is_empty() {
        let joined: Vec<&str> = params
            .subprotocols
            .iter()
            .map(String::as_str)
            .filter(|s| !s.is_empty() && !s.bytes().any(|b| b <= 0x20 || b >= 0x7f))
            .collect();
        if !joined.is_empty() {
            req.push_str("Sec-WebSocket-Protocol: ");
            req.push_str(&joined.join(", "));
            req.push_str("\r\n");
        }
    }
    for h in &params.headers {
        if !header_safe(&h.name, &h.value) {
            continue;
        }
        let lower = h.name.to_ascii_lowercase();
        if is_hop_by_hop_or_forbidden_req_header(&lower)
            || matches!(
                lower.as_str(),
                "origin" | "sec-websocket-key" | "sec-websocket-version" | "sec-websocket-protocol"
            )
        {
            continue;
        }
        req.push_str(&h.name);
        req.push_str(": ");
        req.push_str(&h.value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let _ = upstream.set_write_timeout(Some(timeouts.header_total));
    if let Err(err) = upstream
        .write_all(req.as_bytes())
        .and_then(|()| upstream.flush())
    {
        return write_json_line(
            stream,
            &site_error_resp(request_id, "site_upstream_failed", err.to_string()),
        );
    }

    let mut upstream_reader = BufReader::new(upstream);
    let head = match read_http_response_head(
        &mut upstream_reader,
        record.port,
        &lease.cancel,
        running,
        guard,
        timeouts.header_total,
        timeouts.poll_step,
    ) {
        Ok(h) => h,
        Err((code, msg)) => {
            return write_json_line(stream, &site_error_resp(request_id, code, msg));
        }
    };
    let accept_ok = head.status == 101
        && head.headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("sec-websocket-accept") && h.value == expected_accept
        });
    if !accept_ok {
        return write_json_line(
            stream,
            &site_error_resp(
                request_id,
                "site_upstream_failed",
                format!("WebSocket upgrade rejected with status {}", head.status),
            ),
        );
    }
    let protocol = head
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("sec-websocket-protocol"))
        .map(|h| h.value.clone());

    write_json_line(
        stream,
        &SuccessResponse {
            id: request_id,
            result: ResponseResult::SiteWsOpened {
                protocol,
                headers: head.headers,
            },
        },
    )?;

    let mut upstream_writer = match upstream_reader.get_ref().try_clone() {
        Ok(w) => w,
        Err(err) => {
            let _ = write_json_line_allow_disconnect(
                stream,
                &SiteWsFrame::Error {
                    error: ErrorBody {
                        code: "site_upstream_failed".into(),
                        message: err.to_string(),
                    },
                },
            );
            return Ok(());
        }
    };
    let _ = upstream_reader
        .get_ref()
        .set_read_timeout(Some(timeouts.poll_step));

    let read_mode = begin_channel_reads(stream)?;
    let active_flag = Arc::new(AtomicBool::new(true));
    let mut client_lines = LineReader::new();
    let mut last_activity = Instant::now();
    let mut last_reverify = Instant::now();
    let socket_path = crate::api::socket_path().to_string_lossy().into_owned();

    loop {
        if !running.load(Ordering::Relaxed) || lease.is_cancelled() {
            let _ = write_ws_error(stream, "site_closed", "site closed");
            break;
        }
        if last_activity.elapsed() > timeouts.ws_idle {
            let _ = write_ws_error(stream, "site_upstream_timeout", "WebSocket idle timeout");
            break;
        }
        if let Some(check) = guard.as_mut() {
            if let Some((code, msg)) = check(false) {
                let _ = write_ws_error(stream, &code, &msg);
                break;
            }
        }
        if last_reverify.elapsed() >= timeouts.ws_reverify {
            last_reverify = Instant::now();
            let still_valid = pane_lookup(&params.pane_id).ok().is_some_and(|pane| {
                if record.source == SiteSource::OwnerPort {
                    registry
                        .lookup_site(&params.pane_id, &params.site_id)
                        .is_some()
                } else {
                    let query = PaneSiteQuery {
                        pane_root_pid: pane.shell_pid,
                        site_token: pane.site_token.as_deref(),
                        socket_path: Some(socket_path.as_str()),
                    };
                    match (record.pid, record.start_time_token) {
                        (Some(pid), Some(start)) => platform::verify_loopback_listener(
                            &query,
                            pid,
                            start,
                            record.addr,
                            record.port,
                        ),
                        _ => false,
                    }
                }
            });
            if !still_valid {
                registry.invalidate_site(&params.site_id);
                let _ = write_ws_error(stream, "site_closed", "site process exited or pane closed");
                break;
            }
        }

        // 1. Poll upstream WebSocket frame.
        match read_ws_frame(&mut upstream_reader, registry) {
            Ok(WsReadOutcome::Frame(frame, _frame_mem)) => {
                if is_ws_data_frame(&frame) {
                    last_activity = Instant::now();
                }
                let is_close = matches!(frame, SiteWsFrame::Close { .. });
                if write_json_line_allow_disconnect(stream, &frame).is_err() {
                    break;
                }
                if is_close {
                    break;
                }
            }
            Ok(WsReadOutcome::Timeout) => {}
            Ok(WsReadOutcome::Eof) => {
                let _ = write_json_line_allow_disconnect(
                    stream,
                    &SiteWsFrame::Close {
                        code: Some(1000),
                        reason: None,
                    },
                );
                break;
            }
            Err((code, msg)) => {
                let _ = write_ws_error(stream, code, &msg);
                break;
            }
        }

        // 2. Poll client NDJSON frame (short timeout so upstream frames and guards stay responsive).
        match client_lines.read_line_guarded(
            stream,
            read_mode,
            running,
            &active_flag,
            MAX_WS_LINE_BYTES,
            timeouts.poll_step,
            Duration::from_secs(5),
            Some(timeouts.poll_step),
            "site.ws frame",
            &mut || true,
        ) {
            Ok(Some(line)) => {
                if let Some(check) = guard.as_mut() {
                    if let Some((code, msg)) = check(true) {
                        let _ = write_ws_error(stream, &code, &msg);
                        break;
                    }
                }
                let frame: SiteWsFrame = match serde_json::from_str(&line) {
                    Ok(f) => f,
                    Err(_) => {
                        let _ =
                            write_ws_error(stream, "invalid_request", "invalid WebSocket frame");
                        break;
                    }
                };
                if is_ws_data_frame(&frame) {
                    last_activity = Instant::now();
                }
                let is_close = matches!(frame, SiteWsFrame::Close { .. });
                if let Err((code, msg)) =
                    write_ws_client_frame(&mut upstream_writer, &frame, registry)
                {
                    let _ = write_ws_error(stream, code, &msg);
                    break;
                }
                if is_close {
                    break;
                }
            }
            Ok(None) => break,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(_) => break,
        }
    }

    end_channel_reads(stream, read_mode);
    let _ = upstream_writer.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn site_error_resp(
    id: String,
    code: impl Into<String>,
    message: impl Into<String>,
) -> ErrorResponse {
    ErrorResponse {
        id,
        error: ErrorBody {
            code: code.into(),
            message: message.into(),
        },
    }
}

fn write_ws_error(stream: &mut ApiStream, code: &str, message: &str) -> std::io::Result<()> {
    write_json_line_allow_disconnect(
        stream,
        &SiteWsFrame::Error {
            error: ErrorBody {
                code: code.into(),
                message: message.into(),
            },
        },
    )
}

fn is_ws_data_frame(frame: &SiteWsFrame) -> bool {
    matches!(frame, SiteWsFrame::Text { .. } | SiteWsFrame::Binary { .. })
}

enum WsReadOutcome<'a> {
    Frame(SiteWsFrame, BodyMemoryLease<'a>),
    Timeout,
    Eof,
}

fn read_ws_frame<'a>(
    reader: &mut BufReader<TcpStream>,
    registry: &'a SiteRegistry,
) -> Result<WsReadOutcome<'a>, (&'static str, String)> {
    let mut header = [0u8; 2];
    match reader.read(&mut header[..1]) {
        Ok(0) => return Ok(WsReadOutcome::Eof),
        Ok(1) => {}
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(WsReadOutcome::Timeout);
        }
        Err(e) => return Err(("site_upstream_failed", e.to_string())),
    }
    reader
        .read_exact(&mut header[1..2])
        .map_err(|e| ("site_upstream_failed", e.to_string()))?;

    let opcode = header[0] & 0x0f;
    let masked = (header[1] & 0x80) != 0;
    let len_byte = header[1] & 0x7f;
    let payload_len: usize = if len_byte < 126 {
        len_byte as usize
    } else if len_byte == 126 {
        let mut ext = [0u8; 2];
        reader
            .read_exact(&mut ext)
            .map_err(|e| ("site_upstream_failed", e.to_string()))?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        reader
            .read_exact(&mut ext)
            .map_err(|e| ("site_upstream_failed", e.to_string()))?;
        let len64 = u64::from_be_bytes(ext);
        if len64 > MAX_WS_FRAME_BYTES as u64 {
            return Err((
                "site_body_too_large",
                "WebSocket frame exceeds 4 MiB".into(),
            ));
        }
        len64 as usize
    };
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err((
            "site_body_too_large",
            "WebSocket frame exceeds 4 MiB".into(),
        ));
    }

    let mask_key = if masked {
        let mut k = [0u8; 4];
        reader
            .read_exact(&mut k)
            .map_err(|e| ("site_upstream_failed", e.to_string()))?;
        Some(k)
    } else {
        None
    };

    let mem_lease = registry.reserve_body_bytes(payload_len)?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| ("site_upstream_failed", e.to_string()))?;
    }
    if let Some(k) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= k[i & 3];
        }
    }

    let frame = match opcode {
        0x1 => {
            let text = String::from_utf8(payload).map_err(|_| {
                (
                    "site_upstream_failed",
                    "invalid UTF-8 in WebSocket text frame".into(),
                )
            })?;
            SiteWsFrame::Text { data: text }
        }
        0x2 => SiteWsFrame::Binary {
            data_base64: base64::engine::general_purpose::STANDARD.encode(&payload),
        },
        0x8 => {
            let (code, reason) = if payload.len() >= 2 {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                (Some(code), (!reason.is_empty()).then_some(reason))
            } else {
                (None, None)
            };
            SiteWsFrame::Close { code, reason }
        }
        0x9 => SiteWsFrame::Ping {
            data_base64: (!payload.is_empty())
                .then(|| base64::engine::general_purpose::STANDARD.encode(&payload)),
        },
        0xA => SiteWsFrame::Pong {
            data_base64: (!payload.is_empty())
                .then(|| base64::engine::general_purpose::STANDARD.encode(&payload)),
        },
        _ => return Ok(WsReadOutcome::Timeout),
    };
    Ok(WsReadOutcome::Frame(frame, mem_lease))
}

fn write_ws_client_frame(
    writer: &mut TcpStream,
    frame: &SiteWsFrame,
    registry: &SiteRegistry,
) -> Result<(), (&'static str, String)> {
    let (opcode, payload): (u8, Vec<u8>) = match frame {
        SiteWsFrame::Text { data } => (0x1, data.as_bytes().to_vec()),
        SiteWsFrame::Binary { data_base64 } => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data_base64)
                .map_err(|_| ("invalid_request", "invalid binary data_base64".into()))?;
            (0x2, bytes)
        }
        SiteWsFrame::Ping { data_base64 } => {
            let bytes = match data_base64 {
                Some(b64) => base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|_| ("invalid_request", "invalid ping data_base64".into()))?,
                None => Vec::new(),
            };
            (0x9, bytes)
        }
        SiteWsFrame::Pong { data_base64 } => {
            let bytes = match data_base64 {
                Some(b64) => base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|_| ("invalid_request", "invalid pong data_base64".into()))?,
                None => Vec::new(),
            };
            (0xA, bytes)
        }
        SiteWsFrame::Close { code, reason } => {
            let mut out = Vec::new();
            if let Some(code) = code {
                out.extend_from_slice(&code.to_be_bytes());
                if let Some(reason) = reason {
                    out.extend_from_slice(reason.as_bytes());
                }
            }
            (0x8, out)
        }
        SiteWsFrame::Error { .. } => {
            return Err((
                "invalid_request",
                "clients may not send error frames".into(),
            ));
        }
    };

    if payload.len() > MAX_WS_FRAME_BYTES {
        return Err((
            "site_body_too_large",
            "WebSocket frame exceeds 4 MiB".into(),
        ));
    }
    let _mem_lease = registry.reserve_body_bytes(payload.len())?;

    let mut mask = [0u8; 4];
    let _ = getrandom::getrandom(&mut mask);

    let mut wire = Vec::with_capacity(14 + payload.len());
    wire.push(0x80 | opcode);
    if payload.len() < 126 {
        wire.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        wire.push(0x80 | 126);
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        wire.push(0x80 | 127);
        wire.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    wire.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        wire.push(b ^ mask[i & 3]);
    }
    writer
        .write_all(&wire)
        .and_then(|()| writer.flush())
        .map_err(|e| ("site_upstream_failed", e.to_string()))
}

/// RFC 6455 Sec-WebSocket-Accept = Base64(SHA-1(key + GUID)).
fn ws_accept_key(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::with_capacity(key.len() + GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(GUID.as_bytes());
    let digest = sha1_rfc3174(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

fn sha1_rfc3174(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Helper: start a one-shot HTTP server on loopback returning `raw_response`.
    fn spawn_raw_http_server(raw_response: Vec<u8>) -> (u16, std::thread::JoinHandle<()>) {
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(&raw_response);
                let _ = conn.flush();
            }
        });
        (port, handle)
    }

    #[test]
    fn attack_6_unrelated_listener_and_own_port_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind own port");
        let own_port = listener.local_addr().unwrap().port();
        TEST_SITE_PORTS.lock().unwrap().remove(&own_port);
        let registry = SiteRegistry::new();

        // Herdr's own listening port must be refused even by `site.open_port` (§8.4).
        let err = registry
            .open_owner_port("w1:p1", own_port)
            .expect_err("own port must be refused");
        assert_eq!(err.0, "site_port_forbidden");

        // Unrelated site_id / non-registered listener is refused by `site.http`.
        let res = execute_site_http(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: "site_unknown".into(),
                method: "GET".into(),
                path: "/".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: None,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: Some(999_999),
                    site_token: Some("tok".into()),
                })
            },
        )
        .expect_err("unknown site must be refused");
        assert_eq!(res.0, "site_not_found");
    }

    #[test]
    fn attack_7_pid_port_reuse_refused_on_reverify() {
        let (port, handle) =
            spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let registry = SiteRegistry::new();
        // Register a site claiming to belong to a dead/different PID + start_time_token.
        let (sites, _) = registry.sync_pane_discovered(
            "w1:p1",
            vec![LoopbackListener {
                pid: 999_999,
                start_time_token: 12345,
                addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                process_name: Some("dev".into()),
                source: SiteSource::ProcessTree,
            }],
        );
        let site_id = sites[0].id.clone();

        // Re-verification on connect must fail because PID 999_999 does not own `port`.
        let err = execute_site_http(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site_id.clone(),
                method: "GET".into(),
                path: "/".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: None,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: Some(999_999),
                    site_token: None,
                })
            },
        )
        .expect_err("reused port with dead PID must be refused");
        assert_eq!(err.0, "site_not_found");
        // And the stale site_id must now be invalidated.
        assert!(registry.lookup_site("w1:p1", &site_id).is_none());
        drop(handle);
    }

    #[test]
    fn attack_8_redirects_never_followed_and_cross_origin_marked_external() {
        // Test redirect classification directly for cross-origin, different-port, and same-site.
        match rewrite_redirect_location("http://169.254.169.254/latest/meta-data", 5173) {
            RedirectOutcome::External(url) => {
                assert_eq!(url, "http://169.254.169.254/latest/meta-data");
            }
            RedirectOutcome::SameSite(_) | RedirectOutcome::Blocked => {
                panic!("metadata IP must be external")
            }
        }
        match rewrite_redirect_location("http://127.0.0.1:6379/secret", 5173) {
            RedirectOutcome::External(url) => {
                assert_eq!(url, "http://127.0.0.1:6379/secret");
            }
            RedirectOutcome::SameSite(_) | RedirectOutcome::Blocked => {
                panic!("other localhost port must be external")
            }
        }
        match rewrite_redirect_location("http://localhost:5173/dashboard?tab=1", 5173) {
            RedirectOutcome::SameSite(path) => {
                assert_eq!(path, "/dashboard?tab=1");
            }
            RedirectOutcome::External(_) | RedirectOutcome::Blocked => {
                panic!("same-site localhost redirect must rewrite")
            }
        }
        match rewrite_redirect_location("http://127.0.0.1:5173/login", 5173) {
            RedirectOutcome::SameSite(path) => assert_eq!(path, "/login"),
            RedirectOutcome::External(_) | RedirectOutcome::Blocked => {
                panic!("same-site 127.0.0.1 redirect must rewrite")
            }
        }
        // Audit #4: non-http(s) schemes must NEVER become external_redirect.
        for bad in [
            "herdr://mcp-connect?token=evil",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "tel:+1234567890",
            "//evil.example/path",
        ] {
            assert!(
                matches!(
                    rewrite_redirect_location(bad, 5173),
                    RedirectOutcome::Blocked
                ),
                "non-http(s) redirect {bad} must be blocked"
            );
        }
    }

    #[test]
    fn audit_3_7_rejects_invalid_headers_and_smuggling_framing() {
        // Invalid header name / control char in upstream response must be rejected.
        assert!(!header_safe("Transfer-Encoding\r", "chunked"));
        assert!(!header_safe("Bad Name", "val"));
        assert!(!header_safe("X-Test", "line1\r\nInjected: 1"));
        assert!(header_safe("X-Custom-Header", "ok\tvalue"));

        let registry = SiteRegistry::new();
        for (label, raw) in [
            (
                "duplicate Content-Length",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nabcd".to_vec(),
            ),
            (
                "CL + TE conflict",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".to_vec(),
            ),
            (
                "invalid header name with space",
                b"HTTP/1.1 200 OK\r\nBad Header: 1\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            ),
        ] {
            let (port, handle) = spawn_raw_http_server(raw);
            let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
            let err = execute_site_http(
                &registry,
                &SiteHttpParams {
                    pane_id: "w1:p1".into(),
                    site_id: site.id,
                    method: "GET".into(),
                    path: "/".into(),
                    headers: vec![],
                    body_base64: None,
                    max_body_bytes: None,
                },
                |_| {
                    Ok(SitePaneTarget {
                        pane_id: "w1:p1".into(),
                        shell_pid: None,
                        site_token: None,
                    })
                },
            )
            .expect_err(&format!("{label} must be rejected"));
            assert_eq!(err.0, "site_upstream_failed", "{label}: {err:?}");
            let _ = handle.join();
        }
    }

    #[test]
    fn audit_5_enforces_aggregate_memory_and_connection_caps() {
        let registry = SiteRegistry::new();
        // Exhaust aggregate body memory cap.
        let lease1 = registry
            .reserve_body_bytes(MAX_INFLIGHT_BODY_BYTES)
            .expect("reserve full budget");
        let err = registry
            .reserve_body_bytes(1)
            .err()
            .expect("exceeding aggregate memory cap must fail");
        assert_eq!(err.0, "site_limit_exceeded");
        drop(lease1);
        assert!(registry.reserve_body_bytes(1024).is_ok());

        // Exhaust per-pane HTTP connection cap (16).
        let mut leases = Vec::new();
        for _ in 0..MAX_HTTP_PER_PANE {
            leases.push(
                registry
                    .acquire_tunnel("w1:p1", "site_cap", false)
                    .expect("within per-pane HTTP cap"),
            );
        }
        let err = registry
            .acquire_tunnel("w1:p1", "site_cap", false)
            .err()
            .expect("exceeding per-pane HTTP cap must fail");
        assert_eq!(err.0, "site_limit_exceeded");
        drop(leases);
    }

    #[test]
    fn ws_accept_key_matches_rfc6455_test_vector() {
        // RFC 6455 Section 1.3 test vector.
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    // `owner_gate` exists on Unix only.
    #[cfg(unix)]
    #[test]
    fn section_9_10_site_open_port_only_terminal_never_chat() {
        use crate::api::schema::OwnerScope;
        assert!(
            !crate::api::server::owner_gate::allowed("site.open_port", OwnerScope::Chat),
            "CHAT scope must NEVER be allowed to call site.open_port (spec §9.10)"
        );
        assert!(
            crate::api::server::owner_gate::allowed("site.open_port", OwnerScope::Terminal),
            "TERMINAL scope may call site.open_port"
        );
        assert!(crate::api::server::owner_gate::allowed(
            "site.list",
            OwnerScope::Chat
        ));
        assert!(crate::api::server::owner_gate::allowed(
            "site.http.stream",
            OwnerScope::Chat
        ));
        assert!(crate::api::server::owner_gate::allowed(
            "site.ws.open",
            OwnerScope::Chat
        ));
    }

    #[test]
    fn attack_8_end_to_end_redirect_does_not_hit_sink() {
        let sink_listener = test_site_listener();
        let sink_port = sink_listener.local_addr().unwrap().port();
        sink_listener.set_nonblocking(true).unwrap();
        let sink_hits = Arc::new(AtomicUsize::new(0));
        let sink_hits_bg = sink_hits.clone();
        let stop_sink = Arc::new(AtomicBool::new(false));
        let stop_sink_bg = stop_sink.clone();
        let sink_thread = std::thread::spawn(move || {
            while !stop_sink_bg.load(Ordering::Relaxed) {
                if let Ok((mut c, _)) = sink_listener.accept() {
                    sink_hits_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nsink");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let redirect_resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{sink_port}/secret\r\nContent-Length: 0\r\n\r\n"
        );
        let (port, server_handle) = spawn_raw_http_server(redirect_resp.into_bytes());
        let registry = SiteRegistry::new();
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");

        let resp = execute_site_http(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site.id,
                method: "GET".into(),
                path: "/redir".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: None,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
        )
        .expect("redirect response");

        stop_sink.store(true, Ordering::Relaxed);
        let _ = server_handle.join();
        let _ = sink_thread.join();

        assert_eq!(resp.status, 302);
        assert_eq!(
            resp.external_redirect.as_deref(),
            Some(format!("http://127.0.0.1:{sink_port}/secret").as_str())
        );
        assert_eq!(
            sink_hits.load(Ordering::SeqCst),
            0,
            "redirect target on another port must NEVER be followed or hit"
        );
    }

    #[cfg(unix)]
    #[test]
    fn section_8_8_stream_over_1mib_and_no_decompression() {
        // 1.5 MiB payload with Content-Encoding: gzip (raw bytes must pass untouched).
        let payload: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        raw.extend_from_slice(&payload);
        let (port, server_handle) = spawn_raw_http_server(raw);

        let registry = SiteRegistry::new();
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");

        let (client_unix, server_unix) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix),
        ));
        let running = Arc::new(AtomicBool::new(true));

        let site_id = site.id.clone();
        let proxy_thread = std::thread::spawn(move || {
            let mut no_guard: Option<SiteStreamGuard<'_>> = None;
            serve_site_http_stream_with(
                &registry,
                &mut api_stream,
                "st1".into(),
                SiteHttpStreamParams {
                    pane_id: "w1:p1".into(),
                    site_id,
                    method: "GET".into(),
                    path: "/big.gz".into(),
                    headers: vec![],
                    body_base64: None,
                    stream_body: false,
                    max_body_bytes: None,
                    download: true,
                },
                |_| {
                    Ok(SitePaneTarget {
                        pane_id: "w1:p1".into(),
                        shell_pid: None,
                        site_token: None,
                    })
                },
                &running,
                &mut no_guard,
            )
            .unwrap();
        });

        let reader = BufReader::new(client_unix);
        let mut lines = reader.lines();
        let open_line = lines.next().expect("open ack").unwrap();
        let open: SuccessResponse = serde_json::from_str(&open_line).unwrap();
        match open.result {
            ResponseResult::SiteHttpStreamOpened {
                status, headers, ..
            } => {
                assert_eq!(status, 200);
                assert!(
                    headers
                        .iter()
                        .any(|h| h.name.eq_ignore_ascii_case("content-encoding")
                            && h.value == "gzip"),
                    "Content-Encoding: gzip header must be preserved"
                );
            }
            other => panic!("unexpected open ack: {other:?}"),
        }

        let mut received = Vec::new();
        let mut chunk_count = 0usize;
        let mut saw_end = false;
        for line in lines {
            let line = line.unwrap();
            let ev: SiteHttpStreamEvent = serde_json::from_str(&line).unwrap();
            match ev {
                SiteHttpStreamEvent::Chunk { data_base64 } => {
                    chunk_count += 1;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(&data_base64)
                        .unwrap();
                    received.extend_from_slice(&bytes);
                }
                SiteHttpStreamEvent::End {
                    bytes_sent,
                    truncated,
                } => {
                    assert_eq!(bytes_sent, payload.len() as u64);
                    assert!(!truncated);
                    saw_end = true;
                    break;
                }
                SiteHttpStreamEvent::Error { error } => {
                    panic!("unexpected stream error: {error:?}")
                }
            }
        }
        let _ = proxy_thread.join();
        let _ = server_handle.join();
        assert!(saw_end);
        assert!(chunk_count > 1, "1.5 MiB must stream in multiple chunks");
        assert_eq!(received, payload, "raw gzip bytes must not be decompressed");
    }

    #[cfg(unix)]
    #[test]
    fn attack_9_ws_live_revocation_drops_socket_mid_stream() {
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let ws_server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 4096];
                let n = conn.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                let key = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                let accept = ws_accept_key(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                // Send one server->client text frame: "hello".
                let _ = conn.write_all(&[0x81, 5, b'h', b'e', b'l', b'l', b'o']);
                let _ = conn.flush();
                // Keep socket open until proxy drops it.
                let mut sink = [0u8; 64];
                while let Ok(r) = conn.read(&mut sink) {
                    if r == 0 {
                        break;
                    }
                }
            }
        });

        let registry = SiteRegistry::new();
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
        let (client_unix, server_unix) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix),
        ));
        let running = Arc::new(AtomicBool::new(true));
        let revoked = Arc::new(AtomicBool::new(false));
        let revoked_bg = revoked.clone();
        let site_id = site.id.clone();

        let proxy_thread = std::thread::spawn(move || {
            let mut guard_fn = |_: bool| -> Option<(String, String)> {
                if revoked_bg.load(Ordering::SeqCst) {
                    Some(("guest_revoked".into(), "guest access revoked".into()))
                } else {
                    None
                }
            };
            let mut guard: Option<SiteStreamGuard<'_>> = Some(&mut guard_fn);
            serve_site_ws_with(
                &registry,
                &mut api_stream,
                "ws1".into(),
                SiteWsOpenParams {
                    pane_id: "w1:p1".into(),
                    site_id,
                    path: "/ws".into(),
                    headers: vec![],
                    subprotocols: vec![],
                },
                |_| {
                    Ok(SitePaneTarget {
                        pane_id: "w1:p1".into(),
                        shell_pid: None,
                        site_token: None,
                    })
                },
                &running,
                &mut guard,
            )
            .unwrap();
        });

        let mut reader = BufReader::new(client_unix);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let open: SuccessResponse = serde_json::from_str(&line).unwrap();
        assert!(matches!(open.result, ResponseResult::SiteWsOpened { .. }));

        line.clear();
        reader.read_line(&mut line).unwrap();
        let frame: SiteWsFrame = serde_json::from_str(&line).unwrap();
        assert_eq!(
            frame,
            SiteWsFrame::Text {
                data: "hello".into()
            }
        );

        // Revoke guest mid-WebSocket: tunnel must emit guest_revoked error and close!
        revoked.store(true, Ordering::SeqCst);
        line.clear();
        reader.read_line(&mut line).unwrap();
        let err_frame: SiteWsFrame = serde_json::from_str(&line).unwrap();
        match err_frame {
            SiteWsFrame::Error { error } => assert_eq!(error.code, "guest_revoked"),
            other => panic!("expected guest_revoked error frame, got {other:?}"),
        }

        let _ = proxy_thread.join();
        let _ = ws_server.join();
    }

    #[test]
    fn attack_f1_bounded_header_and_chunked_line_readers() {
        let registry = SiteRegistry::new();
        let short = ProxyTimeouts {
            header_total: Duration::from_millis(500),
            http_body_total: Duration::from_millis(500),
            poll_step: Duration::from_millis(25),
            ..ProxyTimeouts::default()
        };

        // 1a. Oversized header line without newline (>64 KiB) must fail fast without OOM.
        let mut huge_header = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        huge_header.extend(std::iter::repeat_n(b'A', MAX_RESPONSE_HEADER_BYTES + 4096));
        let (port, handle) = spawn_raw_http_server(huge_header);
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
        let running = AtomicBool::new(true);
        let mut no_guard: Option<SiteStreamGuard<'_>> = None;
        let err = execute_site_http_with_timeouts(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site.id,
                method: "GET".into(),
                path: "/".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: None,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            short,
        )
        .expect_err("oversized header line without newline must fail");
        assert_eq!(err.0, "site_upstream_failed");
        let _ = handle.join();

        // 1b. Oversized chunk-size line without newline (>4 KiB) must fail fast.
        let mut huge_chunk_line =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=".to_vec();
        huge_chunk_line.extend(std::iter::repeat_n(b'B', MAX_CHUNK_LINE_BYTES + 1024));
        let (port, handle) = spawn_raw_http_server(huge_chunk_line);
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
        let err = execute_site_http_with_timeouts(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site.id,
                method: "GET".into(),
                path: "/".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: None,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            short,
        )
        .expect_err("oversized chunk line without newline must fail");
        assert_eq!(err.0, "site_upstream_failed");
        let _ = handle.join();

        // 1c. Endless chunked trailer lines (>MAX_TRAILER_LINES) must be rejected.
        let mut endless_trailers =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for i in 0..(MAX_TRAILER_LINES + 5) {
            endless_trailers.extend_from_slice(format!("X-T{i}: v\r\n").as_bytes());
        }
        endless_trailers.extend_from_slice(b"\r\n");
        let (port, handle) = spawn_raw_http_server(endless_trailers);
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
        let err = execute_site_http_with_timeouts(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site.id,
                method: "GET".into(),
                path: "/".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: None,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            short,
        )
        .expect_err("excessive chunked trailers must be rejected");
        assert_eq!(err.0, "site_upstream_failed");
        let _ = handle.join();
    }

    #[test]
    fn attack_f3_site_http_respects_cancellation_and_deadlines() {
        // 3a. Stalled body hits total body deadline and releases leases.
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = conn.read(&mut req);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
                let _ = conn.flush();
                while !stop_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });

        let registry = Arc::new(SiteRegistry::new());
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
        let short = ProxyTimeouts {
            header_total: Duration::from_millis(400),
            http_body_total: Duration::from_millis(180),
            poll_step: Duration::from_millis(25),
            ..ProxyTimeouts::default()
        };
        let running = AtomicBool::new(true);
        let mut no_guard: Option<SiteStreamGuard<'_>> = None;
        let started = Instant::now();
        let err = execute_site_http_with_timeouts(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site.id.clone(),
                method: "GET".into(),
                path: "/stall".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: Some(1024),
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            short,
        )
        .expect_err("stalled body must time out");
        assert_eq!(err.0, "site_upstream_timeout");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(registry.lock().http_total, 0);
        assert_eq!(registry.lock().inflight_body_bytes, 0);
        stop.store(true, Ordering::Relaxed);
        let _ = server.join();

        // 3b. Stalled body is cancelled immediately by `close_site` even with long deadline.
        let listener2 = test_site_listener();
        let port2 = listener2.local_addr().unwrap().port();
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_bg = stop2.clone();
        let server2 = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener2.accept() {
                let mut req = [0u8; 1024];
                let _ = conn.read(&mut req);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
                let _ = conn.flush();
                while !stop2_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let (site2, _) = registry.open_owner_port("w1:p1", port2).expect("open port");
        let reg_cancel = registry.clone();
        let site2_id = site2.id.clone();
        let cancel_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            reg_cancel.close_site("w1:p1", &site2_id);
        });
        let long_body = ProxyTimeouts {
            header_total: Duration::from_secs(2),
            http_body_total: Duration::from_secs(10),
            poll_step: Duration::from_millis(25),
            ..ProxyTimeouts::default()
        };
        let started2 = Instant::now();
        let err2 = execute_site_http_with_timeouts(
            &registry,
            &SiteHttpParams {
                pane_id: "w1:p1".into(),
                site_id: site2.id,
                method: "GET".into(),
                path: "/stall2".into(),
                headers: vec![],
                body_base64: None,
                max_body_bytes: Some(1024),
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            long_body,
        )
        .expect_err("site.close must cancel stalled site.http");
        assert_eq!(err2.0, "site_closed");
        assert!(started2.elapsed() < Duration::from_secs(1));
        stop2.store(true, Ordering::Relaxed);
        let _ = cancel_thread.join();
        let _ = server2.join();
    }

    #[cfg(unix)]
    #[test]
    fn attack_f5_stream_body_acquires_leases_and_memory_before_buffering() {
        let registry = SiteRegistry::with_max_inflight_body_bytes(2048);

        // 5a. Unknown site_id must be rejected BEFORE reading any stream_body chunks.
        let (client_unix, server_unix) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix),
        ));
        let running = Arc::new(AtomicBool::new(true));
        let mut no_guard: Option<SiteStreamGuard<'_>> = None;
        serve_site_http_stream_with_timeouts(
            &registry,
            &mut api_stream,
            "sb1".into(),
            SiteHttpStreamParams {
                pane_id: "w1:p1".into(),
                site_id: "site_nonexistent".into(),
                method: "POST".into(),
                path: "/upload".into(),
                headers: vec![],
                body_base64: None,
                stream_body: true,
                max_body_bytes: None,
                download: false,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            ProxyTimeouts {
                stream_req_body_total: Duration::from_millis(300),
                poll_step: Duration::from_millis(20),
                ..ProxyTimeouts::default()
            },
        )
        .unwrap();
        let mut reader = BufReader::new(client_unix);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let err: ErrorResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(err.error.code, "site_not_found");

        // 5b. stream_body chunk exceeding aggregate memory cap must be rejected immediately.
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");

        let (mut client_unix2, server_unix2) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream2 = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix2),
        ));
        let chunk_b64 = base64::engine::general_purpose::STANDARD.encode(vec![b'x'; 4096]);
        let chunk_line = format!("{{\"op\":\"chunk\",\"data_base64\":\"{chunk_b64}\"}}\n");
        client_unix2.write_all(chunk_line.as_bytes()).unwrap();
        client_unix2.flush().unwrap();

        serve_site_http_stream_with_timeouts(
            &registry,
            &mut api_stream2,
            "sb2".into(),
            SiteHttpStreamParams {
                pane_id: "w1:p1".into(),
                site_id: site.id.clone(),
                method: "POST".into(),
                path: "/upload".into(),
                headers: vec![],
                body_base64: None,
                stream_body: true,
                max_body_bytes: None,
                download: false,
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            ProxyTimeouts {
                stream_req_body_total: Duration::from_millis(400),
                poll_step: Duration::from_millis(20),
                ..ProxyTimeouts::default()
            },
        )
        .unwrap();
        let mut reader2 = BufReader::new(client_unix2);
        let mut line2 = String::new();
        reader2.read_line(&mut line2).unwrap();
        let err2: ErrorResponse = serde_json::from_str(&line2).unwrap();
        assert_eq!(err2.error.code, "site_limit_exceeded");
        assert_eq!(registry.lock().inflight_body_bytes, 0);
        assert_eq!(registry.lock().http_total, 0);
        drop(listener);
    }

    #[cfg(unix)]
    #[test]
    fn attack_f6_pane_close_cleans_owner_port_and_reverify_closes_owner_port_ws() {
        let registry = SiteRegistry::new();
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let (site, _) = registry.open_owner_port("w1:p2", port).expect("open port");
        let lease = registry
            .acquire_tunnel("w1:p2", &site.id, false)
            .expect("lease");
        assert!(!lease.is_cancelled());

        // Closing pane removes owner_port and cancels its active tunnels.
        let closed = registry.close_pane("w1:p2");
        assert_eq!(closed, 1);
        assert!(lease.is_cancelled());
        assert!(registry.lookup_site("w1:p2", &site.id).is_none());
        drop(lease);

        // Also verify WS reverify closes an OwnerPort WS tunnel when pane disappears.
        let (site2, _) = registry.open_owner_port("w1:p2", port).expect("open port");
        let ws_server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 4096];
                let n = conn.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                let key = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                let accept = ws_accept_key(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
                let mut sink = [0u8; 64];
                while let Ok(r) = conn.read(&mut sink) {
                    if r == 0 {
                        break;
                    }
                }
            }
        });

        let (client_unix, server_unix) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix),
        ));
        let running = Arc::new(AtomicBool::new(true));
        let pane_alive = Arc::new(AtomicBool::new(true));
        let pane_alive_bg = pane_alive.clone();
        let site2_id = site2.id.clone();

        let proxy_thread = std::thread::spawn(move || {
            let mut no_guard: Option<SiteStreamGuard<'_>> = None;
            serve_site_ws_with_timeouts(
                &registry,
                &mut api_stream,
                "ws_f6".into(),
                SiteWsOpenParams {
                    pane_id: "w1:p2".into(),
                    site_id: site2_id,
                    path: "/ws".into(),
                    headers: vec![],
                    subprotocols: vec![],
                },
                move |_| {
                    if pane_alive_bg.load(Ordering::SeqCst) {
                        Ok(SitePaneTarget {
                            pane_id: "w1:p2".into(),
                            shell_pid: None,
                            site_token: None,
                        })
                    } else {
                        Err(("pane_not_found", "pane not found".into()))
                    }
                },
                &running,
                &mut no_guard,
                ProxyTimeouts {
                    ws_reverify: Duration::from_millis(80),
                    poll_step: Duration::from_millis(25),
                    ..ProxyTimeouts::default()
                },
            )
            .unwrap();
        });

        let mut reader = BufReader::new(client_unix);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let open: SuccessResponse = serde_json::from_str(&line).unwrap();
        assert!(matches!(open.result, ResponseResult::SiteWsOpened { .. }));

        // Pane disappears -> OwnerPort WS tunnel must close on reverify.
        pane_alive.store(false, Ordering::SeqCst);
        line.clear();
        reader.read_line(&mut line).unwrap();
        let err_frame: SiteWsFrame = serde_json::from_str(&line).unwrap();
        match err_frame {
            SiteWsFrame::Error { error } => assert_eq!(error.code, "site_closed"),
            other => panic!("expected site_closed error frame, got {other:?}"),
        }

        let _ = proxy_thread.join();
        let _ = ws_server.join();
    }

    #[test]
    fn attack_f8_single_snapshot_for_15_panes_and_subscriber_filter() {
        let registry = SiteRegistry::new();
        let targets: Vec<SitePaneTarget> = (1..=15)
            .map(|i| SitePaneTarget {
                pane_id: format!("w1:p{i}"),
                shell_pid: Some(1000 + i as u32),
                site_token: Some(format!("tok_{i}")),
            })
            .collect();

        let mut snapshots = 0usize;
        let scanned = scan_panes_once(&registry, &targets, "/tmp/herdr.sock", |queries| {
            snapshots += 1;
            assert_eq!(queries.len(), 15);
            queries
                .iter()
                .enumerate()
                .map(|(idx, _)| {
                    vec![LoopbackListener {
                        pid: 2000 + idx as u32,
                        start_time_token: 42,
                        addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        port: 4000 + idx as u16,
                        process_name: Some("srv".into()),
                        source: SiteSource::ProcessTree,
                    }]
                })
                .collect()
        });
        assert_eq!(snapshots, 1, "15 panes must take exactly 1 snapshot");
        assert_eq!(scanned.len(), 15);

        // Subscriber filter: only panes with active subscribers are scanned.
        let mut watch = WatchInterestState::default();
        assert_eq!(watch.filter(), WatchFilter::None);
        watch.add(Some("w1:p3"));
        let filtered = filter_targets_for_watch(targets.clone(), &watch.filter());
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].pane_id, "w1:p3");

        let mut filtered_snapshots = 0usize;
        let _ = scan_panes_once(&registry, &filtered, "/tmp/herdr.sock", |queries| {
            filtered_snapshots += 1;
            assert_eq!(queries.len(), 1);
            vec![Vec::new()]
        });
        assert_eq!(filtered_snapshots, 1);

        watch.remove(Some("w1:p3"));
        assert_eq!(watch.filter(), WatchFilter::None);
        assert!(filter_targets_for_watch(targets, &watch.filter()).is_empty());
    }

    #[test]
    fn attack_f11_redirect_blocks_slash_backslash_and_open_redirects() {
        for bad in [
            "/\\evil.com",
            "/\\evil.com/path",
            "http://localhost:5173/\\evil.com",
            "http://127.0.0.1:5173/\\evil.com",
            "http://[::1]:5173/\\evil.com",
            "http://localhost:5173//evil.com",
            "http://localhost:5173\\evil.com",
        ] {
            assert!(
                matches!(
                    rewrite_redirect_location(bad, 5173),
                    RedirectOutcome::Blocked
                ),
                "open redirect {bad} must be blocked"
            );
        }
        assert!(matches!(
            rewrite_redirect_location("/ok/path?x=1", 5173),
            RedirectOutcome::SameSite(ref s) if s == "/ok/path?x=1"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn attack_f12_stream_cap_clamped_and_ws_memory_and_idle() {
        // 12a. Non-download stream max_body_bytes is clamped to DEFAULT_STREAM_MAX_BODY_BYTES.
        assert_eq!(
            effective_stream_max_body_bytes(
                false,
                Some(100_000_000_000),
                DEFAULT_STREAM_MAX_BODY_BYTES as u64
            ),
            Some(DEFAULT_STREAM_MAX_BODY_BYTES as u64)
        );
        assert_eq!(
            effective_stream_max_body_bytes(
                false,
                Some(1024),
                DEFAULT_STREAM_MAX_BODY_BYTES as u64
            ),
            Some(1024)
        );
        assert_eq!(
            effective_stream_max_body_bytes(
                true,
                Some(100_000_000_000),
                DEFAULT_STREAM_MAX_BODY_BYTES as u64
            ),
            Some(100_000_000_000)
        );

        // 12b-i. WS frame exceeding SiteRegistry aggregate memory budget is rejected.
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let ws_server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 4096];
                let n = conn.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                let key = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                let accept = ws_accept_key(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                // Send 120-byte text frame (exceeds 64-byte test registry cap).
                let mut frame = vec![0x81, 120];
                frame.extend(std::iter::repeat_n(b'a', 120));
                let _ = conn.write_all(&frame);
                let _ = conn.flush();
            }
        });

        let small_registry = SiteRegistry::with_max_inflight_body_bytes(64);
        let (site, _) = small_registry
            .open_owner_port("w1:p1", port)
            .expect("open port");
        let (client_unix, server_unix) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix),
        ));
        let running = Arc::new(AtomicBool::new(true));
        let site_id = site.id.clone();
        let proxy_thread = std::thread::spawn(move || {
            let mut no_guard: Option<SiteStreamGuard<'_>> = None;
            serve_site_ws_with_timeouts(
                &small_registry,
                &mut api_stream,
                "ws_mem".into(),
                SiteWsOpenParams {
                    pane_id: "w1:p1".into(),
                    site_id,
                    path: "/ws".into(),
                    headers: vec![],
                    subprotocols: vec![],
                },
                |_| {
                    Ok(SitePaneTarget {
                        pane_id: "w1:p1".into(),
                        shell_pid: None,
                        site_token: None,
                    })
                },
                &running,
                &mut no_guard,
                ProxyTimeouts {
                    poll_step: Duration::from_millis(25),
                    ..ProxyTimeouts::default()
                },
            )
            .unwrap();
        });

        let mut reader = BufReader::new(client_unix);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(serde_json::from_str::<SuccessResponse>(&line).is_ok());
        line.clear();
        reader.read_line(&mut line).unwrap();
        let err_frame: SiteWsFrame = serde_json::from_str(&line).unwrap();
        match err_frame {
            SiteWsFrame::Error { error } => assert_eq!(error.code, "site_limit_exceeded"),
            other => panic!("expected site_limit_exceeded, got {other:?}"),
        }
        let _ = proxy_thread.join();
        let _ = ws_server.join();

        // 12b-ii. WS idle timeout fires when only Ping control frames arrive (no data frames).
        let listener2 = test_site_listener();
        let port2 = listener2.local_addr().unwrap().port();
        let stop_ping = Arc::new(AtomicBool::new(false));
        let stop_ping_bg = stop_ping.clone();
        let ws_server2 = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener2.accept() {
                let mut req = [0u8; 4096];
                let n = conn.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                let key = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                let accept = ws_accept_key(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
                while !stop_ping_bg.load(Ordering::Relaxed) {
                    // Control frame: Ping (0x89), 0-byte payload.
                    if conn.write_all(&[0x89, 0x00]).is_err() {
                        break;
                    }
                    let _ = conn.flush();
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });

        let registry2 = SiteRegistry::new();
        let (site2, _) = registry2
            .open_owner_port("w1:p1", port2)
            .expect("open port");
        let (client_unix2, server_unix2) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream2 = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix2),
        ));
        let running2 = Arc::new(AtomicBool::new(true));
        let site2_id = site2.id.clone();
        let proxy_thread2 = std::thread::spawn(move || {
            let mut no_guard: Option<SiteStreamGuard<'_>> = None;
            serve_site_ws_with_timeouts(
                &registry2,
                &mut api_stream2,
                "ws_idle".into(),
                SiteWsOpenParams {
                    pane_id: "w1:p1".into(),
                    site_id: site2_id,
                    path: "/ws".into(),
                    headers: vec![],
                    subprotocols: vec![],
                },
                |_| {
                    Ok(SitePaneTarget {
                        pane_id: "w1:p1".into(),
                        shell_pid: None,
                        site_token: None,
                    })
                },
                &running2,
                &mut no_guard,
                ProxyTimeouts {
                    ws_idle: Duration::from_millis(180),
                    poll_step: Duration::from_millis(25),
                    ..ProxyTimeouts::default()
                },
            )
            .unwrap();
        });

        let reader2 = BufReader::new(client_unix2);
        let mut lines2 = reader2.lines();
        let _open = lines2.next().expect("open ack").unwrap();
        let mut saw_timeout = false;
        for line in lines2 {
            let line = line.unwrap();
            let frame: SiteWsFrame = serde_json::from_str(&line).unwrap();
            if let SiteWsFrame::Error { error } = frame {
                assert_eq!(error.code, "site_upstream_timeout");
                saw_timeout = true;
                break;
            }
        }
        assert!(
            saw_timeout,
            "idle timeout must fire when no data frames arrive"
        );
        stop_ping.store(true, Ordering::Relaxed);
        let _ = proxy_thread2.join();
        let _ = ws_server2.join();
    }

    #[cfg(unix)]
    #[test]
    fn attack_f15_ws_upgrade_strips_content_length_and_transfer_encoding() {
        let listener = test_site_listener();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_bg = captured.clone();
        let ws_server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 4096];
                let n = conn.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]).into_owned();
                *captured_bg.lock().unwrap() = text;
                let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                let _ = conn.flush();
            }
        });

        let registry = SiteRegistry::new();
        let (site, _) = registry.open_owner_port("w1:p1", port).expect("open port");
        let (_client_unix, server_unix) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut api_stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server_unix),
        ));
        let running = Arc::new(AtomicBool::new(true));
        let mut no_guard: Option<SiteStreamGuard<'_>> = None;
        let _ = serve_site_ws_with_timeouts(
            &registry,
            &mut api_stream,
            "ws_f15".into(),
            SiteWsOpenParams {
                pane_id: "w1:p1".into(),
                site_id: site.id,
                path: "/ws".into(),
                headers: vec![
                    SiteHeader {
                        name: "Content-Length".into(),
                        value: "42".into(),
                    },
                    SiteHeader {
                        name: "Transfer-Encoding".into(),
                        value: "chunked".into(),
                    },
                    SiteHeader {
                        name: "X-Custom".into(),
                        value: "allowed".into(),
                    },
                ],
                subprotocols: vec![],
            },
            |_| {
                Ok(SitePaneTarget {
                    pane_id: "w1:p1".into(),
                    shell_pid: None,
                    site_token: None,
                })
            },
            &running,
            &mut no_guard,
            ProxyTimeouts {
                poll_step: Duration::from_millis(25),
                ..ProxyTimeouts::default()
            },
        );
        let _ = ws_server.join();
        let raw_req = captured.lock().unwrap().to_ascii_lowercase();
        assert!(
            !raw_req.contains("content-length:"),
            "Content-Length must be stripped from WS upgrade: {raw_req}"
        );
        assert!(
            !raw_req.contains("transfer-encoding:"),
            "Transfer-Encoding must be stripped from WS upgrade: {raw_req}"
        );
        assert!(
            raw_req.contains("x-custom: allowed"),
            "safe custom header should pass through: {raw_req}"
        );
    }
}
