//! One persistent request channel per SSH-bridged federation peer.
//!
//! The saved-peer bridge opens a new SSH channel and starts a remote
//! `remote-api-bridge` for every local connection, which costs a few round
//! trips before the request is even written. A [`PeerChannel`] instead keeps
//! one `herdr --session <session> api-bridge --multi` running through the same
//! managed SSH transport and multiplexes every one-shot request over it:
//!
//! * each request line goes out with a channel-unique id, and the reader
//!   thread hands each response line to the caller waiting on that id, so
//!   concurrent requests may complete in any order;
//! * the caller's original id is restored by replacing only the top-level
//!   `id` value of the response; every other byte is the peer's;
//! * streaming methods (which `api-bridge --multi` refuses) never use it;
//! * the channel is opened lazily, verified with a `ping` whose capabilities
//!   must advertise `api_bridge_multi`, and only used while the peer's poll
//!   reports that capability. Otherwise callers keep the per-connection path.
//!
//! A request that never reached the channel is not delivered. Once its line is
//! (even partially) written, a missing, garbled or oversized response, or the
//! channel dying, leaves delivery unknown, and the channel never re-sends it.
//! A dead channel is replaced for a later request, after a bounded backoff
//! when it keeps failing.
//!
//! The remote bridge is a process of its own: it keeps running the binary it
//! started with when the peer's server is restarted or live-updated, and its
//! per-request socket connections reach the new server. The route therefore
//! [recycles](PeerChannel::recycle) the channel when the peer's boot changes
//! (#463): requests already on the old bridge finish there, and the next one
//! starts the binary the peer runs now.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::ops::Range;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::api::client::ProxyError;
use crate::api::schema::{Method, PingParams, Request};
use crate::remote::bridge_frame::{
    BridgeFrameHeader, BRIDGE_HELLO_METHOD, BRIDGE_HELLO_RESULT_TYPE,
};
use crate::remote::{API_BRIDGE_MULTI_MAX_IN_FLIGHT, API_BRIDGE_MULTI_STREAMING_METHODS};

/// Largest response line the channel buffers. It covers the largest one-shot
/// cap any peer caller uses (the reverse gateway's 4 MiB `agent.list`); each
/// caller still enforces its own, smaller cap. A longer line is drained, and
/// only the request it answers fails.
pub(crate) const PEER_CHANNEL_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Bound on starting the remote bridge and answering the verification ping.
const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// Cap on how much of a single bounded request's deadline may be spent on an
/// optional cold persistent-channel handshake before falling back to the
/// ordinary per-request bridge.
const CHANNEL_OPEN_REQUEST_BUDGET_CAP: Duration = Duration::from_secs(5);
/// First delay before reopening after a failed open; doubles per consecutive
/// failure up to [`CHANNEL_RETRY_MAX`].
const CHANNEL_RETRY_BASE: Duration = Duration::from_secs(1);
const CHANNEL_RETRY_MAX: Duration = Duration::from_secs(300);
/// How often a waiting caller re-checks shutdown, route changes and its
/// deadline.
const CHANNEL_WAIT_POLL: Duration = Duration::from_millis(20);
const CHANNEL_ID_PREFIX: &str = "herdr-peer-channel:";
/// Maximum byte length of one framed reply header line (`{"frame":...}`).
const MAX_FRAME_HEADER_BYTES: usize = 4 * 1024;
/// Upper bound on concurrent partially-reassembled framed replies.
const MAX_PARTIAL_FRAMES: usize = API_BRIDGE_MULTI_MAX_IN_FLIGHT * 4;

/// Builds the command that starts `api-bridge --multi` on the peer. The
/// channel sets the command's stdio itself.
pub(crate) type ChannelLauncher = Arc<dyn Fn() -> io::Result<Command> + Send + Sync>;

pub(crate) struct PeerChannel {
    launcher: ChannelLauncher,
    /// The peer's latest poll advertised `api_bridge_multi`.
    advertised: AtomicBool,
    /// The route was retired; nothing opens or uses the channel any more.
    closed: AtomicBool,
    in_flight: AtomicUsize,
    next_id: AtomicU64,
    /// Monotonic generation bumped on `recycle()`, `close()`, or
    /// `drop_connection()` so an in-flight `Connection::open()` started before
    /// a reset never installs a stale connection.
    open_generation: AtomicU64,
    state: Mutex<ChannelState>,
}

#[derive(Default)]
struct ChannelState {
    connection: Option<Arc<Connection>>,
    /// True while one caller is executing `Connection::open()` outside the lock.
    opening: bool,
    /// Consecutive failed opens or connections that died before answering
    /// any request.
    failures: u32,
    retry_at: Option<Instant>,
    /// Until then, another outage does not clear the backoff: the last one did, and no
    /// connection has answered a request since.
    outage_cleared_until: Option<Instant>,
}

impl ChannelState {
    /// Clear the backoff once per outage of the peer, but not again and again for a channel
    /// that keeps failing: its opens can be what makes a slow peer miss its polls.
    fn clear_backoff_after_outage(&mut self, now: Instant) {
        if self.retry_at.is_none() || self.outage_cleared_until.is_some_and(|until| now < until) {
            return;
        }
        self.failures = 0;
        self.retry_at = None;
        self.outage_cleared_until = Some(now + CHANNEL_RETRY_MAX);
    }
}

impl std::fmt::Debug for PeerChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerChannel")
            .field("advertised", &self.advertised.load(Ordering::Relaxed))
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .field("in_flight", &self.in_flight.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl PeerChannel {
    pub(crate) fn new(launcher: ChannelLauncher) -> Arc<Self> {
        Arc::new(Self {
            launcher,
            advertised: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            next_id: AtomicU64::new(0),
            open_generation: AtomicU64::new(0),
            state: Mutex::new(ChannelState::default()),
        })
    }

    #[cfg(test)]
    pub(crate) fn is_framed_for_test(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connection
            .as_ref()
            .is_some_and(|conn| conn.shared.framed.load(Ordering::Acquire))
    }

    #[cfg(all(test, unix))]
    pub(crate) fn seed_max_backoff_for_test(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.failures = 10;
        state.retry_at = Some(Instant::now() + CHANNEL_RETRY_MAX);
    }

    /// Record whether the peer's latest poll advertised `api_bridge_multi`.
    /// A peer that stops advertising it loses its open channel; a peer that
    /// starts advertising it again clears any prior retry backoff immediately.
    pub(crate) fn set_advertised(&self, advertised: bool) {
        let was_advertised = self.advertised.swap(advertised, Ordering::AcqRel);
        if was_advertised && !advertised {
            self.drop_connection();
        } else if !was_advertised && advertised {
            self.clear_retry_backoff();
        }
    }

    fn clear_retry_backoff(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.failures = 0;
        state.retry_at = None;
        state.outage_cleared_until = None;
    }

    /// The peer answers again after a reachability outage: retry at once, unless the retry
    /// after the previous outage has failed as well. An open connection is not disturbed.
    pub(crate) fn clear_backoff_after_outage(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear_backoff_after_outage(Instant::now());
    }

    /// Stop the channel for good: the open connection's SSH process is killed
    /// and its in-flight requests end as delivery-unknown.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.drop_connection();
    }

    /// Stop handing out the open connection, without cutting it off. Requests
    /// that already hold it finish on it, and once the last of them ends its
    /// stdin closes and its process is stopped, so the bridge never has a
    /// request taken from it. The next lease opens a new bridge at once.
    pub(crate) fn recycle(&self) {
        self.open_generation.fetch_add(1, Ordering::AcqRel);
        let retired = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.failures = 0;
            state.retry_at = None;
            state.outage_cleared_until = None;
            state.connection.take()
        };
        // Outside the lock: with no lease holding it, dropping it stops the
        // bridge here.
        drop(retired);
    }

    fn drop_connection(&self) {
        self.open_generation.fetch_add(1, Ordering::AcqRel);
        let connection = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connection
            .take();
        if let Some(connection) = connection {
            connection.shutdown(&io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "federation peer channel closed",
            ));
        }
    }

    /// Reserve a request slot on an open, verified connection, opening one if
    /// needed. `None` means the caller must use the per-connection path: the
    /// method streams, the peer does not advertise `api_bridge_multi`, every
    /// slot is busy, or the channel is closed, backing off, or failed to open.
    /// Nothing has been sent for the caller's request in any of those cases.
    pub(crate) fn lease(
        self: &Arc<Self>,
        method: &Method,
        running: Option<&AtomicBool>,
    ) -> Option<ChannelLease> {
        self.lease_with_open_timeout(method, running, CHANNEL_OPEN_TIMEOUT)
    }

    /// Reserve a slot on the persistent channel, bounding any cold handshake
    /// open by `open_timeout` so optional channel acquisition never starves a
    /// caller's per-request fallback deadline.
    pub(crate) fn lease_with_open_timeout(
        self: &Arc<Self>,
        method: &Method,
        running: Option<&AtomicBool>,
        open_timeout: Duration,
    ) -> Option<ChannelLease> {
        if self.closed.load(Ordering::Acquire)
            || !self.advertised.load(Ordering::Acquire)
            || API_BRIDGE_MULTI_STREAMING_METHODS.contains(&crate::api::api_method_name(method))
        {
            return None;
        }
        self.in_flight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |in_flight| {
                (in_flight < API_BRIDGE_MULTI_MAX_IN_FLIGHT).then_some(in_flight + 1)
            })
            .ok()?;
        match self.connection(running, open_timeout) {
            Some(connection) => Some(ChannelLease {
                channel: Arc::clone(self),
                connection,
            }),
            None => {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                None
            }
        }
    }

    /// Send `request` and wait for its response without a route fence. `None`
    /// means the caller must use the per-connection path; see [`Self::lease`].
    /// Optional cold channel acquisition is capped at half of `timeout` (up to
    /// [`CHANNEL_OPEN_REQUEST_BUDGET_CAP`]) so a failing handshake leaves time
    /// for the ordinary per-request fallback.
    pub(crate) fn request(
        self: &Arc<Self>,
        request: &Request,
        max_bytes: usize,
        timeout: Duration,
        running: Option<&AtomicBool>,
    ) -> Option<Result<String, ProxyError>> {
        if max_bytes > PEER_CHANNEL_MAX_RESPONSE_BYTES {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let open_timeout = (timeout / 2).min(CHANNEL_OPEN_REQUEST_BUDGET_CAP);
        let lease = self.lease_with_open_timeout(&request.method, running, open_timeout)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        Some(
            lease
                .send(request)
                .and_then(|pending| pending.wait(&request.id, max_bytes, remaining, running)),
        )
    }

    fn connection(
        &self,
        running: Option<&AtomicBool>,
        open_timeout: Duration,
    ) -> Option<Arc<Connection>> {
        let start_generation = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(connection) = &state.connection {
                if !connection.shared.is_dead() {
                    return Some(Arc::clone(connection));
                }
                let proved = connection.shared.proved.load(Ordering::Acquire);
                state.connection = None;
                if proved {
                    state.outage_cleared_until = None;
                }
                // A connection that answered requests before dying is replaced at
                // once; one that keeps dying unproven backs off like a failed open.
                state.failures = if proved { 1 } else { state.failures + 1 };
                state.retry_at = Some(Instant::now() + retry_delay(state.failures - 1));
            }
            if state
                .retry_at
                .is_some_and(|retry_at| Instant::now() < retry_at)
            {
                return None;
            }
            if state.opening || open_timeout.is_zero() {
                // Another thread is already opening the SSH channel, or the
                // caller has no cold-open budget left; fall back immediately.
                return None;
            }
            state.opening = true;
            self.open_generation.load(Ordering::Acquire)
        };

        struct OpeningReset<'a>(&'a PeerChannel);
        impl Drop for OpeningReset<'_> {
            fn drop(&mut self) {
                self.0
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .opening = false;
            }
        }
        let reset_guard = OpeningReset(self);

        let abort = || {
            self.closed.load(Ordering::Acquire)
                || !self.advertised.load(Ordering::Acquire)
                || self.open_generation.load(Ordering::Acquire) != start_generation
                || running.is_some_and(|running| !running.load(Ordering::Relaxed))
        };
        let handshake_id = self.next_channel_id();
        let hello_id = self.next_channel_id();
        let open_deadline = Instant::now() + open_timeout.min(CHANNEL_OPEN_TIMEOUT);
        let opened = Connection::open(
            &self.launcher,
            &handshake_id,
            &hello_id,
            open_deadline,
            &abort,
        );

        // Install or discard under the lock, then release `opening` before
        // dropping any discarded connection outside the lock.
        let (installed, discarded) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.opening = false;
            match opened {
                Ok(connection) if !abort() => {
                    let connection = Arc::new(connection);
                    state.connection = Some(Arc::clone(&connection));
                    state.retry_at = None;
                    (Some(connection), None)
                }
                Ok(connection) => (None, Some(connection)),
                Err(error) => {
                    if !abort() {
                        state.failures += 1;
                        let delay = retry_delay(state.failures);
                        state.retry_at = Some(Instant::now() + delay);
                        if should_warn_open_failure(state.failures) {
                            tracing::warn!(
                                %error,
                                failures = state.failures,
                                retry_secs = delay.as_secs(),
                                "federation peer channel did not open; using per-request bridge"
                            );
                        } else {
                            tracing::debug!(
                                %error,
                                failures = state.failures,
                                retry_secs = delay.as_secs(),
                                "federation peer channel did not open; using per-request bridge"
                            );
                        }
                    }
                    (None, None)
                }
            }
        };
        std::mem::forget(reset_guard);
        drop(discarded);
        installed
    }

    fn next_channel_id(&self) -> String {
        format!(
            "{CHANNEL_ID_PREFIX}{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        )
    }
}

/// Delay before the next open after `failures` consecutive failures: none
/// for the first, then [`CHANNEL_RETRY_BASE`] doubling to [`CHANNEL_RETRY_MAX`].
fn retry_delay(failures: u32) -> Duration {
    match failures {
        0 => Duration::ZERO,
        failures => CHANNEL_RETRY_BASE
            .saturating_mul(1 << (failures - 1).min(16))
            .min(CHANNEL_RETRY_MAX),
    }
}

/// Log persistent cold-open failures at WARN on the first failure and then on
/// power-of-two checkpoints (`1, 2, 4, 8, ...`) so a peer with an outdated
/// remote CLI does not flood `herdr-server.log` while still surfacing retries.
fn should_warn_open_failure(failures: u32) -> bool {
    failures > 0 && failures.is_power_of_two()
}

/// A reserved request slot on an open connection.
pub(crate) struct ChannelLease {
    channel: Arc<PeerChannel>,
    connection: Arc<Connection>,
}

impl Drop for ChannelLease {
    fn drop(&mut self) {
        self.channel.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Serialize)]
struct WireRequest<'a> {
    id: &'a str,
    #[serde(flatten)]
    method: &'a Method,
}

impl ChannelLease {
    /// Write `request` under a channel-unique id. [`ProxyError::Connect`]
    /// means no byte of it reached the channel.
    pub(crate) fn send(self, request: &Request) -> Result<PendingReply, ProxyError> {
        let channel_id = self.channel.next_channel_id();
        let mut line = serde_json::to_vec(&WireRequest {
            id: &channel_id,
            method: &request.method,
        })
        .map_err(|error| ProxyError::Connect(io::Error::new(io::ErrorKind::InvalidInput, error)))?;
        line.push(b'\n');
        let replies = self.connection.send(&channel_id, &line)?;
        Ok(PendingReply {
            lease: self,
            channel_id,
            replies,
        })
    }
}

/// A written request waiting for its response line.
pub(crate) struct PendingReply {
    lease: ChannelLease,
    channel_id: String,
    replies: mpsc::Receiver<io::Result<Reply>>,
}

impl Drop for PendingReply {
    fn drop(&mut self) {
        self.lease.connection.shared.unregister(&self.channel_id);
    }
}

impl PendingReply {
    /// Wait for the response and return it with `original_id` restored. Every
    /// error is [`ProxyError::Read`]: the request was written. Gives up when
    /// `running` clears or `timeout` passes; a response that arrives later is
    /// dropped.
    pub(crate) fn wait(
        self,
        original_id: &str,
        max_bytes: usize,
        timeout: Duration,
        running: Option<&AtomicBool>,
    ) -> Result<String, ProxyError> {
        let deadline = Instant::now() + timeout;
        let reply = loop {
            match self.replies.recv_timeout(CHANNEL_WAIT_POLL) {
                Ok(reply) => break reply,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "federation peer channel closed before a response",
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if running.is_some_and(|running| !running.load(Ordering::Relaxed)) {
                break Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "federation poll response read interrupted by shutdown",
                ));
            }
            if Instant::now() >= deadline {
                break Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out reading federation response",
                ));
            }
        };
        let Reply { mut line, id } = reply.map_err(ProxyError::Read)?;
        self.lease
            .connection
            .shared
            .proved
            .store(true, Ordering::Release);
        // The per-connection read counts the newline against the cap too.
        if line.len() >= max_bytes {
            return Err(ProxyError::Read(io::Error::new(
                io::ErrorKind::InvalidData,
                "federation response line is too large",
            )));
        }
        if let Some(error) = bridge_transport_error(&line) {
            return Err(bridge_failure(error));
        }
        let original = serde_json::to_vec(original_id)
            .map_err(|error| ProxyError::Read(io::Error::new(io::ErrorKind::InvalidData, error)))?;
        line.splice(id, original);
        String::from_utf8(line)
            .map_err(|error| ProxyError::Read(io::Error::new(io::ErrorKind::InvalidData, error)))
    }
}

/// A bridge connects before it writes any byte of the request, so without a server nobody
/// received it. Bridges before the `reason` field name that only by the OS error.
fn bridge_failure(error: BridgeError) -> ProxyError {
    let BridgeError {
        message, reason, ..
    } = error;
    let nobody_listens = reason.as_deref() == Some(crate::remote::API_BRIDGE_NOT_RUNNING)
        || ["No such file or directory", "Connection refused"]
            .iter()
            .any(|error| message.contains(error));
    if nobody_listens {
        return ProxyError::Connect(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "herdrup is not running there",
        ));
    }
    ProxyError::Read(io::Error::other(message))
}

#[derive(Deserialize)]
struct BridgeErrorProbe {
    error: Option<BridgeError>,
}

#[derive(Deserialize)]
struct BridgeError {
    code: String,
    message: String,
    #[serde(default)]
    reason: Option<String>,
}

/// The error of an `api-bridge` `transport_error` envelope. The bridge
/// emits one when its own connection to the peer's API socket fails, before
/// or after the request reached it, so whether the peer acted is unknown: it is
/// reported as delivery-unknown. (The per-connection path passed this envelope
/// through to the caller verbatim; the classification is deliberate.) The API
/// server never uses this code.
fn bridge_transport_error(line: &[u8]) -> Option<BridgeError> {
    const CODE: &[u8] = b"\"transport_error\"";
    if !line.windows(CODE.len()).any(|window| window == CODE) {
        return None;
    }
    let error = serde_json::from_slice::<BridgeErrorProbe>(line)
        .ok()?
        .error?;
    (error.code == "transport_error").then_some(error)
}

/// One response line and the byte range of its top-level `id` value.
struct Reply {
    line: Vec<u8>,
    id: Range<usize>,
}

/// One running `api-bridge --multi` process. Its reader thread is detached:
/// it ends on its own once the process output closes, which a descendant
/// still holding stdout can delay well past the kill, so dropping a
/// connection never waits for it.
struct Connection {
    shared: Arc<ConnectionShared>,
    stdin: Mutex<Option<ChildStdin>>,
}

struct ConnectionShared {
    /// Callers waiting on a response, by channel id; `None` once dead.
    pending: Mutex<Option<HashMap<String, mpsc::SyncSender<io::Result<Reply>>>>>,
    /// The connection answered a request (not just the verification ping).
    proved: AtomicBool,
    /// True once `bridge.hello {frames: true}` was accepted and the reader
    /// switched to framed mode.
    framed: AtomicBool,
    /// Expected channel id of the `bridge.hello` handshake reply so the reader
    /// switches to framed mode on the exact reply line with zero race.
    hello_id: String,
    child: Mutex<Child>,
}

impl ConnectionShared {
    fn is_dead(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    fn register(&self, channel_id: &str) -> Option<mpsc::Receiver<io::Result<Reply>>> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()?
            .insert(channel_id.to_owned(), sender);
        Some(receiver)
    }

    fn unregister(&self, channel_id: &str) {
        if let Some(pending) = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            pending.remove(channel_id);
        }
    }

    fn has_waiter(&self, channel_id: &str) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|pending| pending.contains_key(channel_id))
    }

    fn retain_waiting_partials(&self, partials: &mut HashMap<String, PartialFramedReply>) {
        let guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.as_ref() {
            Some(pending) => partials.retain(|frame, _| pending.contains_key(frame)),
            None => partials.clear(),
        }
    }

    fn deliver(&self, channel_id: &str, reply: io::Result<Reply>) {
        let waiter = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .and_then(|pending| pending.remove(channel_id));
        match waiter {
            // Capacity one and removed from the map, so this never blocks.
            Some(waiter) => {
                let _ = waiter.try_send(reply);
            }
            None => tracing::debug!(
                channel_id,
                "federation peer channel dropped a response nobody waits for"
            ),
        }
    }

    /// Mark the connection dead and fail every waiter with `error`.
    fn fail(&self, error: &io::Error) {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        for (_, waiter) in pending.into_iter().flatten() {
            let _ = waiter.try_send(Err(io::Error::new(error.kind(), error.to_string())));
        }
    }

    fn kill(&self) {
        let mut child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Connection {
    fn open(
        launcher: &ChannelLauncher,
        handshake_id: &str,
        hello_id: &str,
        open_deadline: Instant,
        abort: &dyn Fn() -> bool,
    ) -> io::Result<Self> {
        let mut command = launcher()?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to start federation peer channel: {error}"),
            )
        })?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("federation peer channel stdio missing"));
        };
        let shared = Arc::new(ConnectionShared {
            pending: Mutex::new(Some(HashMap::new())),
            proved: AtomicBool::new(false),
            framed: AtomicBool::new(false),
            hello_id: hello_id.to_owned(),
            child: Mutex::new(child),
        });
        let reader_shared = Arc::clone(&shared);
        if let Err(error) = crate::thread_spawn::Builder::new()
            .name("herdr-peer-channel".into())
            .spawn(move || read_replies(stdout, &reader_shared))
        {
            shared.kill();
            return Err(error);
        }
        // From here dropping `connection` kills the process.
        let connection = Self {
            shared,
            stdin: Mutex::new(Some(stdin)),
        };
        connection.verify(handshake_id, hello_id, open_deadline, abort)?;
        Ok(connection)
    }

    fn wait_handshake_reply(
        &self,
        replies: &mpsc::Receiver<io::Result<Reply>>,
        deadline: Instant,
        abort: &dyn Fn() -> bool,
        what: &str,
    ) -> io::Result<Reply> {
        loop {
            match replies.recv_timeout(CHANNEL_WAIT_POLL) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("federation peer channel closed before answering its {what}"),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if abort() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "federation peer channel open cancelled",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("federation peer channel did not answer its {what}"),
                ));
            }
        }
    }

    /// Ping through the new channel and require `api_bridge_multi` in the
    /// answer, proving the remote binary runs `api-bridge --multi` for the
    /// selected session. When the peer also advertises `api_bridge_frames`,
    /// negotiate `bridge.hello {frames: true}` so large replies interleave and
    /// never HoL-block concurrent interactive keystrokes (falling back cleanly
    /// to unframed mode if the bridge rejects `bridge.hello`).
    fn verify(
        &self,
        handshake_id: &str,
        hello_id: &str,
        deadline: Instant,
        abort: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        let mut line = serde_json::to_vec(&Request {
            id: handshake_id.to_owned(),
            method: Method::Ping(PingParams::default()),
        })
        .map_err(io::Error::other)?;
        line.push(b'\n');
        let replies = self
            .send(handshake_id, &line)
            .map_err(|error| match error {
                ProxyError::Connect(error) | ProxyError::Read(error) => error,
            })?;
        let reply = self.wait_handshake_reply(&replies, deadline, abort, "ping")?;
        let pong: serde_json::Value = serde_json::from_slice(&reply.line)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let multi = pong
            .pointer("/result/type")
            .and_then(serde_json::Value::as_str)
            == Some("pong")
            && pong
                .pointer("/result/capabilities/api_bridge_multi")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
        if !multi {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "federation peer api-bridge does not advertise api_bridge_multi",
            ));
        }

        let supports_frames = pong
            .pointer("/result/capabilities/api_bridge_frames")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if supports_frames {
            let mut hello_line = serde_json::to_vec(&serde_json::json!({
                "id": hello_id,
                "method": BRIDGE_HELLO_METHOD,
                "params": { "frames": true },
            }))
            .map_err(io::Error::other)?;
            hello_line.push(b'\n');
            let hello_replies = self
                .send(hello_id, &hello_line)
                .map_err(|error| match error {
                    ProxyError::Connect(error) | ProxyError::Read(error) => error,
                })?;
            let _hello_reply =
                self.wait_handshake_reply(&hello_replies, deadline, abort, BRIDGE_HELLO_METHOD)?;
            if !self.shared.framed.load(Ordering::Acquire) {
                tracing::debug!(
                    "federation peer bridge did not enable frames on bridge.hello; staying unframed"
                );
            }
        }
        Ok(())
    }

    /// Register `channel_id`, then write `line`. A failed write kills the
    /// connection; it is [`ProxyError::Connect`] only when no byte left.
    fn send(
        &self,
        channel_id: &str,
        line: &[u8],
    ) -> Result<mpsc::Receiver<io::Result<Reply>>, ProxyError> {
        let closed = || {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "federation peer channel is closed",
            )
        };
        let replies = self
            .shared
            .register(channel_id)
            .ok_or_else(|| ProxyError::Connect(closed()))?;
        let mut stdin = self.stdin.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(writer) = stdin.as_mut() else {
            self.shared.unregister(channel_id);
            return Err(ProxyError::Connect(closed()));
        };
        let mut written = 0;
        while written < line.len() {
            match writer.write(&line[written..]) {
                Ok(0) => {
                    drop(stdin);
                    return Err(self.write_failed(channel_id, written, closed()));
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    drop(stdin);
                    return Err(self.write_failed(channel_id, written, error));
                }
            }
        }
        Ok(replies)
    }

    fn write_failed(&self, channel_id: &str, written: usize, error: io::Error) -> ProxyError {
        self.shared.unregister(channel_id);
        self.shutdown(&error);
        if written == 0 {
            ProxyError::Connect(error)
        } else {
            ProxyError::Read(error)
        }
    }

    /// Fail every waiter with `error` and stop the process; the reader then
    /// sees end of output and exits.
    fn shutdown(&self, error: &io::Error) {
        self.shared.fail(error);
        drop(
            self.stdin
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        self.shared.kill();
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.shutdown(&io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "federation peer channel closed",
        ));
    }
}

fn read_replies(stdout: ChildStdout, shared: &ConnectionShared) {
    let mut reader = BufReader::new(stdout);
    let error = match crate::remote::discard_remote_output_preamble(&mut reader) {
        Ok(()) => dispatch_replies(&mut reader, shared),
        Err(error) => error,
    };
    tracing::debug!(%error, "federation peer channel ended");
    shared.fail(&error);
    shared.kill();
}

fn bridge_hello_enabled_frames(line: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return false;
    };
    value
        .pointer("/result/type")
        .and_then(serde_json::Value::as_str)
        == Some(BRIDGE_HELLO_RESULT_TYPE)
        && value
            .pointer("/result/frames")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
}

#[derive(Default)]
struct PartialFramedReply {
    buf: Vec<u8>,
    too_long: bool,
}

fn drain_exact(reader: &mut impl BufRead, mut remaining: usize) -> io::Result<()> {
    let mut discard = [0u8; 8192];
    while remaining > 0 {
        let step = remaining.min(discard.len());
        reader.read_exact(&mut discard[..step])?;
        remaining -= step;
    }
    Ok(())
}

/// Hand every response line (or interleaved frame after `bridge.hello`) to its
/// waiter until the channel ends or garbles; returns why it stopped.
fn dispatch_replies(reader: &mut impl BufRead, shared: &ConnectionShared) -> io::Error {
    let garbled = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "federation peer channel sent a response without a request id",
        )
    };
    let mut line = Vec::new();
    let mut framed = false;
    let mut partials: HashMap<String, PartialFramedReply> = HashMap::new();
    loop {
        if !framed {
            match read_reply_line(reader, &mut line) {
                Err(error) => return error,
                Ok(ReplyLine::Eof) => {
                    return io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "federation peer channel closed",
                    );
                }
                Ok(ReplyLine::Line) => {
                    let Some(trimmed) = trimmed_range(&line) else {
                        continue;
                    };
                    line.truncate(trimmed.end);
                    line.drain(..trimmed.start);
                    let Some((channel_id, id)) = channel_id(&line, true) else {
                        return garbled();
                    };
                    if channel_id == shared.hello_id && bridge_hello_enabled_frames(&line) {
                        framed = true;
                        shared.framed.store(true, Ordering::Release);
                    }
                    let line = std::mem::take(&mut line);
                    shared.deliver(&channel_id, Ok(Reply { line, id }));
                }
                Ok(ReplyLine::TooLong) => {
                    let start = trimmed_range(&line).map_or(0, |range| range.start);
                    let Some((channel_id, _)) = channel_id(&line[start..], false) else {
                        return garbled();
                    };
                    shared.deliver(
                        &channel_id,
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "federation response line is too large",
                        )),
                    );
                }
            }
            continue;
        }

        // Framed mode: each frame is `<header JSON>\n<len raw bytes>`.
        line.clear();
        let header_limit = MAX_FRAME_HEADER_BYTES as u64 + 1;
        match reader
            .by_ref()
            .take(header_limit)
            .read_until(b'\n', &mut line)
        {
            Err(error) => return error,
            Ok(0) => {
                return io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "federation peer channel closed",
                );
            }
            Ok(_) => {}
        }
        if line.last() != Some(&b'\n') {
            return io::Error::new(
                io::ErrorKind::InvalidData,
                "federation peer channel sent a truncated or oversized frame header",
            );
        }
        line.pop();
        let header = match BridgeFrameHeader::parse(&line) {
            Ok(header) => header,
            Err(_) => {
                return io::Error::new(
                    io::ErrorKind::InvalidData,
                    "federation peer channel sent an invalid frame header",
                );
            }
        };
        if header.len > PEER_CHANNEL_MAX_RESPONSE_BYTES {
            return io::Error::new(
                io::ErrorKind::InvalidData,
                "federation peer channel sent an oversized frame payload",
            );
        }
        if header.abort {
            if let Err(error) = drain_exact(reader, header.len) {
                return error;
            }
            partials.remove(&header.frame);
            continue;
        }
        // Never allocate or retain partial payloads for unknown, timed-out, or
        // cancelled callers.
        if !shared.has_waiter(&header.frame) {
            partials.remove(&header.frame);
            if let Err(error) = drain_exact(reader, header.len) {
                return error;
            }
            continue;
        }
        if !partials.contains_key(&header.frame) {
            if !partials.is_empty() {
                shared.retain_waiting_partials(&mut partials);
            }
            if partials.len() >= MAX_PARTIAL_FRAMES {
                return io::Error::new(
                    io::ErrorKind::InvalidData,
                    "federation peer channel exceeded partial frame limit",
                );
            }
        }
        let partial = partials.entry(header.frame.clone()).or_default();
        if partial.too_long
            || partial.buf.len().saturating_add(header.len) > PEER_CHANNEL_MAX_RESPONSE_BYTES
        {
            partial.too_long = true;
            partial.buf.clear();
            if let Err(error) = drain_exact(reader, header.len) {
                return error;
            }
        } else if header.len > 0 {
            let start = partial.buf.len();
            partial.buf.resize(start + header.len, 0);
            if let Err(error) = reader.read_exact(&mut partial.buf[start..]) {
                return error;
            }
        }
        if header.last {
            let Some(mut completed) = partials.remove(&header.frame) else {
                continue;
            };
            if completed.too_long {
                shared.deliver(
                    &header.frame,
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "federation response line is too large",
                    )),
                );
                continue;
            }
            let Some(trimmed) = trimmed_range(&completed.buf) else {
                return garbled();
            };
            completed.buf.truncate(trimmed.end);
            completed.buf.drain(..trimmed.start);
            let Some((channel_id, id)) = channel_id(&completed.buf, true) else {
                return garbled();
            };
            if channel_id != header.frame {
                return io::Error::new(
                    io::ErrorKind::InvalidData,
                    "federation peer channel frame id did not match response id",
                );
            }
            shared.deliver(
                &channel_id,
                Ok(Reply {
                    line: completed.buf,
                    id,
                }),
            );
        }
    }
}

enum ReplyLine {
    Eof,
    Line,
    /// Longer than [`PEER_CHANNEL_MAX_RESPONSE_BYTES`]; `line` holds its
    /// first bytes and the rest was drained.
    TooLong,
}

fn read_reply_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<ReplyLine> {
    line.clear();
    let limit = PEER_CHANNEL_MAX_RESPONSE_BYTES as u64 + 1;
    if reader.by_ref().take(limit).read_until(b'\n', line)? == 0 {
        return Ok(ReplyLine::Eof);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        return Ok(ReplyLine::Line);
    }
    if line.len() <= PEER_CHANNEL_MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "federation peer channel closed mid-response",
        ));
    }
    reader.skip_until(b'\n')?;
    Ok(ReplyLine::TooLong)
}

fn trimmed_range(line: &[u8]) -> Option<Range<usize>> {
    let start = line.iter().position(|byte| !byte.is_ascii_whitespace())?;
    let end = line.iter().rposition(|byte| !byte.is_ascii_whitespace())? + 1;
    Some(start..end)
}

/// The decoded top-level `id` of a response line and the byte range of its
/// JSON string value.
fn channel_id(line: &[u8], complete: bool) -> Option<(String, Range<usize>)> {
    let id = top_level_id_span(line, complete)?;
    let decoded = serde_json::from_slice::<String>(&line[id.clone()]).ok()?;
    Some((decoded, id))
}

/// Byte range of the top-level `"id"` member's string value (quotes
/// included) in a JSON object. A `complete` line is scanned to its end, and a
/// repeated `id` makes it ambiguous; a truncated prefix stops at the first.
fn top_level_id_span(line: &[u8], complete: bool) -> Option<Range<usize>> {
    let mut at = skip_whitespace(line, 0);
    if line.get(at) != Some(&b'{') {
        return None;
    }
    at = skip_whitespace(line, at + 1);
    if line.get(at) == Some(&b'}') {
        return None;
    }
    let mut found = None;
    loop {
        if line.get(at) != Some(&b'"') {
            return None;
        }
        let key_end = json_string_end(line, at)?;
        let is_id = json_key_is_id(&line[at..key_end]);
        at = skip_whitespace(line, key_end);
        if line.get(at) != Some(&b':') {
            return None;
        }
        at = skip_whitespace(line, at + 1);
        let value_end = json_value_end(line, at)?;
        if is_id {
            if found.is_some() || line.get(at) != Some(&b'"') {
                return None;
            }
            found = Some(at..value_end);
            if !complete {
                return found;
            }
        }
        at = skip_whitespace(line, value_end);
        match line.get(at)? {
            b',' => at = skip_whitespace(line, at + 1),
            b'}' => break,
            _ => return None,
        }
    }
    (skip_whitespace(line, at + 1) == line.len())
        .then_some(found)
        .flatten()
}

fn skip_whitespace(line: &[u8], mut at: usize) -> usize {
    while line.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

fn json_key_is_id(key: &[u8]) -> bool {
    key == b"\"id\""
        || (key.contains(&b'\\')
            && serde_json::from_slice::<String>(key).is_ok_and(|key| key == "id"))
}

/// End (exclusive) of the JSON string starting at `start`.
fn json_string_end(line: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 1;
    loop {
        match line.get(at)? {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
}

/// End (exclusive) of the JSON value starting at `start`.
fn json_value_end(line: &[u8], start: usize) -> Option<usize> {
    match line.get(start)? {
        b'"' => json_string_end(line, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut at = start;
            loop {
                match line.get(at)? {
                    b'"' => {
                        at = json_string_end(line, at)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(at + 1);
                        }
                    }
                    _ => {}
                }
                at += 1;
            }
        }
        _ => {
            let end = line[start..]
                .iter()
                .position(|byte| matches!(byte, b',' | b'}' | b']') || byte.is_ascii_whitespace())
                .map_or(line.len(), |offset| start + offset);
            (end > start).then_some(end)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rewrite(line: &str, original: &str) -> Option<String> {
        let (channel, id) = channel_id(line.as_bytes(), true)?;
        assert_eq!(channel, "herdr-peer-channel:7");
        let mut bytes = line.as_bytes().to_vec();
        bytes.splice(id, serde_json::to_vec(original).unwrap());
        Some(String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn response_id_is_restored_byte_exactly() {
        let original = "orig \"quoted\" é/1\\";
        let cases = [
            (
                r#"{"id":"herdr-peer-channel:7","result":{"type":"ok"}}"#,
                r#"{"id":"orig \"quoted\" é/1\\","result":{"type":"ok"}}"#,
            ),
            (
                r#"{"error":{"code":"x","message":"\"id\":\"no\"","id":"nested"} , "id" : "herdr-peer-channel:7" }"#,
                r#"{"error":{"code":"x","message":"\"id\":\"no\"","id":"nested"} , "id" : "orig \"quoted\" é/1\\" }"#,
            ),
            (
                r#"{"result":[1,{"id":"x"},"]"],"n":-1.5e3,"t":true,"\u0069d":"herdr-peer-channel:7"}"#,
                r#"{"result":[1,{"id":"x"},"]"],"n":-1.5e3,"t":true,"\u0069d":"orig \"quoted\" é/1\\"}"#,
            ),
        ];
        for (line, expected) in cases {
            assert_eq!(rewrite(line, original).as_deref(), Some(expected), "{line}");
        }
    }

    #[test]
    fn ambiguous_or_missing_ids_are_garbled() {
        for line in [
            r#"{"result":{"id":"herdr-peer-channel:7"}}"#,
            r#"{"id":"herdr-peer-channel:7","id":"herdr-peer-channel:7"}"#,
            r#"{"id":7}"#,
            r#"["herdr-peer-channel:7"]"#,
            r#"{"id":"herdr-peer-channel:7""#,
            r#"{"id":"herdr-peer-channel:7"} trailing"#,
            "",
        ] {
            assert!(channel_id(line.as_bytes(), true).is_none(), "{line}");
        }
    }

    #[test]
    fn truncated_response_still_names_its_request() {
        let line = br#"{"id":"herdr-peer-channel:7","result":{"type":"pane_read","text":"aaaa"#;
        assert_eq!(
            channel_id(line, false).map(|(id, _)| id).as_deref(),
            Some("herdr-peer-channel:7")
        );
        assert!(channel_id(line, true).is_none());
    }

    #[test]
    fn channel_requests_carry_only_the_channel_id() {
        let request = Request {
            id: "client-id".into(),
            method: Method::Ping(PingParams::default()),
        };
        let wire = serde_json::to_value(WireRequest {
            id: "herdr-peer-channel:3",
            method: &request.method,
        })
        .unwrap();
        let mut expected = serde_json::to_value(&request).unwrap();
        expected["id"] = "herdr-peer-channel:3".into();
        assert_eq!(wire, expected);
    }

    /// A failed cold open must return within its open deadline even when a
    /// descendant of the launched process keeps its stdout open: dropping the
    /// connection must not wait for the reader to see end of output.
    #[cfg(unix)]
    #[test]
    fn failed_cold_open_does_not_wait_for_inherited_stdout() {
        let launcher: ChannelLauncher = Arc::new(|| {
            let mut command = Command::new("sh");
            command.args(["-c", "sleep 5 & exec sleep 5"]);
            Ok(command)
        });
        let started = Instant::now();
        let opened = Connection::open(
            &launcher,
            "herdr-peer-channel:handshake",
            "herdr-peer-channel:hello",
            Instant::now() + Duration::from_millis(100),
            &|| false,
        );
        let elapsed = started.elapsed();
        assert!(opened.is_err(), "a silent bridge must fail verification");
        assert!(
            elapsed < Duration::from_secs(2),
            "failed cold open blocked on the reader for {elapsed:?}"
        );
    }

    #[test]
    fn retry_delay_is_bounded() {
        assert_eq!(retry_delay(0), Duration::ZERO);
        assert_eq!(retry_delay(1), CHANNEL_RETRY_BASE);
        assert_eq!(retry_delay(2), CHANNEL_RETRY_BASE * 2);
        assert_eq!(retry_delay(9), Duration::from_secs(256));
        assert_eq!(retry_delay(10), Duration::from_secs(300));
        assert_eq!(retry_delay(40), CHANNEL_RETRY_MAX);
    }

    #[cfg(unix)]
    #[test]
    fn recycle_and_re_advertise_reset_retry_backoff() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_bg = Arc::clone(&attempts);
        let launcher: ChannelLauncher = Arc::new(move || {
            attempts_bg.fetch_add(1, Ordering::SeqCst);
            let mut command = Command::new("sh");
            command.args(["-c", "exit 1"]);
            Ok(command)
        });
        let channel = PeerChannel::new(launcher);
        channel.set_advertised(true);
        let ping = Method::Ping(PingParams::default());

        // First failed open enters backoff: an immediate retry does not spawn again.
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // Boot change (`recycle`) clears backoff immediately so an upgraded peer
        // does not wait up to 5 minutes to establish a multi channel.
        channel.recycle();
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        // Capability toggling off then back on also clears backoff immediately.
        channel.set_advertised(false);
        channel.set_advertised(true);
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Recovery from an outage also allows an immediate retry, without a boot or
        // capability flip.
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        channel.clear_backoff_after_outage();
        assert!(channel.lease(&ping, None).is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn an_outage_clears_the_backoff_again_only_after_its_longest_wait() {
        let start = Instant::now();
        let failed = |state: &mut ChannelState, now: Instant| {
            state.failures += 1;
            state.retry_at = Some(now + CHANNEL_RETRY_MAX);
        };
        let mut state = ChannelState::default();

        // Nothing to clear: the next outage still may.
        state.clear_backoff_after_outage(start);
        failed(&mut state, start);
        state.clear_backoff_after_outage(start);
        assert_eq!((state.failures, state.retry_at), (0, None));

        failed(&mut state, start);
        let soon = start + CHANNEL_RETRY_MAX - Duration::from_secs(1);
        state.clear_backoff_after_outage(soon);
        assert_eq!(state.failures, 1, "the retry after the last outage failed");

        state.clear_backoff_after_outage(start + CHANNEL_RETRY_MAX);
        assert_eq!((state.failures, state.retry_at), (0, None));
    }

    #[cfg(unix)]
    #[test]
    fn a_connection_that_answered_lets_the_next_outage_clear_the_backoff() {
        for proved in [false, true] {
            let channel = PeerChannel::new(Arc::new(|| {
                let mut command = Command::new("sh");
                command.args(["-c", "exit 1"]);
                Ok(command)
            }));
            channel.set_advertised(true);
            let ping = Method::Ping(PingParams::default());
            assert!(channel.lease(&ping, None).is_none());
            channel.clear_backoff_after_outage();

            // The retry connects and dies, after it answered or before. The next open fails.
            channel.state.lock().unwrap().connection = Some(Arc::new(Connection {
                shared: Arc::new(ConnectionShared {
                    pending: Mutex::new(None),
                    proved: AtomicBool::new(proved),
                    framed: AtomicBool::new(false),
                    hello_id: String::new(),
                    child: Mutex::new(Command::new("true").spawn().expect("spawn child")),
                }),
                stdin: Mutex::new(None),
            }));
            assert!(channel.lease(&ping, None).is_none());
            channel.seed_max_backoff_for_test();
            channel.clear_backoff_after_outage();
            let cleared = channel.state.lock().unwrap().retry_at.is_none();
            assert_eq!(cleared, proved);
        }
    }

    #[test]
    fn a_bridge_without_a_server_did_not_deliver_the_request() {
        let failure = |message: &str, reason: Option<&str>| {
            bridge_failure(BridgeError {
                code: "transport_error".into(),
                message: message.into(),
                reason: reason.map(str::to_owned),
            })
        };
        for (message, reason) in [
            ("api-bridge: No such file or directory (os error 2)", None),
            ("api-bridge: Connection refused (os error 111)", None),
            ("api-bridge: Connection refused (os error 61)", None),
            (
                "api-bridge: The system cannot find the file specified. (os error 2)",
                Some("server_not_running"),
            ),
        ] {
            let failure = failure(message, reason);
            assert!(matches!(failure, ProxyError::Connect(_)), "{message}");
            assert_eq!(failure.to_string(), "herdrup is not running there");
        }
        let reset = failure("api-bridge: Connection reset by peer (os error 104)", None);
        assert!(matches!(reset, ProxyError::Read(_)));
    }

    #[test]
    fn bridge_transport_errors_are_recognized() {
        assert_eq!(
            bridge_transport_error(
                br#"{"error":{"code":"transport_error","message":"api-bridge: refused"},"id":"x"}"#
            )
            .map(|error| error.message),
            Some("api-bridge: refused".to_owned())
        );
        assert!(
            bridge_transport_error(br#"{"id":"x","result":{"type":"transport_error"}}"#).is_none()
        );
    }

    #[test]
    fn framed_reply_with_conflicting_frame_and_payload_id_is_rejected() {
        let mut wire = Vec::new();
        // 1) Plain bridge.hello response enables framed mode.
        wire.extend_from_slice(
            br#"{"id":"herdr-peer-channel:hello","result":{"type":"bridge_hello","frames":true}}"#,
        );
        wire.push(b'\n');
        // 2) Framed reply whose header names "req-1" while JSON payload names "req-2".
        let payload = br#"{"id":"req-2","result":{"type":"ok"}}"#;
        crate::remote::bridge_frame::write_frame_header(
            &mut wire,
            "req-1",
            payload.len(),
            true,
            false,
            false,
        );
        wire.extend_from_slice(payload);

        // Spawn a harmless dummy child to populate `ConnectionShared`.
        #[cfg(unix)]
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .spawn()
            .expect("spawn dummy child");
        #[cfg(windows)]
        let child = Command::new("cmd")
            .args(["/C", "exit 0"])
            .spawn()
            .expect("spawn dummy child");
        let shared = ConnectionShared {
            pending: Mutex::new(Some(HashMap::new())),
            proved: AtomicBool::new(false),
            framed: AtomicBool::new(false),
            hello_id: "herdr-peer-channel:hello".into(),
            child: Mutex::new(child),
        };
        let hello_rx = shared.register("herdr-peer-channel:hello").unwrap();
        let rx_1 = shared.register("req-1").unwrap();
        let rx_2 = shared.register("req-2").unwrap();

        let mut cursor = io::Cursor::new(wire);
        let err = dispatch_replies(&mut cursor, &shared);
        let _ = shared.child.lock().unwrap().wait();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(hello_rx.try_recv().is_ok());
        assert!(
            rx_1.try_recv().is_err(),
            "req-1 must not receive a payload whose id conflicts with its frame"
        );
        assert!(
            rx_2.try_recv().is_err(),
            "req-2 must not be misdelivered a reply reassembled under frame req-1"
        );
    }

    #[test]
    fn framed_reader_discards_orphaned_partials_without_exceeding_limit_or_breaking_valid_replies()
    {
        let mut wire = Vec::new();
        wire.extend_from_slice(
            br#"{"id":"herdr-peer-channel:hello","result":{"type":"bridge_hello","frames":true}}"#,
        );
        wire.push(b'\n');

        // Send 100 partial (non-last) chunks for unknown/cancelled frame IDs
        // (well above MAX_PARTIAL_FRAMES), none of which have a waiting caller.
        let orphan_count = MAX_PARTIAL_FRAMES.max(100) + 36;
        for i in 0..orphan_count {
            let chunk = br#"{"id":"orphan","partial":true"#;
            crate::remote::bridge_frame::write_frame_header(
                &mut wire,
                &format!("orphan-{i}"),
                chunk.len(),
                false,
                false,
                false,
            );
            wire.extend_from_slice(chunk);
        }

        // Follow with a valid two-chunk framed reply for a live waiting caller.
        let part1 = br#"{"id":"valid-req","#;
        let part2 = br#""result":{"type":"ok"}}"#;
        crate::remote::bridge_frame::write_frame_header(
            &mut wire,
            "valid-req",
            part1.len(),
            false,
            false,
            false,
        );
        wire.extend_from_slice(part1);
        crate::remote::bridge_frame::write_frame_header(
            &mut wire,
            "valid-req",
            part2.len(),
            true,
            false,
            false,
        );
        wire.extend_from_slice(part2);

        #[cfg(unix)]
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .spawn()
            .expect("spawn dummy child");
        #[cfg(windows)]
        let child = Command::new("cmd")
            .args(["/C", "exit 0"])
            .spawn()
            .expect("spawn dummy child");
        let shared = ConnectionShared {
            pending: Mutex::new(Some(HashMap::new())),
            proved: AtomicBool::new(false),
            framed: AtomicBool::new(false),
            hello_id: "herdr-peer-channel:hello".into(),
            child: Mutex::new(child),
        };
        let hello_rx = shared.register("herdr-peer-channel:hello").unwrap();
        let valid_rx = shared.register("valid-req").unwrap();

        let mut cursor = io::Cursor::new(wire);
        let err = dispatch_replies(&mut cursor, &shared);
        let _ = shared.child.lock().unwrap().wait();

        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "orphaned partial chunks must be discarded without hitting partial limit: {err}"
        );
        assert!(hello_rx.try_recv().is_ok());
        let reply = valid_rx
            .try_recv()
            .expect("valid framed reply must still be delivered")
            .expect("valid framed reply must succeed");
        assert_eq!(
            reply.line,
            br#"{"id":"valid-req","result":{"type":"ok"}}"#.to_vec()
        );
    }
}
