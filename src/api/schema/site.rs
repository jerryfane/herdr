use serde::{Deserialize, Serialize};

use super::response::ErrorBody;

/// Scheme spoken by a discovered or owner-opened local site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteScheme {
    Http,
}

/// How the server authorized a local loopback listener for a pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SiteSource {
    /// Listening socket owned by a live PID in the pane's process tree.
    ProcessTree,
    /// Listening socket owned by a same-user process whose environment carries
    /// this pane's `HERDR_PANE_ID`.
    PaneEnv,
    /// Explicitly authorized by the owner via `site.open_port` until closed.
    OwnerPort,
}

fn default_site_source() -> SiteSource {
    SiteSource::ProcessTree
}

/// One local loopback site exposed for a pane (`site.list` / `site.open_port`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteInfo {
    /// Opaque server-assigned identifier bound to `(pane_id, pid, start_time, ip, port)`
    /// (or `(pane_id, port)` for an owner-opened port). Clients never supply a host/port
    /// to proxy requests.
    pub id: String,
    pub pane_id: String,
    pub port: u16,
    pub scheme: SiteScheme,
    pub host_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    pub started_unix_ms: u64,
    #[serde(default = "default_site_source")]
    pub source: SiteSource,
}

/// One HTTP header name/value pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteHeader {
    pub name: String,
    pub value: String,
}

/// `site.list`: list live loopback sites owned by the target pane (or all local
/// panes when `target` is omitted).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// `site.open_port`: owner-only manual authorization of one loopback port for a
/// pane (for example a Docker-published port) until `site.close` or pane close.
/// Never callable by guests, agents, or federation peers, and refuses herdr's
/// own listening ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteOpenPortParams {
    pub pane_id: String,
    pub port: u16,
}

/// `site.http`: one bounded HTTP/1.1 request proxied to a local site.
/// For responses larger than 1 MiB, SSE event streams, or user downloads, use
/// `site.http.stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteHttpParams {
    pub pane_id: String,
    pub site_id: String,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<SiteHeader>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
}

/// Response payload for `site.http`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteHttpResponse {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<SiteHeader>,
    #[serde(default)]
    pub body_base64: String,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub truncated: bool,
    /// Present when upstream returned a 3xx `Location` pointing to a different
    /// origin; herdr does not follow or proxy it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_redirect: Option<String>,
}

/// `site.http.stream`: streaming HTTP/1.1 proxy over one API connection.
/// Delivers raw upstream response bytes (never decompressed) in NDJSON
/// [`SiteHttpStreamEvent`] chunks so responses >1 MiB, SSE streams, and
/// user-initiated downloads work without buffering one giant base64 blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteHttpStreamParams {
    pub pane_id: String,
    pub site_id: String,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<SiteHeader>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
    /// When true, the client streams request body chunks after opening (each
    /// line a [`SiteHttpStreamInput`]) instead of passing `body_base64`.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub stream_body: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// User-initiated download: disables the default 25 MiB response cap.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub download: bool,
}

/// Client-to-server request body frame on `site.http.stream` when `stream_body` is true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SiteHttpStreamInput {
    Chunk { data_base64: String },
    End {},
}

/// Server-to-client NDJSON line emitted after the `site_http_stream_opened`
/// response on `site.http.stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SiteHttpStreamEvent {
    Chunk {
        data_base64: String,
    },
    End {
        bytes_sent: u64,
        #[serde(default, skip_serializing_if = "super::is_false")]
        truncated: bool,
    },
    Error {
        error: ErrorBody,
    },
}

/// `site.ws.open`: upgrade the API connection to framed WebSocket messages
/// proxied to a local site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteWsOpenParams {
    pub pane_id: String,
    pub site_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<SiteHeader>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subprotocols: Vec<String>,
}

/// Bidirectional NDJSON WebSocket frame exchanged after `site_ws_opened`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SiteWsFrame {
    Text {
        data: String,
    },
    Binary {
        data_base64: String,
    },
    Ping {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_base64: Option<String>,
    },
    Pong {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_base64: Option<String>,
    },
    Close {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Server-only terminal error frame before closing the tunnel.
    Error {
        error: ErrorBody,
    },
}

/// `site.close`: terminate active HTTP/WebSocket tunnels for `site_id` (and
/// revoke an `owner_port` entry if applicable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SiteCloseParams {
    pub pane_id: String,
    pub site_id: String,
}

/// Internal only: resolve target pane(s) to their in-memory shell PID and
/// random per-pane-start `site_token` without running any process/socket scan
/// on the app main loop.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePaneQueryParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Internal only: in-memory identity of one local pane for off-loop site
/// discovery and verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SitePaneTarget {
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_token: Option<String>,
}
