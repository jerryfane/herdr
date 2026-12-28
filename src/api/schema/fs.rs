use serde::{Deserialize, Serialize};

/// Parameters for `fs.list_dir` — list a single directory's entries, for an app
/// folder picker or guest project-folder browser. `path` is absolute (or
/// relative to the target agent's working directory for guests); for owners, a
/// leading `~` is expanded and `None` defaults to `$HOME`. Read-only; never
/// writes or traverses recursively.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct FsListDirParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional agent/pane target. Ignored by owner calls; for guests, selects
    /// which granted agent's project folder to browse (required for folder
    /// grants; optional for single-agent grants, where it must match the
    /// granted agent if supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Parameters for `fs.read_file` — read one bounded regular file (read-only),
/// for previewing files mentioned in chat or browsed in the Files tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct FsReadFileParams {
    /// Path to read (absolute, or relative to `target`'s working directory).
    pub path: String,
    /// Optional agent/pane target. Resolves relative paths against that agent's
    /// working directory; for guests, scopes access to that granted agent's
    /// project folder (required for folder grants; optional for single-agent
    /// grants, where it must match the granted agent if supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Maximum bytes to read. Clamped by the server (default 2 MiB, hard cap 10 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

/// Parameters for `fs.stat_file` — inspect metadata, detected MIME type, and
/// an opaque version token for one regular file (read-only), without loading
/// the file into memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct FsStatFileParams {
    /// Path to inspect (absolute, or relative to `target`'s working directory).
    pub path: String,
    /// Optional agent/pane target. Resolves relative paths against that agent's
    /// working directory; for guests, scopes access to that granted agent's
    /// project folder (required for folder grants; optional for single-agent
    /// grants, where it must match the granted agent if supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Internal server-side root directory bound set by the guest gate so the
    /// file opener re-checks containment on the opened handle (defeating
    /// symlink-swap TOCTOU between guest check and open). Never serialized or
    /// accepted from wire clients.
    #[serde(skip)]
    #[schemars(skip)]
    pub(crate) root_bound: Option<std::path::PathBuf>,
    /// Internal server-side caller identity (guest id or owner browser grant
    /// id) used to enforce a per-principal in-flight cap alongside the global
    /// process cap. Never serialized or accepted from wire clients.
    #[serde(skip)]
    #[schemars(skip)]
    pub(crate) principal_key: Option<String>,
}

/// Parameters for `fs.read_range` — read one bounded byte slice of a regular
/// file (read-only), without loading the whole file into memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct FsReadRangeParams {
    /// Path to read (absolute, or relative to `target`'s working directory).
    pub path: String,
    /// Optional agent/pane target. Resolves relative paths against that agent's
    /// working directory; for guests, scopes access to that granted agent's
    /// project folder (required for folder grants; optional for single-agent
    /// grants, where it must match the granted agent if supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Byte offset to start reading from. Offsets at or past EOF return an
    /// empty piece with `eof: true`.
    pub offset: u64,
    /// Maximum bytes to read in this piece. Clamped by the server to 1 MiB.
    pub length: u64,
    /// Optional opaque version token returned by `fs.stat_file` or an earlier
    /// `fs.read_range` call. When supplied and different from the opened file's
    /// current version, the server fails with `file_changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Internal server-side root directory bound set by the guest gate so the
    /// file opener re-checks containment on the opened handle (defeating
    /// symlink-swap TOCTOU between guest check and open). Never serialized or
    /// accepted from wire clients.
    #[serde(skip)]
    #[schemars(skip)]
    pub(crate) root_bound: Option<std::path::PathBuf>,
    /// Internal server-side caller identity (guest id or owner browser grant
    /// id) used to enforce a per-principal in-flight cap alongside the global
    /// process cap. Never serialized or accepted from wire clients.
    #[serde(skip)]
    #[schemars(skip)]
    pub(crate) principal_key: Option<String>,
}
