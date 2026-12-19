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
