use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct PingParams {}

crate::cli::projection::cli_params! {
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
    pub struct ServerLiveHandoffParams => ServerLiveHandoffProjection {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub import_exe: Option<String> => crate::cli::projection::Field::new(None).input(
            crate::cli::projection::Input::value("import-exe", "path", |slot, value| {
                *slot = Some(value.to_owned());
                Ok(())
            }).path()
        ),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expected_protocol: Option<u32> => crate::cli::projection::Field::new(None).input(
            crate::cli::projection::Input::value("expected-protocol", "n", |slot, value| {
                *slot = Some(value.parse::<u32>().map_err(|_| {
                    crate::cli::projection::ParseError::Usage(format!("invalid expected protocol: {value}"))
                })?);
                Ok(())
            })
        ),
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expected_version: Option<String> => crate::cli::projection::Field::new(None).input(
            crate::cli::projection::Input::value("expected-version", "version", |slot, value| {
                *slot = Some(value.to_owned());
                Ok(())
            })
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServerSshAgentRegisterParams {
    /// Absolute remote-host agent socket. Registration lasts until this API connection closes.
    pub socket_path: String,
}

/// Whether the agents on this computer can write to each other through gitmoot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentMessagesState {
    /// Turned off with `[agent_messages] enabled = false`, or on Windows.
    Off,
    /// No gitmoot program was found.
    Missing,
    /// The gitmoot program found has no mailboxes yet.
    TooOld,
    /// Herdr is getting gitmoot ready.
    Starting,
    /// gitmoot and its daemon are ready.
    On,
    /// gitmoot does not work; Herdr tries again by itself.
    Failing,
}

/// The state of messages between agents, and why they fail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentMessagesStatus {
    pub status: AgentMessagesState,
    /// Why, in one line; only with `failing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServerCapabilities {
    pub live_handoff: bool,
    #[serde(default)]
    pub detached_server_daemon: bool,
    /// Stable client-owned endpoint generation supported by this server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_protocol_generation: Option<u32>,
    /// Whether this server supports explicit client-shell surface interest.
    #[serde(default)]
    pub surface_interest: bool,
    /// Whether this server supports endpoint health probes.
    #[serde(default)]
    pub health_check: bool,
    /// The daemon serves the persistent `pane.input.stream` write channel
    /// (issue #62). Clients feature-detect this before using it and otherwise
    /// fall back to per-call `pane.send_text` / `pane.send_input`.
    #[serde(default)]
    pub pane_input_stream: bool,
    /// The daemon serves `gram.upload.stream`, uploading a whole file over one
    /// connection instead of one connection per chunk. Clients feature-detect this
    /// and otherwise fall back to per-chunk `gram.upload_chunk`.
    #[serde(default)]
    pub gram_upload_stream: bool,
    /// The server can transactionally transfer visible session history between
    /// Claude Code, Codex, and OMP in the same logical pane.
    #[serde(default)]
    pub agent_session_transfer: bool,
    /// Native harnesses this daemon can use as session-transfer sources and
    /// destinations. Empty means the older Claude/Codex-only capability shape.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_session_transfer_harnesses: Vec<super::AgentSessionTransferHarness>,
    /// `events.subscribe` accepts `events_v2: true` (sequence-numbered lines,
    /// `lagged` and `heartbeat` control lines, per-entry `pane_not_found`
    /// rejection) and all-pane `pane.agent_status_changed` and
    /// `pane.turn_completed` entries without a `pane_id`. For a guest it covers
    /// the stream format only: a guest may subscribe to `pane.tool_requested`,
    /// `agent.files_changed` and, with shared sites, `site.list_changed`.
    #[serde(default)]
    pub events_v2: bool,
    /// Supports connection-scoped `server.ssh_agent.register` on the local JSON API.
    #[serde(default)]
    pub ssh_agent_registration: bool,
    /// Supports `agent.forget` (remove an archived agent's record).
    #[serde(default)]
    pub agent_forget: bool,
    /// Supports `agent.avatar.set`/`agent.avatar.get` and `AgentInfo.avatar`.
    #[serde(default)]
    pub agent_avatar: bool,
    /// Supports `agent.groups.get`/`agent.groups.set` (owner folders and stars).
    #[serde(default)]
    pub agent_groups: bool,
    /// `herdr api-bridge --multi` forwards newline-delimited requests over one
    /// long-lived bridge process instead of one process per request.
    #[serde(default)]
    pub api_bridge_multi: bool,
    /// `pane.stream` reset keyframes carry `history_cursor` and `pane.history`
    /// pages older scrollback above it.
    #[serde(default)]
    pub pane_history: bool,
    /// Supports `agent.answer` (pick an option of an omp agent's pending ask).
    #[serde(default)]
    pub agent_answer: bool,
    /// Serves `agent.transcript`: an omp agent's conversation as chat entries.
    #[serde(default)]
    pub agent_transcript: bool,
    /// Serves `server.update_check`, `server.update_apply` and
    /// `server.update_status`: the owner's in-app update to a signed preview build.
    #[serde(default)]
    pub server_update: bool,
    /// Tracks who started each turn: `input_source` on owner writes,
    /// `turn_origin` on completed turns, `notify_finishes_mine_only` on
    /// device registration and `origin` on transcript user entries.
    #[serde(default)]
    pub turn_origin: bool,
    /// `agent.rename` enforces `expected_name` and `expect_inactive`. Older
    /// servers ignore both fields and rename unconditionally, so a caller must
    /// see this before relying on them.
    #[serde(default)]
    pub rename_preconditions: bool,
    /// Parses omp HTML form asks (`form` on transcript asks and `pending_ask`)
    /// and serves `agent.answer_form`.
    #[serde(default)]
    pub ask_form: bool,
    /// Serves `agent.dismiss_ask`: closes a pending omp ask (plain or form)
    /// as cancelled.
    #[serde(default)]
    pub ask_dismiss: bool,
    /// Serves `agent.topics.*`, the `agent.topics.changed` event and
    /// `topic_sessions` on `agent.list`/`agent.get`.
    #[serde(default)]
    pub agent_topics: bool,
    /// Serves `agent.topics.set_enabled` and reports `topics_enabled` on
    /// `agent.list`/`agent.get`: `[topics] omp_binary` is configured.
    #[serde(default)]
    pub agent_topics_switch: bool,
    /// `agent.topics.set_enabled` honours `when_idle` (a busy agent switches at
    /// its next idle transition) and `agent.list`/`agent.get` report
    /// `topics_switch_pending`. A server without it ignores `when_idle` and
    /// restarts the agent at once, so clients must not send it there.
    #[serde(default)]
    pub agent_topics_switch_when_idle: bool,
    /// `agent.transcript` honours `topic` (pages a topic's own conversation).
    /// A server without it ignores the field and pages the agent's main
    /// conversation, so clients must not send `topic` to it.
    #[serde(default)]
    pub agent_transcript_topic: bool,
    /// Serves `agent.topics.accept_suggestion`, `agent.topics.dismiss_suggestion`
    /// and `agent.topics.organise`, `suggestions` on `agent.topics.list` and
    /// `topic_suggestion` entries on `agent.transcript`. Whether one agent's
    /// omp has suggestions shows per agent: its `agent.topics.list` carries
    /// `suggestions` only then, and an omp without them answers these
    /// methods `topics_unsupported`.
    #[serde(default)]
    pub agent_topic_suggestions: bool,
    /// Writes from an owner browser (`agent.prompt`, pane input) are recorded
    /// as the owner's: they start turns with origin `mine`, as if they had
    /// sent `"input_source": "app"`.
    #[serde(default)]
    pub owner_browser_origin: bool,
    /// `agent.list` marks each remote agent with `gram_reachable`, whether
    /// `gram.post` may name it. Without this, a client cannot tell and should
    /// keep offering every live agent.
    #[serde(default)]
    pub gram_reachable: bool,
    /// `agent.transcript` honours `max_bytes`: a newest or `before` page keeps
    /// only its newest entries whose JSON fits. Older servers ignore the param
    /// and page by turns alone.
    #[serde(default)]
    pub transcript_max_bytes: bool,
    /// `api-bridge --multi` answers `bridge.hello {frames: true}` and then
    /// writes replies as interleaved frames, and answers `bridge.cancel {id}`.
    /// The bridge's own `bridge.hello` reply is authoritative; this flag only
    /// says the daemon's binary ships that bridge.
    #[serde(default)]
    pub api_bridge_frames: bool,
    /// `pane.stream` waits out a slow reader (60 s without progress instead of
    /// 5 s), sends a reader that falls behind a `lagged` keyframe instead of
    /// the backlog, and ends with a `stream_stalled` or `stream_failed` error
    /// line instead of closing without a word.
    #[serde(default)]
    pub pane_stream_resync: bool,
    /// `api-bridge --multi` answers `bridge.hello {frames: true, compress:
    /// "gzip"}` with `compress: "gzip"` and then gzips large replies, each
    /// frame of one marked `"enc":"gzip"`. The hello reply is authoritative.
    #[serde(default)]
    pub compressed_replies: bool,
    /// `gram.get_file` accepts `thumbnail: {max_px}` and answers it with a
    /// small JPEG (`gram_file_thumbnail`). Older servers ignore the field and
    /// send the whole file.
    #[serde(default)]
    pub gram_thumbnails: bool,
    /// Deprecated: use `pane.send_bracketed_text` (`pane_send_bracketed_text`).
    /// `pane.send_text` honours `bracketed`: the text goes out as one bracketed
    /// paste, or is refused with `bracketed_paste_unavailable` while the pane's
    /// program has bracketed paste off. Older servers ignore the field and
    /// write the text as it is, so a shell would run its lines, and a client
    /// that checked this flag can still reach an older server on its next
    /// connection.
    #[serde(default)]
    pub pane_send_text_bracketed: bool,
    /// `pane.send_bracketed_text` is served: the text goes out as one
    /// bracketed paste, or is refused with `bracketed_paste_unavailable`,
    /// writing nothing, while the pane's program has bracketed paste off.
    /// Older servers answer the method with `unknown_method`, never writing.
    #[serde(default)]
    pub pane_send_bracketed_text: bool,
    /// `guest.update` takes `machine_label` (scoped by `guest_id`,
    /// `invite_id` or neither). Older servers refuse a call without
    /// `guest_id` and `share_gram`.
    #[serde(default)]
    pub guest_relabel: bool,
    /// `guest.update` and `guest.invite.create` take `machine_label_rev`:
    /// a relabel lands only on records holding a lower revision, so one
    /// held across a reconnect never reverts a newer one. Older servers
    /// ignore the field and overwrite unconditionally.
    #[serde(default)]
    pub guest_relabel_rev: bool,
    /// `pair.add_key`, `pair.keys.list` and `pair.keys.remove` manage device
    /// keys in `authorized_keys` (macOS and Linux). Owner's own connection
    /// only; an owner browser's `ping` never reports it.
    #[serde(default)]
    pub pair_add_key: bool,
    /// `agent.transcript` honours `relay_entries`: with it, the messages omp
    /// hands between an agent's Inbox and its topics are `relay` entries.
    /// Older servers ignore the field and send them as `user`/`note`.
    #[serde(default)]
    pub transcript_relay_entries: bool,
    /// `agent.transcript` also serves Antigravity CLI (`agy`) agents by reading
    /// their SQLite conversation database. Clients offer Chat for `agy` only
    /// when this is true.
    #[serde(default)]
    pub transcript_agy: bool,
    /// `agent.transcript` also serves Claude Code (`claude`) agents by reading
    /// their session JSONL files. Clients offer Chat for `claude` only when
    /// this is true.
    #[serde(default)]
    pub transcript_claude: bool,
    /// `agent.transcript` also serves Codex (`codex`) agents by reading their
    /// rollout JSONL files. Clients offer Chat for `codex` only when this is
    /// true.
    #[serde(default)]
    pub transcript_codex: bool,
    /// Serves `prompt_log.list`, `prompt_log.mark_read`, and the
    /// `prompt_log.changed` subscription event.
    #[serde(default)]
    pub prompt_log: bool,
    /// `agent.transcript` marks a user turn `origin: "mine"` when herdr
    /// brokered it for the owner's app (`agent.prompt` with
    /// `"input_source": "app"`, as an owner browser's prompts are). Older
    /// servers mark only `other` turns and omit `origin` on the owner's. On
    /// either, an omitted `origin` means unknown, such as text typed into
    /// the pane.
    #[serde(default)]
    pub transcript_owner_origin: bool,
    /// An `agent.transcript` `after` page carries `origin_updates`: the
    /// origin each entry an earlier page of its cursor delivered has now,
    /// for the entries whose origin changed since (a prompt confirmed late,
    /// a mark retention forgot). Older servers re-send such entries whole
    /// instead, or not at all.
    #[serde(default)]
    pub transcript_origin_updates: bool,
    /// `agent.transcript` honours `review` (pages a gitmoot review run's own
    /// conversation). A server without it ignores the field and pages the
    /// agent's own conversation, so clients must not send `review` to it.
    #[serde(default)]
    pub agent_transcript_review: bool,
    /// `agent.transcript` carries owner-only `ci_checks` summaries for PRs and
    /// GitHub Actions workflow runs referenced by the agent's tool calls.
    #[serde(default)]
    pub agent_transcript_ci: bool,
    /// `AgentInfo.background_work` counts the work an omp or agy agent still
    /// runs (subagents, gitmoot reviews, CI checks), and the
    /// `agent.background_work_changed` event reports its changes. Without it
    /// clients show nothing.
    #[serde(default)]
    pub agent_background_work: bool,
    /// Serves `agent.signin.options`, `.start`, `.submit`, `.status` and
    /// `.cancel`: sign an omp agent in to an AI service without its terminal.
    #[serde(default)]
    pub agent_signin: bool,
    /// `gram.post` accepts `reply_to` and `notify`, persists `reply_preview`
    /// and `notification` delivery status, and `gram.list` computes
    /// `reply_target`. Older servers ignore `reply_to` and post to the shared
    /// queue, so clients must check this flag before sending `reply_to`.
    #[serde(default)]
    pub gram_reply: bool,
    /// `agent.prompt` enforces `expected_occupant` atomically at delivery time
    /// against the pane's live terminal id, agent kind, and harness session,
    /// rejecting mismatches before writing to the PTY. Coordinators must check
    /// this before dispatching a pinned federated reply so older peers never
    /// ignore `expected_occupant` and prompt a replacement occupant.
    #[serde(default)]
    pub agent_prompt_expected_occupant: bool,
    /// `guest.invite.create` accepts `folder_id` to dynamically share an owner
    /// folder (`AgentGroupFolder`) with a guest. Access tracks live folder
    /// membership automatically without new invites. Served on Unix default
    /// sessions only.
    #[serde(default)]
    pub guest_folder_share: bool,
    /// Serves `agent.transcript.image` to fetch thumbnails and bounded chunks
    /// of local raster images explicitly referenced in an assistant `reply`
    /// (Markdown `![alt](/path)` or HTML `<img src="/path">`).
    #[serde(default)]
    pub transcript_images: bool,
    /// Serves `pane.hibernate`, `pane.wake` and `pane.set_hibernate_pin`, and
    /// reports `hibernated` on panes and agents. Writers to a hibernated pane
    /// wake it and wait up to 30 s, then fail with `pane_waking` or
    /// `pane_wake_failed`.
    #[serde(default)]
    pub pane_hibernation: bool,
    /// `agent.transcript` may carry `compacting` while context compaction is in
    /// progress, and `Summary` entries may carry `tokens_before`/`tokens_after`.
    #[serde(default)]
    pub transcript_compacting: bool,
    /// Serves `pane.show_tool` and emits `pane.tool_requested` so an agent can
    /// ask connected clients to open its tools panel.
    #[serde(default)]
    pub pane_show_tool: bool,
    /// `pane.show_tool` takes a `url` for the `browser` tool and passes it on in
    /// `pane.tool_requested`.
    #[serde(default)]
    pub pane_show_tool_url: bool,
    /// Serves `fs.read_file` to read one bounded regular file (for chat file
    /// preview and project-folder browsing).
    #[serde(default)]
    pub fs_read_file: bool,
    /// Serves `fs.stat_file` and `fs.read_range` to inspect and read regular
    /// files in bounded pieces without holding whole files in memory.
    #[serde(default)]
    pub fs_read_range: bool,
    /// Advertised in guest `ping` replies when guests have access to the full
    /// Chat tools panel (`fs.list_dir`, `fs.read_file`, full transcript
    /// details, subagent/review transcripts, and `agent.transcript.image`
    /// without `share_gram`), strictly scoped to the granted agent/pane.
    #[serde(default)]
    pub guest_tools: bool,
    /// Serves `mcp.grant.{create,update,list,revoke}` and accepts `"mode": "mcp"`
    /// relay connections scoped to an explicit allowlist of agents. Served on
    /// Unix default sessions only.
    #[serde(default)]
    pub mcp_grants: bool,
    /// Serves `gitmoot.message.show` for owner callers (direct owners and owner
    /// browsers) to read a single gitmoot message by numeric ID.
    #[serde(default)]
    pub gitmoot_message_show: bool,
    /// Serves `site.list`, `site.open_port`, `site.http`, `site.http.stream`,
    /// `site.ws.open`, `site.close`, and `site.list_changed` for proxying
    /// loopback sites owned by local agent panes.
    #[serde(default)]
    pub site_proxy: bool,
    /// Serves `agent.files` and emits `agent.files_changed` for files the agent
    /// named or sent in its conversation (omp, Claude Code, and Codex).
    #[serde(default)]
    pub agent_files: bool,
    /// Serves `agent.commands.list` and `agent.commands.run` for omp agents.
    #[serde(default)]
    pub agent_commands: bool,
    /// `agent.transcript.image` also takes the `https://` address of an image
    /// shown in an assistant `reply`, and fetches it on the agent's host.
    /// Older servers answer such a `path` with `invalid_params`.
    #[serde(default)]
    pub transcript_web_images: bool,
}
