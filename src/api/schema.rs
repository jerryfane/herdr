use serde::{Deserialize, Serialize};

pub mod accounts;
pub mod agent_commands;
pub mod agents;
pub mod commands;
pub mod common;
pub mod events;
pub mod fence;
pub mod fs;
pub mod gram;
pub mod guest;
pub mod integrations;
pub mod machines;
pub mod mcp;
pub mod occupant;
pub(crate) mod operations;
pub mod owner_access;
pub mod pair;
pub mod panes;
pub mod plugins;
pub mod prompt_log;
pub mod response;
pub mod server;
pub mod session;
pub mod signin;
pub mod site;
pub mod tabs;
pub mod topics;
pub mod transcript;
pub mod update;
pub mod workspaces;
pub mod worktrees;

pub use accounts::*;
pub use agent_commands::*;
pub use agents::*;
pub use commands::*;
pub use common::*;
pub use events::*;
pub use fence::*;
pub use fs::*;
pub use gram::*;
pub use guest::*;
pub use integrations::*;
pub use machines::*;
pub use mcp::*;
pub use occupant::*;
pub use owner_access::*;
pub use pair::*;
pub use panes::*;
pub use plugins::*;
pub use prompt_log::*;
pub use response::*;
pub use server::*;
pub use session::*;
pub use signin::*;
pub use site::*;
pub use tabs::*;
pub use topics::*;
pub use transcript::*;
pub use update::*;
pub use workspaces::*;
pub use worktrees::*;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Request {
    pub id: String,
    #[serde(flatten)]
    pub method: Method,
}

// Variant order and parameter types preserve the existing wire contract.
// The two flags are independent: presentation impact, then client-shell admission.
operations::define_operations! {
    Ping(PingParams) => "ping", false, false;
    ServerStop(EmptyParams) => "server.stop", false, false;
    ServerLiveHandoff(ServerLiveHandoffParams) => "server.live_handoff", false, false;
    ServerReloadConfig(EmptyParams) => "server.reload_config", true, true;
    MachineStatus(EmptyParams) => "machine.status", false, false;
    ServerStagedUpdate(EmptyParams) => "server.staged_update", false, false;
    ServerApplyStagedUpdate(EmptyParams) => "server.apply_staged_update", false, false;
    ServerUpdateCheck(EmptyParams) => "server.update_check", false, false;
    ServerUpdateApply(ServerUpdateApplyParams) => "server.update_apply", false, false;
    ServerUpdateStatus(EmptyParams) => "server.update_status", false, false;
    ServerSshAgentRegister(ServerSshAgentRegisterParams) => "server.ssh_agent.register", false, false;
    ServerAgentManifests(EmptyParams) => "server.agent_manifests", false, false;
    ServerReloadAgentManifests(EmptyParams) => "server.reload_agent_manifests", true, false;
    NotificationShow(NotificationShowParams) => "notification.show", true, false;
    ProductAnnouncementDismiss(ProductAnnouncementDismissParams) => "product_announcement.dismiss", true, true;
    ReleaseNotesDismiss(ReleaseNotesDismissParams) => "release_notes.dismiss", true, true;
    CommandInvoke(CommandInvokeParams) => "command.invoke", true, true;
    NotificationsRegisterDevice(NotificationsRegisterDeviceParams) => "notifications.register_device", false, false;
    NotificationsUnregisterDevice(NotificationsUnregisterDeviceParams) => "notifications.unregister_device", false, false;
    NotificationsRegisterActivity(NotificationsRegisterActivityParams) => "notifications.register_activity", false, false;
    NotificationsUnregisterActivity(NotificationsRegisterActivityParams) => "notifications.unregister_activity", false, false;
    NotificationsStatus(EmptyParams) => "notifications.status", false, false;
    GramSend(GramSendParams) => "gram.send", false, false;
    GramPost(GramPostParams) => "gram.post", false, false;
    GramList(GramListParams) => "gram.list", false, false;
    GramGrab(GramGrabParams) => "gram.grab", false, false;
    GramMarkRead(GramMarkReadParams) => "gram.mark_read", false, false;
    GramDelete(GramDeleteParams) => "gram.delete", false, false;
    GramUploadChunk(GramUploadChunkParams) => "gram.upload_chunk", false, false;
    GramUploadDiscard(GramUploadDiscardParams) => "gram.upload.discard", false, false;
    GramGetFile(GramGetFileParams) => "gram.get_file", false, false;
    GramGetFileChunk(GramGetFileChunkParams) => "gram.get_file_chunk", false, false;
    /// Internal only: the restricted reverse SSH gateway inserts the machine alias.
    GramRelay(GramRelayParams) => "gram.relay", false, false;
    /// Effective Gram relay consent, its source and errors, and gateway state. Local only.
    GramRelayStatus(EmptyParams) => "gram.relay_status", false, false;
    /// Owner only: invite one guest to one live agent. Never reachable by
    /// federation peers or guests.
    GuestInviteCreate(GuestInviteCreateParams) => "guest.invite.create", false, false;
    GuestList(GuestListParams) => "guest.list", false, false;
    GuestRevoke(GuestRevokeParams) => "guest.revoke", false, false;
    GuestUpdate(GuestUpdateParams) => "guest.update", false, false;
    GuestRemoveDevice(GuestRemoveDeviceParams) => "guest.remove_device", false, false;
    GuestAudit(GuestAuditParams) => "guest.audit", false, false;
    /// Owner only: the owner's browsers allowed on this machine (owner
    /// grants). Never reachable by guests, federation peers or fenced callers.
    OwnerAccessInfo(OwnerAccessInfoParams) => "owner_access.info", false, false;
    OwnerAccessList(OwnerAccessListParams) => "owner_access.list", false, false;
    OwnerAccessAdd(OwnerAccessAddParams) => "owner_access.add", false, false;
    OwnerAccessRenew(OwnerAccessRenewParams) => "owner_access.renew", false, false;
    OwnerAccessRemove(OwnerAccessRemoveParams) => "owner_access.remove", false, false;
    /// Owner only: device keys in this machine's `authorized_keys`. Never
    /// reachable by guests, owner browsers, federation peers or fenced callers.
    PairAddKey(PairAddKeyParams) => "pair.add_key", false, false;
    PairKeysList(PairKeysListParams) => "pair.keys.list", false, false;
    PairKeysRemove(PairKeysRemoveParams) => "pair.keys.remove", false, false;
    /// Internal only: resolve an agent and its live-agent check for the guest gate.
    #[serde(skip)]
    #[schemars(skip)]
    GuestAgentProbe(GuestAgentProbeParams) => "guest.agent_probe", false, false, cfg(unix);
    /// Internal only: read `agent_groups` with folder incarnations for guest access.
    #[serde(skip)]
    #[schemars(skip)]
    GuestAgentGroupsGet(GuestAgentGroupsGetParams) => "guest.agent_groups.get", false, false, cfg(unix);
    /// Internal only: atomically list live eligible agents in a shared folder.
    #[serde(skip)]
    #[schemars(skip)]
    GuestFolderAgents(GuestFolderAgentsParams) => "guest.folder_agents", false, false, cfg(unix);
    /// Internal only: atomically check folder membership + incarnation in the app loop before executing `method`.
    #[serde(skip)]
    #[schemars(skip)]
    GuestFolderScoped(GuestFolderScopedParams) => "guest.folder_scoped", false, false, cfg(unix);
    /// Internal only: zero-payload scope acknowledgement executed inside `GuestFolderScoped`.
    #[serde(skip)]
    #[schemars(skip)]
    GuestFolderScopeCheck(EmptyParams) => "guest.folder_scope_check", false, false, cfg(unix);
    /// Owner only: prompt history log (`prompt_log.list`, `prompt_log.mark_read`).
    PromptLogList(PromptLogListParams) => "prompt_log.list", false, false;
    PromptLogMarkRead(PromptLogMarkReadParams) => "prompt_log.mark_read", false, false;
    ClientWindowTitleSet(ClientWindowTitleSetParams) => "client.window_title.set", false, false;
    ClientWindowTitleClear(EmptyParams) => "client.window_title.clear", false, false;
    ClientShellSurfaceSet(ClientShellSurfaceSetParams) => "client_shell.surface.set", false, true;
    SessionSnapshot(EmptyParams) => "session.snapshot", false, false;
    WorkspaceCreate(WorkspaceCreateParams) => "workspace.create", true, true;
    WorkspaceList(WorkspaceListParams) => "workspace.list", false, false;
    WorkspaceGet(WorkspaceTarget) => "workspace.get", false, false;
    WorkspaceFocus(WorkspaceTarget) => "workspace.focus", true, true;
    WorkspaceRename(WorkspaceRenameParams) => "workspace.rename", true, true;
    WorkspaceMove(WorkspaceMoveParams) => "workspace.move", true, true;
    WorkspaceMoveBlock(WorkspaceMoveBlockParams) => "workspace.move_block", true, true;
    WorkspaceReportMetadata(WorkspaceReportMetadataParams) => "workspace.report_metadata", true, false;
    WorkspaceClose(WorkspaceCloseParams) => "workspace.close", true, true;
    WorktreeList(WorktreeListParams) => "worktree.list", false, true;
    WorktreeCreate(WorktreeCreateParams) => "worktree.create", true, true;
    WorktreeOpen(WorktreeOpenParams) => "worktree.open", true, true;
    WorktreeRemove(WorktreeRemoveParams) => "worktree.remove", true, true;
    TabCreate(TabCreateParams) => "tab.create", true, true;
    TabList(TabListParams) => "tab.list", false, false;
    TabGet(TabTarget) => "tab.get", false, false;
    TabFocus(TabTarget) => "tab.focus", true, true;
    TabRename(TabRenameParams) => "tab.rename", true, true;
    TabMove(TabMoveParams) => "tab.move", true, true;
    TabClose(TabTarget) => "tab.close", true, true;
    AgentList(AgentListParams) => "agent.list", false, false;
    AgentGet(AgentTarget) => "agent.get", false, false;
    AgentRead(AgentReadParams) => "agent.read", false, false;
    AgentTranscript(AgentTranscriptParams) => "agent.transcript", false, false;
    AgentTranscriptImage(AgentTranscriptImageParams) => "agent.transcript.image", false, false;
    AgentFiles(AgentFilesParams) => "agent.files", false, false;
    AgentExplain(AgentTarget) => "agent.explain", false, false;
    /// How the pane fence treats a pane and, optionally, one path. Local only.
    FenceExplain(FenceExplainParams) => "fence.explain", false, false;
    AgentSendKeys(AgentSendKeysParams) => "agent.send_keys", true, false;
    AgentRename(AgentRenameParams) => "agent.rename", true, false;
    AgentAvatarSet(AgentAvatarSetParams) => "agent.avatar.set", false, false;
    AgentAvatarGet(AgentAvatarGetParams) => "agent.avatar.get", false, false;
    AgentGroupsGet(EmptyParams) => "agent.groups.get", false, false;
    AgentGroupsSet(AgentGroupsSetParams) => "agent.groups.set", false, false;
    AgentArchive(AgentArchiveParams) => "agent.archive", false, false;
    AgentUnarchive(AgentUnarchiveParams) => "agent.unarchive", false, false;
    AgentForget(AgentForgetParams) => "agent.forget", false, false;
    AgentViewSet(AgentViewSetParams) => "agent.view.set", true, false;
    AgentViewClear(AgentViewClearParams) => "agent.view.clear", true, false;
    AgentFocus(AgentTarget) => "agent.focus", true, false;
    AgentStart(AgentStartParams) => "agent.start", true, false;
    AgentPrompt(AgentPromptParams) => "agent.prompt", true, false;
    AgentPromptPinned(AgentPromptPinnedParams) => "agent.prompt_pinned", true, false;
    AgentWait(AgentWaitParams) => "agent.wait", false, false;
    AgentAnswer(AgentAnswerParams) => "agent.answer", true, false;
    AgentAnswerForm(AgentAnswerFormParams) => "agent.answer_form", true, false;
    AgentDismissAsk(AgentDismissAskParams) => "agent.dismiss_ask", true, false;
    AgentCommandsList(AgentCommandsListParams) => "agent.commands.list", false, false;
    AgentCommandsRun(AgentCommandsRunParams) => "agent.commands.run", true, false;
    AgentRestart(AgentRestartParams) => "agent.restart", false, false;
    AgentTransferSession(AgentTransferSessionParams) => "agent.transfer_session", false, false;
    AgentSigninOptions(AgentTarget) => "agent.signin.options", false, false;
    AgentSigninStart(AgentSigninStartParams) => "agent.signin.start", false, false;
    AgentSigninSubmit(AgentSigninSubmitParams) => "agent.signin.submit", false, false;
    AgentSigninStatus(AgentTarget) => "agent.signin.status", false, false;
    AgentSigninCancel(AgentSigninCancelParams) => "agent.signin.cancel", false, false;
    AccountsList(EmptyParams) => "accounts.list", false, false;
    AccountsCreate(AccountsCreateParams) => "accounts.create", false, false;
    AccountsRemove(AccountsRemoveParams) => "accounts.remove", false, false;
    AgentKinds(EmptyParams) => "agent.kinds", false, false;
    FsListDir(FsListDirParams) => "fs.list_dir", false, false;
    FsReadFile(FsReadFileParams) => "fs.read_file", false, false;
    FsStatFile(FsStatFileParams) => "fs.stat_file", false, false;
    FsReadRange(FsReadRangeParams) => "fs.read_range", false, false;
    PaneSplit(PaneSplitParams) => "pane.split", true, true;
    PaneSwap(PaneSwapParams) => "pane.swap", true, true;
    PaneMove(PaneMoveParams) => "pane.move", true, false;
    PaneZoom(PaneZoomParams) => "pane.zoom", true, true;
    PaneLayout(PaneLayoutParams) => "pane.layout", false, false;
    PaneProcessInfo(PaneProcessInfoParams) => "pane.process_info", false, false;
    LayoutExport(LayoutExportParams) => "layout.export", false, false;
    LayoutApply(LayoutApplyParams) => "layout.apply", true, false;
    LayoutSetSplitRatio(LayoutSetSplitRatioParams) => "layout.set_split_ratio", true, true;
    PaneNeighbor(PaneNeighborParams) => "pane.neighbor", false, false;
    PaneEdges(PaneEdgesParams) => "pane.edges", false, false;
    PaneFocusDirection(PaneFocusDirectionParams) => "pane.focus_direction", true, true;
    PaneResize(PaneResizeParams) => "pane.resize", true, true;
    PaneScroll(PaneScrollParams) => "pane.scroll", true, true;
    PaneClear(PaneTarget) => "pane.clear", true, true;
    PaneEditScrollback(PaneTarget) => "pane.edit_scrollback", true, true;
    PaneSelectionRead(PaneSelectionReadParams) => "pane.selection.read", false, true;
    PaneCopyMotion(PaneCopyMotionParams) => "pane.copy_motion", false, true;
    PaneCopySearch(PaneCopySearchParams) => "pane.copy_search", false, true;
    PaneSetPtySize(PaneSetPtySizeParams) => "pane.set_pty_size", true, false;
    PaneList(PaneListParams) => "pane.list", false, false;
    PaneCurrent(PaneCurrentParams) => "pane.current", false, false;
    PaneGet(PaneTarget) => "pane.get", false, false;
    PaneTurns(PaneTurnsParams) => "pane.turns", false, false;
    PaneFocus(PaneTarget) => "pane.focus", true, true;
    PaneInputSet(PaneInputSetParams) => "pane.input.set", true, true;
    PaneLinkActivate(PaneLinkActivateParams) => "pane.link.activate", false, true;
    PaneLinkResolve(PaneLinkActivateParams) => "pane.link.resolve", false, true;
    PaneRename(PaneRenameParams) => "pane.rename", true, true;
    PaneSendText(PaneSendTextParams) => "pane.send_text", false, false;
    PaneSendBracketedText(PaneSendBracketedTextParams) => "pane.send_bracketed_text", false, false;
    PaneSendKeys(PaneSendKeysParams) => "pane.send_keys", false, false;
    PaneSendInput(PaneSendInputParams) => "pane.send_input", false, false;
    /// Stop an idle agent now and keep its pane as a hibernated placeholder
    /// (`capabilities.pane_hibernation`).
    PaneHibernate(PaneTarget) => "pane.hibernate", true, false;
    /// Relaunch a hibernated agent on its saved session.
    PaneWake(PaneTarget) => "pane.wake", true, false;
    /// Keep (or stop keeping) one pane's agent from ever being hibernated.
    PaneSetHibernatePin(PaneSetHibernatePinParams) => "pane.set_hibernate_pin", false, false;
    /// Ask connected clients to open the tools panel on `pane_id` (`capabilities.pane_show_tool`).
    PaneShowTool(PaneShowToolParams) => "pane.show_tool", false, false;
    PaneRead(PaneReadParams) => "pane.read", false, false;
    PaneHistory(PaneHistoryParams) => "pane.history", false, false;
    #[schemars(skip)]
    PaneStream(PaneStreamParams) => "pane.stream", false, false;
    #[serde(skip)]
    #[schemars(skip)]
    PaneStreamOpen(PaneStreamParams) => "pane.stream.open", false, false;
    #[serde(skip)]
    #[schemars(skip)]
    PaneStreamClose(PaneStreamParams) => "pane.stream.close", false, false;
    /// Internal only: drop one viewer's width lease on every pane, as its
    /// `pane.stream` closing would (the guest gate, on revoke). Unix-only, like
    /// the guest gate that is its only sender.
    #[serde(skip)]
    #[schemars(skip)]
    PanePtyLeaseRelease(PanePtyLeaseReleaseParams) => "pane.pty_lease.release", false, false, cfg(unix);
    /// Internal only: atomically acquire a temporary Ask viewport lease when a
    /// pane is shorter than `min_rows`, capturing pre-lease geometry for
    /// headless restore.
    #[serde(skip)]
    #[schemars(skip)]
    PaneAskLeaseAcquire(PaneAskLeaseAcquireParams) => "pane.ask_lease.acquire", false, false;
    /// Internal only: release a temporary Ask viewport lease and restore either
    /// the widest remaining viewer or the pre-lease headless geometry.
    #[serde(skip)]
    #[schemars(skip)]
    PaneAskLeaseRelease(PaneAskLeaseReleaseParams) => "pane.ask_lease.release", false, false;
    #[schemars(skip)]
    PaneInputStream(PaneInputStreamParams) => "pane.input.stream", false, false;
    #[serde(skip)]
    #[schemars(skip)]
    PaneInputStreamOpen(PaneInputStreamParams) => "pane.input.stream.open", false, false;
    // Dotted third segment follows the STREAMING convention (`pane.input.stream`),
    // not the `gram.upload_chunk` snake_case one: it is a streaming channel, and the
    // wire name is what `api_method_name` and the federation audit key on.
    #[schemars(skip)]
    GramUploadStream(GramUploadStreamParams) => "gram.upload.stream", false, false;
    #[serde(skip)]
    #[schemars(skip)]
    GramUploadStreamOpen(GramUploadStreamParams) => "gram.upload.stream.open", false, false;
    /// Internal only: a fenced caller's request that may act only on its own pane.
    #[serde(skip)]
    #[schemars(skip)]
    FenceScoped(FenceScopedParams) => "fence.scoped", false, false;
    PaneReportAgent(PaneReportAgentParams) => "pane.report_agent", true, false;
    PaneReportAgentSession(PaneReportAgentSessionParams) => "pane.report_agent_session", true, false;
    PaneReportMetadata(PaneReportMetadataParams) => "pane.report_metadata", true, false;
    PaneClearAgentAuthority(PaneClearAgentAuthorityParams) => "pane.clear_agent_authority", true, false;
    PaneReleaseAgent(PaneReleaseAgentParams) => "pane.release_agent", true, false;
    PaneClose(PaneTarget) => "pane.close", true, true;
    PopupClose(EmptyParams) => "popup.close", true, false;
    EventsSubscribe(EventsSubscribeParams) => "events.subscribe", false, false;
    EventsWait(EventsWaitParams) => "events.wait", false, false;
    PaneWaitForOutput(PaneWaitForOutputParams) => "pane.wait_for_output", false, false;
    IntegrationList(EmptyParams) => "integration.list", false, true;
    IntegrationInstall(IntegrationInstallParams) => "integration.install", false, true;
    IntegrationUninstall(IntegrationUninstallParams) => "integration.uninstall", false, false;
    PluginLink(PluginLinkParams) => "plugin.link", false, false;
    PluginList(PluginListParams) => "plugin.list", false, false;
    PluginUnlink(PluginUnlinkParams) => "plugin.unlink", true, false;
    PluginEnable(PluginSetEnabledParams) => "plugin.enable", false, false;
    PluginDisable(PluginSetEnabledParams) => "plugin.disable", true, false;
    PluginActionList(PluginActionListParams) => "plugin.action.list", false, false;
    PluginActionInvoke(PluginActionInvokeParams) => "plugin.action.invoke", true, false;
    PluginLogList(PluginLogListParams) => "plugin.log.list", false, false;
    PluginPaneOpen(PluginPaneOpenParams) => "plugin.pane.open", true, false;
    PluginPaneFocus(PluginPaneFocusParams) => "plugin.pane.focus", true, false;
    PluginPaneClose(PluginPaneCloseParams) => "plugin.pane.close", true, false;
    /// The omp integration hands over the control socket its agent offers
    /// (or clears it). Herdr keeps it in memory only.
    PaneReportAgentControl(PaneReportAgentControlParams) => "pane.report_agent_control", false, false;
    /// The agent integration saw a user prompt enter the running conversation;
    /// Herdr advances the pane's prompt log.
    PaneReportAgentPrompt(PaneReportAgentPromptParams) => "pane.report_agent_prompt", false, false;
    /// An omp agent's topics, live from the agent (`capabilities.agent_topics`).
    AgentTopicsList(AgentTarget) => "agent.topics.list", false, false;
    AgentTopicsNew(AgentTopicsNewParams) => "agent.topics.new", false, false;
    AgentTopicsSend(AgentTopicsSendParams) => "agent.topics.send", false, false;
    AgentTopicsClose(AgentTopicTarget) => "agent.topics.close", false, false;
    AgentTopicsReopen(AgentTopicTarget) => "agent.topics.reopen", false, false;
    AgentTopicsRename(AgentTopicsRenameParams) => "agent.topics.rename", false, false;
    /// Restart an omp agent on the topics build or the stock omp, resuming the
    /// same session (`capabilities.agent_topics_switch`). Owner only.
    AgentTopicsSetEnabled(AgentTopicsSetEnabledParams) => "agent.topics.set_enabled", false, false;
    /// Start the topic an omp agent suggested (`capabilities.agent_topic_suggestions`).
    AgentTopicsAcceptSuggestion(AgentTopicSuggestionTarget) => "agent.topics.accept_suggestion", false, false;
    AgentTopicsDismissSuggestion(AgentTopicSuggestionTarget) => "agent.topics.dismiss_suggestion", false, false;
    /// Ask an omp agent to review its main conversation and suggest topics.
    AgentTopicsOrganise(AgentTopicsOrganiseParams) => "agent.topics.organise", false, false;
    /// Owner only: scoped MCP grants for AI app connections (`mcp.grant.*`).
    /// Never reachable by guests, MCP principals, owner browsers, federation
    /// peers, or fenced callers.
    McpGrantCreate(McpGrantCreateParams) => "mcp.grant.create", false, false;
    McpGrantUpdate(McpGrantUpdateParams) => "mcp.grant.update", false, false;
    McpGrantList(McpGrantListParams) => "mcp.grant.list", false, false;
    McpGrantRevoke(McpGrantRevokeParams) => "mcp.grant.revoke", false, false;
    /// Owner only: read a single gitmoot message by numeric ID. Allowed for
    /// direct owners and owner browsers; denied to guests, MCP principals, and
    /// federation peers.
    GitmootMessageShow(GitmootMessageShowParams) => "gitmoot.message.show", false, false;
    /// Local loopback site proxy (`capabilities.site_proxy`, herdr#1056).
    SiteList(SiteListParams) => "site.list", false, false;
    /// Owner only: authorize one loopback port for a pane until closed.
    SiteOpenPort(SiteOpenPortParams) => "site.open_port", false, false;
    SiteHttp(SiteHttpParams) => "site.http", false, false;
    #[schemars(skip)]
    SiteHttpStream(SiteHttpStreamParams) => "site.http.stream", false, false;
    #[schemars(skip)]
    SiteWsOpen(SiteWsOpenParams) => "site.ws.open", false, false;
    SiteClose(SiteCloseParams) => "site.close", false, false;
    /// Internal only: resolve pane shell PIDs and per-pane site tokens from
    /// in-memory `AppState` without scanning processes/sockets on the main loop.
    #[serde(skip)]
    #[schemars(skip)]
    SitePaneQuery(SitePaneQueryParams) => "site.pane_query", false, false;
    PaneReportAgentHeartbeat(PaneReportAgentHeartbeatParams) => "pane.report_agent_heartbeat", false, false;
}

impl Method {
    /// One of the `agent.topics.*` methods.
    pub(crate) fn is_agent_topics(&self) -> bool {
        matches!(
            self,
            Self::AgentTopicsList(_)
                | Self::AgentTopicsNew(_)
                | Self::AgentTopicsSend(_)
                | Self::AgentTopicsClose(_)
                | Self::AgentTopicsReopen(_)
                | Self::AgentTopicsRename(_)
        ) || self.is_agent_topic_suggestions()
    }

    /// One of the `agent.topics.*` methods on suggestions
    /// (`capabilities.agent_topic_suggestions`).
    pub(crate) fn is_agent_topic_suggestions(&self) -> bool {
        matches!(
            self,
            Self::AgentTopicsAcceptSuggestion(_)
                | Self::AgentTopicsDismissSuggestion(_)
                | Self::AgentTopicsOrganise(_)
        )
    }

    /// Forget the request's `input_source` claim. Only the owner may say a
    /// write acts for the owner; guests and federation peers never can.
    pub(crate) fn clear_input_source(&mut self) {
        self.set_input_source(None);
    }

    /// Replace the request's `input_source` claim on every write that
    /// carries one: a gate that knows who is writing says so itself.
    pub(crate) fn set_input_source(&mut self, source: Option<InputSource>) {
        match self {
            Self::AgentPrompt(params) => params.input_source = source,
            Self::AgentPromptPinned(params) => params.input_source = source,
            Self::AgentSendKeys(params) => params.input_source = source,
            Self::PaneSendText(params) => params.input_source = source,
            Self::PaneSendBracketedText(params) => params.input_source = source,
            Self::PaneSendInput(params) => params.input_source = source,
            Self::PaneSendKeys(params) => params.input_source = source,
            Self::PaneInputStream(params) => params.input_source = source,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
