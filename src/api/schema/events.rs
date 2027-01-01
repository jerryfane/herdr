use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::common::{AgentStatus, ReadSource};
use super::panes::{PaneInfo, PaneReadResult, PaneScrollInfo};
use super::tabs::TabInfo;
use super::workspaces::WorkspaceInfo;
use super::worktrees::WorktreeInfo;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EventsSubscribeParams {
    pub subscriptions: Vec<Subscription>,
    /// Opt into the stream contract a server advertises with the `events_v2`
    /// capability: `control` lines (`lagged`, `heartbeat`) are interleaved with
    /// events, and entries naming a pane that does not exist are reported in
    /// the acknowledgement's `rejected` list instead of failing the request.
    /// Servers without the capability ignore this field.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub events_v2: bool,
    /// Leave out events this server relays from its own federation peers, so a
    /// coordinator relaying this server receives only this machine's events
    /// and never re-exports a third machine's. Servers that relay no peers
    /// have no such events, so older servers can ignore this field.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub local_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "type")]
pub enum Subscription {
    #[serde(rename = "workspace.created")]
    WorkspaceCreated {},
    #[serde(rename = "workspace.updated")]
    WorkspaceUpdated {},
    #[serde(rename = "workspace.metadata_updated")]
    WorkspaceMetadataUpdated {},
    #[serde(rename = "workspace.renamed")]
    WorkspaceRenamed {},
    #[serde(rename = "workspace.moved")]
    WorkspaceMoved {},
    #[serde(rename = "workspace.reordered")]
    WorkspaceReordered {},
    #[serde(rename = "workspace.closed")]
    WorkspaceClosed {},
    #[serde(rename = "workspace.focused")]
    WorkspaceFocused {},
    #[serde(rename = "worktree.created")]
    WorktreeCreated {},
    #[serde(rename = "worktree.opened")]
    WorktreeOpened {},
    #[serde(rename = "worktree.removed")]
    WorktreeRemoved {},
    #[serde(rename = "tab.created")]
    TabCreated {},
    #[serde(rename = "tab.closed")]
    TabClosed {},
    #[serde(rename = "tab.focused")]
    TabFocused {},
    #[serde(rename = "tab.renamed")]
    TabRenamed {},
    #[serde(rename = "tab.moved")]
    TabMoved {},
    #[serde(rename = "pane.created")]
    PaneCreated {},
    #[serde(rename = "pane.closed")]
    PaneClosed {},
    #[serde(rename = "pane.updated")]
    PaneUpdated {},
    #[serde(rename = "pane.focused")]
    PaneFocused {},
    #[serde(rename = "pane.moved")]
    PaneMoved {},
    #[serde(rename = "pane.exited")]
    PaneExited {},
    #[serde(rename = "pane.agent_detected")]
    PaneAgentDetected {},
    #[serde(rename = "pane.output_matched")]
    PaneOutputMatched {
        pane_id: String,
        source: ReadSource,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lines: Option<u32>,
        r#match: OutputMatch,
        #[serde(default = "super::common::default_true")]
        strip_ansi: bool,
    },
    /// Omitting `pane_id` watches every pane, including panes created after
    /// the subscription started (servers advertising `events_v2`).
    #[serde(rename = "pane.agent_status_changed")]
    PaneAgentStatusChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pane_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_status: Option<AgentStatus>,
    },
    /// Omitting `pane_id` watches every pane, including panes created after
    /// the subscription started (servers advertising `events_v2`).
    #[serde(rename = "pane.turn_completed")]
    PaneTurnCompleted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pane_id: Option<String>,
    },
    #[serde(rename = "pane.scroll_changed")]
    PaneScrollChanged { pane_id: String },
    #[serde(rename = "layout.updated")]
    LayoutUpdated {},
    /// An omp agent's topic changed (servers advertising `agent_topics`).
    #[serde(rename = "agent.topics.changed")]
    AgentTopicsChanged {},
    /// The server's prompt log changed (servers advertising `prompt_log`).
    #[serde(rename = "prompt_log.changed")]
    PromptLogChanged {},
    /// The background work an omp or agy agent still runs changed (servers
    /// advertising `agent_background_work`).
    #[serde(rename = "agent.background_work_changed")]
    AgentBackgroundWorkChanged {},
    /// An idle agent was stopped and its pane kept (servers advertising
    /// `pane_hibernation`).
    #[serde(rename = "pane.hibernated")]
    PaneHibernated {},
    /// A hibernated agent is running again (servers advertising
    /// `pane_hibernation`).
    #[serde(rename = "pane.woke")]
    PaneWoke {},
    /// A hibernated agent could not be relaunched; the pane stays hibernated
    /// (servers advertising `pane_hibernation`).
    #[serde(rename = "pane.wake_failed")]
    PaneWakeFailed {},
    /// An agent asked connected clients to open the tools panel on its pane
    /// (servers advertising `pane_show_tool`).
    #[serde(rename = "pane.tool_requested")]
    PaneToolRequested {},
    /// The list of local loopback sites for a pane changed (servers advertising
    /// `site_proxy`). Omitting `pane_id` watches all local panes.
    #[serde(rename = "site.list_changed")]
    SiteListChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pane_id: Option<String>,
    },
    /// The list of files an agent named or sent in its conversation changed
    /// (servers advertising `agent_files`).
    #[serde(rename = "agent.files_changed")]
    AgentFilesChanged {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EventsWaitParams {
    pub match_event: EventMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PaneWaitForOutputParams {
    pub pane_id: String,
    pub source: ReadSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<u32>,
    pub r#match: OutputMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default = "super::common::default_true")]
    pub strip_ansi: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputMatch {
    Substring { value: String },
    Regex { value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventMatch {
    WorkspaceCreated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
    },
    WorkspaceUpdated {
        workspace_id: String,
    },
    WorkspaceClosed {
        workspace_id: String,
    },
    WorkspaceRenamed {
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    WorkspaceMoved {
        workspace_id: String,
    },
    WorkspaceFocused {
        workspace_id: String,
    },
    TabCreated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
    },
    TabClosed {
        tab_id: String,
    },
    TabRenamed {
        tab_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    TabMoved {
        tab_id: String,
    },
    TabFocused {
        tab_id: String,
    },
    PaneCreated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pane_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
    },
    PaneClosed {
        pane_id: String,
    },
    PaneFocused {
        pane_id: String,
    },
    PaneMoved {
        pane_id: String,
    },
    PaneOutputChanged {
        pane_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_revision: Option<u64>,
    },
    PaneExited {
        pane_id: String,
    },
    PaneAgentDetected {
        pane_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
    },
    PaneAgentStatusChanged {
        pane_id: String,
        agent_status: AgentStatus,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    WorkspaceCreated,
    WorkspaceUpdated,
    WorkspaceMetadataUpdated,
    WorkspaceClosed,
    WorkspaceRenamed,
    WorkspaceMoved,
    WorkspaceReordered,
    WorkspaceFocused,
    WorktreeCreated,
    WorktreeOpened,
    WorktreeRemoved,
    TabCreated,
    TabClosed,
    TabRenamed,
    TabMoved,
    TabFocused,
    PaneCreated,
    PaneClosed,
    PaneUpdated,
    PaneFocused,
    PaneMoved,
    PaneOutputChanged,
    PaneExited,
    PaneAgentDetected,
    PaneAgentStatusChanged,
    PaneTurnCompleted,
    LayoutUpdated,
    AgentTopicsChanged,
    PromptLogChanged,
    AgentBackgroundWorkChanged,
    PaneHibernated,
    PaneWoke,
    PaneWakeFailed,
    PaneToolRequested,
    SiteListChanged,
    AgentFilesChanged,
}

impl EventKind {
    pub fn dot_name(self) -> &'static str {
        match self {
            EventKind::WorkspaceCreated => "workspace.created",
            EventKind::WorkspaceUpdated => "workspace.updated",
            EventKind::WorkspaceMetadataUpdated => "workspace.metadata_updated",
            EventKind::WorkspaceClosed => "workspace.closed",
            EventKind::WorkspaceRenamed => "workspace.renamed",
            EventKind::WorkspaceMoved => "workspace.moved",
            EventKind::WorkspaceReordered => "workspace.reordered",
            EventKind::WorkspaceFocused => "workspace.focused",
            EventKind::WorktreeCreated => "worktree.created",
            EventKind::WorktreeOpened => "worktree.opened",
            EventKind::WorktreeRemoved => "worktree.removed",
            EventKind::TabCreated => "tab.created",
            EventKind::TabClosed => "tab.closed",
            EventKind::TabRenamed => "tab.renamed",
            EventKind::TabMoved => "tab.moved",
            EventKind::TabFocused => "tab.focused",
            EventKind::PaneCreated => "pane.created",
            EventKind::PaneClosed => "pane.closed",
            EventKind::PaneUpdated => "pane.updated",
            EventKind::PaneFocused => "pane.focused",
            EventKind::PaneMoved => "pane.moved",
            EventKind::PaneOutputChanged => "pane.output_changed",
            EventKind::PaneExited => "pane.exited",
            EventKind::PaneAgentDetected => "pane.agent_detected",
            EventKind::PaneAgentStatusChanged => "pane.agent_status_changed",
            EventKind::PaneTurnCompleted => "pane.turn_completed",
            EventKind::LayoutUpdated => "layout.updated",
            EventKind::AgentTopicsChanged => "agent.topics.changed",
            EventKind::PromptLogChanged => "prompt_log.changed",
            EventKind::AgentBackgroundWorkChanged => "agent.background_work_changed",
            EventKind::PaneHibernated => "pane.hibernated",
            EventKind::PaneWoke => "pane.woke",
            EventKind::PaneWakeFailed => "pane.wake_failed",
            EventKind::PaneToolRequested => "pane.tool_requested",
            EventKind::SiteListChanged => "site.list_changed",
            EventKind::AgentFilesChanged => "agent.files_changed",
        }
    }
}

#[cfg(test)]
pub const KNOWN_EVENT_KINDS: &[EventKind] = &[
    EventKind::WorkspaceCreated,
    EventKind::WorkspaceUpdated,
    EventKind::WorkspaceMetadataUpdated,
    EventKind::WorkspaceClosed,
    EventKind::WorkspaceRenamed,
    EventKind::WorkspaceMoved,
    EventKind::WorkspaceReordered,
    EventKind::WorkspaceFocused,
    EventKind::WorktreeCreated,
    EventKind::WorktreeOpened,
    EventKind::WorktreeRemoved,
    EventKind::TabCreated,
    EventKind::TabClosed,
    EventKind::TabRenamed,
    EventKind::TabMoved,
    EventKind::TabFocused,
    EventKind::PaneCreated,
    EventKind::PaneClosed,
    EventKind::PaneUpdated,
    EventKind::PaneFocused,
    EventKind::PaneMoved,
    EventKind::PaneOutputChanged,
    EventKind::PaneExited,
    EventKind::PaneAgentDetected,
    EventKind::PaneAgentStatusChanged,
    EventKind::PaneTurnCompleted,
    EventKind::LayoutUpdated,
    EventKind::AgentTopicsChanged,
    EventKind::PromptLogChanged,
    EventKind::AgentBackgroundWorkChanged,
    EventKind::PaneHibernated,
    EventKind::PaneWoke,
    EventKind::PaneWakeFailed,
    EventKind::PaneToolRequested,
    EventKind::SiteListChanged,
    EventKind::AgentFilesChanged,
];

pub const PLUGIN_HOOK_EVENT_KINDS: &[EventKind] = &[
    EventKind::WorkspaceCreated,
    EventKind::WorkspaceUpdated,
    EventKind::WorkspaceClosed,
    EventKind::WorkspaceRenamed,
    EventKind::WorkspaceMoved,
    EventKind::WorkspaceReordered,
    EventKind::WorkspaceFocused,
    EventKind::WorktreeCreated,
    EventKind::WorktreeOpened,
    EventKind::WorktreeRemoved,
    EventKind::TabCreated,
    EventKind::TabClosed,
    EventKind::TabRenamed,
    EventKind::TabMoved,
    EventKind::TabFocused,
    EventKind::PaneCreated,
    EventKind::PaneClosed,
    EventKind::PaneFocused,
    EventKind::PaneMoved,
    EventKind::PaneExited,
    EventKind::PaneAgentDetected,
    EventKind::PaneAgentStatusChanged,
];

#[cfg(test)]
pub fn known_event_names() -> Vec<&'static str> {
    KNOWN_EVENT_KINDS
        .iter()
        .copied()
        .map(EventKind::dot_name)
        .collect()
}

/// Event names that manifest `[[events]] on` hooks can reference. This is
/// intentionally narrower than `EventKind` until high-volume output-change hook
/// semantics are implemented.
pub fn plugin_hook_event_names() -> Vec<&'static str> {
    PLUGIN_HOOK_EVENT_KINDS
        .iter()
        .copied()
        .map(EventKind::dot_name)
        .collect()
}

#[cfg(test)]
mod known_event_name_tests {
    use super::*;

    #[test]
    fn known_event_names_stay_in_sync_with_event_kind() {
        let mut from_kind = KNOWN_EVENT_KINDS
            .iter()
            .map(|kind| kind.dot_name())
            .collect::<Vec<_>>();
        from_kind.sort_unstable();
        let mut known = known_event_names();
        known.sort_unstable();
        assert_eq!(
            from_kind, known,
            "known_event_names() out of sync with EventKind"
        );
    }

    #[test]
    fn plugin_hook_event_names_exclude_high_volume_events() {
        let names = plugin_hook_event_names();
        assert!(!names.contains(&"pane.output_changed"));
        assert!(!names.contains(&"layout.updated"));
        assert!(!names.contains(&"workspace.metadata_updated"));
        assert!(!names.contains(&"pane.updated"));
        assert!(names.contains(&"pane.moved"));
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EventEnvelope {
    pub event: EventKind,
    pub data: EventData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum SubscriptionEventKind {
    #[serde(rename = "pane.output_matched")]
    PaneOutputMatched,
    #[serde(rename = "pane.agent_status_changed")]
    PaneAgentStatusChanged,
    #[serde(rename = "pane.turn_completed")]
    PaneTurnCompleted,
    #[serde(rename = "pane.scroll_changed")]
    ScrollChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SubscriptionEventEnvelope {
    pub event: SubscriptionEventKind,
    pub data: SubscriptionEventData,
}

/// Payload of an `events.subscribe` stream event line: a lifecycle event or a
/// pane subscription event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum SubscriptionStreamPayload {
    Event(Box<EventEnvelope>),
    Subscription(Box<SubscriptionEventEnvelope>),
}

/// One event line on an `events.subscribe` stream after the acknowledgement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SubscriptionStreamEvent {
    /// Event hub sequence number. It never decreases along a stream. Lines for
    /// hub events carry that event's number; lines Herdr derives from pane
    /// state (initial or snapshot status changes, output matches, scroll
    /// changes) carry the hub sequence they were computed at, so several lines
    /// can share a number. Numbers restart when the server restarts. A guest's
    /// stream counts its own lines instead, from 1, so its numbers say nothing
    /// about events outside the grant.
    pub seq: u64,
    #[serde(flatten)]
    pub payload: SubscriptionStreamPayload,
}

/// Stream-level line interleaved with events on an `events_v2` subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "control", rename_all = "snake_case")]
pub enum SubscriptionControlLine {
    /// The server's event ring dropped events this stream had not read yet.
    /// Events numbered `first_missed_seq` through `last_missed_seq` may be
    /// missing, so resynchronize from a snapshot. `seq` equals
    /// `last_missed_seq`; delivery continues with later events.
    Lagged {
        seq: u64,
        first_missed_seq: u64,
        last_missed_seq: u64,
    },
    /// Written when the stream has been otherwise quiet for 15 seconds. `seq`
    /// is the hub sequence the stream has read through.
    Heartbeat { seq: u64 },
}

/// A subscription entry an `events_v2` request skipped instead of failing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SubscriptionRejection {
    /// Position of the entry in the request's `subscriptions` list.
    pub index: usize,
    pub error: super::ErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum SubscriptionEventData {
    PaneOutputMatched(PaneOutputMatchedEvent),
    PaneAgentStatusChanged(PaneAgentStatusChangedEvent),
    PaneTurnCompleted(Box<PaneTurnCompletedEvent>),
    ScrollChanged(PaneScrollChangedEvent),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PaneOutputMatchedEvent {
    pub pane_id: String,
    pub matched_line: String,
    pub read: PaneReadResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PaneAgentStatusChangedEvent {
    pub pane_id: String,
    pub workspace_id: String,
    pub agent_status: AgentStatus,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub input_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_prompt_kind: Option<crate::detect::InputPromptKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<super::panes::AgentStopReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_wait: Option<super::panes::AgentProviderWait>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_reset_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_required: Option<super::panes::AgentSetupRequired>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_agent: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub state_labels: HashMap<String, String>,
    /// Advisory hint only; use `pane.turns` replay as the completeness authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    /// Advisory hint only; use `pane.turns` replay as the completeness authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PaneTurnCompletedEvent {
    pub pane: PaneInfo,
    pub turn: u64,
    pub turn_epoch: u64,
    // Required to keep this event disjoint in the untagged subscription data enum.
    /// `completed` means the agent became idle normally; `aborted` means it
    /// became idle within 15 seconds of an Esc or Ctrl+C interrupt.
    pub outcome: crate::terminal::TurnOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub message_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_path: Option<String>,
    /// Unix timestamp in milliseconds.
    pub completed_unix_ms: u64,
    /// `mine` when the owner started or joined the turn, `other` otherwise;
    /// omitted when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_origin: Option<crate::terminal::TurnOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PaneScrollChangedEvent {
    pub pane_id: String,
    pub workspace_id: String,
    pub scroll: PaneScrollInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventData {
    WorkspaceCreated {
        workspace: WorkspaceInfo,
    },
    WorkspaceUpdated {
        workspace: WorkspaceInfo,
    },
    WorkspaceMetadataUpdated {
        workspace: WorkspaceInfo,
    },
    WorkspaceClosed {
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<WorkspaceInfo>,
    },
    WorkspaceRenamed {
        workspace_id: String,
        label: String,
    },
    WorkspaceMoved {
        workspace_id: String,
        insert_index: usize,
        workspaces: Vec<WorkspaceInfo>,
    },
    WorkspaceReordered {
        workspace_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_workspace_id: Option<String>,
        workspaces: Vec<WorkspaceInfo>,
    },
    WorkspaceFocused {
        workspace_id: String,
    },
    WorktreeCreated {
        workspace: WorkspaceInfo,
        worktree: WorktreeInfo,
    },
    WorktreeOpened {
        workspace: WorkspaceInfo,
        worktree: WorktreeInfo,
        already_open: bool,
    },
    WorktreeRemoved {
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<WorkspaceInfo>,
        worktree: WorktreeInfo,
        forced: bool,
    },
    TabCreated {
        tab: TabInfo,
    },
    TabClosed {
        tab_id: String,
        workspace_id: String,
    },
    TabRenamed {
        tab_id: String,
        workspace_id: String,
        label: String,
    },
    TabMoved {
        tab_id: String,
        workspace_id: String,
        insert_index: usize,
        tabs: Vec<TabInfo>,
    },
    TabFocused {
        tab_id: String,
        workspace_id: String,
    },
    PaneCreated {
        pane: PaneInfo,
    },
    PaneClosed {
        pane_id: String,
        workspace_id: String,
    },
    PaneUpdated {
        pane: PaneInfo,
    },
    PaneFocused {
        pane_id: String,
        workspace_id: String,
    },
    PaneMoved {
        previous_pane_id: String,
        previous_workspace_id: String,
        previous_tab_id: String,
        pane: Box<PaneInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        created_workspace: Option<WorkspaceInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        created_tab: Option<TabInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        closed_workspace_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        closed_tab_id: Option<String>,
    },
    PaneOutputChanged {
        pane_id: String,
        workspace_id: String,
        revision: u64,
    },
    PaneExited {
        pane_id: String,
        workspace_id: String,
    },
    PaneAgentDetected {
        pane_id: String,
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        released: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_status: Option<AgentStatus>,
    },
    PaneAgentStatusChanged {
        pane_id: String,
        workspace_id: String,
        agent_status: AgentStatus,
        #[serde(default, skip_serializing_if = "super::is_false")]
        input_pending: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_prompt_kind: Option<crate::detect::InputPromptKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_reason: Option<super::panes::AgentStopReason>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_wait: Option<super::panes::AgentProviderWait>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_reset_unix_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        setup_required: Option<super::panes::AgentSetupRequired>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        display_agent: Option<String>,
        #[serde(default, skip_serializing_if = "HashMap::is_empty")]
        state_labels: HashMap<String, String>,
        /// Advisory hint only; use `pane.turns` replay as the completeness authority.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turn: Option<u64>,
        /// Advisory hint only; use `pane.turns` replay as the completeness authority.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turn_epoch: Option<u64>,
    },
    PaneTurnCompleted {
        pane: PaneInfo,
        turn: u64,
        turn_epoch: u64,
        /// `completed` means the agent became idle normally; `aborted` means it
        /// became idle within 15 seconds of an Esc or Ctrl+C interrupt.
        outcome: crate::terminal::TurnOutcome,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        #[serde(default, skip_serializing_if = "super::is_false")]
        message_truncated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_session_path: Option<String>,
        /// Unix timestamp in milliseconds.
        completed_unix_ms: u64,
        /// `mine` when the owner started or joined the turn, `other`
        /// otherwise; omitted when unknown.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turn_origin: Option<crate::terminal::TurnOrigin>,
    },
    LayoutUpdated {
        layout: super::panes::PaneLayoutSnapshot,
    },
    /// One of an omp agent's topics changed (`agent.topics.changed`), or one
    /// of its topic suggestions was accepted or dismissed (`suggestion_id`).
    AgentTopicsChanged {
        pane_id: String,
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        topic_id: String,
        reason: super::topics::AgentTopicChangeReason,
        /// The suggestion whose state changed (`suggestion_accepted`,
        /// `suggestion_dismissed`), or that `topic_id` was accepted from
        /// (`start_failed`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suggestion_id: Option<String>,
        /// Why the topic failed to start (`start_failed`), e.g.
        /// `seed_too_large`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    /// The server's prompt log changed (`prompt_log.changed`).
    PromptLogChanged {
        revision: u64,
    },
    /// The background work of the agent in `pane_id` changed
    /// (`agent.background_work_changed`); `null` when the server no longer
    /// knows it, as `AgentInfo.background_work` is then absent.
    AgentBackgroundWorkChanged {
        pane_id: String,
        background_work: Option<super::agents::AgentBackgroundWork>,
    },
    /// The idle agent in `pane_id` was stopped and the pane kept with its
    /// history (`pane.hibernated`). Input to the pane resumes it.
    PaneHibernated {
        pane_id: String,
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// Unix timestamp in milliseconds.
        hibernated_since_unix_ms: u64,
    },
    /// The hibernated agent in `pane_id` is running again (`pane.woke`).
    PaneWoke {
        pane_id: String,
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
    },
    /// Every relaunch of the hibernated agent in `pane_id` failed
    /// (`pane.wake_failed`). The pane stays hibernated with `error` as its
    /// restore error; the next input tries again.
    PaneWakeFailed {
        pane_id: String,
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        error: String,
        attempts: u32,
    },
    /// An agent in `pane_id` asked connected clients to open the tools panel
    /// (`pane.tool_requested`).
    PaneToolRequested {
        pane_id: String,
        tool: super::panes::PaneToolKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        terminal_id: Option<String>,
        /// Address the agent wants to show, only for `browser`. Clients ask the
        /// person before they open an address outside the pane's own sites.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        /// Unix timestamp in milliseconds when the request was emitted.
        requested_at_ms: u64,
    },
    /// The list of local loopback sites for `pane_id` changed
    /// (`site.list_changed`).
    SiteListChanged {
        pane_id: String,
        revision: u64,
    },
    /// The list of files the agent in `pane_id` named or sent changed
    /// (`agent.files_changed`).
    AgentFilesChanged {
        pane_id: String,
        revision: u64,
    },
}
