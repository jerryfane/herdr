//! Application orchestration.
//!
//! - `state.rs` — AppState, Mode, and pure data structs
//! - `actions.rs` — state mutations (testable without PTYs/async)

pub(crate) mod actions;
pub(crate) mod agent_messages;
mod agent_resume;
pub(crate) use agent_resume::AgentResumeStart;
pub(crate) use api::usage_fetch::UsageFetchError;
#[cfg(test)]
mod agent_setup_tests;
#[cfg(test)]
mod agent_suspend_tests;
pub(crate) mod agent_view;
mod agents;
pub(crate) use agents::{AGENT_START_SETTLE_DELAY, MAX_AGENT_START_TIMEOUT};
mod api;
#[cfg(unix)]
pub(crate) use api::agents::ActiveGuestFolderScope;
#[cfg(test)]
pub(crate) use api::gram_notify::{GramNotifyJob, GramNotifyRunner, NotifyRoute};
#[cfg(test)]
pub(crate) use api::test_support::exiting_test_command;
#[cfg(unix)]
pub(crate) use api::{gram_push_notification, registered_device};
mod api_helpers;
mod background_work;
pub(crate) use api::agent_files::AgentFilesInterest;
pub(crate) use api_helpers::{api_text_aborts_turn, limit_snapshot_lines};
pub(crate) use background_work::BackgroundWorkResult;
#[cfg(test)]
mod background_work_tests;
// Claude config-home layout, shared with the CLI so `herdr accounts prepare` writes the
// same file the readiness gate reads — including the default-config-home sibling rule
// (issue #94), which must not be re-derived anywhere.
pub(crate) use api::agents::{claude_account_has_credentials, claude_config_file};
pub(crate) mod creation;
pub(crate) use creation::input_origin;
mod custom_commands;
mod git_refresh;
pub(crate) mod hibernate;
mod ids;
mod popup;
mod runtime;
mod session;
pub mod state;
mod tab_bar_status;
mod terminal_targets;
mod terminal_titles;
mod theme_sync;
mod window_title;
mod worktrees;

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) const MIN_RENDER_INTERVAL: Duration = Duration::from_millis(16);
const GIT_REMOTE_STATUS_REFRESH_INTERVAL: Duration = Duration::from_millis(1500);
const GIT_REPO_DISCOVERY_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const AUTO_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);
const PENDING_AGENT_RESUME_THEME_WAIT: Duration = Duration::from_millis(750);
const SESSION_SAVE_DEBOUNCE: Duration = Duration::from_secs(5);

use ratatui::layout::Rect;
use tokio::sync::Notify;
use tracing::info;

use crate::config::Config;
#[cfg(test)]
use crate::events::AppEvent;

pub use state::{AppState, Mode, ToastKind, ViewState};

pub(crate) fn load_plugin_manifest(
    path: &str,
    enabled: bool,
) -> Result<crate::api::schema::InstalledPluginInfo, (&'static str, String)> {
    api::plugins::load_plugin_manifest(path, enabled)
}

/// Full application: AppState + runtime concerns (event channels, async I/O).
#[derive(Debug, Clone)]
pub(crate) struct OverlayPaneState {
    ws_idx: usize,
    tab_idx: usize,
    previous_focus: crate::layout::PaneId,
    previous_zoomed: bool,
    temp_files: Vec<std::path::PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppPolicy {
    pub(crate) restore_session: bool,
    pub(crate) persist_session: bool,
    pub(crate) persist_plugin_registry: bool,
    pub(crate) background_updates: bool,
    /// The agent processes of the previous server keep running under this one
    /// (a live handoff), so state that tracks their turns, such as open prompt
    /// log entries, stays valid. False for every fresh start.
    pub(crate) inherits_live_agents: bool,
}

impl AppPolicy {
    pub(crate) const PRODUCTION: Self = Self {
        restore_session: true,
        persist_session: true,
        persist_plugin_registry: true,
        background_updates: true,
        inherits_live_agents: false,
    };

    #[cfg(test)]
    pub(crate) const TEST: Self = Self {
        restore_session: false,
        persist_session: false,
        persist_plugin_registry: false,
        background_updates: false,
        inherits_live_agents: false,
    };

    #[cfg(unix)]
    pub(crate) const HANDOFF_REPLACEMENT: Self = Self {
        restore_session: false,
        persist_session: true,
        persist_plugin_registry: true,
        background_updates: true,
        inherits_live_agents: true,
    };
}

pub struct App {
    pub state: AppState,
    /// Cache of remote federation peers' agents, written by the outbound poll
    /// threads and merged into `agent.list`. Empty (and shared with no threads)
    /// unless a peer has an `endpoint`; see `crate::api::federation_store`.
    pub(crate) federation: Arc<std::sync::Mutex<crate::api::federation_store::FederationStore>>,
    /// The outbound federation peer manager, shared with the API server. `Some`
    /// only on a real daemon start (see `set_federation_manager`); the
    /// `reload-config` handler then reconciles the peer set live against it.
    /// `None` in tests and the no-federation path, where the reconcile is a
    /// no-op.
    pub(crate) federation_manager:
        Option<Arc<crate::api::federation_manager::FederationPeerManager>>,
    /// Notification dispatcher for owner Gram posts. Set to the production
    /// worker-pool runner by [`Self::set_api_server_channels`], or overridden
    /// in unit tests. `None` when no API server loop is attached.
    pub(crate) gram_notify_runner: Option<Arc<dyn api::gram_notify::GramNotifyRunner>>,
    /// Direct fast-path PTY input registry shared with the API server so raw
    /// keystrokes bypass `HeadlessServer::run()`.
    pub(crate) direct_input: Option<Arc<crate::api::input_registry::DirectInputRegistry>>,
    /// App-owned causally ordered queue for direct-input metadata, shared with
    /// every `DirectInputTarget` so replacing/retiring a `DirectInputRegistry`
    /// never drops or strands pending metadata.
    pub(crate) direct_input_meta_queue: Arc<crate::api::input_registry::DirectInputMetaQueue>,
    /// App-owned causally ordered queue for byte-0 PTY write attribution
    /// completions (prompt, ordinary, and deferred direct-input writes).
    /// Entries stay retained here until `App` consumes them in causal `order_seq`
    /// order; the bounded `event_tx` channel carries wakeups only.
    pub(crate) byte_zero_attribution_queue: Arc<crate::app::creation::ByteZeroAttributionQueue>,
    /// What the app loop last saw of remote agents, so each remote transition
    /// is pushed once (see `sync_remote_agent_notifications`).
    pub(crate) remote_push: api::remote_push::RemotePushTracker,
    client_endpoint_statuses:
        HashMap<u64, HashMap<String, crate::api::schema::MachineEndpointStatus>>,
    pub(crate) no_session: bool,
    pub(crate) pixel_mouse_available: bool,
    pub(crate) terminal_runtimes: crate::terminal::TerminalRuntimeRegistry,
    /// One-shot identity of a runtime Herdr intentionally removed while its
    /// child-exit event is still in flight. This lets that exact event drive a
    /// managed respawn without accepting unrelated retired-runtime exits during
    /// the no-runtime replacement window.
    pub(crate) expected_pane_exit_epochs: HashMap<crate::layout::PaneId, u64>,
    /// Panes whose agent is being stopped for a relaunch. While a pane is listed
    /// nothing may start the relaunch: the old process still holds the session. Its
    /// exit ends the entry, or [`App::expire_relaunch_stops`] if that never comes.
    pub(crate) relaunch_stops: HashMap<crate::layout::PaneId, runtime::RelaunchStop>,
    pub event_tx: crate::events::AppEventSender,
    pub(crate) event_rx: crate::events::AppEventReceiver,
    pub(crate) api_rx: tokio::sync::mpsc::UnboundedReceiver<crate::api::ApiRequestMessage>,
    pub(crate) event_hub: crate::api::EventHub,
    pub(crate) last_focus: Option<(usize, crate::layout::PaneId)>,
    pub(crate) policy: AppPolicy,
    /// The control sockets omp agents offered their panes, by terminal
    /// (`pane.report_agent_control`). Memory only: never persisted, exported
    /// in a handoff, or returned by the API; a new process starts empty.
    #[cfg(unix)]
    pub(crate) agent_controls: crate::agent_topics::AgentControls,
    /// Agent profile pictures by terminal id (`agent.avatar.*`). Under the
    /// config dir when the session persists; a throwaway temp root otherwise
    /// (tests), so a test never touches the real store.
    pub(crate) agent_avatars: crate::persist::agent_avatars::AgentAvatarStore,
    /// The owner's agent folders and stars (`agent.groups.*`), rooted like
    /// `agent_avatars`.
    pub(crate) agent_groups: crate::persist::agent_groups::AgentGroupsStore,
    pub(crate) config_diagnostic_deadline: Option<Instant>,
    pub(crate) toast_deadline: Option<Instant>,
    pub(crate) last_api_notification_at: Option<Instant>,
    /// When the remote-status refresh last ran. `None` means it never has, which
    /// is DUE NOW - the state `App::new` starts in. Representing it as `None`
    /// rather than a backdated `Instant` is what makes this correct on Windows,
    /// where `Instant` is boot-relative and `now - interval` underflows on a
    /// freshly booted host.
    pub(crate) last_git_remote_status_refresh: Option<Instant>,
    pub(crate) last_git_repo_discovery_refresh: Instant,
    pub(crate) git_refresh_in_flight: bool,
    pub(crate) git_refresh_due_after_in_flight: bool,
    pub(crate) git_identity_refresh_requested: bool,
    /// A refresh worker failed to start; retry it even without a client.
    pub(crate) git_refresh_spawn_retry_pending: bool,
    pub(crate) pending_restored_worktree_spaces:
        Vec<(String, crate::workspace::WorktreeSpaceMembership)>,
    pub(crate) restored_worktree_validation_retry_at: Option<Instant>,
    pub(crate) git_status_cache: HashMap<std::path::PathBuf, crate::workspace::GitStatusCacheEntry>,
    /// Per-account live-usage cache, written by background fetch threads via
    /// `AppEvent::UsageRefreshed` and read (with a per-kind TTL) by the sync
    /// `accounts.list` handler. Holds only usage NUMBERS — never a credential.
    pub(crate) usage_cache: HashMap<String, api::usage_fetch::CachedUsage>,
    /// Account ids with a live-usage fetch currently in flight, so the sync
    /// handler kicks at most one background fetch per account at a time.
    pub(crate) usage_refresh_inflight: HashSet<String>,
    /// Accounts whose last live-usage fetch failed, and when to try again.
    pub(crate) usage_failures: HashMap<String, api::usage_fetch::UsageFailure>,
    pub(crate) pending_api_worktree_creates: HashMap<std::path::PathBuf, u64>,
    pub(crate) worktree_read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    pub(crate) pending_api_worktree_removes: HashMap<String, u64>,
    pub(crate) pending_api_worktree_remove_paths: HashMap<std::path::PathBuf, u64>,
    pub(crate) pending_worktree_remove_runtime_exits: HashMap<crate::layout::PaneId, usize>,
    pub(crate) pending_worktree_remove_runtime_restores: HashMap<crate::layout::PaneId, u64>,
    pub(crate) next_api_worktree_operation_id: u64,
    pub(crate) next_auto_update_check: Option<Instant>,
    pub(crate) next_agent_manifest_update_check: Option<Instant>,
    pub(crate) update_version_check_enabled: bool,
    pub(crate) update_manifest_check_enabled: bool,
    pub(crate) loaded_host_cursor: crate::config::HostCursorModeConfig,
    /// Configured credential/config-home accounts, refreshed on config reload.
    /// Holds only directory paths and labels — never a credential value.
    pub(crate) loaded_accounts: Vec<crate::config::AccountConfig>,
    /// `[topics]`: the topics-enabled omp build behind `agent.topics.set_enabled`.
    pub(crate) topics_config: crate::config::TopicsConfig,
    /// `[hibernate]`: idle agent hibernation policy, refreshed on config reload.
    pub(crate) hibernate_config: crate::config::HibernateConfig,
    /// Idle-hibernation bookkeeping: per-terminal input marks and the next sweep.
    pub(crate) hibernate_sweep: crate::app::hibernate::HibernateSweep,
    /// `when_idle` Topics switches armed at their agent's idle transition: when,
    /// and the pane's user input mark then. Applied after `TOPICS_SWITCH_QUIET`
    /// only if that mark has not moved.
    pub(crate) topics_switch_armed:
        std::collections::HashMap<crate::terminal::TerminalId, (Instant, (u64, u64))>,
    /// When each agent with a waiting `when_idle` Topics switch is next checked
    /// for topics nobody follows any more (`App::ask_topics_again`).
    pub(crate) topics_ask_again: std::collections::HashMap<crate::terminal::TerminalId, Instant>,
    /// Each agent's user input mark when it was last reported working or blocked:
    /// input past it was typed after its turn began and may sit unsent.
    pub(crate) topics_busy_input_mark:
        std::collections::HashMap<crate::terminal::TerminalId, (u64, u64)>,
    pub(crate) agent_metadata_deadline: Option<Instant>,
    pub(crate) pending_agent_resume_deadline: Option<Instant>,
    pub(crate) pending_host_appearance_deadline: Option<Instant>,
    pane_host_appearance: Option<crate::terminal_theme::HostAppearance>,
    startup_per_agent_delay: Duration,
    next_agent_resume_at: Option<Instant>,
    /// How long an agent resume waits for a missing saved directory (issue #477). A
    /// field, not a constant, so tests can shorten it.
    pub(crate) missing_dir_wait_window: Duration,
    pub(crate) session_save_deadline: Option<Instant>,
    pub(crate) session_save_thread: Option<std::thread::JoinHandle<()>>,
    /// The pending save deadline was set only for a dirty prompt log.
    prompt_log_only_save: bool,
    session_writer: Arc<std::sync::Mutex<crate::persist::SessionWriter>>,
    /// Directory holding `prompt-log.json`: the session data dir, like `session.json`.
    prompt_log_dir: std::path::PathBuf,
    /// Prompt log generations the save thread committed or failed to write.
    prompt_log_save_status: Arc<session::PromptLogSaveStatus>,
    /// Revision last announced by `prompt_log.changed`.
    last_emitted_prompt_log_revision: u64,
    /// Cheap signature of the live needs-you terminals, to skip recomputing
    /// the `needs_you` projection when nothing it reads changed.
    prompt_log_needs_you_signature: u64,
    /// Hash of the last announced `needs_you` projection.
    prompt_log_needs_you_projection: u64,
    /// Transcript text lookups for terminal-typed entries, bound at creation.
    prompt_log_text_lookups: HashMap<String, api::prompt_log::PromptLogTextLookup>,
    /// Next prompt log expiry or text lookup retry.
    prompt_log_deadline: Option<Instant>,
    /// Keeps omp/agy agents' background work current while followed.
    background_work: background_work::BackgroundWorkRefresher,
    /// Keeps gitmoot ready for messages between agents.
    pub(crate) agent_messages: agent_messages::AgentMessages,
    /// Tracks `pane.show_tool` preview files and watches `agent.files_changed`.
    agent_files: api::agent_files::AgentFilesState,
    pane_exit_checkpoint_pending: bool,
    server_hangup_probe: fn() -> bool,
    pub(crate) detached_process_children: Vec<std::process::Child>,
    tab_bar_status_generation: u64,
    tab_bar_datetimes: Vec<tab_bar_status::TabBarDatetimeRuntime>,
    tab_bar_commands: Vec<tab_bar_status::TabBarCommandRuntime>,
    next_tab_bar_datetime_refresh: Option<Instant>,
    /// Parsed `ui.window_title` plus the hostname resolved when it was applied.
    window_title_template: Option<(crate::config::WindowTitleTemplate, String)>,
    pub(crate) persist_pane_history: bool,
    /// Last render-loop attempt, including a throttled hidden-only PTY skip.
    pub(crate) last_render_at: Option<Instant>,
    /// Last attempt that could update a connected presentation surface.
    pub(crate) last_presentation_at: Option<Instant>,
    pub render_notify: Arc<Notify>,
    pub(crate) render_dirty: Arc<crate::render_signal::RenderSignal>,
    pub(crate) full_redraw_pending: bool,
    pub(crate) overlay_panes: HashMap<crate::layout::PaneId, OverlayPaneState>,
    pub(crate) config_reloaded_from_disk: bool,
    client_shell_keybindings_profile: Option<String>,
    endpoint_commands: custom_commands::EndpointCommandRegistry,
    // Drop after terminal runtimes have shut down their processes. Command
    // workers retain their own references until completion.
    // ponytail: server-lifetime pins defer reclamation until restart; use
    // per-pane leases only if reclamation during long-running sessions matters.
    pub(crate) plugin_installation_leases: crate::plugin_installations::Leases,
    // False when startup could not pin every installation; cleanup could
    // otherwise reclaim files a restored consumer still uses.
    pub(crate) plugin_installation_cleanup_allowed: bool,
}

pub(crate) const APP_EVENT_CHANNEL_CAPACITY: usize = 256;
pub(crate) const APP_EVENT_DRAIN_LIMIT: usize = 64;

fn auto_updates_enabled(background_updates: bool) -> bool {
    background_updates && !cfg!(debug_assertions)
}

fn background_update_check_enabled(background_updates: bool, check_enabled: bool) -> bool {
    auto_updates_enabled(background_updates) && check_enabled
}

fn load_plugin_registry(
    persist_plugin_registry: bool,
    leases: &mut crate::plugin_installations::Leases,
) -> crate::app::state::InstalledPluginRegistry {
    if !persist_plugin_registry {
        return std::collections::HashMap::new();
    }
    let entries = crate::plugin_installations::load(leases).unwrap_or_else(|err| {
        tracing::warn!(%err, "failed to load plugin installations");
        Vec::new()
    });
    let entries = crate::persist::plugin_registry::reload_manifests(entries, |path, enabled| {
        crate::app::api::plugins::load_plugin_manifest(path, enabled).map_err(|(_, msg)| msg)
    });
    entries
        .into_iter()
        .map(|plugin| (plugin.plugin_id.clone(), plugin))
        .collect()
}

fn agent_panel_sort_from_config(
    sort: crate::config::AgentPanelSortConfig,
) -> state::AgentPanelSort {
    match sort {
        crate::config::AgentPanelSortConfig::Spaces => state::AgentPanelSort::Spaces,
        crate::config::AgentPanelSortConfig::Priority => state::AgentPanelSort::Priority,
    }
}

/// Parse the configured agent name list into a deduplicated set of `Agent`
/// values. Unknown agent names are silently dropped so a typo cannot disable
/// other valid entries.
fn parse_cjk_ime_agents(names: &[String]) -> Vec<crate::detect::Agent> {
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if let Some(agent) = crate::detect::parse_agent_label(name) {
            if !out.contains(&agent) {
                out.push(agent);
            }
        }
    }
    out
}

fn normalize_theme_name(name: &str) -> String {
    name.to_lowercase().replace([' ', '_'], "-")
}

fn sibling_theme_names(name: &str) -> (String, String) {
    match normalize_theme_name(name).as_str() {
        "catppuccin" | "catppuccin-mocha" | "catppuccin-latte" | "latte" | "light" => {
            ("catppuccin".to_string(), "catppuccin-latte".to_string())
        }
        "tokyo-night" | "tokyonight" | "tokyo-night-day" | "tokyo-day" | "tokyonight-day" => {
            ("tokyo-night".to_string(), "tokyo-night-day".to_string())
        }
        "gruvbox" | "gruvbox-dark" | "gruvbox-light" => {
            ("gruvbox".to_string(), "gruvbox-light".to_string())
        }
        "one-dark" | "onedark" | "one-light" | "onelight" => {
            ("one-dark".to_string(), "one-light".to_string())
        }
        "solarized" | "solarized-dark" | "solarized-light" => {
            ("solarized".to_string(), "solarized-light".to_string())
        }
        "kanagawa" | "kanagawa-lotus" | "lotus" => {
            ("kanagawa".to_string(), "kanagawa-lotus".to_string())
        }
        "rose-pine" | "rosepine" | "rose-pine-dawn" | "rosepine-dawn" | "dawn" => {
            ("rose-pine".to_string(), "rose-pine-dawn".to_string())
        }
        _ => (name.to_string(), name.to_string()),
    }
}

fn theme_runtime_config(
    config: &crate::config::Config,
    use_legacy_ui_accent: bool,
) -> state::ThemeRuntimeConfig {
    let manual_name = config
        .theme
        .name
        .clone()
        .unwrap_or_else(|| "catppuccin".to_string());
    let (default_dark, default_light) = sibling_theme_names(&manual_name);
    state::ThemeRuntimeConfig {
        manual_name,
        dark_name: config.theme.dark_name.clone().unwrap_or(default_dark),
        light_name: config.theme.light_name.clone().unwrap_or(default_light),
        auto_switch: config.theme.auto_switch,
        custom: config.theme.custom.clone(),
        legacy_accent: (use_legacy_ui_accent
            && config.ui.accent != "cyan"
            && config
                .theme
                .custom
                .as_ref()
                .and_then(|c| c.accent.as_ref())
                .is_none())
        .then(|| config.ui.accent.clone()),
    }
}

fn resolve_palette_for_theme_name(
    name: &str,
    fallback_name: &str,
    runtime: &state::ThemeRuntimeConfig,
    mode_custom: Option<&crate::config::ModeThemeColors>,
) -> state::Palette {
    let mut palette = state::Palette::from_name(name).unwrap_or_else(|| {
        tracing::warn!(
            theme = name,
            fallback = fallback_name,
            "unknown theme, falling back"
        );
        state::Palette::from_name(fallback_name).unwrap_or_else(state::Palette::catppuccin)
    });

    if let Some(custom) = &runtime.custom {
        palette = palette.with_overrides(custom);
    }
    if let Some(accent) = &runtime.legacy_accent {
        palette.accent = crate::config::parse_color(accent);
    }
    if let Some(custom) = mode_custom {
        palette = palette.with_mode_overrides(custom);
    }

    palette
}

fn resolve_effective_theme(
    runtime: &state::ThemeRuntimeConfig,
    appearance: Option<crate::terminal_theme::HostAppearance>,
) -> (state::Palette, String) {
    let (name, fallback, mode_custom) = if runtime.auto_switch {
        match appearance.unwrap_or(crate::terminal_theme::HostAppearance::Dark) {
            crate::terminal_theme::HostAppearance::Dark => (
                &runtime.dark_name,
                "catppuccin",
                runtime
                    .custom
                    .as_ref()
                    .and_then(|custom| custom.dark.as_ref()),
            ),
            crate::terminal_theme::HostAppearance::Light => (
                &runtime.light_name,
                "catppuccin-latte",
                runtime
                    .custom
                    .as_ref()
                    .and_then(|custom| custom.light.as_ref()),
            ),
        }
    } else {
        (&runtime.manual_name, "catppuccin", None)
    };
    (
        resolve_palette_for_theme_name(name, fallback, runtime, mode_custom),
        name.clone(),
    )
}

pub(crate) fn client_theme_runtime_from_config(config: &Config) -> state::ThemeRuntimeConfig {
    theme_runtime_config(config, true)
}

pub(crate) fn client_palette_for_theme(
    runtime: &state::ThemeRuntimeConfig,
    name: &str,
) -> state::Palette {
    resolve_palette_for_theme_name(name, "catppuccin", runtime, None)
}

pub(crate) fn client_palette_from_config(config: &Config) -> state::Palette {
    let runtime = client_theme_runtime_from_config(config);
    resolve_effective_theme(&runtime, None).0
}

pub(crate) fn client_palette_for_appearance(
    runtime: &state::ThemeRuntimeConfig,
    appearance: crate::terminal_theme::HostAppearance,
) -> state::Palette {
    resolve_effective_theme(runtime, Some(appearance)).0
}

impl App {
    #[cfg(test)]
    pub fn new(
        config: &Config,
        policy: AppPolicy,
        config_diagnostic: Option<String>,
        api_rx: tokio::sync::mpsc::UnboundedReceiver<crate::api::ApiRequestMessage>,
        event_hub: crate::api::EventHub,
    ) -> Self {
        Self::try_new(config, policy, config_diagnostic, api_rx, event_hub)
            .expect("test app startup")
    }

    pub fn try_new(
        config: &Config,
        policy: AppPolicy,
        config_diagnostic: Option<String>,
        api_rx: tokio::sync::mpsc::UnboundedReceiver<crate::api::ApiRequestMessage>,
        event_hub: crate::api::EventHub,
    ) -> std::io::Result<Self> {
        let prefix_keys = config.prefix_keys();
        crate::kitty_graphics::set_enabled(config.kitty_graphics_enabled());
        // Before session restore below spawns any pane.
        crate::fence::set_startup_config(&config.fence);
        crate::api::set_topics_switch_configured(config.topics.usable_omp_binary().is_some());
        let (event_tx, event_rx) = crate::events::app_event_channel(APP_EVENT_CHANNEL_CAPACITY);
        let render_notify = Arc::new(Notify::new());
        let render_dirty = Arc::new(crate::render_signal::RenderSignal::new());

        // Try to restore previous session
        let mut restored_terminals = std::collections::HashMap::new();
        let mut restored_terminal_runtimes = crate::terminal::TerminalRuntimeRegistry::new();
        crate::integration::set_agent_reply_hint_enabled(config.session.agent_reply_hint);
        #[cfg(not(test))]
        agent_messages::expect(&config.agent_messages);
        // Archived agents own no pane, so they bypass workspace restore.
        let mut restored_archived_agents: Vec<crate::persist::ArchivedAgentSnapshot> = Vec::new();
        let snapshot = policy.restore_session.then(crate::persist::load).flatten();
        let mut plugin_installation_leases = crate::plugin_installations::Leases::new();
        let mut plugin_installation_cleanup_allowed = true;
        if policy.persist_plugin_registry {
            let restored_cwds = snapshot
                .as_ref()
                .into_iter()
                .flat_map(|snapshot| &snapshot.workspaces)
                .flat_map(|workspace| &workspace.tabs)
                .flat_map(|tab| tab.panes.values())
                .map(|pane| pane.cwd.clone())
                .collect::<Vec<_>>();
            plugin_installation_cleanup_allowed = crate::plugin_installations::retain_startup(
                &mut plugin_installation_leases,
                &restored_cwds,
                false,
            );
        }
        let session_writer = Arc::new(std::sync::Mutex::new(crate::persist::SessionWriter::new(
            policy.restore_session && snapshot.is_none(),
        )));
        let (workspaces, active, selected) = if let Some(snap) = snapshot {
            let history = config
                .experimental
                .pane_history
                .then(crate::persist::load_history)
                .flatten();
            let (ws, terminals, terminal_runtimes) = crate::persist::restore(
                &snap,
                history.as_ref(),
                24,
                80,
                config.advanced.scrollback_limit_bytes,
                &config.terminal.default_shell,
                config.terminal.shell_mode,
                config.session.resume_agents_on_restore,
                event_tx.clone(),
                render_notify.clone(),
                render_dirty.clone(),
            );
            restored_terminals = terminals;
            restored_terminal_runtimes = terminal_runtimes.into();
            restored_archived_agents = snap.archived_agents.clone();
            if ws.is_empty() {
                crate::logging::session_restored(0, "empty");
                (Vec::new(), None, 0)
            } else {
                crate::logging::session_restored(ws.len(), "ok");
                let active = snap.active.filter(|&i| i < ws.len());
                let selected = snap.selected.min(ws.len().saturating_sub(1));
                (ws, active, selected)
            }
        } else {
            (Vec::new(), None, 0)
        };

        let agent_panel_sort = agent_panel_sort_from_config(config.ui.agent_panel_sort);

        let worktree_directory =
            crate::worktree::expand_tilde_absolute_path(&config.worktrees.directory);

        info!(
            pane_scrollback_limit_bytes = config.advanced.scrollback_limit_bytes,
            "using pane scrollback configuration"
        );

        let latest_release_notes = crate::release_notes::load_latest();
        let update_available = latest_release_notes
            .as_ref()
            .filter(|notes| notes.preview)
            .map(|notes| notes.version.clone());
        let latest_release_notes_available = latest_release_notes.is_some();
        let update_install_command = crate::update::update_install_command().to_string();
        let startup_product_announcement =
            crate::product_announcements::load_unseen_for_current_version();

        let mode = if active.is_some() {
            state::Mode::Terminal
        } else {
            state::Mode::Navigate
        };

        #[cfg(not(test))]
        let agent_manifest_summaries = crate::detect::manifest::reload_manifests();
        // Nextest runs each unit test in a fresh process. Manifest-sensitive tests reload
        // explicitly; unrelated App tests should not recompile every bundled regex.
        #[cfg(test)]
        let agent_manifest_summaries = Vec::new();
        let theme_runtime = theme_runtime_config(config, true);
        let (theme_palette, theme_name) = resolve_effective_theme(&theme_runtime, None);

        let prompt_log_dir = crate::session::data_dir();
        let prompt_log = if policy.persist_session {
            let now_ms = actions::current_unix_ms();
            // Pin this session's owner key while its directory is known to be this server's.
            #[cfg(not(test))]
            let _ = crate::session::active_key();
            let mut prompt_log = crate::persist::prompt_log::load_in(&prompt_log_dir, now_ms);
            // Any start that does not inherit the previous server's running
            // agents runs new agent processes: the turns and queued input of
            // its open entries are gone. A live handoff keeps them.
            if !policy.inherits_live_agents {
                prompt_log.mark_open_entries_gone(now_ms);
            }
            prompt_log
        } else {
            crate::persist::prompt_log::PromptLog::default()
        };
        let last_emitted_prompt_log_revision = prompt_log.revision();

        let mut state = AppState {
            terminals: std::collections::HashMap::new(),
            direct_attach_resize_locks: std::collections::HashSet::new(),
            shown_panes: std::collections::HashMap::new(),
            pty_width_leases: std::collections::HashMap::new(),
            pty_ask_leases: std::collections::HashMap::new(),
            pty_stream_viewers: std::collections::HashMap::new(),
            pty_stream_attachments: std::collections::HashMap::new(),
            pty_pending_shrinks: std::collections::HashMap::new(),
            pane_id_aliases: std::collections::HashMap::new(),
            public_pane_id_aliases: std::collections::HashMap::new(),
            workspaces,
            active,
            previous_pane_focus: None,
            selected,
            mode,
            should_quit: false,
            request_client_config_reload: false,
            worktree_directory,
            latest_release_notes,
            product_announcement: startup_product_announcement.map(|announcement| {
                state::ProductAnnouncementState {
                    version: announcement.version,
                    id: announcement.id,
                    title: announcement.title,
                    body: announcement.body,
                    scroll: 0,
                    preview: announcement.preview,
                }
            }),
            view: state::ViewState {
                terminal_area: Rect::default(),
                pane_infos: Vec::new(),
            },
            update_available,
            update_install_command,
            latest_release_notes_available,
            update_dismissed: false,
            config_diagnostic,
            toast: None,
            pending_agent_notifications: std::collections::HashMap::new(),
            outer_terminal_focus: None,
            prefix_keys,
            headless_size: config.headless_size(),
            agent_panel_sort,
            agent_view_override: None,
            sidebar_agents: config.ui.sidebar.agents.clone(),
            sidebar_spaces: config.ui.sidebar.spaces.clone(),
            next_agent_state_change_seq: 0,
            confirm_close: config.ui.confirm_close,
            pane_borders: config.ui.pane_borders,
            pane_outer_borders: config.ui.pane_outer_borders,
            pane_scrollbars: config.ui.pane_scrollbars,
            pane_gaps: config.ui.pane_gaps,
            show_agent_labels_on_pane_borders: config.ui.show_agent_labels_on_pane_borders,
            tab_bar_right: Vec::new(),
            tab_bar_right_separator: String::new(),
            reveal_hidden_cursor_for_cjk_ime: config.experimental.reveal_hidden_cursor_for_cjk_ime,
            cjk_ime_agent_filter_configured: !config.experimental.cjk_ime_agents.is_empty(),
            cjk_ime_agents: parse_cjk_ime_agents(&config.experimental.cjk_ime_agents),
            cjk_ime_cursor_shape: config.experimental.cjk_ime_cursor_shape.to_decscusr(),
            kitty_graphics_enabled: config.kitty_graphics_enabled(),
            default_shell: config.terminal.default_shell.clone(),
            shell_mode: config.terminal.shell_mode,
            new_terminal_cwd: config.terminal.new_cwd.clone(),
            pane_scrollback_limit_bytes: config.advanced.scrollback_limit_bytes,
            sound: config.ui.sound.clone(),
            toast_config: config.ui.toast.clone(),
            push_config: config.push.clone(),
            keybinds: config.keybinds(),
            palette: theme_palette,
            theme_name,
            theme_runtime,
            host_terminal_appearance: None,
            host_terminal_appearance_explicit: false,
            integration_recommendations: crate::integration::integration_recommendations(),
            agent_manifest_summaries,
            agent_manifest_update_status: crate::detect::manifest_update::load_status(),
            installed_plugins: load_plugin_registry(
                policy.persist_plugin_registry,
                &mut plugin_installation_leases,
            ),
            plugin_panes: std::collections::HashMap::new(),
            popup_pane: None,
            plugin_command_logs: Vec::new(),
            next_plugin_command_log_id: 1,
            plugin_commands_in_flight: 0,
            host_terminal_theme: crate::terminal_theme::TerminalTheme::default(),
            host_cell_size: crate::kitty_graphics::HostCellSize::default(),
            session_dirty: false,
            prompt_log,
            // Restored or handed-over agents: grants whose terminal did not
            // come back follow them on the first scheduled pass.
            agents_changed: true,
            terminal_runtime_shutdowns: Vec::new(),
            retaken_agent_names: Vec::new(),
            archived_agents: restored_archived_agents,
        };

        state.terminals = restored_terminals;

        // Background auto-update is disabled for non-persistent test apps
        // and in debug/test builds so local development never mutates the
        // running binary out from under spawned test processes.
        let version_check_enabled =
            background_update_check_enabled(policy.background_updates, config.update.version_check);
        let manifest_check_enabled = background_update_check_enabled(
            policy.background_updates,
            config.update.manifest_check,
        );
        if version_check_enabled {
            let update_tx = event_tx.clone();
            if let Err(err) = crate::thread_spawn::spawn_named("herdr-update-check", move || {
                crate::update::auto_update(update_tx)
            }) {
                tracing::warn!(err = %err, "failed to spawn update check thread");
            }
        }
        if manifest_check_enabled {
            let manifest_update_tx = event_tx.clone();
            if let Err(err) = crate::thread_spawn::spawn_named("herdr-manifest-check", move || {
                crate::detect::manifest_update::auto_update(manifest_update_tx)
            }) {
                tracing::warn!(err = %err, "failed to spawn agent manifest check thread");
            }
        }

        let last_focus = state.active.and_then(|idx| {
            state
                .workspaces
                .get(idx)
                .and_then(|ws| ws.focused_pane_id().map(|pane_id| (idx, pane_id)))
        });
        let client_shell_keybindings_profile = config.local_keybindings_profile_toml().ok();
        let endpoint_commands =
            custom_commands::EndpointCommandRegistry::new(&state.keybinds.custom_commands);

        let byte_zero_attribution_queue = crate::app::creation::ByteZeroAttributionQueue::new();
        let direct_input_meta_queue =
            crate::api::input_registry::DirectInputMetaQueue::with_attribution_queue(Arc::clone(
                &byte_zero_attribution_queue,
            ));

        let mut app = Self {
            plugin_installation_leases,
            plugin_installation_cleanup_allowed,
            config_diagnostic_deadline: None,
            toast_deadline: None,
            last_api_notification_at: None,
            state,
            // Empty by default; production startup shares the store the outbound
            // federation client writes into via `set_federation_store`.
            federation: Arc::new(std::sync::Mutex::new(
                crate::api::federation_store::FederationStore::default(),
            )),
            // Shared in on production startup via `set_federation_manager`; the
            // no-federation path and every test keep this `None`.
            federation_manager: None,
            gram_notify_runner: None,
            direct_input: None,
            direct_input_meta_queue,
            byte_zero_attribution_queue,
            remote_push: api::remote_push::RemotePushTracker::default(),
            client_endpoint_statuses: HashMap::new(),

            no_session: false,
            pixel_mouse_available: false,
            terminal_runtimes: restored_terminal_runtimes,
            expected_pane_exit_epochs: HashMap::new(),
            relaunch_stops: HashMap::new(),
            event_tx,
            event_rx,
            // Never refreshed, so the first remote-status refresh is due at once.
            last_git_remote_status_refresh: None,
            last_git_repo_discovery_refresh: Instant::now(),
            git_refresh_in_flight: false,
            git_refresh_due_after_in_flight: false,
            git_identity_refresh_requested: false,
            git_refresh_spawn_retry_pending: false,
            pending_restored_worktree_spaces: Vec::new(),
            restored_worktree_validation_retry_at: None,
            git_status_cache: HashMap::new(),
            usage_cache: HashMap::new(),
            usage_refresh_inflight: HashSet::new(),
            usage_failures: HashMap::new(),
            pending_api_worktree_creates: HashMap::new(),
            worktree_read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(8)),
            pending_api_worktree_removes: HashMap::new(),
            pending_api_worktree_remove_paths: HashMap::new(),
            pending_worktree_remove_runtime_exits: HashMap::new(),
            pending_worktree_remove_runtime_restores: HashMap::new(),
            next_api_worktree_operation_id: 1,
            next_auto_update_check: version_check_enabled
                .then_some(Instant::now() + AUTO_UPDATE_CHECK_INTERVAL),
            next_agent_manifest_update_check: manifest_check_enabled
                .then_some(Instant::now() + AUTO_UPDATE_CHECK_INTERVAL),
            update_version_check_enabled: config.update.version_check,
            update_manifest_check_enabled: config.update.manifest_check,
            loaded_host_cursor: config.ui.host_cursor,
            loaded_accounts: config.accounts.clone(),
            topics_config: config.topics.clone(),
            hibernate_config: config.hibernate.clone(),
            hibernate_sweep: crate::app::hibernate::HibernateSweep::default(),
            topics_switch_armed: std::collections::HashMap::new(),
            topics_ask_again: std::collections::HashMap::new(),
            topics_busy_input_mark: std::collections::HashMap::new(),
            agent_metadata_deadline: None,
            pending_agent_resume_deadline: None,
            pending_host_appearance_deadline: None,
            pane_host_appearance: None,
            startup_per_agent_delay: Duration::from_millis(
                config.session.startup_per_agent_delay_ms.into(),
            ),
            next_agent_resume_at: None,
            missing_dir_wait_window: Duration::from_millis(
                config.session.restore_missing_dir_timeout_ms.into(),
            ),
            session_save_deadline: None,
            session_save_thread: None,
            prompt_log_only_save: false,
            session_writer,
            prompt_log_dir,
            prompt_log_save_status: Arc::default(),
            last_emitted_prompt_log_revision,
            prompt_log_needs_you_signature: 0,
            prompt_log_needs_you_projection: 0,
            prompt_log_text_lookups: HashMap::new(),
            prompt_log_deadline: None,
            background_work: Default::default(),
            agent_messages: agent_messages::AgentMessages::new(&config.agent_messages),
            agent_files: Default::default(),
            pane_exit_checkpoint_pending: false,
            #[cfg(not(test))]
            server_hangup_probe: crate::platform::server_hangup_is_recent,
            // Real SIGHUP evidence is process-global; tests opt in per App.
            #[cfg(test)]
            server_hangup_probe: || false,
            detached_process_children: Vec::new(),
            tab_bar_status_generation: 0,
            tab_bar_datetimes: Vec::new(),
            tab_bar_commands: Vec::new(),
            next_tab_bar_datetime_refresh: None,
            window_title_template: None,
            persist_pane_history: config.experimental.pane_history,
            last_render_at: None,
            last_presentation_at: None,
            api_rx,
            event_hub,
            last_focus,
            #[cfg(unix)]
            agent_controls: Default::default(),
            agent_avatars: crate::persist::agent_avatars::AgentAvatarStore::open(
                if policy.persist_session {
                    crate::persist::agent_avatars::AgentAvatarStore::default_root()
                } else {
                    crate::persist::agent_avatars::AgentAvatarStore::ephemeral_root()
                },
            ),
            agent_groups: crate::persist::agent_groups::AgentGroupsStore::open(
                if policy.persist_session {
                    crate::persist::agent_groups::AgentGroupsStore::default_root()
                } else {
                    crate::persist::agent_groups::AgentGroupsStore::ephemeral_root()
                },
            ),
            policy,
            render_notify,
            render_dirty,
            full_redraw_pending: false,
            overlay_panes: HashMap::new(),
            config_reloaded_from_disk: false,
            client_shell_keybindings_profile,
            endpoint_commands,
        };
        app.configure_tab_bar_status(&config.ui.tab_bar_right, &config.ui.tab_bar_right_separator);
        app.configure_window_title(&config.ui.window_title);
        app.set_hibernation_follows_background_work(config.hibernate.enabled(), Instant::now());
        app.refresh_restored_workspace_git_metadata();
        Ok(app)
    }

    /// Share the federation store the outbound client manager writes into, so
    /// `agent.list` merges remote peers. Production startup only; the empty
    /// default constructed in `new` is what every test and the no-federation
    /// path keep.
    pub fn set_federation_store(
        &mut self,
        store: Arc<std::sync::Mutex<crate::api::federation_store::FederationStore>>,
    ) {
        self.federation = store;
    }

    /// Share the outbound federation peer manager the API server owns, so
    /// `reload-config` can add/remove/change peers live. Production startup only;
    /// the `None` default kept in `new` makes the reconcile a no-op everywhere
    /// else (tests, no-federation path).
    pub fn set_federation_manager(
        &mut self,
        manager: Arc<crate::api::federation_manager::FederationPeerManager>,
    ) {
        self.federation_manager = Some(manager);
    }

    pub(crate) fn set_api_server_channels(
        &mut self,
        api_tx: crate::api::ApiRequestSender,
        federation_manager: Option<Arc<crate::api::federation_manager::FederationPeerManager>>,
        running: Arc<std::sync::atomic::AtomicBool>,
        shutting_down: Arc<std::sync::atomic::AtomicBool>,
    ) {
        self.gram_notify_runner =
            Some(Arc::new(api::gram_notify::ProductionGramNotifyRunner::new(
                api_tx,
                federation_manager,
                running,
                shutting_down,
            )));
    }

    #[cfg(test)]
    pub(crate) fn set_gram_notify_runner(
        &mut self,
        runner: Arc<dyn api::gram_notify::GramNotifyRunner>,
    ) {
        self.gram_notify_runner = Some(runner);
    }

    pub(crate) fn set_direct_input_registry(
        &mut self,
        registry: Arc<crate::api::input_registry::DirectInputRegistry>,
    ) {
        if let Some(previous) = self.direct_input.take() {
            previous.retire();
        }
        self.direct_input = Some(registry);
        self.sync_direct_input_registry();
    }

    pub(crate) fn direct_input_meta_notify(&self) -> Arc<tokio::sync::Notify> {
        self.direct_input_meta_queue.notify()
    }

    pub(crate) fn byte_zero_attribution_notify(&self) -> Arc<tokio::sync::Notify> {
        self.byte_zero_attribution_queue.notify()
    }

    pub(crate) fn public_pane_ids_for_terminal(
        &self,
        terminal_id: &crate::terminal::TerminalId,
    ) -> Vec<String> {
        let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(terminal_id) else {
            return Vec::new();
        };
        let mut ids = Vec::new();
        if let Some(canonical) = self.public_pane_id(ws_idx, pane_id) {
            ids.push(canonical);
        }
        for (alias, &aliased_pane_id) in &self.state.public_pane_id_aliases {
            if aliased_pane_id == pane_id && !ids.iter().any(|existing| existing == alias) {
                ids.push(alias.clone());
            }
        }
        ids
    }

    pub(crate) fn insert_terminal_runtime(
        &mut self,
        terminal_id: crate::terminal::TerminalId,
        runtime: crate::terminal::TerminalRuntime,
    ) {
        self.terminal_runtimes.insert(terminal_id.clone(), runtime);
        self.publish_direct_input_for_terminal(&terminal_id, true);
    }

    pub(crate) fn sync_direct_input_routes_for_terminal(
        &self,
        terminal_id: &crate::terminal::TerminalId,
    ) -> Option<Arc<crate::api::input_registry::DirectInputTarget>> {
        self.publish_direct_input_for_terminal(terminal_id, false)
    }

    fn publish_direct_input_for_terminal(
        &self,
        terminal_id: &crate::terminal::TerminalId,
        replace_target: bool,
    ) -> Option<Arc<crate::api::input_registry::DirectInputTarget>> {
        let registry = self.direct_input.as_ref()?;
        // A hibernated pane's writes go through the app, which wakes it first.
        if self.terminal_is_hibernated(terminal_id) {
            registry.unregister_terminal(terminal_id);
            return None;
        }
        let runtime = self.terminal_runtimes.get(terminal_id)?;
        let target = if replace_target {
            crate::api::input_registry::DirectInputTarget::new(
                terminal_id.clone(),
                runtime.direct_input_handle(),
                self.event_tx.clone(),
                Arc::clone(&self.direct_input_meta_queue),
            )
        } else {
            registry.lookup_terminal(terminal_id).unwrap_or_else(|| {
                crate::api::input_registry::DirectInputTarget::new(
                    terminal_id.clone(),
                    runtime.direct_input_handle(),
                    self.event_tx.clone(),
                    Arc::clone(&self.direct_input_meta_queue),
                )
            })
        };
        let public_pane_ids = self.public_pane_ids_for_terminal(terminal_id);
        registry.publish_terminal_routes(Arc::clone(&target), &public_pane_ids);
        Some(target)
    }

    pub(crate) fn sync_direct_input_registry(&self) {
        let Some(registry) = self.direct_input.as_ref() else {
            return;
        };
        let mut aliases_by_pane: HashMap<crate::layout::PaneId, Vec<String>> = HashMap::new();
        for (alias, &pane_id) in &self.state.public_pane_id_aliases {
            aliases_by_pane
                .entry(pane_id)
                .or_default()
                .push(alias.clone());
        }

        let mut targets = HashMap::new();
        let mut panes = HashMap::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for (&pane_id, pane) in &tab.panes {
                    let terminal_id = &pane.attached_terminal_id;
                    if self.terminal_is_hibernated(terminal_id) {
                        continue;
                    }
                    let target = if let Some(existing) = targets.get(terminal_id) {
                        Arc::clone(existing)
                    } else {
                        let Some(runtime) = self.terminal_runtimes.get(terminal_id) else {
                            continue;
                        };
                        let target = registry
                            .lookup_terminal(terminal_id)
                            .filter(|existing| {
                                runtime.matches_direct_input_handle(existing.handle())
                            })
                            .unwrap_or_else(|| {
                                crate::api::input_registry::DirectInputTarget::new(
                                    terminal_id.clone(),
                                    runtime.direct_input_handle(),
                                    self.event_tx.clone(),
                                    Arc::clone(&self.direct_input_meta_queue),
                                )
                            });
                        targets.insert(terminal_id.clone(), Arc::clone(&target));
                        target
                    };
                    if let Some(canonical) = self.public_pane_id(ws_idx, pane_id) {
                        panes.insert(canonical, Arc::clone(&target));
                    }
                    if let Some(aliases) = aliases_by_pane.get(&pane_id) {
                        for alias in aliases {
                            panes.insert(alias.clone(), Arc::clone(&target));
                        }
                    }
                }
            }
        }
        registry.replace_routes(targets, panes);
    }

    pub(crate) fn record_client_endpoint_status(
        &mut self,
        client_id: u64,
        profile_id: String,
        status: crate::api::schema::MachineEndpointStatus,
    ) {
        self.client_endpoint_statuses
            .entry(client_id)
            .or_default()
            .insert(profile_id, status);
    }

    pub(crate) fn remove_client_endpoint_statuses(&mut self, client_id: u64) {
        self.client_endpoint_statuses.remove(&client_id);
    }

    pub(crate) fn endpoint_statuses(
        &self,
    ) -> HashMap<String, crate::api::schema::MachineEndpointStatus> {
        fn rank(status: crate::api::schema::MachineEndpointStatus) -> u8 {
            use crate::api::schema::MachineEndpointStatus::*;
            match status {
                Disabled => 0,
                Attention => 1,
                Reconnecting => 2,
                Connecting => 3,
                Online => 4,
            }
        }
        let mut statuses = HashMap::new();
        for client in self.client_endpoint_statuses.values() {
            for (profile_id, status) in client {
                statuses
                    .entry(profile_id.clone())
                    .and_modify(|current| {
                        if rank(*status) > rank(*current) {
                            *current = *status;
                        }
                    })
                    .or_insert(*status);
            }
        }
        statuses
    }

    #[cfg(unix)]
    pub fn new_from_handoff(
        config: &Config,
        config_diagnostic: Option<String>,
        api_rx: tokio::sync::mpsc::UnboundedReceiver<crate::api::ApiRequestMessage>,
        event_hub: crate::api::EventHub,
        snapshot: &crate::persist::SessionSnapshot,
        imports: &mut std::collections::HashMap<
            u32,
            crate::handoff_runtime::ImportedHandoffRuntime,
        >,
    ) -> io::Result<Self> {
        let mut app = Self::try_new(
            config,
            AppPolicy::HANDOFF_REPLACEMENT,
            config_diagnostic,
            api_rx,
            event_hub,
        )?;
        if !crate::plugin_installations::retain_startup(
            &mut app.plugin_installation_leases,
            &[],
            true,
        ) {
            app.plugin_installation_cleanup_allowed = false;
        }
        let (workspaces, terminals, runtimes) = crate::persist::restore_handoff(
            snapshot,
            config.advanced.scrollback_limit_bytes,
            &config.terminal.default_shell,
            config.terminal.shell_mode,
            imports,
            app.event_tx.clone(),
            app.render_notify.clone(),
            app.render_dirty.clone(),
        )?;
        let pane_id_aliases = crate::persist::handoff_pane_aliases(snapshot, &workspaces);

        app.state.pane_id_aliases = pane_id_aliases;
        app.state.workspaces = workspaces;
        app.state.terminals = terminals;
        app.state.archived_agents = snapshot.archived_agents.clone();
        app.terminal_runtimes = runtimes.into();
        app.state.active = snapshot
            .active
            .filter(|&idx| idx < app.state.workspaces.len());
        app.state.selected = snapshot
            .selected
            .min(app.state.workspaces.len().saturating_sub(1));
        app.state.mode = if app.state.active.is_some() {
            state::Mode::Terminal
        } else {
            state::Mode::Navigate
        };
        app.last_focus = app.state.active.and_then(|idx| {
            app.state
                .workspaces
                .get(idx)
                .and_then(|ws| ws.focused_pane_id().map(|pane_id| (idx, pane_id)))
        });
        app.refresh_restored_workspace_git_metadata();
        Ok(app)
    }

    #[cfg(unix)]
    pub fn unpause_handoff_readers(&self) {
        self.terminal_runtimes.set_handoff_readers_paused(false);
    }

    #[cfg(unix)]
    pub fn assume_handoff_ownership(&mut self) {
        self.terminal_runtimes.assume_handoff_ownership();
    }

    pub(crate) fn ensure_default_workspace(&mut self) -> bool {
        if !self.state.workspaces.is_empty() {
            return false;
        }

        let cwd = self.resolve_new_terminal_cwd(None);
        let preserve_checkpoint = self.pane_exit_checkpoint_protected();

        match self.create_workspace_with_options(cwd, true) {
            Ok(_) => {
                if preserve_checkpoint {
                    // Automatic replacement is part of pane removal, not a new user mutation.
                    self.pane_exit_checkpoint_pending = true;
                    self.finish_checkpointed_pane_exit();
                }
                true
            }
            Err(err) => {
                tracing::error!(err = %err, "failed to create default workspace");
                self.state.mode = Mode::Navigate;
                false
            }
        }
    }

    fn mark_release_notes_seen(&mut self, preview: bool) {
        if !preview {
            if let Err(err) = crate::release_notes::mark_current_version_seen() {
                self.state.config_diagnostic =
                    Some(format!("failed to update release notes status: {err}"));
                self.config_diagnostic_deadline = Some(Instant::now() + Duration::from_secs(5));
            }
        }
    }

    pub(crate) fn dismiss_product_announcement(&mut self) {
        if let Some(announcement) = self.state.product_announcement.take() {
            if !announcement.preview {
                if let Err(err) =
                    crate::product_announcements::mark_seen(&announcement.version, &announcement.id)
                {
                    self.state.config_diagnostic =
                        Some(format!("failed to update announcement status: {err}"));
                    self.config_diagnostic_deadline = Some(Instant::now() + Duration::from_secs(5));
                }
            }
        }
    }

    pub(crate) fn reload_config(&mut self) -> crate::config::ConfigReloadReport {
        self.apply_config_from_disk(true)
    }

    pub(crate) fn take_config_reloaded_from_disk(&mut self) -> bool {
        let reloaded = self.config_reloaded_from_disk;
        self.config_reloaded_from_disk = false;
        reloaded
    }

    pub(crate) fn apply_config_from_disk(
        &mut self,
        notify_success: bool,
    ) -> crate::config::ConfigReloadReport {
        self.config_reloaded_from_disk = true;
        let previous_toast = self.state.toast.clone();
        let report = match crate::config::load_live_config() {
            Ok(loaded) => self.apply_live_config(
                &loaded.config,
                &loaded.diagnostics,
                &loaded.invalid_sections,
                notify_success,
            ),
            Err(diagnostics) => {
                self.state.toast = None;
                self.state.config_diagnostic =
                    crate::config::config_diagnostic_summary(&diagnostics);
                self.config_diagnostic_deadline = None;
                crate::config::ConfigReloadReport {
                    status: crate::config::ConfigReloadStatus::Failed,
                    diagnostics,
                }
            }
        };
        self.endpoint_commands =
            custom_commands::EndpointCommandRegistry::new(&self.state.keybinds.custom_commands);
        self.sync_toast_deadline(previous_toast);
        report
    }

    fn apply_live_config(
        &mut self,
        config: &crate::config::Config,
        load_diagnostics: &[String],
        invalid_sections: &[String],
        notify_success: bool,
    ) -> crate::config::ConfigReloadReport {
        let mut diagnostics = load_diagnostics.to_vec();
        let invalid_section =
            |section: &str| invalid_sections.iter().any(|invalid| invalid == section);

        if !invalid_section("accounts") {
            self.loaded_accounts = config.accounts.clone();
            // Give every pane whose resume was refused for an unresolved account another
            // chance: the registry just changed, so the account it wants may now exist.
            // Without this, re-adding an account leaves the agent blocked until restart.
            for terminal in self.state.terminals.values_mut() {
                terminal.account_resume_blocked = None;
            }
        }

        if !invalid_section("keys") {
            match config.live_keybinds_with_diagnostics() {
                Ok((live, keybind_diagnostics)) => {
                    self.state.prefix_keys = live.prefix;
                    self.state.keybinds = live.keybinds;
                    match config.local_keybindings_profile_toml() {
                        Ok(profile) => self.client_shell_keybindings_profile = Some(profile),
                        Err(err) => diagnostics.push(format!(
                            "failed to publish server keybindings: {err}; kept previous keybindings"
                        )),
                    }
                    diagnostics.extend(keybind_diagnostics);
                }
                Err(keybind_diagnostics) => {
                    diagnostics.extend(
                        keybind_diagnostics
                            .into_iter()
                            .map(|diagnostic| format!("{diagnostic}; kept current keybinds")),
                    );
                }
            }
        }

        if !invalid_section("ui") {
            // Validate sidebar bounds before they reach any `u16::clamp` call.
            // On `min > max`, treat the entire `[ui]` section as invalid: keep
            // the previous settings and skip the section so the re-clamp below
            // — and every subsequent render/drag — can never panic.
            if let Some(diagnostic) = config.invalid_sidebar_bounds_diagnostic() {
                diagnostics.push(format!("{diagnostic}; keeping previous [ui] settings"));
            } else {
                diagnostics.extend(config.ui.sound.diagnostics());
                diagnostics.extend(crate::config::tab_bar_right_diagnostics(
                    &config.ui.tab_bar_right,
                ));
                diagnostics.extend(crate::config::window_title_diagnostics(
                    &config.ui.window_title,
                ));

                self.loaded_host_cursor = config.ui.host_cursor;
                self.state.confirm_close = config.ui.confirm_close;
                self.state.pane_borders = config.ui.pane_borders;
                self.state.pane_outer_borders = config.ui.pane_outer_borders;
                self.state.pane_scrollbars = config.ui.pane_scrollbars;
                self.state.pane_gaps = config.ui.pane_gaps;
                self.state.show_agent_labels_on_pane_borders =
                    config.ui.show_agent_labels_on_pane_borders;
                self.configure_tab_bar_status(
                    &config.ui.tab_bar_right,
                    &config.ui.tab_bar_right_separator,
                );
                self.configure_window_title(&config.ui.window_title);
                self.state.agent_panel_sort =
                    agent_panel_sort_from_config(config.ui.agent_panel_sort);
                self.state.sidebar_agents = config.ui.sidebar.agents.clone();
                self.state.sidebar_spaces = config.ui.sidebar.spaces.clone();
                self.state.sound = config.ui.sound.clone();
                self.state.toast_config = config.ui.toast.clone();
            }
        }

        if !invalid_section("session") {
            self.missing_dir_wait_window =
                Duration::from_millis(config.session.restore_missing_dir_timeout_ms.into());
        }
        if !invalid_section("session")
            && Duration::from_millis(config.session.startup_per_agent_delay_ms.into())
                != self.startup_per_agent_delay
        {
            diagnostics.push(
                "session.startup_per_agent_delay_ms changes require restarting herdrup; kept current setting"
                    .into(),
            );
        }

        let graphics_config_valid = !invalid_section("terminal")
            && (config.terminal.kitty_graphics.is_some() || !invalid_section("experimental"));
        if graphics_config_valid
            && config.kitty_graphics_enabled() != self.state.kitty_graphics_enabled
        {
            diagnostics.push(
                "terminal.kitty_graphics changes require restarting herdrup; kept current setting"
                    .into(),
            );
        }
        if !invalid_section("push") {
            self.state.push_config = config.push.clone();
        }
        // Applies to panes started from now on; running panes keep their fence.
        if !invalid_section("fence") {
            crate::fence::set_config(&config.fence);
        }
        if !invalid_section("hibernate") {
            self.hibernate_config = config.hibernate.clone();
            self.set_hibernation_follows_background_work(
                self.hibernate_config.enabled(),
                Instant::now(),
            );
        }
        if !invalid_section("agent_messages") {
            self.agent_messages.configure(&config.agent_messages);
        }
        if !invalid_section("topics") {
            self.topics_config = config.topics.clone();
            crate::api::set_topics_switch_configured(
                self.topics_config.usable_omp_binary().is_some(),
            );
        }

        if !invalid_section("experimental") {
            self.state.reveal_hidden_cursor_for_cjk_ime =
                config.experimental.reveal_hidden_cursor_for_cjk_ime;
            self.state.cjk_ime_agent_filter_configured =
                !config.experimental.cjk_ime_agents.is_empty();
            self.state.cjk_ime_agents = parse_cjk_ime_agents(&config.experimental.cjk_ime_agents);
            self.state.cjk_ime_cursor_shape =
                config.experimental.cjk_ime_cursor_shape.to_decscusr();
            self.persist_pane_history = config.experimental.pane_history;
            if !self.persist_pane_history {
                crate::persist::clear_history();
            }
        }

        if !invalid_section("server") {
            if let Some(diagnostic) = config.invalid_headless_size_diagnostic() {
                diagnostics.push(format!("{diagnostic}; keeping current [server] settings"));
            } else {
                self.state.headless_size = config.headless_size();
            }
        }

        if !invalid_section("advanced") {
            self.state.pane_scrollback_limit_bytes = config.advanced.scrollback_limit_bytes;
        }

        if !invalid_section("update") {
            let now = Instant::now();
            let previous_version_check_enabled = self.update_version_check_enabled;
            let previous_manifest_check_enabled = self.update_manifest_check_enabled;
            self.update_version_check_enabled = config.update.version_check;
            self.update_manifest_check_enabled = config.update.manifest_check;

            if !self.update_version_check_enabled {
                self.next_auto_update_check = None;
            } else if !previous_version_check_enabled
                && background_update_check_enabled(
                    self.policy.background_updates,
                    self.update_version_check_enabled,
                )
                && self.state.update_available.is_none()
            {
                self.next_auto_update_check = Some(now);
            }

            if !self.update_manifest_check_enabled {
                self.next_agent_manifest_update_check = None;
            } else if !previous_manifest_check_enabled
                && background_update_check_enabled(
                    self.policy.background_updates,
                    self.update_manifest_check_enabled,
                )
            {
                self.next_agent_manifest_update_check = Some(now);
            }
        }

        if !invalid_section("session") {
            crate::integration::set_agent_reply_hint_enabled(config.session.agent_reply_hint);
        }

        if !invalid_section("terminal") {
            self.state.default_shell = config.terminal.default_shell.clone();
            self.state.shell_mode = config.terminal.shell_mode;
            self.state.new_terminal_cwd = config.terminal.new_cwd.clone();
        }

        if !invalid_section("worktrees") {
            self.state.worktree_directory =
                crate::worktree::expand_tilde_absolute_path(&config.worktrees.directory);
        }

        if !invalid_section("theme") {
            self.state.theme_runtime = theme_runtime_config(config, !invalid_section("ui"));
            self.refresh_effective_app_theme();
        }

        // Reconcile the OUTBOUND federation peer set against the freshly parsed
        // config: add a poller + proxy route for a new peer, stop + evict a
        // removed one, respawn a changed one — with no daemon restart. `None`
        // (tests, no-federation path) makes this a no-op; `reconcile` with an
        // empty peer list is a clean full teardown. The inbound listener is bound
        // at boot and is intentionally NOT touched here.
        // Gram relay consent first, so this reconcile starts gateways for newly
        // allowed peers and tears down gateways of revoked ones. A refused
        // section keeps the previous effective consent.
        if invalid_section("gram_relay") {
            let message = diagnostics
                .iter()
                .find(|diagnostic| diagnostic.starts_with("invalid gram relay config"))
                .map_or("invalid gram relay config", String::as_str);
            crate::api::gram_relay::policy().reject(message);
        } else {
            crate::api::gram_relay::apply_config(&config.gram_relay);
        }
        if let Some(manager) = &self.federation_manager {
            manager.reconcile_config(&config.federation);
        }

        let status = if diagnostics.is_empty() {
            crate::config::ConfigReloadStatus::Applied
        } else {
            crate::config::ConfigReloadStatus::Partial
        };

        if diagnostics.is_empty() {
            self.state.config_diagnostic = None;
            self.config_diagnostic_deadline = None;
            if notify_success {
                self.state.toast = Some(crate::app::state::ToastNotification {
                    kind: crate::app::state::ToastKind::UpdateInstalled,
                    title: "reloaded config".to_string(),
                    context: "using config.toml".to_string(),
                    position: None,
                    target: None,
                });
            }
        } else {
            self.state.config_diagnostic = crate::config::config_diagnostic_summary(&diagnostics);
            self.config_diagnostic_deadline = None;
            if notify_success {
                self.state.toast = Some(crate::app::state::ToastNotification {
                    kind: crate::app::state::ToastKind::UpdateInstalled,
                    title: "reloaded config".to_string(),
                    context: "with warnings".to_string(),
                    position: None,
                    target: None,
                });
            }
        }

        self.state.request_client_config_reload = true;
        crate::config::ConfigReloadReport {
            status,
            diagnostics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::detect::{Agent, AgentState};
    use crate::workspace::Workspace;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::sync::Mutex;

    fn test_app() -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.default_shell = exiting_test_command().into();
        app
    }

    fn unique_temp_path(name: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("herdr-{name}-{}-{stamp}", std::process::id()))
    }

    fn config_env_lock() -> &'static Mutex<()> {
        crate::config::test_config_env_lock()
    }

    fn temp_config_path(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "herdr-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique).join("config.toml")
    }

    fn restore_xdg_state_home(original: Option<std::ffi::OsString>) {
        if let Some(value) = original {
            std::env::set_var("XDG_STATE_HOME", value);
        } else {
            std::env::remove_var("XDG_STATE_HOME");
        }
    }

    #[test]
    fn git_refresh_deadline_is_suppressed_while_in_flight() {
        let mut app = test_app();
        app.state.workspaces.push(Workspace::test_new("one"));
        app.git_refresh_in_flight = true;

        assert_eq!(app.git_refresh_deadline(Instant::now()), None);
    }

    #[test]
    fn unchanged_git_status_event_has_no_render_impact() {
        let mut app = test_app();
        app.git_refresh_in_flight = true;

        let changed = app.handle_internal_event_with_render_impact(AppEvent::GitStatusRefreshed {
            results: Vec::new(),
            cache_updates: Vec::new(),
        });

        assert!(!changed);
        assert!(!app.git_refresh_in_flight);
    }

    #[test]
    fn tab_bar_command_events_render_only_when_visible_output_changes() {
        if !crate::platform::status_commands_supported() {
            return;
        }

        let mut app = test_app();
        app.configure_tab_bar_status(
            &[crate::config::TabBarRightEntryConfig::Command {
                command: "status".into(),
                interval_seconds: 5,
                timeout_seconds: 2,
            }],
            " ",
        );
        let generation = app.tab_bar_status_generation;
        let event = |generation, output: Option<&str>| AppEvent::TabBarCommandFinished {
            generation,
            segment_index: 0,
            result: Ok(output.map(str::to_string)),
        };

        assert!(!app.handle_internal_event_with_render_impact(event(generation, None)));
        assert!(app.handle_internal_event_with_render_impact(event(generation, Some("ready"))));
        assert!(!app.handle_internal_event_with_render_impact(event(generation, Some("ready"))));
        assert!(!app.handle_internal_event_with_render_impact(event(
            generation.wrapping_add(1),
            Some("stale"),
        )));
    }

    #[test]
    fn git_status_event_clears_in_flight_refresh() {
        let mut app = test_app();
        app.git_refresh_in_flight = true;
        // "Never refreshed" is the state under test here - a completed refresh must
        // move it forward - and it needs no clock arithmetic to express.
        app.last_git_remote_status_refresh = None;

        app.handle_internal_event(AppEvent::GitStatusRefreshed {
            results: Vec::new(),
            cache_updates: Vec::new(),
        });

        assert!(!app.git_refresh_in_flight);
        assert!(app.last_git_remote_status_refresh.is_some());
    }

    #[test]
    fn git_status_event_marks_render_dirty_when_status_changes() {
        let mut app = test_app();
        app.state.workspaces.push(Workspace::test_new("one"));
        let _ = app.render_dirty.take();
        let workspace_id = app.state.workspaces[0].id.clone();
        let resolved_identity_cwd = app.state.workspaces[0].resolved_identity_cwd().unwrap();

        app.handle_internal_event(AppEvent::GitStatusRefreshed {
            results: vec![crate::workspace::WorkspaceGitStatus {
                workspace_id,
                resolved_identity_cwd: resolved_identity_cwd.clone(),
                status_cache_key: resolved_identity_cwd,
                demand: crate::workspace::GitStatusRefreshDemand::ALL,
                auto_label: "one".into(),
                branch: Some("render-dirty-test".into()),
                ahead_behind: Some((1, 0)),
                space: None,
            }],
            cache_updates: Vec::new(),
        });

        assert!(app.render_dirty.is_pending());
    }

    #[test]
    fn notification_show_api_creates_herdr_toast_with_position() {
        let mut app = test_app();
        app.state.toast_config.delivery = crate::config::ToastDelivery::Herdr;

        let response =
            app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
                id: "notify".into(),
                method: crate::api::schema::Method::NotificationShow(
                    crate::api::schema::NotificationShowParams {
                        title: "build failed".into(),
                        body: Some("api workspace".into()),
                        position: Some(crate::config::ToastHerdrPosition::TopLeft),
                        sound: crate::api::schema::NotificationShowSound::None,
                    },
                ),
            });

        let parsed: crate::api::schema::SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            parsed.result,
            crate::api::schema::ResponseResult::NotificationShow {
                shown: true,
                reason: crate::api::schema::NotificationShowReason::Shown,
            }
        );
        let toast = app.state.toast.as_ref().expect("api toast");
        assert_eq!(toast.title, "build failed");
        assert_eq!(toast.context, "api workspace");
        assert_eq!(
            toast.position,
            Some(crate::config::ToastHerdrPosition::TopLeft)
        );
        assert!(app.toast_deadline.is_some());
    }

    #[test]
    fn notification_show_api_respects_off_delivery() {
        let mut app = test_app();
        app.state.toast_config.delivery = crate::config::ToastDelivery::Off;

        let response =
            app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
                id: "notify".into(),
                method: crate::api::schema::Method::NotificationShow(
                    crate::api::schema::NotificationShowParams {
                        title: "build failed".into(),
                        body: None,
                        position: None,
                        sound: crate::api::schema::NotificationShowSound::None,
                    },
                ),
            });

        let parsed: crate::api::schema::SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            parsed.result,
            crate::api::schema::ResponseResult::NotificationShow {
                shown: false,
                reason: crate::api::schema::NotificationShowReason::Disabled,
            }
        );
        assert!(app.state.toast.is_none());
    }

    #[test]
    fn notification_show_api_does_not_replace_existing_toast() {
        let mut app = test_app();
        app.state.toast_config.delivery = crate::config::ToastDelivery::Herdr;
        app.state.toast = Some(crate::app::state::ToastNotification {
            kind: crate::app::state::ToastKind::NeedsAttention,
            title: "pi needs attention".to_string(),
            context: "background · 2".to_string(),
            position: None,
            target: None,
        });

        let response =
            app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
                id: "notify".into(),
                method: crate::api::schema::Method::NotificationShow(
                    crate::api::schema::NotificationShowParams {
                        title: "build failed".into(),
                        body: None,
                        position: None,
                        sound: crate::api::schema::NotificationShowSound::None,
                    },
                ),
            });

        let parsed: crate::api::schema::SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            parsed.result,
            crate::api::schema::ResponseResult::NotificationShow {
                shown: false,
                reason: crate::api::schema::NotificationShowReason::Busy,
            }
        );
        assert_eq!(
            app.state.toast.as_ref().map(|toast| toast.title.as_str()),
            Some("pi needs attention")
        );
    }

    #[test]
    fn notification_show_api_is_rate_limited() {
        let mut app = test_app();
        app.state.toast_config.delivery = crate::config::ToastDelivery::Herdr;
        app.mark_api_notification_shown(Instant::now());

        let response =
            app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
                id: "notify".into(),
                method: crate::api::schema::Method::NotificationShow(
                    crate::api::schema::NotificationShowParams {
                        title: "build failed".into(),
                        body: None,
                        position: None,
                        sound: crate::api::schema::NotificationShowSound::None,
                    },
                ),
            });

        let parsed: crate::api::schema::SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            parsed.result,
            crate::api::schema::ResponseResult::NotificationShow {
                shown: false,
                reason: crate::api::schema::NotificationShowReason::RateLimited,
            }
        );
        assert!(app.state.toast.is_none());
    }

    #[test]
    fn unchanged_git_status_drain_has_no_render_impact() {
        let mut app = test_app();
        app.git_refresh_in_flight = true;
        app.event_tx
            .try_send(AppEvent::GitStatusRefreshed {
                results: Vec::new(),
                cache_updates: Vec::new(),
            })
            .unwrap();

        assert!(!app.drain_internal_events());
        assert!(!app.git_refresh_in_flight);
    }

    #[test]
    fn internal_event_drain_limits_work_per_tick() {
        let mut app = test_app();
        for i in 0..=APP_EVENT_DRAIN_LIMIT {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("2.0.{i}"),
                    install_command: "herdr install".into(),
                })
                .unwrap();
        }

        assert!(app.drain_internal_events());

        let expected_version = format!("2.0.{}", APP_EVENT_DRAIN_LIMIT - 1);
        assert_eq!(
            app.state.update_available.as_deref(),
            Some(expected_version.as_str())
        );
        assert!(app.event_rx.try_recv().is_ok());
    }

    #[test]
    fn api_request_drains_all_pending_internal_events_before_reading_state() {
        let mut app = test_app();
        for i in 0..=APP_EVENT_DRAIN_LIMIT {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("3.0.{i}"),
                    install_command: "herdr install".into(),
                })
                .unwrap();
        }

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_server_stop_after_events".into(),
            method: crate::api::schema::Method::ServerStop(
                crate::api::schema::EmptyParams::default(),
            ),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "ok");
        let expected_version = format!("3.0.{APP_EVENT_DRAIN_LIMIT}");
        assert_eq!(
            app.state.update_available.as_deref(),
            Some(expected_version.as_str())
        );
        assert!(app.event_rx.try_recv().is_err());
    }

    #[test]
    fn startup_uses_configured_agent_panel_sort() {
        let mut config = Config::default();
        config.ui.agent_panel_sort = crate::config::AgentPanelSortConfig::Priority;
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();

        let app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        assert_eq!(app.state.agent_panel_sort, state::AgentPanelSort::Priority);
    }

    #[test]
    fn theme_auto_switch_is_opt_in_and_preserves_manual_default() {
        let mut config = Config::default();
        config.theme.name = Some("tokyo-night".to_string());
        config.theme.custom = Some(crate::config::CustomThemeColors {
            light: Some(crate::config::ModeThemeColors {
                accent: Some("#010203".to_string()),
                ..Default::default()
            }),
            dark: Some(crate::config::ModeThemeColors {
                accent: Some("#040506".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();

        let app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        assert!(!app.state.theme_runtime.auto_switch);
        assert_eq!(app.state.theme_name, "tokyo-night");
        assert_eq!(app.state.palette, state::Palette::tokyo_night());
    }

    #[test]
    fn theme_auto_switch_uses_sibling_map_and_explicit_appearance() {
        let mut config = Config::default();
        config.theme.name = Some("tokyo-night".to_string());
        config.theme.auto_switch = true;
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        assert_eq!(app.state.theme_name, "tokyo-night");
        assert!(app.set_host_terminal_appearance_state(
            Some(crate::terminal_theme::HostAppearance::Light),
            true,
        ));

        assert_eq!(app.state.theme_name, "tokyo-night-day");
        assert_eq!(app.state.palette, state::Palette::tokyo_night_day());
    }

    #[test]
    fn theme_auto_switch_applies_custom_overrides_after_active_base() {
        let mut config = Config::default();
        config.theme.name = Some("gruvbox".to_string());
        config.theme.auto_switch = true;
        config.theme.custom = Some(crate::config::CustomThemeColors {
            accent: Some("#010203".to_string()),
            ..Default::default()
        });
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        app.set_host_terminal_appearance_state(
            Some(crate::terminal_theme::HostAppearance::Light),
            true,
        );

        assert_eq!(app.state.theme_name, "gruvbox-light");
        assert_eq!(
            app.state.palette.accent,
            ratatui::style::Color::Rgb(1, 2, 3)
        );
    }

    #[test]
    fn theme_auto_switch_layers_active_mode_overrides_last() {
        let mut config = Config::default();
        config.theme.name = Some("gruvbox".to_string());
        config.theme.auto_switch = true;
        config.theme.custom = Some(crate::config::CustomThemeColors {
            accent: Some("#010203".to_string()),
            text: Some("#040506".to_string()),
            light: Some(crate::config::ModeThemeColors {
                accent: Some("#070809".to_string()),
                ..Default::default()
            }),
            dark: Some(crate::config::ModeThemeColors {
                text: Some("#0a0b0c".to_string()),
                sidebar_bg: Some("#0d0e0f".to_string()),
                active_row_bg: Some("#101112".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        assert_eq!(
            app.state.palette.accent,
            ratatui::style::Color::Rgb(1, 2, 3)
        );
        assert_eq!(
            app.state.palette.text,
            ratatui::style::Color::Rgb(10, 11, 12)
        );
        assert_eq!(
            app.state.palette.sidebar_bg,
            ratatui::style::Color::Rgb(13, 14, 15)
        );
        assert_eq!(
            app.state.palette.active_row_bg,
            ratatui::style::Color::Rgb(16, 17, 18)
        );

        app.set_host_terminal_appearance_state(
            Some(crate::terminal_theme::HostAppearance::Light),
            true,
        );

        assert_eq!(
            app.state.palette.accent,
            ratatui::style::Color::Rgb(7, 8, 9)
        );
        assert_eq!(app.state.palette.text, ratatui::style::Color::Rgb(4, 5, 6));
    }

    #[test]
    fn startup_restores_preview_update_available_from_saved_notes() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("startup-preview-update-available");
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        // Use a bogus far-future version so preview=true regardless of current binary version.
        crate::release_notes::save_pending("99.99.99", "### Changed\n- One").unwrap();

        let app = test_app();

        assert_eq!(app.state.update_available.as_deref(), Some("99.99.99"));
        assert!(app.state.latest_release_notes_available);
        assert_eq!(
            app.state
                .latest_release_notes
                .as_ref()
                .map(|notes| notes.version.as_str()),
            Some("99.99.99")
        );

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn update_ready_refreshes_cached_release_notes() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("update-ready-refreshes-release-notes");
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);
        let mut app = test_app();
        assert!(app.state.latest_release_notes.is_none());

        crate::release_notes::save_pending("99.99.99", "### Changed\n- One").unwrap();
        app.handle_internal_event(AppEvent::UpdateReady {
            version: "99.99.99".into(),
            install_command: "herdr update".into(),
        });

        assert_eq!(
            app.state.latest_release_notes.as_ref().map(|notes| (
                notes.version.as_str(),
                notes.body.as_str(),
                notes.preview
            )),
            Some(("99.99.99", "### Changed\n- One", true))
        );

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn release_notes_dismiss_api_marks_current_seen_but_keeps_preview_unseen() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("release-notes-dismiss-persistence");
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let dismiss = |app: &mut App, version: &str| {
            let response = app.handle_api_request(crate::api::schema::Request {
                id: format!("dismiss-{version}"),
                method: crate::api::schema::Method::ReleaseNotesDismiss(
                    crate::api::schema::ReleaseNotesDismissParams {
                        version: version.to_owned(),
                    },
                ),
            });
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(response["result"]["type"], "ok");
        };
        let show_on_startup = || {
            let stored: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(crate::release_notes::pending_path()).unwrap(),
            )
            .unwrap();
            stored["show_on_startup"].as_bool()
        };

        let current = env!("CARGO_PKG_VERSION");
        crate::release_notes::save_pending(current, "### Changed\n- Current").unwrap();
        let mut app = test_app();
        dismiss(&mut app, current);
        assert_eq!(show_on_startup(), Some(false));

        crate::release_notes::save_pending("99.99.99", "### Changed\n- Preview").unwrap();
        let mut app = test_app();
        dismiss(&mut app, "99.99.99");
        assert_eq!(show_on_startup(), Some(true));

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn startup_does_not_restore_update_available_from_older_saved_notes() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("startup-stale-update-notes");
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        crate::release_notes::save_pending("0.4.9", "### Changed\n- One").unwrap();

        let app = test_app();

        assert_eq!(app.state.update_available, None);
        assert!(app.state.latest_release_notes_available);

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn startup_keeps_pending_release_notes_available_without_auto_opening() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("startup-pending-release-notes-no-auto-open");
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        crate::release_notes::save_pending(env!("CARGO_PKG_VERSION"), "### Changed\n- One")
            .unwrap();
        let config = Config {
            onboarding: Some(false),
            ..Default::default()
        };
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();

        let app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        assert_eq!(app.state.mode, Mode::Navigate);
        assert!(app.state.latest_release_notes_available);

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn startup_loads_unseen_product_announcement_for_clients() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("startup-product-announcement-auto-open");
        let state_home = path.parent().unwrap().join("state");
        let original_xdg_state_home = std::env::var_os("XDG_STATE_HOME");
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);
        std::env::set_var("XDG_STATE_HOME", &state_home);

        crate::release_notes::save_pending(env!("CARGO_PKG_VERSION"), "### Changed\n- One")
            .unwrap();
        let announcements = crate::product_announcements::store_path();
        std::fs::create_dir_all(announcements.parent().unwrap()).unwrap();
        std::fs::write(
            &announcements,
            serde_json::json!({
                "latest": {
                    "version": env!("CARGO_PKG_VERSION"),
                    "id": "startup-announcement",
                    "title": "Startup announcement",
                    "body": "### Announcement\n- One",
                },
            })
            .to_string(),
        )
        .unwrap();

        let config = Config {
            onboarding: Some(false),
            ..Default::default()
        };
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();

        let app = App::new(
            &config,
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );

        assert_eq!(app.state.mode, Mode::Navigate);
        assert_eq!(
            app.state
                .product_announcement
                .as_ref()
                .map(|announcement| announcement.id.as_str()),
            Some("startup-announcement")
        );

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        restore_xdg_state_home(original_xdg_state_home);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_updates_live_state() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-success");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "[terminal]\ndefault_shell = \"nu\"\nshell_mode = \"non_login\"\nnew_cwd = \"home\"\n[keys]\nnew_workspace = \"prefix+m\"\nprefix = \"ctrl+a\"\n[update]\nversion_check = false\nmanifest_check = false\n[server]\nheadless_cols = 160\nheadless_rows = 50\n[ui]\nagent_panel_sort = \"priority\"\n[ui.toast]\ndelivery = \"herdr\"\n",
        )
        .unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        app.next_auto_update_check = Some(Instant::now());
        app.next_agent_manifest_update_check = Some(Instant::now());
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);
        assert_eq!(app.state.headless_size, (160, 50));
        assert_eq!(
            app.state.prefix_keys,
            vec![(KeyCode::Char('a'), KeyModifiers::CONTROL)]
        );
        assert!(app
            .state
            .keybinds
            .new_workspace
            .matches_prefix(&KeyEvent::new(KeyCode::Char('m'), KeyModifiers::empty())));
        assert_eq!(
            app.state.toast_config.delivery,
            crate::config::ToastDelivery::Herdr
        );
        assert_eq!(app.state.agent_panel_sort, state::AgentPanelSort::Priority);
        let report = app.reload_config();
        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);
        assert!(app.state.request_client_config_reload);
        assert_eq!(app.state.default_shell, "nu");
        assert_eq!(
            app.state.shell_mode,
            crate::config::ShellModeConfig::NonLogin
        );
        assert_eq!(
            app.state.new_terminal_cwd,
            crate::config::NewTerminalCwdConfig::Home
        );
        assert!(!app.update_version_check_enabled);
        assert!(!app.update_manifest_check_enabled);
        assert!(app.next_auto_update_check.is_none());
        assert!(app.next_agent_manifest_update_check.is_none());
        assert!(app.state.config_diagnostic.is_none());
        let toast = app.state.toast.as_ref().unwrap();
        assert_eq!(toast.kind, crate::app::state::ToastKind::UpdateInstalled);
        assert_eq!(toast.title, "reloaded config");
        assert_eq!(toast.context, "using config.toml");

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_keeps_kitty_graphics_until_restart() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-kitty-graphics");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "[terminal]\nkitty_graphics = false\n").unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        assert!(app.state.kitty_graphics_enabled);

        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert!(app.state.kitty_graphics_enabled);
        assert_eq!(
            report.diagnostics,
            vec![
                "terminal.kitty_graphics changes require restarting herdrup; kept current setting"
                    .to_owned()
            ]
        );

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_reports_startup_delay_requires_restart() {
        let mut app = test_app();
        let mut config = Config::default();
        let report = app.apply_live_config(&config, &[], &[], false);
        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);

        config.session.startup_per_agent_delay_ms = 250;
        let report = app.apply_live_config(&config, &[], &[], false);
        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert_eq!(app.startup_per_agent_delay, Duration::from_millis(100));
        assert_eq!(report.diagnostics, vec![
            "session.startup_per_agent_delay_ms changes require restarting herdrup; kept current setting"
        ]);

        let report = app.apply_live_config(&config, &[], &["session".into()], false);
        assert!(report.diagnostics.is_empty());
        assert_eq!(app.startup_per_agent_delay, Duration::from_millis(100));
    }

    #[test]
    fn reload_config_requests_client_reload_for_key_only_change() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-key-only");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "[keys]\nprefix = \"ctrl+a\"\n").unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        app.state.request_client_config_reload = false;
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);
        assert_eq!(
            app.state.prefix_keys,
            vec![(KeyCode::Char('a'), KeyModifiers::CONTROL)]
        );
        assert!(app.state.request_client_config_reload);

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_requests_client_reload_for_host_cursor_only_change() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-host-cursor");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "[ui]\nhost_cursor = \"native\"\n").unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        app.state.request_client_config_reload = false;

        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);
        assert_eq!(
            app.loaded_host_cursor,
            crate::config::HostCursorModeConfig::Native
        );
        assert!(app.state.request_client_config_reload);

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_updates_sidebar_token_rows() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-sidebar-tokens");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);
        let mut app = test_app();

        std::fs::write(
            &path,
            "[ui.sidebar.agents]\nrows = [[\"state_icon\", \"$summary\"]]\nrow_gap = 1\n\n[ui.sidebar.agents.rows_by_agent]\nclaude = [[\"terminal_title_stripped\"]]\n\n[ui.sidebar.spaces]\nrows = [[\"workspace\", \"$jj_status\"]]\nrow_gap = 3\n",
        )
        .unwrap();
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);
        assert_eq!(
            app.state.sidebar_agents.rows,
            vec![vec![
                crate::config::AgentSidebarToken::StateIcon,
                crate::config::AgentSidebarToken::Custom("summary".into()),
            ]]
        );
        assert_eq!(
            app.state.sidebar_agents.rows_by_agent["claude"],
            vec![vec![
                crate::config::AgentSidebarToken::TerminalTitleStripped,
            ]]
        );
        assert_eq!(app.state.sidebar_agents.row_gap, 1);
        assert_eq!(
            app.state.sidebar_spaces.rows,
            vec![vec![
                crate::config::SpaceSidebarToken::Workspace,
                crate::config::SpaceSidebarToken::Custom("jj_status".into()),
            ]]
        );
        assert_eq!(app.state.sidebar_spaces.row_gap, 3);

        let conditional = "[ui.sidebar.agents]\nrows = [[{ token = '$load', rules = [{ gt = 80, bold = true }] }]]\n";
        std::fs::write(&path, conditional).unwrap();
        assert_eq!(
            app.reload_config().status,
            crate::config::ConfigReloadStatus::Applied
        );
        assert_eq!(
            app.state.sidebar_agents.rows[0][0]
                .style_for_value("90")
                .unwrap()
                .bold,
            Some(true)
        );
        let previous = app.state.sidebar_agents.clone();
        std::fs::write(&path, conditional.replace("gt = 80", "gt = 'invalid'")).unwrap();
        assert_eq!(
            app.reload_config().status,
            crate::config::ConfigReloadStatus::Partial
        );
        assert_eq!(app.state.sidebar_agents, previous);

        let previous_agents = app.state.sidebar_agents.clone();
        std::fs::write(
            &path,
            "[ui.sidebar.agents]\nrows = [[\"agent\"]]\n\n[ui.sidebar.agents.rows_by_agent]\nclaude-code = [[\"terminal_title\"]]\n",
        )
        .unwrap();
        let report = app.reload_config();
        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert_eq!(app.state.sidebar_agents, previous_agents);

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_invalid_sidebar_bounds_keeps_previous_ui_and_returns_partial() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-invalid-sidebar-bounds");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        let original_pane_borders = app.state.pane_borders;
        // Pair the bad bounds with another `[ui]` field change to confirm the
        // entire section is treated as invalid (not just the bounds).
        std::fs::write(
            &path,
            "[ui]\nsidebar_min_width = 50\nsidebar_max_width = 30\npane_borders = \"always\"\n",
        )
        .unwrap();

        let report = app.reload_config();
        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("sidebar_min_width")
                && diagnostic.contains("sidebar_max_width")
                && diagnostic.contains("greater")
        }));
        assert_eq!(
            app.state.pane_borders, original_pane_borders,
            "[ui] is treated as invalid on bad bounds; pane_borders must not apply"
        );
        assert_eq!(
            app.state.config_diagnostic.as_deref(),
            Some("config.toml; herdr config check")
        );

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_disables_invalid_binding_but_applies_valid_keymap_and_other_sections() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-invalid-keybind");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "[keys]\nnew_workspace = \"wat\"\n[ui.toast]\ndelivery = \"terminal\"\n",
        )
        .unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        let original_prefix = app.state.prefix_keys.clone();
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.contains("keys.new_workspace") && diagnostic.contains("disabling binding")
        }));
        assert_eq!(app.state.prefix_keys, original_prefix);
        assert!(app.state.keybinds.new_workspace.bindings.is_empty());
        assert_eq!(
            app.state.toast_config.delivery,
            crate::config::ToastDelivery::Terminal
        );
        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_applies_known_sibling_and_summarizes_unknown_key() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-unknown-key");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        let target_pane_borders = crate::config::PaneBordersConfig::Always;
        std::fs::write(
            &path,
            "[ui]\npane_borders = \"always\"\nmouse_captur = false\n",
        )
        .unwrap();

        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert_eq!(
            report.diagnostics,
            vec!["unknown config key ui.mouse_captur; ignoring key"]
        );
        assert_eq!(app.state.pane_borders, target_pane_borders);
        assert_eq!(
            app.state.config_diagnostic.as_deref(),
            Some("config.toml has unknown keys; herdr config check")
        );

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_user_binding_displaces_default_without_rejecting_prefix() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-user-binding-displaces-default");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "[keys]\nprefix = \"ctrl+space\"\nprevious_workspace = \"prefix+shift+l\"\n",
        )
        .unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Applied);
        assert_eq!(
            app.state.prefix_keys,
            vec![(KeyCode::Char(' '), KeyModifiers::CONTROL)]
        );
        assert!(app
            .state
            .keybinds
            .previous_workspace
            .matches_prefix(&KeyEvent::new(KeyCode::Char('l'), KeyModifiers::SHIFT)));
        assert!(app.state.keybinds.swap_pane_right.bindings.is_empty());
        assert!(app.state.config_diagnostic.is_none());

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_preserves_invalid_ui_section_but_applies_valid_keys() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-invalid-ui-section");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "[keys]\nnew_workspace = \"prefix+m\"\n[ui.toast]\ndelivery = \"desktop\"\n",
        )
        .unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        app.state.toast_config.delivery = crate::config::ToastDelivery::Herdr;
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("invalid ui config")));
        assert!(app
            .state
            .keybinds
            .new_workspace
            .matches_prefix(&KeyEvent::new(KeyCode::Char('m'), KeyModifiers::empty())));
        assert_eq!(
            app.state.toast_config.delivery,
            crate::config::ToastDelivery::Herdr
        );
        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn reload_config_preserves_invalid_terminal_section_but_applies_valid_ui() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-invalid-terminal-section");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "[terminal]\ndefault_shell = \"nu\"\nshell_mode = \"sideways\"\nnew_cwd = \"home\"\n[ui.toast]\ndelivery = \"terminal\"\n",
        )
        .unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        let original_default_shell = app.state.default_shell.clone();
        let original_shell_mode = app.state.shell_mode;
        let original_new_cwd = app.state.new_terminal_cwd.clone();
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Partial);
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("invalid terminal config")));
        assert_eq!(app.state.default_shell, original_default_shell);
        assert_eq!(app.state.shell_mode, original_shell_mode);
        assert_eq!(app.state.new_terminal_cwd, original_new_cwd);
        assert_eq!(
            app.state.toast_config.delivery,
            crate::config::ToastDelivery::Terminal
        );
        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
    #[test]
    fn reload_config_keeps_current_state_on_invalid_toml() {
        let _guard = config_env_lock().lock().unwrap();
        let path = temp_config_path("reload-config-invalid-toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "[keys\nnew_workspace = \"g\"\n").unwrap();
        std::env::set_var(crate::config::CONFIG_PATH_ENV_VAR, &path);

        let mut app = test_app();
        let original_prefix = app.state.prefix_keys.clone();
        let original_keybinds = app.state.keybinds.new_workspace.clone();
        let original_toast_delivery = app.state.toast_config.delivery;
        let report = app.reload_config();

        assert_eq!(report.status, crate::config::ConfigReloadStatus::Failed);
        assert_eq!(app.state.prefix_keys, original_prefix);
        assert_eq!(app.state.keybinds.new_workspace, original_keybinds);
        assert_eq!(app.state.toast_config.delivery, original_toast_delivery);
        assert!(app
            .state
            .config_diagnostic
            .as_deref()
            .is_some_and(|message| {
                message == "config.toml invalid; keeping current config; herdr config check"
            }));
        assert!(app.state.toast.is_none());

        std::env::remove_var(crate::config::CONFIG_PATH_ENV_VAR);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
    #[test]
    fn read_only_api_requests_do_not_force_rerender() {
        let read_only = crate::api::schema::Request {
            id: "req_1".into(),
            method: crate::api::schema::Method::WorkspaceList(
                crate::api::schema::WorkspaceListParams::default(),
            ),
        };
        let mutating = crate::api::schema::Request {
            id: "req_2".into(),
            method: crate::api::schema::Method::WorkspaceFocus(
                crate::api::schema::WorkspaceTarget {
                    workspace_id: "w1".into(),
                },
            ),
        };
        let pane_rename = crate::api::schema::Request {
            id: "req_3".into(),
            method: crate::api::schema::Method::PaneRename(crate::api::schema::PaneRenameParams {
                pane_id: "w1:p1".into(),
                label: Some("logs".into()),
            }),
        };
        let worktree_list = crate::api::schema::Request {
            id: "req_4".into(),
            method: crate::api::schema::Method::WorktreeList(
                crate::api::schema::WorktreeListParams::default(),
            ),
        };
        let worktree_create = crate::api::schema::Request {
            id: "req_5".into(),
            method: crate::api::schema::Method::WorktreeCreate(
                crate::api::schema::WorktreeCreateParams::default(),
            ),
        };
        let pane_swap = crate::api::schema::Request {
            id: "req_6".into(),
            method: crate::api::schema::Method::PaneSwap(crate::api::schema::PaneSwapParams {
                pane_id: Some("w1:p1".into()),
                direction: Some(crate::api::schema::PaneDirection::Right),
                ..crate::api::schema::PaneSwapParams::default()
            }),
        };
        let pane_focus_direction = crate::api::schema::Request {
            id: "req_7".into(),
            method: crate::api::schema::Method::PaneFocusDirection(
                crate::api::schema::PaneFocusDirectionParams {
                    pane_id: Some("w1:p1".into()),
                    direction: crate::api::schema::PaneDirection::Right,
                },
            ),
        };
        let pane_resize = crate::api::schema::Request {
            id: "req_8".into(),
            method: crate::api::schema::Method::PaneResize(crate::api::schema::PaneResizeParams {
                pane_id: Some("w1:p1".into()),
                direction: crate::api::schema::PaneDirection::Right,
                amount: Some(0.05),
            }),
        };
        let agent_view = crate::api::schema::Request {
            id: "req_9".into(),
            method: crate::api::schema::Method::AgentViewClear(
                crate::api::schema::AgentViewClearParams::default(),
            ),
        };
        let command_invoke = crate::api::schema::Request {
            id: "req_10".into(),
            method: crate::api::schema::Method::CommandInvoke(
                crate::api::schema::CommandInvokeParams {
                    command_id: "cmd_boot_1_0".into(),
                    workspace_id: Some("w1".into()),
                    tab_id: Some("w1:t1".into()),
                    pane_id: Some("w1:p1".into()),
                    selection: None,
                },
            ),
        };
        let announcement_dismiss = crate::api::schema::Request {
            id: "req_11".into(),
            method: crate::api::schema::Method::ProductAnnouncementDismiss(
                crate::api::schema::ProductAnnouncementDismissParams {
                    version: "0.8.2".into(),
                    id: "client-shell".into(),
                },
            ),
        };
        let release_notes_dismiss = crate::api::schema::Request {
            id: "req_12".into(),
            method: crate::api::schema::Method::ReleaseNotesDismiss(
                crate::api::schema::ReleaseNotesDismissParams {
                    version: "0.8.2".into(),
                },
            ),
        };

        assert!(!crate::api::request_changes_ui(&read_only));
        assert!(!crate::api::request_changes_ui(&worktree_list));
        assert!(crate::api::request_changes_ui(&mutating));
        assert!(crate::api::request_changes_ui(&pane_rename));
        assert!(crate::api::request_changes_ui(&worktree_create));
        assert!(crate::api::request_changes_ui(&pane_swap));
        assert!(crate::api::request_changes_ui(&pane_focus_direction));
        assert!(crate::api::request_changes_ui(&pane_resize));
        assert!(crate::api::request_changes_ui(&agent_view));
        assert!(crate::api::request_changes_ui(&command_invoke));
        assert!(crate::api::request_changes_ui(&announcement_dismiss));
        assert!(crate::api::request_changes_ui(&release_notes_dismiss));
    }

    #[test]
    fn workspace_create_response_includes_initial_tab_and_root_pane() {
        let mut app = test_app();
        app.state.workspaces = vec![Workspace::test_new("api-root-pane")];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let crate::api::schema::ResponseResult::WorkspaceCreated {
            workspace,
            tab,
            root_pane,
        } = app.workspace_created_result(0).unwrap()
        else {
            panic!("expected workspace_created response");
        };

        assert_eq!(workspace.label, "api-root-pane");
        assert_eq!(tab.workspace_id, workspace.workspace_id);
        assert_eq!(root_pane.workspace_id, workspace.workspace_id);
        assert_eq!(root_pane.tab_id, tab.tab_id);
        assert!(root_pane.terminal_id.starts_with("term_"));
        assert_ne!(root_pane.terminal_id, root_pane.pane_id);
    }

    #[test]
    fn tab_create_response_includes_root_pane() {
        let mut app = test_app();
        let mut workspace = Workspace::test_new("api-tab-root-pane");
        workspace.test_add_tab(None);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let crate::api::schema::ResponseResult::TabCreated { tab, root_pane } =
            app.tab_created_result(0, 1).unwrap()
        else {
            panic!("expected tab_created response");
        };

        assert_eq!(tab.workspace_id, root_pane.workspace_id);
        assert_eq!(root_pane.tab_id, tab.tab_id);
        assert_eq!(tab.pane_count, 1);
    }

    #[test]
    fn tab_info_number_uses_stable_public_tab_number() {
        let mut app = test_app();
        let mut workspace = Workspace::test_new("api-tab-public-number");
        let removed_tab = workspace.test_add_tab(None);
        let survivor_tab = workspace.test_add_tab(None);
        let survivor_pane = workspace.tabs[survivor_tab].root_pane;
        assert!(workspace.close_tab(removed_tab));
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        let survivor_idx = app.state.workspaces[0]
            .find_tab_index_for_pane(survivor_pane)
            .unwrap();

        let tab = app.tab_info(0, survivor_idx).unwrap();

        assert_eq!(tab.tab_id, format!("{}:t3", app.state.workspaces[0].id));
        assert_eq!(tab.number, 3);
        assert_eq!(tab.label, "2");
    }

    #[test]
    fn legacy_bare_tab_id_uses_tab_position_not_public_tab_number() {
        let mut app = test_app();
        let mut workspace = Workspace::test_new("legacy-tab-id");
        let removed_tab = workspace.test_add_tab(None);
        workspace.test_add_tab(None);
        let public_four_tab = workspace.test_add_tab(None);
        let fourth_position_tab = workspace.test_add_tab(None);
        let public_four_pane = workspace.tabs[public_four_tab].root_pane;
        let fourth_position_pane = workspace.tabs[fourth_position_tab].root_pane;
        assert!(workspace.close_tab(removed_tab));
        app.state.workspaces = vec![workspace];

        let public_four_idx = app.state.workspaces[0]
            .find_tab_index_for_pane(public_four_pane)
            .unwrap();
        let fourth_position_idx = app.state.workspaces[0]
            .find_tab_index_for_pane(fourth_position_pane)
            .unwrap();

        assert_eq!(app.state.workspaces[0].tabs[public_four_idx].number, 4);
        assert_eq!(app.state.workspaces[0].tabs[fourth_position_idx].number, 5);
        assert_eq!(
            app.parse_tab_id(&format!("{}:t4", app.state.workspaces[0].id)),
            Some((0, public_four_idx))
        );
        assert_eq!(
            app.parse_tab_id(&format!("{}:4", app.state.workspaces[0].id)),
            Some((0, fourth_position_idx))
        );
    }

    #[test]
    fn workspace_creation_in_navigate_mode_uses_selected_workspace_seed_cwd() {
        let mut app = test_app();
        let mut first = Workspace::test_new("herdr");
        first.identity_cwd = std::path::PathBuf::from("/tmp/herdr");
        let mut second = Workspace::test_new("pion");
        second.identity_cwd = std::path::PathBuf::from("/tmp/pion");

        app.state.workspaces = vec![first, second];
        app.state.active = Some(0);
        app.state.selected = 1;
        app.state.mode = Mode::Navigate;

        let ws_idx = app.workspace_creation_source().unwrap();
        let seed_cwd = app.seed_cwd_from_workspace(ws_idx).unwrap();

        assert_eq!(ws_idx, 1);
        assert_eq!(seed_cwd, std::path::PathBuf::from("/tmp/pion"));
    }

    #[test]
    fn new_terminal_cwd_follow_uses_source_cwd() {
        let cwd = creation::resolve_new_terminal_cwd(
            &crate::config::NewTerminalCwdConfig::Follow,
            Some(std::path::PathBuf::from("/tmp/herdr-source")),
        );

        assert_eq!(cwd, std::path::PathBuf::from("/tmp/herdr-source"));
    }

    #[test]
    fn new_terminal_cwd_follow_without_source_uses_home() {
        let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
            return;
        };

        let cwd =
            creation::resolve_new_terminal_cwd(&crate::config::NewTerminalCwdConfig::Follow, None);

        assert_eq!(cwd, home);
    }

    #[test]
    fn new_terminal_cwd_path_uses_configured_path() {
        let cwd = creation::resolve_new_terminal_cwd(
            &crate::config::NewTerminalCwdConfig::Path("/tmp/herdr-fixed".into()),
            Some(std::path::PathBuf::from("/tmp/herdr-source")),
        );

        assert_eq!(cwd, std::path::PathBuf::from("/tmp/herdr-fixed"));
    }

    #[test]
    fn server_stop_request_sets_should_quit_flag() {
        let mut app = test_app();

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_server_stop".into(),
            method: crate::api::schema::Method::ServerStop(
                crate::api::schema::EmptyParams::default(),
            ),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "ok");
        assert!(app.state.should_quit);
    }

    #[test]
    fn pane_rename_request_sets_and_clears_manual_label() {
        let mut app = test_app();
        let workspace = Workspace::test_new("api-pane-rename");
        let pane = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let pane_id = app.pane_info(0, pane).unwrap().pane_id;
        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_rename".into(),
            method: crate::api::schema::Method::PaneRename(crate::api::schema::PaneRenameParams {
                pane_id: pane_id.clone(),
                label: Some("reviewer".into()),
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "pane_info");
        assert_eq!(response["result"]["pane"]["label"], "reviewer");
        let terminal_id = app.state.workspaces[0]
            .pane_state(pane)
            .unwrap()
            .attached_terminal_id
            .clone();
        assert_eq!(
            app.state
                .terminals
                .get(&terminal_id)
                .unwrap()
                .manual_label
                .as_deref(),
            Some("reviewer")
        );

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_rename_clear".into(),
            method: crate::api::schema::Method::PaneRename(crate::api::schema::PaneRenameParams {
                pane_id,
                label: None,
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "pane_info");
        assert!(response["result"]["pane"].get("label").is_none());
        assert!(app
            .state
            .terminals
            .get(&terminal_id)
            .unwrap()
            .manual_label
            .is_none());
    }

    #[test]
    fn terminal_and_agent_targets_treat_terminal_ids_differently() {
        let mut app = test_app();
        let workspace = Workspace::test_new("terminal-target-id");
        let pane = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane).unwrap().to_string();
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.selected = 0;

        let resolved = app.resolve_terminal_target(&terminal_id).unwrap();
        assert_eq!(resolved.pane_id, pane);
        assert_eq!(resolved.terminal_id, terminal_id);

        assert!(matches!(
            app.resolve_agent_target(&resolved.terminal_id),
            Err(crate::app::terminal_targets::TerminalTargetError::NotFound { .. })
        ));
    }

    #[test]
    fn agent_target_rejects_a_pane_that_only_has_a_launch_command() {
        let mut app = test_app();
        let workspace = Workspace::test_new("terminal-target-command");
        let pane = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane).unwrap().clone();
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .launch_argv = Some(vec!["just".into(), "dev".into()]);
        let pane_id = app.public_pane_id(0, pane).unwrap();

        assert!(app.resolve_terminal_target(&pane_id).is_ok());
        assert!(matches!(
            app.resolve_agent_target(&pane_id),
            Err(crate::app::terminal_targets::TerminalTargetError::NotFound { .. })
        ));
    }

    #[test]
    fn terminal_target_resolves_pane_id_for_an_agent() {
        let mut app = test_app();
        let workspace = Workspace::test_new("terminal-target-pane");
        let pane = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane).unwrap().to_string();
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        let attached_terminal_id = app.state.workspaces[0].terminal_id(pane).cloned().unwrap();
        app.state
            .terminals
            .get_mut(&attached_terminal_id)
            .unwrap()
            .set_detected_state(
                Some(crate::detect::Agent::Pi),
                crate::detect::AgentState::Idle,
            );
        app.state.active = Some(0);
        app.state.selected = 0;
        let pane_id = app.public_pane_id(0, pane).unwrap();

        let resolved = app.resolve_terminal_target(&pane_id).unwrap();

        assert_eq!(resolved.pane_id, pane);
        assert_eq!(resolved.terminal_id, terminal_id);
    }

    #[test]
    fn terminal_target_resolves_unique_agent_name() {
        let mut app = test_app();
        let workspace = Workspace::test_new("terminal-target-name");
        let pane = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane).unwrap().to_string();
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        let attached_terminal_id = app.state.workspaces[0]
            .pane_state(pane)
            .unwrap()
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&attached_terminal_id)
            .unwrap()
            .set_agent_name("reviewer".into());
        app.state.active = Some(0);
        app.state.selected = 0;

        let resolved = app.resolve_terminal_target("reviewer").unwrap();

        assert_eq!(resolved.pane_id, pane);
        assert_eq!(resolved.terminal_id, terminal_id);
    }

    #[test]
    fn agent_target_treats_legacy_pane_syntax_as_a_name() {
        let mut app = test_app();
        let workspace = Workspace::test_new("agent-target-name");
        let pane = workspace.tabs[0].root_pane;
        let terminal_id = workspace.terminal_id(pane).unwrap().clone();
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(
            Some(crate::detect::Agent::Pi),
            crate::detect::AgentState::Idle,
        );
        terminal.set_agent_name("p_1".into());

        let resolved = app.resolve_agent_target("p_1").unwrap();

        assert_eq!(resolved.pane_id, pane);
        assert_eq!(resolved.terminal_id, terminal_id.to_string());
    }

    #[test]
    fn terminal_target_reports_missing_target() {
        let mut app = test_app();
        app.state.workspaces = vec![Workspace::test_new("terminal-target-missing")];
        app.state.active = Some(0);
        app.state.selected = 0;

        let err = app.resolve_terminal_target("missing-agent").unwrap_err();

        assert_eq!(
            err,
            crate::app::terminal_targets::TerminalTargetError::NotFound {
                target: "missing-agent".into()
            }
        );
    }

    #[test]
    fn terminal_target_reports_ambiguous_duplicate_agent_name() {
        let mut app = test_app();
        let mut workspace = Workspace::test_new("terminal-target-ambiguous");
        let first = workspace.tabs[0].root_pane;
        let second = workspace.test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        let first_terminal_id = app.state.workspaces[0]
            .pane_state(first)
            .unwrap()
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&first_terminal_id)
            .unwrap()
            .set_agent_name("worker".into());
        let second_terminal_id = app.state.workspaces[0]
            .pane_state(second)
            .unwrap()
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&second_terminal_id)
            .unwrap()
            .set_agent_name("worker".into());
        app.state.active = Some(0);
        app.state.selected = 0;

        let err = app.resolve_terminal_target("worker").unwrap_err();

        let crate::app::terminal_targets::TerminalTargetError::Ambiguous { target, candidates } =
            err
        else {
            panic!("expected ambiguous terminal target");
        };
        assert_eq!(target, "worker");
        assert_eq!(candidates.len(), 2);
        assert!(candidates.iter().all(|candidate| {
            candidate.terminal_id.starts_with("term_")
                && candidate.pane_id.starts_with(&app.state.workspaces[0].id)
                && candidate.workspace_id == app.state.workspaces[0].id
                && candidate.cwd.is_some()
        }));
    }

    #[tokio::test]
    async fn pane_split_request_focuses_new_pane_when_requested() {
        let _guard = config_env_lock().lock().unwrap();
        let original_shell = std::env::var_os("SHELL");
        std::env::set_var("SHELL", exiting_test_command());

        let mut app = test_app();
        let mut workspace = Workspace::test_new("api-pane-split-focus-background-tab");
        let background_tab = workspace.test_add_tab(Some("worker"));
        workspace.switch_tab(0);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let target_pane = app.state.workspaces[0].tabs[background_tab].root_pane;
        let target_pane_id = app.pane_info(0, target_pane).unwrap().pane_id;
        let target_tab_id = app.public_tab_id(0, background_tab).unwrap();

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_split_focus_background_tab".into(),
            method: crate::api::schema::Method::PaneSplit(crate::api::schema::PaneSplitParams {
                workspace_id: None,
                target_pane_id: Some(target_pane_id),
                direction: crate::api::schema::SplitDirection::Right,
                ratio: None,
                cwd: None,
                focus: true,
                right_click: Default::default(),
                env: Default::default(),
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "pane_info");
        assert_eq!(response["result"]["pane"]["tab_id"], target_tab_id);
        assert_eq!(response["result"]["pane"]["focused"], true);
        assert_eq!(app.state.active, Some(0));
        assert_eq!(app.state.workspaces[0].active_tab, background_tab);

        let runtimes: Vec<_> = app.terminal_runtimes.drain().collect();
        for (_terminal_id, runtime) in runtimes {
            runtime.shutdown();
        }
        match original_shell {
            Some(value) => std::env::set_var("SHELL", value),
            None => std::env::remove_var("SHELL"),
        }
    }

    #[tokio::test]
    async fn pane_split_request_applies_ratio() {
        let _guard = config_env_lock().lock().unwrap();
        let original_shell = std::env::var_os("SHELL");
        std::env::set_var("SHELL", exiting_test_command());

        let mut app = test_app();
        let workspace = Workspace::test_new("api-pane-split-ratio");
        let target_pane = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let target_pane_id = app.pane_info(0, target_pane).unwrap().pane_id;

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_split_ratio".into(),
            method: crate::api::schema::Method::PaneSplit(crate::api::schema::PaneSplitParams {
                workspace_id: None,
                target_pane_id: Some(target_pane_id),
                direction: crate::api::schema::SplitDirection::Right,
                ratio: Some(0.333),
                cwd: None,
                focus: false,
                right_click: crate::api::schema::PaneRightClickTarget::Pane,
                env: Default::default(),
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "pane_info");
        let splits = app.state.workspaces[0].tabs[0]
            .layout
            .splits(ratatui::layout::Rect::new(0, 0, 100, 20));
        assert_eq!(splits.len(), 1);
        assert!((splits[0].ratio - 0.333).abs() < f32::EPSILON);
        let response_pane_id = response["result"]["pane"]["pane_id"].as_str().unwrap();
        let (_, response_pane_id) = app.parse_pane_id(response_pane_id).unwrap();
        assert!(
            app.state.workspaces[0]
                .pane_state(response_pane_id)
                .unwrap()
                .right_click_passthrough
        );

        let runtimes: Vec<_> = app.terminal_runtimes.drain().collect();
        for (_terminal_id, runtime) in runtimes {
            runtime.shutdown();
        }
        match original_shell {
            Some(value) => std::env::set_var("SHELL", value),
            None => std::env::remove_var("SHELL"),
        }
    }

    #[tokio::test]
    async fn hidden_panes_start_at_the_size_their_tab_layout_gives_them() {
        let mut app = test_app();
        let mut visible = Workspace::test_new("visible-with-tiny-first-pane");
        let first = visible.tabs[0].root_pane;
        for _ in 0..4 {
            visible.tabs[0].layout.focus_pane(first);
            visible.test_split(ratatui::layout::Direction::Vertical);
        }
        app.state.workspaces = vec![visible];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        let area = Rect::new(0, 0, 120, 40);
        crate::ui::compute_view_without_resizing_panes(
            &mut app.state,
            &app.terminal_runtimes,
            area,
        );
        assert!(app.state.view.pane_infos[0].rect.height <= 3);

        let size_of = |app: &App, ws_idx: usize, pane_id| {
            app.state
                .runtime_for_pane_in_workspace(&app.terminal_runtimes, ws_idx, pane_id)
                .unwrap()
                .current_size()
        };
        let relayout = |app: &App, ws_idx: usize| {
            crate::ui::resize_tab_surface(
                &app.state,
                &app.terminal_runtimes,
                ws_idx,
                0,
                area,
                crate::kitty_graphics::HostCellSize::default(),
            );
        };

        let ws_idx = app
            .create_workspace_with_options(std::env::temp_dir(), false)
            .unwrap();
        assert_eq!(app.state.active, Some(0));
        let root = app.state.workspaces[ws_idx].tabs[0].root_pane;
        let spawned = size_of(&app, ws_idx, root);
        relayout(&app, ws_idx);
        assert_eq!(size_of(&app, ws_idx, root), spawned);
        assert!(spawned.0 > 30, "hidden root spawned at {spawned:?}");

        let response =
            app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
                id: "req_hidden_split_size".into(),
                method: crate::api::schema::Method::PaneSplit(
                    crate::api::schema::PaneSplitParams {
                        workspace_id: None,
                        target_pane_id: Some(app.pane_info(ws_idx, root).unwrap().pane_id),
                        direction: crate::api::schema::SplitDirection::Down,
                        ratio: Some(0.3),
                        cwd: None,
                        focus: false,
                        right_click: Default::default(),
                        env: Default::default(),
                    },
                ),
            });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        let (_, new_pane) = app
            .parse_pane_id(response["result"]["pane"]["pane_id"].as_str().unwrap())
            .unwrap();
        let spawned = size_of(&app, ws_idx, new_pane);
        relayout(&app, ws_idx);
        assert_eq!(size_of(&app, ws_idx, new_pane), spawned);

        for (_terminal_id, runtime) in app.terminal_runtimes.drain().collect::<Vec<_>>() {
            runtime.shutdown();
        }
    }

    #[tokio::test]
    async fn pane_split_request_uses_active_focused_pane_when_target_is_omitted() {
        let _guard = config_env_lock().lock().unwrap();
        let original_shell = std::env::var_os("SHELL");
        std::env::set_var("SHELL", exiting_test_command());

        let mut app = test_app();
        let workspace = Workspace::test_new("api-pane-split-current");
        let target_pane = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.focus_pane_in_workspace(0, target_pane);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_split_current".into(),
            method: crate::api::schema::Method::PaneSplit(crate::api::schema::PaneSplitParams {
                workspace_id: None,
                target_pane_id: None,
                direction: crate::api::schema::SplitDirection::Right,
                ratio: None,
                cwd: None,
                focus: false,
                right_click: Default::default(),
                env: Default::default(),
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "pane_info");
        assert_eq!(app.state.workspaces[0].tabs[0].layout.pane_count(), 2);
        assert_eq!(
            app.state.workspaces[0].tabs[0].layout.focused(),
            target_pane
        );

        let runtimes: Vec<_> = app.terminal_runtimes.drain().collect();
        for (_terminal_id, runtime) in runtimes {
            runtime.shutdown();
        }
        match original_shell {
            Some(value) => std::env::set_var("SHELL", value),
            None => std::env::remove_var("SHELL"),
        }
    }

    #[tokio::test]
    async fn unavailable_agent_start_does_not_mutate_topology() {
        let mut app = test_app();
        let workspace = Workspace::test_new("agent-start-target");
        let root = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        let pane_id = app.pane_info(0, root).unwrap().pane_id;

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_agent_start_target".into(),
            method: crate::api::schema::Method::AgentStart(crate::api::schema::AgentStartParams {
                name: "worker".into(),
                kind: "pi".into(),
                pane_id,
                args: Vec::new(),
                timeout_ms: Some(1_000),
                account: None,
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["error"]["code"], "agent_pane_unavailable");
        assert_eq!(app.state.workspaces[0].tabs[0].layout.pane_count(), 1);
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(root));
    }

    #[tokio::test]
    async fn failed_agent_start_input_rolls_back_and_can_retry() {
        let mut app = test_app();
        let workspace = Workspace::test_new("agent-start-input-failure");
        let root = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        let pane_id = app.pane_info(0, root).unwrap().pane_id;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&root]
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_manual_label("shell".into());
        let (runtime, mut receiver) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 1);
        runtime
            .try_send_bytes(bytes::Bytes::from_static(b"occupied"))
            .unwrap();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let request = || crate::api::schema::Request {
            id: "req_agent_start_input".into(),
            method: crate::api::schema::Method::AgentStart(crate::api::schema::AgentStartParams {
                name: "worker".into(),
                kind: "codex".into(),
                pane_id: pane_id.clone(),
                args: vec!["resume".into(), "codex-session".into()],
                timeout_ms: Some(4_000),
                account: None,
            }),
        };
        let response = app.handle_api_request(request());
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["error"]["code"], "agent_start_input_failed");
        assert_eq!(app.state.terminals[&terminal_id].agent_name, None);
        assert!(app.state.terminals[&terminal_id]
            .persisted_agent_session
            .is_none());
        assert_eq!(
            app.state.terminals[&terminal_id].manual_label.as_deref(),
            Some("shell")
        );

        assert_eq!(
            receiver.try_recv().unwrap(),
            bytes::Bytes::from_static(b"occupied")
        );
        let retry = app.handle_api_request(request());
        let retry: serde_json::Value = serde_json::from_str(&retry).unwrap();
        assert_eq!(retry["result"]["type"], "agent_started");
        assert_eq!(
            retry["result"]["agent"]["agent_session"],
            serde_json::json!({
                "source": "herdr:codex",
                "agent": "codex",
                "kind": "id",
                "value": "codex-session",
            })
        );
        assert_eq!(
            app.state.terminals[&terminal_id].agent_name.as_deref(),
            Some("worker")
        );
        let rename = app.handle_api_request(crate::api::schema::Request {
            id: "req_agent_rename_pending".into(),
            method: crate::api::schema::Method::AgentRename(
                crate::api::schema::AgentRenameParams {
                    target: pane_id,
                    name: Some("replacement".into()),
                    expected_name: None,
                    expect_inactive: None,
                },
            ),
        });
        let rename: serde_json::Value = serde_json::from_str(&rename).unwrap();
        assert_eq!(rename["error"]["code"], "agent_launch_pending");
        assert_eq!(
            app.state.terminals[&terminal_id].agent_name.as_deref(),
            Some("worker")
        );
    }

    #[test]
    fn pane_close_request_closes_only_the_target_tab_when_other_tabs_exist() {
        let mut app = test_app();
        let mut workspace = Workspace::test_new("api-pane-close");
        let second_tab = workspace.test_add_tab(Some("logs"));
        workspace.switch_tab(second_tab);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let target_pane = app.state.workspaces[0].tabs[second_tab].root_pane;
        let target_pane_id = app.pane_info(0, target_pane).unwrap().pane_id;

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_close".into(),
            method: crate::api::schema::Method::PaneClose(crate::api::schema::PaneTarget {
                pane_id: target_pane_id,
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "ok");
        assert_eq!(app.state.workspaces.len(), 1);
        assert_eq!(app.state.workspaces[0].tabs.len(), 1);
        assert_eq!(app.state.workspaces[0].display_name(), "api-pane-close");
    }

    #[test]
    fn pane_close_request_closes_workspace_when_it_removes_the_last_pane() {
        let mut app = test_app();
        let workspace = Workspace::test_new("api-pane-close-last");
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let target_pane = app.state.workspaces[0].tabs[0].root_pane;
        let target_pane_id = app.pane_info(0, target_pane).unwrap().pane_id;

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_close_last".into(),
            method: crate::api::schema::Method::PaneClose(crate::api::schema::PaneTarget {
                pane_id: target_pane_id,
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["result"]["type"], "ok");
        assert!(app.state.workspaces.is_empty());
    }

    #[test]
    fn pane_close_request_requires_confirmation_before_closing_parent_worktree_group() {
        let mut app = test_app();
        let mut parent = Workspace::test_new("api-pane-close-parent");
        parent.worktree_space = Some(crate::workspace::WorktreeSpaceMembership {
            key: "repo-key".into(),
            label: "herdr".into(),
            repo_root: "/repo/herdr".into(),
            checkout_path: "/repo/herdr".into(),
            is_linked_worktree: false,
        });
        let mut child = Workspace::test_new("api-pane-close-child");
        child.worktree_space = Some(crate::workspace::WorktreeSpaceMembership {
            key: "repo-key".into(),
            label: "herdr".into(),
            repo_root: "/repo/herdr".into(),
            checkout_path: "/repo/herdr-child".into(),
            is_linked_worktree: true,
        });
        app.state.workspaces = vec![parent, child];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 1;

        let target_pane = app.state.workspaces[0].tabs[0].root_pane;
        let target_pane_id = app.pane_info(0, target_pane).unwrap().pane_id;

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_pane_close_parent_group".into(),
            method: crate::api::schema::Method::PaneClose(crate::api::schema::PaneTarget {
                pane_id: target_pane_id,
            }),
        });
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();

        assert_eq!(response["error"]["code"], "confirmation_required");
        assert_eq!(app.state.selected, 1);
        assert_eq!(app.state.workspaces.len(), 2);
    }

    #[test]
    fn session_dirty_flag_schedules_debounced_save() {
        let mut app = test_app();
        app.policy.persist_session = true;
        app.state.session_dirty = true;

        app.sync_session_save_schedule();

        assert!(!app.state.session_dirty);
        assert!(app.session_save_deadline.is_some());
    }

    #[test]
    fn headless_next_loop_deadline_ignores_resize_poll() {
        let mut app = test_app();
        let now = Instant::now();
        app.session_save_deadline = Some(now + Duration::from_secs(2));
        app.next_auto_update_check = Some(now + Duration::from_secs(6));

        assert_eq!(
            app.next_headless_loop_deadline_with_git_refresh(now, false, true),
            app.session_save_deadline
        );
    }

    #[test]
    fn headless_next_loop_deadline_returns_none_when_resize_poll_is_only_deadline() {
        let mut app = test_app();
        let now = Instant::now();
        app.config_diagnostic_deadline = None;
        app.toast_deadline = None;
        app.next_auto_update_check = None;
        app.session_save_deadline = None;
        app.state.workspaces.clear();

        assert_eq!(
            app.next_headless_loop_deadline_with_git_refresh(now, false, true),
            None
        );
    }

    #[test]
    fn due_session_save_starts_background_writer() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("background-session-save");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        let mut app = test_app();
        app.policy.persist_session = true;
        app.state.workspaces = vec![Workspace::test_new("autosave")];
        app.state.ensure_test_terminals();
        app.session_save_deadline = Some(Instant::now() - Duration::from_secs(1));

        app.start_background_session_save();

        assert!(app.session_save_thread.is_some());
        assert!(app.session_save_deadline.is_none());
        app.save_session_now();
        assert!(crate::session::data_dir().join("session.json").exists());

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[test]
    fn background_session_save_reschedules_when_writer_is_busy() {
        let mut app = test_app();
        app.policy.persist_session = true;
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        app.session_save_thread = Some(std::thread::spawn(move || {
            let _ = release_rx.recv();
        }));

        app.start_background_session_save();

        assert!(app.session_save_thread.is_some());
        assert!(app.session_save_deadline.is_some());

        release_tx.send(()).unwrap();
        app.policy.persist_session = false;
        app.save_session_now();
    }

    #[test]
    fn final_session_save_joins_background_writer_before_returning() {
        let mut app = test_app();
        app.policy.persist_session = false;
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        app.session_save_thread = Some(std::thread::spawn(move || {
            let _ = release_rx.recv();
            done_tx.send(()).unwrap();
        }));
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            release_tx.send(()).unwrap();
        });

        app.save_session_now();

        releaser.join().unwrap();
        done_rx.try_recv().unwrap();
        assert!(app.session_save_thread.is_none());
    }

    #[tokio::test]
    async fn pane_exit_checkpoint_survives_automatic_workspace_creation_on_shutdown() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("signaled-pane-session-checkpoint");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        let mut app = test_app();
        app.policy.persist_session = true;
        let mut workspace = Workspace::test_new("preserved");
        let first_pane = workspace.tabs[0].root_pane;
        let second_pane = workspace.test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();

        app.handle_internal_event(AppEvent::PaneDied {
            pane_id: first_pane,
            exit_reason: crate::platform::ChildExitReason::Interrupted,
            runtime_epoch: None,
        });
        app.handle_internal_event(AppEvent::PaneDied {
            pane_id: second_pane,
            exit_reason: crate::platform::ChildExitReason::Interrupted,
            runtime_epoch: None,
        });
        assert!(app.state.workspaces.is_empty());
        assert!(app.ensure_default_workspace());

        app.save_session_on_shutdown();

        let snapshot = crate::persist::load().expect("checkpointed session should survive");
        assert_eq!(snapshot.workspaces.len(), 1);
        assert_eq!(snapshot.workspaces[0].tabs[0].panes.len(), 2);

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[test]
    fn normal_autosave_preserves_a_signaled_exit_checkpoint() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("signaled-pane-autosave");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        let mut app = test_app();
        app.policy.persist_session = true;
        let workspace = Workspace::test_new("closed");
        let pane_id = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();

        app.handle_internal_event(AppEvent::PaneDied {
            pane_id,
            exit_reason: crate::platform::ChildExitReason::Interrupted,
            runtime_epoch: None,
        });
        assert!(crate::persist::load().is_some());

        app.start_background_session_save();
        if let Some(thread) = app.session_save_thread.take() {
            thread.join().unwrap();
        }
        app.save_session_on_shutdown();

        assert!(crate::persist::load().is_some());

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[test]
    fn normal_last_pane_exit_clears_saved_session() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("normal-last-pane-exit");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        let mut app = test_app();
        app.policy.persist_session = true;
        let workspace = Workspace::test_new("closed");
        let pane_id = workspace.tabs[0].root_pane;
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.save_session_now();

        app.handle_internal_event(AppEvent::PaneDied {
            pane_id,
            exit_reason: crate::platform::ChildExitReason::Exited,
            runtime_epoch: None,
        });
        app.start_background_session_save();
        if let Some(thread) = app.session_save_thread.take() {
            thread.join().unwrap();
        }
        app.save_session_on_shutdown();
        assert!(crate::persist::load().is_none());

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn server_hangup_preserves_unsignaled_pane_exit_checkpoint() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("hangup-unsignaled-pane-exit");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        let mut app = test_app();
        app.policy.persist_session = true;
        let mut workspace = Workspace::test_new("preserved");
        let first_pane = workspace.tabs[0].root_pane;
        let second_pane = workspace.test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces = vec![workspace];
        app.state.active = Some(0);
        app.state.ensure_test_terminals();
        app.save_session_now();

        app.server_hangup_probe = || true;
        for pane_id in [first_pane, second_pane] {
            app.handle_internal_event(AppEvent::PaneDied {
                pane_id,
                exit_reason: crate::platform::ChildExitReason::Exited,
                runtime_epoch: None,
            });
        }
        assert!(app.state.workspaces.is_empty());
        app.start_background_session_save();
        if let Some(thread) = app.session_save_thread.take() {
            thread.join().unwrap();
        }
        app.save_session_on_shutdown();

        let snapshot = crate::persist::load().expect("hangup checkpoint must survive autosave");
        assert_eq!(snapshot.workspaces.len(), 1);
        assert_eq!(snapshot.workspaces[0].tabs[0].panes.len(), 2);

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[test]
    fn durable_mutation_after_pane_exit_checkpoint_wins_on_shutdown() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("pane-exit-newer-session-state");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        for another_interrupted_exit in [false, true] {
            let mut app = test_app();
            app.policy.persist_session = true;
            let workspace = Workspace::test_new("old");
            let pane_id = workspace.tabs[0].root_pane;
            app.state.workspaces = vec![workspace];
            app.state.active = Some(0);
            app.state.ensure_test_terminals();

            app.handle_internal_event(AppEvent::PaneDied {
                pane_id,
                exit_reason: crate::platform::ChildExitReason::Interrupted,
                runtime_epoch: None,
            });
            app.state.workspaces = vec![Workspace::test_new("newer")];
            app.state.active = Some(0);
            app.state.ensure_test_terminals();
            app.state.mark_session_dirty();
            if another_interrupted_exit {
                app.handle_internal_event(AppEvent::PaneDied {
                    pane_id: app.state.workspaces[0].tabs[0].root_pane,
                    exit_reason: crate::platform::ChildExitReason::Interrupted,
                    runtime_epoch: None,
                });
            }
            app.save_session_on_shutdown();

            let snapshot = crate::persist::load().expect("newer session should be saved");
            assert_eq!(snapshot.workspaces.len(), 1);
            assert_eq!(snapshot.workspaces[0].custom_name.as_deref(), Some("newer"));
        }

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[test]
    fn prompt_log_saves_after_pane_exit_checkpoint_keep_it_on_shutdown() {
        let _guard = crate::config::test_config_env_lock().lock().unwrap();
        let config_home = unique_temp_path("pane-exit-prompt-log-save");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        std::env::remove_var(crate::session::SESSION_ENV_VAR);

        for saved_in_background in [false, true] {
            let mut app = test_app();
            app.policy.persist_session = true;
            let workspace = Workspace::test_new("checkpointed");
            let pane_id = workspace.tabs[0].root_pane;
            app.state.workspaces = vec![workspace];
            app.state.active = Some(0);
            app.state.ensure_test_terminals();
            let terminal_id = app.state.workspaces[0]
                .pane_state(pane_id)
                .unwrap()
                .attached_terminal_id
                .as_str()
                .to_owned();
            // The pane's last prompt was reported and its run finished, all
            // of it saved.
            let now = crate::app::actions::current_unix_ms();
            let log = &mut app.state.prompt_log;
            let prompt = log.record_chat_prompt(
                now,
                "w1:p1".into(),
                terminal_id.clone(),
                None,
                None,
                crate::api::schema::PromptLogAuthor::Owner,
                None,
                "hi",
                false,
            );
            assert!(log.settle_chat_prompt(&prompt, true, now));
            log.advance_consumed(&terminal_id, "r1", Some("hi"), None, now + 1);
            assert!(log.complete_turn(
                &terminal_id,
                crate::terminal::TurnOutcome::Completed,
                now + 2,
                Some("done"),
            ));
            app.save_session_now();
            assert!(!app.state.prompt_log.is_dirty());
            let log_file = app.prompt_log_dir.join("prompt-log.json");
            let stored_reports = |path: &std::path::Path| -> serde_json::Value {
                let file: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
                file["reports"].clone()
            };
            assert!(stored_reports(&log_file).get(&prompt).is_some());

            app.handle_internal_event(AppEvent::PaneDied {
                pane_id,
                exit_reason: crate::platform::ChildExitReason::Interrupted,
                runtime_epoch: None,
            });
            assert!(app.state.workspaces.is_empty());
            // Releasing the pane drops the finished prompt's report id: a
            // change to the prompt log alone.
            assert!(app.state.prompt_log.is_dirty());
            if saved_in_background {
                app.sync_session_save_schedule();
                app.start_background_session_save();
                let thread = app
                    .session_save_thread
                    .take()
                    .expect("the pane exit should start a background save");
                thread.join().unwrap();
                // The background save itself dropped the report id on disk
                // and kept the pane-exit checkpoint.
                assert!(stored_reports(&log_file).get(&prompt).is_none());
                let snapshot =
                    crate::persist::load().expect("background save should keep the checkpoint");
                assert_eq!(snapshot.workspaces.len(), 1);
                // So is reading the reply after the exit.
                assert_eq!(app.state.prompt_log.mark_read(None, true, now + 3).0, 1);
                app.sync_session_save_schedule();
            }
            app.save_session_on_shutdown();

            let snapshot = crate::persist::load().expect("pane-exit checkpoint should survive");
            assert_eq!(snapshot.workspaces.len(), 1);
            assert_eq!(
                snapshot.workspaces[0].custom_name.as_deref(),
                Some("checkpointed")
            );
            assert!(!app.state.prompt_log.is_dirty());
            let saved = crate::persist::prompt_log::load_in(&app.prompt_log_dir, now + 4);
            assert_eq!(saved.revision(), app.state.prompt_log.revision());
        }

        std::env::remove_var("XDG_CONFIG_HOME");
        let _ = std::fs::remove_dir_all(config_home);
    }

    #[tokio::test]
    async fn full_internal_event_queue_eventually_applies_working_to_idle_transition() {
        let mut app = test_app();
        let ws = Workspace::test_new("test");
        let pane_id = ws.tabs[0].root_pane;

        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });
        assert_eq!(
            app.state.terminals.get(&terminal_id).unwrap().state,
            AgentState::Working
        );

        for i in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("9.9.{i}"),
                    install_command: "herdr update".into(),
                })
                .unwrap();
        }

        let tx = app.event_tx.clone();
        let send = tx.send(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Idle,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });
        tokio::pin!(send);

        let blocked =
            tokio::time::timeout(Duration::from_millis(20), async { (&mut send).await }).await;
        assert!(
            blocked.is_err(),
            "state change sender should wait for queue space instead of failing"
        );

        app.drain_internal_events();

        tokio::time::timeout(Duration::from_millis(50), async { (&mut send).await })
            .await
            .expect("state change should enqueue once queue space is available")
            .expect("app event receiver should still be alive");

        let max_drains = (APP_EVENT_CHANNEL_CAPACITY / APP_EVENT_DRAIN_LIMIT) + 2;
        for _ in 0..max_drains {
            if app.state.terminals.get(&terminal_id).unwrap().state == AgentState::Idle {
                break;
            }
            app.drain_internal_events();
        }

        assert_eq!(
            app.state.terminals.get(&terminal_id).unwrap().state,
            AgentState::Idle,
            "Working→Idle should still apply after temporary queue pressure"
        );
    }

    #[tokio::test]
    async fn direct_input_ctrl_c_aborts_turn_even_when_app_event_queue_is_full() {
        let mut app = test_app();
        let ws = Workspace::test_new("direct-input-full-queue");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });
        assert_eq!(
            app.state.terminals.get(&terminal_id).unwrap().state,
            AgentState::Working
        );

        // Saturate the app event queue so DirectInputMeta's non-blocking wake fails with Full.
        for i in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("8.8.{i}"),
                    install_command: "herdr update".into(),
                })
                .unwrap();
        }

        // Send Ctrl+C over the direct fast path with InputSource::App (owner).
        let target = registry
            .lookup_pane(&public_pane_id)
            .expect("pane must be registered in direct input registry");
        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .expect("direct PTY write must succeed even when app event queue is full");
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        // Drain one batch (making queue space), then deliver turn completion WITHOUT a second keystroke.
        app.drain_internal_events();
        app.event_tx
            .try_send(AppEvent::StateChanged {
                runtime_epoch: None,
                pane_id,
                agent: Some(Agent::Pi),
                state: AgentState::Idle,
                visible_blocker: false,
                visible_working: false,
                process_exited: false,
                observed_at: std::time::Instant::now(),
            })
            .expect("completion event should enqueue after first drain batch");
        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Idle);
        let latest = terminal
            .last_completed_turn()
            .expect("Working→Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Aborted,
            "Ctrl+C sent while app_tx was full must still record outcome=aborted"
        );
        assert_eq!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "Ctrl+C sent while app_tx was full must still record turn_origin=mine"
        );
    }

    #[tokio::test]
    async fn cross_workspace_pane_move_updates_direct_input_routing_and_reuses_target() {
        let mut app = test_app();
        let ws1 = Workspace::test_new("ws-move-src");
        let ws2 = Workspace::test_new("ws-move-dst");
        let src_pane = ws1.tabs[0].root_pane;
        let dst_ws_id = ws2.id.clone();
        app.state.workspaces = vec![ws1, ws2];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let src_terminal_id = app.state.workspaces[0]
            .pane_state(src_pane)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, _pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes
            .insert(src_terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let old_pane_id = app.public_pane_id(0, src_pane).unwrap();
        let before_target = registry
            .lookup_pane(&old_pane_id)
            .expect("source pane registered before move");

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "move-cross-ws".into(),
            method: crate::api::schema::Method::PaneMove(crate::api::schema::PaneMoveParams {
                pane_id: old_pane_id.clone(),
                destination: crate::api::schema::PaneMoveDestination::NewTab {
                    workspace_id: Some(dst_ws_id),
                    label: Some("moved".into()),
                },
                focus: true,
            }),
        });
        let parsed: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed["result"]["type"], "pane_move", "{parsed}");
        let new_pane_id = parsed["result"]["move_result"]["pane"]["pane_id"]
            .as_str()
            .expect("moved pane_id")
            .to_owned();
        assert_ne!(new_pane_id, old_pane_id);

        let moved_target = registry
            .lookup_pane(&new_pane_id)
            .expect("new cross-workspace public pane_id must be registered immediately");
        assert!(
            Arc::ptr_eq(&before_target, &moved_target),
            "cross-workspace pane move must reuse the runtime's existing DirectInputTarget"
        );
        let alias_target = registry
            .lookup_pane(&old_pane_id)
            .expect("old public pane_id alias must remain routed to the same target");
        assert!(Arc::ptr_eq(&before_target, &alias_target));
    }

    #[tokio::test]
    async fn batch_drain_preserves_turn_completion_before_later_direct_ctrl_c() {
        for saturate_queue in [false, true] {
            let mut app = test_app();
            let ws = Workspace::test_new("ws-batch-order");
            let pane_id = ws.tabs[0].root_pane;
            app.state.workspaces = vec![ws];
            app.state.ensure_test_terminals();
            app.state.active = Some(0);
            app.state.selected = 0;
            app.state.mode = Mode::Terminal;

            let terminal_id = app.state.workspaces[0]
                .pane_state(pane_id)
                .unwrap()
                .attached_terminal_id
                .clone();
            let (runtime, mut pty_rx) =
                crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
            app.terminal_runtimes.insert(terminal_id.clone(), runtime);

            let registry = crate::api::input_registry::DirectInputRegistry::new();
            app.set_direct_input_registry(Arc::clone(&registry));
            let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

            // Put the terminal in Working (origin = Other / agent-initiated).
            app.handle_internal_event(AppEvent::StateChanged {
                runtime_epoch: None,
                pane_id,
                agent: Some(Agent::Pi),
                state: AgentState::Working,
                visible_blocker: false,
                visible_working: false,
                process_exited: false,
                observed_at: std::time::Instant::now(),
            });
            assert_eq!(
                app.state.terminals.get(&terminal_id).unwrap().state,
                AgentState::Working
            );

            // Queue APP_EVENT_DRAIN_LIMIT (64) events BEFORE a Working->Idle
            // completion at position #65.
            for i in 0..APP_EVENT_DRAIN_LIMIT {
                app.event_tx
                    .try_send(AppEvent::UpdateReady {
                        version: format!("9.0.{i}"),
                        install_command: "herdr update".into(),
                    })
                    .unwrap();
            }
            app.event_tx
                .try_send(AppEvent::StateChanged {
                    runtime_epoch: None,
                    pane_id,
                    agent: Some(Agent::Pi),
                    state: AgentState::Idle,
                    visible_blocker: false,
                    visible_working: false,
                    process_exited: false,
                    observed_at: std::time::Instant::now(),
                })
                .unwrap();
            if saturate_queue {
                let remaining = APP_EVENT_CHANNEL_CAPACITY - APP_EVENT_DRAIN_LIMIT - 1;
                for i in 0..remaining {
                    app.event_tx
                        .try_send(AppEvent::UpdateReady {
                            version: format!("9.1.{i}"),
                            install_command: "herdr update".into(),
                        })
                        .unwrap();
                }
            }

            // Ctrl+C arrives AFTER the turn completion was already queued.
            let target = registry.lookup_pane(&public_pane_id).unwrap();
            target
                .send_text(
                    "\x03",
                    Some(crate::api::schema::InputSource::App),
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(
                pty_rx.try_recv().unwrap(),
                bytes::Bytes::from_static(b"\x03")
            );

            // Drain one capped batch (64 events; completion at #65 still queued),
            // then drain the rest.
            app.drain_internal_events();
            app.drain_all_internal_events();

            let terminal = app.state.terminals.get(&terminal_id).unwrap();
            assert_eq!(terminal.state, AgentState::Idle);
            let latest = terminal
                .last_completed_turn()
                .expect("Working->Idle must record a completed turn");
            assert_eq!(
                latest.outcome,
                crate::terminal::TurnOutcome::Completed,
                "late Ctrl+C after queued Working->Idle must not abort earlier turn (saturate={saturate_queue})"
            );
            assert_ne!(
                latest.turn_origin,
                Some(crate::terminal::TurnOrigin::Mine),
                "late Ctrl+C must not reattribute earlier turn to Mine (saturate={saturate_queue})"
            );
        }
    }

    #[tokio::test]
    async fn late_direct_input_meta_from_superseded_runtime_is_ignored_after_respawn() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-respawn-meta");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime_old, mut pty_rx_old) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes
            .insert(terminal_id.clone(), runtime_old);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        let old_target = registry.lookup_pane(&public_pane_id).unwrap();
        // Send Ctrl+C to old runtime (queues AppEvent::DirectInputMeta for old_target).
        old_target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            pty_rx_old.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        // Respawn: replace the runtime under the SAME TerminalId BEFORE old_target's metadata drains.
        let (runtime_new, _pty_rx_new) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.insert_terminal_runtime(terminal_id.clone(), runtime_new);

        // New runtime starts a Working turn.
        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        // Drain stale DirectInputMeta from old_target, then finish the new runtime's turn.
        app.drain_all_internal_events();
        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Idle,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        let latest = terminal
            .last_completed_turn()
            .expect("new runtime Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Completed,
            "stale DirectInputMeta from pre-respawn target must not abort replacement runtime's turn"
        );
        assert_ne!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "stale DirectInputMeta from pre-respawn target must not taint replacement runtime's turn origin"
        );
    }

    #[tokio::test]
    async fn overflowed_direct_ctrl_c_still_applies_before_later_completion_taking_freed_slot() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-overflow-freed-slot");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        // Saturate event_tx completely.
        for i in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("1.0.{i}"),
                    install_command: "herdr update".into(),
                })
                .unwrap();
        }

        // Ctrl+C is accepted while event_tx is full (wake cannot enter event_tx).
        let target = registry.lookup_pane(&public_pane_id).unwrap();
        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        // Pop ONE single event (NOT batch end!) so a slot opens, and immediately
        // enqueue a LATER-observed Working->Idle completion into that freed slot.
        let one = app.event_rx.try_recv_sequenced().unwrap();
        app.handle_sequenced_internal_event_with_render_impact(one);
        app.event_tx
            .try_send(AppEvent::StateChanged {
                runtime_epoch: None,
                pane_id,
                agent: Some(Agent::Pi),
                state: AgentState::Idle,
                visible_blocker: false,
                visible_working: false,
                process_exited: false,
                observed_at: std::time::Instant::now(),
            })
            .expect("later Working->Idle takes the single newly freed slot");

        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Idle);
        let latest = terminal
            .last_completed_turn()
            .expect("Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Aborted,
            "overflowed Ctrl+C must still apply before later-observed Working->Idle that took a freed slot"
        );
        assert_eq!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "overflowed Ctrl+C must still attribute turn_origin=mine before later completion"
        );
    }

    #[tokio::test]
    async fn earlier_direct_text_wake_does_not_deliver_later_ctrl_c_before_intervening_completion()
    {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-no-coalesce-across-completion");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        let target = registry.lookup_pane(&public_pane_id).unwrap();
        // 1) Ordinary non-aborting text queues the first DirectInputMeta wake (no overflow).
        target.send_text("a", None, None, None).unwrap();
        assert_eq!(pty_rx.try_recv().unwrap(), bytes::Bytes::from_static(b"a"));

        // 2) Working->Idle completion is observed and queued AFTER the first wake.
        app.event_tx
            .try_send(AppEvent::StateChanged {
                runtime_epoch: None,
                pane_id,
                agent: Some(Agent::Pi),
                state: AgentState::Idle,
                visible_blocker: false,
                visible_working: false,
                process_exited: false,
                observed_at: std::time::Instant::now(),
            })
            .unwrap();

        // 3) Owner Ctrl+C arrives AFTER Working->Idle was observed/queued, BEFORE the first wake drains.
        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Idle);
        let latest = terminal
            .last_completed_turn()
            .expect("Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Completed,
            "later Ctrl+C must not coalesce into earlier text wake and abort an already-completed turn"
        );
        assert_ne!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "later owner Ctrl+C must not reattribute an already-completed turn to Mine"
        );
    }

    #[tokio::test]
    async fn registry_replacement_under_full_event_channel_preserves_pending_direct_input_meta() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-registry-replace-full");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let old_registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&old_registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        // Saturate event_tx completely.
        for i in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("2.0.{i}"),
                    install_command: "herdr update".into(),
                })
                .unwrap();
        }

        // Send Ctrl+C while event_tx is full, then replace DirectInputRegistry
        // (simulating failed-handoff API server recovery) while event_tx is STILL full.
        let target = old_registry.lookup_pane(&public_pane_id).unwrap();
        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        let new_registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&new_registry));
        drop(target);
        drop(old_registry);

        // Drain space, then deliver Working->Idle completion.
        app.drain_internal_events();
        app.event_tx
            .try_send(AppEvent::StateChanged {
                runtime_epoch: None,
                pane_id,
                agent: Some(Agent::Pi),
                state: AgentState::Idle,
                visible_blocker: false,
                visible_working: false,
                process_exited: false,
                observed_at: std::time::Instant::now(),
            })
            .unwrap();
        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        let latest = terminal
            .last_completed_turn()
            .expect("Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Aborted,
            "pending direct-input metadata must survive registry replacement even when event_tx is full"
        );
        assert_eq!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "pending turn origin must survive registry replacement under full event_tx"
        );
    }

    #[tokio::test]
    async fn direct_ctrl_c_stamps_seq_and_publishes_atomically_before_idle_caused_by_bytes() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-atomic-ctrl-c-idle");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        let target = registry.lookup_pane(&public_pane_id).unwrap();
        let (idle_sent_tx, idle_sent_rx) = std::sync::mpsc::channel::<()>();
        // Pause sender right after `try_send_bytes` delivers Ctrl+C to the PTY,
        // until the PTY/detector thread observes those bytes and enqueues Idle.
        target.set_after_try_send_hook(move || {
            idle_sent_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("PTY thread should enqueue Idle after receiving Ctrl+C");
        });

        let event_tx = app.event_tx.clone();
        let pty_thread = std::thread::spawn(move || {
            let received = pty_rx.blocking_recv().expect("PTY receives Ctrl+C");
            assert_eq!(received, bytes::Bytes::from_static(b"\x03"));
            event_tx
                .try_send(AppEvent::StateChanged {
                    runtime_epoch: None,
                    pane_id,
                    agent: Some(Agent::Pi),
                    state: AgentState::Idle,
                    visible_blocker: false,
                    visible_working: false,
                    process_exited: false,
                    observed_at: std::time::Instant::now(),
                })
                .expect("Idle enqueues cleanly");
            idle_sent_tx.send(()).unwrap();
        });

        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        pty_thread.join().unwrap();

        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Idle);
        let latest = terminal
            .last_completed_turn()
            .expect("Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Aborted,
            "Ctrl+C must stamp seq before try_send_bytes so Idle caused by Ctrl+C always gets a higher seq"
        );
        assert_eq!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "Ctrl+C metadata must apply before Idle caused by Ctrl+C"
        );
    }

    #[tokio::test]
    async fn out_of_order_direct_input_meta_wake_never_drains_ahead_of_earlier_state_changed() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-causal-out-of-order");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        // Reserve an earlier order_seq (simulating a backpressured StateChanged
        // that stamped order_seq=N before awaiting channel capacity), then send
        // Ctrl+C (order_seq=N+1) so DirectInputMeta(N+1) enters event_rx AHEAD
        // of StateChanged(N), then enqueue StateChanged(N) behind it.
        let earlier_idle_seq = crate::events::next_app_event_order_seq();
        let target = registry.lookup_pane(&public_pane_id).unwrap();
        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        app.event_tx
            .try_send_with_seq(
                earlier_idle_seq,
                AppEvent::StateChanged {
                    runtime_epoch: None,
                    pane_id,
                    agent: Some(Agent::Pi),
                    state: AgentState::Idle,
                    visible_blocker: false,
                    visible_working: false,
                    process_exited: false,
                    observed_at: std::time::Instant::now(),
                },
            )
            .unwrap();

        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Idle);
        let latest = terminal
            .last_completed_turn()
            .expect("Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Completed,
            "DirectInputMeta(N+1) queued ahead of StateChanged(N) must not abort the earlier turn"
        );
        assert_ne!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "later owner Ctrl+C must not reattribute earlier StateChanged(N)"
        );
    }

    #[tokio::test]
    async fn backpressured_state_changed_dispatches_before_later_direct_ctrl_c_taking_freed_slot() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-backpressured-causal");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.mode = Mode::Terminal;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        let registry = crate::api::input_registry::DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        app.handle_internal_event(AppEvent::StateChanged {
            runtime_epoch: None,
            pane_id,
            agent: Some(Agent::Pi),
            state: AgentState::Working,
            visible_blocker: false,
            visible_working: false,
            process_exited: false,
            observed_at: std::time::Instant::now(),
        });

        // Saturate event_tx completely.
        for i in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::UpdateReady {
                    version: format!("8.0.{i}"),
                    install_command: "herdr update".into(),
                })
                .unwrap();
        }

        // Start a backpressured async `send` of StateChanged(Idle): it stamps
        // its order_seq and registers in `pending_sends` before awaiting space.
        let event_tx = app.event_tx.clone();
        let idle_task = tokio::spawn(async move {
            event_tx
                .send(AppEvent::StateChanged {
                    runtime_epoch: None,
                    pane_id,
                    agent: Some(Agent::Pi),
                    state: AgentState::Idle,
                    visible_blocker: false,
                    visible_working: false,
                    process_exited: false,
                    observed_at: std::time::Instant::now(),
                })
                .await
                .unwrap();
        });

        // Wait until the backpressured StateChanged has stamped & registered its seq.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while app.event_rx.min_pending_send_seq().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for backpressured StateChanged to register pending seq"
            );
            tokio::task::yield_now().await;
        }

        // Free channel space and immediately send a LATER Ctrl+C whose
        // DirectInputMeta wake races into the freed slot ahead of idle_task.
        app.drain_internal_events();
        let target = registry.lookup_pane(&public_pane_id).unwrap();
        target
            .send_text(
                "\x03",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x03")
        );

        // Even if we drain synchronously before idle_task completes, the later
        // Ctrl+C must be held back until StateChanged(Idle) lands and runs.
        app.drain_all_internal_events();
        idle_task.await.unwrap();
        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Idle);
        let latest = terminal
            .last_completed_turn()
            .expect("Working->Idle must record a completed turn");
        assert_eq!(
            latest.outcome,
            crate::terminal::TurnOutcome::Completed,
            "later Ctrl+C winning a freed slot must not abort an earlier backpressured StateChanged"
        );
        assert_ne!(
            latest.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "later owner Ctrl+C must not taint earlier backpressured StateChanged"
        );
    }

    #[tokio::test]
    async fn full_event_channel_preserves_causal_order_for_ordinary_and_prompt_attribution_before_working(
    ) {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-full-channel-attr");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, _pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let runtime_epoch = runtime.epoch();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);

        // Start in Idle with a previous owner origin so guest (`Other`) attribution
        // MUST run BEFORE StateChanged(Working) (since record_input_origin ignores
        // Other once a turn is already Working).
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
            terminal.record_input_origin(crate::terminal::TurnOrigin::Mine);
        }

        // Completely saturate app.event_tx.
        for _ in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::TerminalBell { pane_id, count: 1 })
                .expect("fill event channel");
        }
        assert!(app
            .event_tx
            .try_send(AppEvent::TerminalBell { pane_id, count: 1 })
            .is_err());

        // 1. Ordinary async attribution hook fires while channel is FULL.
        let (pending_ord, ord_hook) = crate::app::creation::PendingByteZeroAttribution::new(
            Arc::clone(&app.byte_zero_attribution_queue),
            app.event_tx.clone(),
            crate::app::creation::OrdinaryInputAttribution {
                terminal_id: terminal_id.clone(),
                runtime_epoch,
                composer_write: Some((crate::terminal::ComposerInputSource::Api, 5, true, false)),
                origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                    crate::terminal::TurnOrigin::Mine,
                )),
            },
        );
        pending_ord.finish(&mut app);
        ord_hook(
            crate::pty::actor::next_pty_write_seq(),
            crate::events::next_app_event_order_seq(),
        );

        // 2. Prompt byte-0 attribution fires right after (guest = Other) while channel is STILL FULL.
        let prompt_seq = crate::pty::actor::next_pty_write_seq();
        let watch = Arc::new(crate::terminal::PromptSubmitWatch::default());
        app.byte_zero_attribution_queue.push(
            prompt_seq,
            crate::app::creation::ByteZeroAttributionPayload::Prompt {
                terminal_id: terminal_id.clone(),
                runtime_epoch,
                attempt_id: "cmp-guest-full-ch".into(),
                baseline_content_seq: 9,
                origin: crate::terminal::TurnOrigin::Other,
                submit_watch: watch,
            },
            &app.event_tx,
        );

        // 3. Immediately afterward, agent detection sends StateChanged(Working)
        // on the full channel (backpressured send, stamped AFTER prompt byte-0).
        let working_tx = app.event_tx.clone();
        let working_task = tokio::spawn(async move {
            working_tx
                .send(AppEvent::StateChanged {
                    runtime_epoch: Some(runtime_epoch),
                    pane_id,
                    agent: Some(Agent::Pi),
                    state: AgentState::Working,
                    visible_blocker: false,
                    visible_working: true,
                    process_exited: false,
                    observed_at: std::time::Instant::now(),
                })
                .await
                .unwrap();
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while app.event_rx.min_pending_send_seq().is_none() {
            assert!(std::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }

        // Drain all events (making room for working_task to land and dispatch).
        app.drain_all_internal_events();
        working_task.await.unwrap();
        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Working);
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Other),
            "guest prompt attribution under full event channel must apply BEFORE StateChanged(Working)"
        );
        assert_eq!(
            terminal
                .composer_write
                .as_ref()
                .map(|w| w.attempt_id.as_str()),
            Some("cmp-guest-full-ch")
        );
    }

    #[tokio::test]
    async fn coalesced_direct_input_written_prefix_does_not_commit_pending_write_metadata() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-coalesce-receipts");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let handle = runtime.direct_input_handle();
        let content_seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(10));
        let target = crate::api::input_registry::DirectInputTarget::new(
            terminal_id.clone(),
            handle.clone(),
            app.event_tx.clone(),
            Arc::clone(&app.direct_input_meta_queue),
        );
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Pi), AgentState::Idle);

        // 1. Direct write A (guest / Other) writes byte 0 immediately.
        target
            .send_text("GUEST_A", None, None, None)
            .expect("direct write A succeeds");
        assert_eq!(
            pty_rx.recv().await.unwrap(),
            bytes::Bytes::from_static(b"GUEST_A")
        );

        // 2. Hold the PTY worker inside a gated submission so direct write B
        // (owner / Mine) is admitted while remaining unwritten (Pending).
        let (gate_entered_tx, gate_entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let hold_ack_rx = app
            .terminal_runtimes
            .get(&terminal_id)
            .unwrap()
            .queue_user_input_submission_guarded(
                bytes::Bytes::from_static(b"HOLD"),
                bytes::Bytes::new(),
                Duration::ZERO,
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: Some(Arc::new(move || {
                        let _ = gate_entered_tx.send(());
                        release_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(2))
                            .is_ok()
                    })),
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue holding submission");
        gate_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holding submission entered gate");

        content_seq.store(20, std::sync::atomic::Ordering::Release);
        target
            .send_text(
                "OWNER_B",
                Some(crate::api::schema::InputSource::App),
                None,
                None,
            )
            .expect("direct write B queued");

        // Drain while A is written and B is still unwritten: ONLY A's Other
        // attribution must commit; unwritten B's Mine origin must NOT commit yet!
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        {
            let terminal = app.state.terminals.get(&terminal_id).unwrap();
            assert_eq!(
                terminal.turn_origin,
                Some(crate::terminal::TurnOrigin::Other),
                "written guest write A must NOT commit unwritten owner write B's Mine origin"
            );
        }

        // Release HOLD so B reaches byte 0, then drain: now B's Mine origin commits.
        release_tx.send(()).unwrap();
        hold_ack_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .result
            .unwrap();
        assert_eq!(
            pty_rx.recv().await.unwrap(),
            bytes::Bytes::from_static(b"HOLD")
        );
        assert_eq!(
            pty_rx.recv().await.unwrap(),
            bytes::Bytes::from_static(b"OWNER_B")
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !app.byte_zero_attribution_queue.has_entries() {
            assert!(std::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "once owner write B reaches byte 0, its Mine origin must commit"
        );
    }

    #[tokio::test]
    async fn ordinary_attribution_from_superseded_runtime_is_ignored_after_respawn() {
        let mut app = test_app();
        let ws = Workspace::test_new("ws-ordinary-respawn");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime_old, _pty_rx_old) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let old_epoch = runtime_old.epoch();
        app.terminal_runtimes
            .insert(terminal_id.clone(), runtime_old);
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Pi), AgentState::Idle);

        // Queue an async ordinary attribution bound to `old_epoch`.
        let (pending, hook) = crate::app::creation::PendingByteZeroAttribution::new(
            Arc::clone(&app.byte_zero_attribution_queue),
            app.event_tx.clone(),
            crate::app::creation::OrdinaryInputAttribution {
                terminal_id: terminal_id.clone(),
                runtime_epoch: old_epoch,
                composer_write: Some((
                    crate::terminal::ComposerInputSource::Human,
                    77,
                    true,
                    false,
                )),
                origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                    crate::terminal::TurnOrigin::Mine,
                )),
            },
        );
        pending.finish(&mut app);

        // Respawn: replace the runtime under the SAME TerminalId BEFORE old PTY's byte-0 fires.
        let (runtime_new, _pty_rx_new) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        assert_ne!(runtime_new.epoch(), old_epoch);
        app.insert_terminal_runtime(terminal_id.clone(), runtime_new);

        // Old PTY's late byte-0 hook fires and drains.
        hook(
            crate::pty::actor::next_pty_write_seq(),
            crate::events::next_app_event_order_seq(),
        );
        app.drain_all_internal_events();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.turn_origin, None,
            "stale ordinary attribution from superseded PTY runtime must NOT taint replacement runtime"
        );
        assert!(
            terminal.composer_write.is_none(),
            "stale ordinary composer_write from superseded PTY runtime must be discarded"
        );
    }

    #[tokio::test]
    async fn direct_input_enqueued_before_prompt_byte_zero_does_not_suppress_earlier_prompt_attribution(
    ) {
        // Repro for R3 P1 #2: Queue owner prompt A (write_seq=1) behind a
        // pre-write gate, enqueue guest direct input B (write_seq=2) BEFORE A
        // writes byte 0, then let BOTH write before App drains. App must apply
        // A (write_seq=1, Mine) BEFORE B (write_seq=2, Other) so turn stays Mine.
        let mut app = test_app();
        let ws = Workspace::test_new("ws-direct-vs-prompt-order");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, mut pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let runtime_epoch = runtime.epoch();
        let handle = runtime.direct_input_handle();
        let direct_target = crate::api::input_registry::DirectInputTarget::new(
            terminal_id.clone(),
            handle,
            app.event_tx.clone(),
            Arc::clone(&app.direct_input_meta_queue),
        );
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Pi), AgentState::Working);
            terminal.turn_origin = Some(crate::terminal::TurnOrigin::Other);
        }

        // Gate prompt A's byte-0 write so direct input B can be enqueued BEFORE A writes.
        let (gate_entered_tx, gate_entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_a_tx, release_a_rx) = std::sync::mpsc::channel::<()>();
        let release_a_rx = std::sync::Mutex::new(release_a_rx);
        let attribution_queue = Arc::clone(&app.byte_zero_attribution_queue);
        let event_tx_for_a = app.event_tx.clone();
        let tid_for_a = terminal_id.clone();
        let watch_a = Arc::new(crate::terminal::PromptSubmitWatch::default());
        let watch_a_hook = Arc::clone(&watch_a);
        let guard_a = crate::pty::actor::SubmissionGuard {
            before_text: Some(Arc::new(move || {
                let _ = gate_entered_tx.send(());
                release_a_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .is_ok()
            })),
            on_first_byte_written: Some(Box::new(move |write_seq, order_seq| {
                attribution_queue.push_with_seq(
                    order_seq,
                    write_seq,
                    crate::app::creation::ByteZeroAttributionPayload::Prompt {
                        terminal_id: tid_for_a,
                        runtime_epoch,
                        attempt_id: "cmp-owner-p1-2".into(),
                        baseline_content_seq: 1,
                        origin: crate::terminal::TurnOrigin::Mine,
                        submit_watch: watch_a_hook,
                    },
                    &event_tx_for_a,
                );
            })),
            occupant_unchanged: Arc::new(|| true),
            watch: Some(Arc::clone(&watch_a)),
        };

        let ack_rx = app
            .terminal_runtimes
            .get(&terminal_id)
            .unwrap()
            .queue_user_input_submission_guarded(
                bytes::Bytes::from_static(b"OWNER_PROMPT_A"),
                bytes::Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                Some(guard_a),
            )
            .expect("queue prompt A");
        gate_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("prompt A entered pre-text gate");

        // Enqueue guest direct input B BEFORE prompt A writes byte 0!
        direct_target
            .send_text("GUEST_B", None, None, None)
            .expect("enqueue guest direct input B");

        // Release prompt A and wait for BOTH A and B to reach the PTY channel.
        release_a_tx.send(()).unwrap();
        let ack = ack_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("prompt A ack");
        ack.result.expect("prompt A wrote");
        assert_eq!(
            pty_rx.recv().await.unwrap(),
            bytes::Bytes::from_static(b"OWNER_PROMPT_A")
        );
        assert_eq!(
            pty_rx.recv().await.unwrap(),
            bytes::Bytes::from_static(b"\r")
        );
        assert_eq!(
            pty_rx.recv().await.unwrap(),
            bytes::Bytes::from_static(b"GUEST_B")
        );

        // Drain all internal events and attributions in App.
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "guest direct input B enqueued before owner prompt A wrote byte 0 must NOT suppress A's Mine attribution"
        );
    }

    #[tokio::test]
    async fn fast_ordinary_write_does_not_bypass_earlier_retained_prompt_attribution() {
        // Repro for R3 P1 #3: Owner prompt A (write_seq=1) is retained in
        // ByteZeroAttributionQueue. A fast ordinary write B (write_seq=2,
        // composer_write=None, e.g. attached keystrokes) fires its byte-0 hook
        // BEFORE PendingByteZeroAttribution::finish(&mut app). `finish` must
        // NOT bypass retained prompt A and advance the watermark past write_seq=1.
        let mut app = test_app();
        let ws = Workspace::test_new("ws-fast-ordinary-vs-prompt");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, _pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let runtime_epoch = runtime.epoch();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Pi), AgentState::Working);
            terminal.turn_origin = Some(crate::terminal::TurnOrigin::Other);
        }

        // 1. Owner prompt A wrote byte 0 (seq_a) and is retained in ByteZeroAttributionQueue.
        let seq_a = crate::pty::actor::next_pty_write_seq();
        let watch_a = Arc::new(crate::terminal::PromptSubmitWatch::default());
        app.byte_zero_attribution_queue.push(
            seq_a,
            crate::app::creation::ByteZeroAttributionPayload::Prompt {
                terminal_id: terminal_id.clone(),
                runtime_epoch,
                attempt_id: "cmp-owner-p1-3".into(),
                baseline_content_seq: 5,
                origin: crate::terminal::TurnOrigin::Mine,
                submit_watch: watch_a,
            },
            &app.event_tx,
        );

        // 2. Fast ordinary write B (seq_b > seq_a, composer_write: None) fires BEFORE finish().
        let seq_b = crate::pty::actor::next_pty_write_seq();
        assert!(seq_a < seq_b);
        let (pending_b, hook_b) = crate::app::creation::PendingByteZeroAttribution::new(
            Arc::clone(&app.byte_zero_attribution_queue),
            app.event_tx.clone(),
            crate::app::creation::OrdinaryInputAttribution {
                terminal_id: terminal_id.clone(),
                runtime_epoch,
                composer_write: None,
                origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                    crate::terminal::TurnOrigin::Other,
                )),
            },
        );
        hook_b(seq_b, crate::events::next_app_event_order_seq());
        pending_b.finish(&mut app);

        // 3. Drain all internal events.
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "fast ordinary write B must NOT bypass earlier retained owner prompt A"
        );
        assert_eq!(
            terminal
                .composer_write
                .as_ref()
                .map(|w| w.attempt_id.as_str()),
            Some("cmp-owner-p1-3"),
            "earlier retained owner prompt A's composer_write must NOT be suppressed by fast ordinary write B"
        );
    }

    #[tokio::test]
    async fn api_report_agent_drains_retained_guest_prompt_attribution_despite_pending_channel_send(
    ) {
        // Repro for R3 P2 #5: An unrelated earlier `event_tx.send().await` is
        // pending on a saturated channel (setting `min_pending_send_seq`), while
        // a guest prompt has ALREADY written byte 0 into ByteZeroAttributionQueue
        // with a higher `order_seq`. When `pane.report_agent(Working)` arrives
        // via API dispatch, it MUST drain the already-written guest prompt
        // attribution first so the turn is attributed to `Other` (not `Mine`).
        let mut app = test_app();
        let ws = Workspace::test_new("ws-api-report-vs-pending-send");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, _pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let runtime_epoch = runtime.epoch();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
            terminal.record_input_origin(crate::terminal::TurnOrigin::Mine);
        }
        let public_pane_id = app.public_pane_id(0, pane_id).expect("public pane id");

        // 1. Saturate event_tx and park an unrelated pending send().await so
        // `event_rx.min_pending_send_seq()` is Some(pending_seq).
        for _ in 0..APP_EVENT_CHANNEL_CAPACITY {
            app.event_tx
                .try_send(AppEvent::TerminalBell { pane_id, count: 1 })
                .expect("fill event channel");
        }
        let bell_tx = app.event_tx.clone();
        let pending_send_task = tokio::spawn(async move {
            let _ = bell_tx
                .send(AppEvent::TerminalBell { pane_id, count: 1 })
                .await;
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while app.event_rx.min_pending_send_seq().is_none() {
            assert!(std::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }

        // 2. Guest prompt writes byte 0 AFTER the unrelated pending send was stamped.
        let guest_seq = crate::pty::actor::next_pty_write_seq();
        let watch = Arc::new(crate::terminal::PromptSubmitWatch::default());
        app.byte_zero_attribution_queue.push(
            guest_seq,
            crate::app::creation::ByteZeroAttributionPayload::Prompt {
                terminal_id: terminal_id.clone(),
                runtime_epoch,
                attempt_id: "cmp-guest-p2-5".into(),
                baseline_content_seq: 12,
                origin: crate::terminal::TurnOrigin::Other,
                submit_watch: watch,
            },
            &app.event_tx,
        );

        // Drain the queued TerminalBells while keeping `pending_send_task`
        // (or another pending send) NOT yet resolved? Actually as soon as we
        // drain `event_rx`, `pending_send_task` can complete — so instead keep
        // the channel full and call `handle_api_request_after_internal_events_drained`
        // directly (matching HeadlessServer when an API request runs while a
        // pending send is still parked!).
        assert!(app.event_rx.min_pending_send_seq().is_some());
        let response =
            app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
                id: "report-working".into(),
                method: crate::api::schema::Method::PaneReportAgent(
                    crate::api::schema::PaneReportAgentParams {
                        pane_id: public_pane_id,
                        source: "hook".into(),
                        agent: "pi".into(),
                        state: crate::api::schema::PaneAgentState::Working,
                        message: None,
                        seq: Some(1),
                        agent_session_id: None,
                        agent_session_path: None,
                        agent_session_cursor: None,
                        agent_process_pid: None,
                        resume_argv: None,
                        background_jobs: None,
                        compacting: None,
                        stop_reason: None,
                        provider_wait: None,
                        setup_required: None,
                        provider_reset_unix_ms: None,
                        heartbeat: false,
                    },
                ),
            });
        let parsed: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert!(
            parsed.get("error").is_none(),
            "pane.report_agent should succeed: {parsed}"
        );

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Working);
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Other),
            "pane.report_agent(Working) must drain already-written guest prompt attribution even while an unrelated channel send is pending"
        );
        assert_eq!(
            terminal
                .composer_write
                .as_ref()
                .map(|w| w.attempt_id.as_str()),
            Some("cmp-guest-p2-5")
        );

        // Clean up background task.
        app.drain_all_internal_events();
        let _ = pending_send_task.await;
    }

    #[tokio::test]
    async fn fast_ordinary_hook_publishes_at_byte_zero_before_later_direct_write_drains() {
        // Repro for R4 P1 #1: Ordinary owner write A (write_seq = seq_a, Mine)
        // fires its byte-0 hook BEFORE `finish(&mut app)`. While `finish` has
        // not yet run, a later guest direct write B (write_seq = seq_b > seq_a,
        // Other) publishes and App drains. Because A must publish directly in
        // the byte-0 hook (not deferred in `finish`), A MUST be drained BEFORE
        // B advances `last_prompt_write_seq` past `seq_a`, so the active turn
        // stays `Mine`.
        let mut app = test_app();
        let ws = Workspace::test_new("ws-fast-ordinary-before-direct");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, _pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let runtime_epoch = runtime.epoch();
        let handle = runtime.direct_input_handle();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Pi), AgentState::Working);
            terminal.turn_origin = Some(crate::terminal::TurnOrigin::Other);
        }

        // 1. Ordinary owner write A fires byte 0 (seq_a) BEFORE `finish()`.
        let seq_a = crate::pty::actor::next_pty_write_seq();
        let (pending_a, hook_a) = crate::app::creation::PendingByteZeroAttribution::new(
            Arc::clone(&app.byte_zero_attribution_queue),
            app.event_tx.clone(),
            crate::app::creation::OrdinaryInputAttribution {
                terminal_id: terminal_id.clone(),
                runtime_epoch,
                composer_write: None,
                origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                    crate::terminal::TurnOrigin::Mine,
                )),
            },
        );
        hook_a(seq_a, crate::events::next_app_event_order_seq());

        // 2. Later guest direct write B (seq_b > seq_a) publishes and App drains
        // BEFORE `pending_a.finish(&mut app)` runs.
        let seq_b = crate::pty::actor::next_pty_write_seq();
        assert!(seq_a < seq_b);
        app.byte_zero_attribution_queue.push(
            seq_b,
            crate::app::creation::ByteZeroAttributionPayload::Ordinary {
                terminal_id: terminal_id.clone(),
                runtime_epoch: None,
                direct_handle: Some(handle),
                composer_write: Some((crate::terminal::ComposerInputSource::Api, 2, true, false)),
                origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                    crate::terminal::TurnOrigin::Other,
                )),
                _receipt_permit: None,
            },
            &app.event_tx,
        );
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        // 3. `pending_a.finish(&mut app)` runs after the drain.
        pending_a.finish(&mut app);
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "ordinary owner byte-0 hook must publish immediately so later guest direct write cannot discard it"
        );
        assert_eq!(terminal.last_prompt_write_seq, seq_b);
    }

    #[tokio::test]
    async fn api_read_does_not_overtake_earlier_queued_same_pane_lifecycle_event() {
        // Repro for R4 P2 #5: An earlier `StateChanged(Working)` event for the
        // same pane is queued in `event_rx` BEFORE a later guest direct write
        // enters `ByteZeroAttributionQueue`. A read-only API call (`agent.get`)
        // MUST NOT drain the later guest receipt ahead of the queued
        // `StateChanged(Working)` event; once `event_rx` drains in causal
        // order, the turn started by the owner stays `Mine`.
        let mut app = test_app();
        let ws = Workspace::test_new("ws-api-read-vs-lifecycle");
        let pane_id = ws.tabs[0].root_pane;
        app.state.workspaces = vec![ws];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime, _pty_rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 8);
        let runtime_epoch = runtime.epoch();
        let handle = runtime.direct_input_handle();
        app.terminal_runtimes.insert(terminal_id.clone(), runtime);
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
            terminal.record_input_origin(crate::terminal::TurnOrigin::Mine);
        }
        let public_pane_id = app.public_pane_id(0, pane_id).expect("public pane id");

        // 1. Earlier same-pane `StateChanged(Working)` enters `event_rx`.
        app.event_tx
            .try_send(AppEvent::StateChanged {
                runtime_epoch: Some(runtime_epoch),
                pane_id,
                agent: Some(Agent::Pi),
                state: AgentState::Working,
                visible_blocker: false,
                visible_working: true,
                process_exited: false,
                observed_at: std::time::Instant::now(),
            })
            .expect("queue StateChanged(Working)");

        // 2. Later guest write enters `ByteZeroAttributionQueue` with a higher order_seq.
        let guest_seq = crate::pty::actor::next_pty_write_seq();
        app.byte_zero_attribution_queue.push(
            guest_seq,
            crate::app::creation::ByteZeroAttributionPayload::Ordinary {
                terminal_id: terminal_id.clone(),
                runtime_epoch: None,
                direct_handle: Some(handle),
                composer_write: Some((crate::terminal::ComposerInputSource::Api, 3, true, false)),
                origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                    crate::terminal::TurnOrigin::Other,
                )),
                _receipt_permit: None,
            },
            &app.event_tx,
        );

        // 3. A read-only API call runs before `event_rx` drains `StateChanged(Working)`.
        let _ = app.handle_api_request_after_internal_events_drained(crate::api::schema::Request {
            id: "read-only-agent-get".into(),
            method: crate::api::schema::Method::AgentGet(crate::api::schema::AgentTarget {
                target: public_pane_id,
            }),
        });
        assert_eq!(
            app.state.terminals.get(&terminal_id).unwrap().turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "read-only API call must NOT drain later guest receipt ahead of queued StateChanged(Working)"
        );

        // 4. Now drain internal events in causal order: `StateChanged(Working)`
        // transitions the pane to Working while `turn_origin == Mine`, and the
        // later guest receipt arriving while Working cannot overwrite `Mine`.
        app.drain_all_internal_events();
        app.flush_pending_direct_input_meta();

        let terminal = app.state.terminals.get(&terminal_id).unwrap();
        assert_eq!(terminal.state, AgentState::Working);
        assert_eq!(
            terminal.turn_origin,
            Some(crate::terminal::TurnOrigin::Mine),
            "later guest write must not overwrite owner turn started by earlier queued StateChanged(Working)"
        );
    }
}
