use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::api::client::{ApiClient, ApiClientError};
use crate::api::schema::{Method, Request, ServerCapabilities};

macro_rules! print {
    ($($arg:tt)*) => {{
        crate::platform::begin_cli_output();
        std::print!($($arg)*);
    }};
}

macro_rules! println {
    ($($arg:tt)*) => {{
        crate::platform::begin_cli_output();
        std::println!($($arg)*);
    }};
}

mod accounts;
pub(crate) mod agent;
mod api;
mod completion;
mod fence;
mod gram;
mod guest;
mod integration;
mod machine;
mod machine_federation;
pub(crate) mod notification;
mod owner_access;
mod pair;
mod pair_qr;
pub(crate) mod pane;
pub(crate) mod plugin;
pub(crate) mod projection;
mod protocol_guard;
mod server;
mod server_not_running;
mod show;
mod spec;
mod status;
mod stop_guard;
pub(crate) mod tab;
mod target;
mod title;
mod workspace;
pub(crate) mod workspace_bindings;
pub(crate) mod worktree;

fn terminal_session_observe_usage() -> String {
    format!(
        "usage: {} terminal session observe <target> [--cols N] [--rows N]",
        crate::brand::cli_name()
    )
}

fn terminal_session_control_usage() -> String {
    format!(
        "usage: {} terminal session control <target> [--takeover] [--cols N] [--rows N]",
        crate::brand::cli_name()
    )
}

pub(crate) fn agent_help_footer() -> String {
    let cli = crate::brand::cli_name();
    format!(
        "Are you an AI? Use these resources ONLY IF your task specifically asks you to:\n\
         \x20 Control {} panes, agents, or workspaces:\n\
         \x20   SKIP if a {} skill is already in your context. Otherwise run: {cli} --skill\n\
         \x20 Help a human understand or set up {}, or debug a problem with it:\n\
         \x20   read the source and docs: https://github.com/herdrdev/herdr",
        crate::brand::PRODUCT_NAME,
        crate::brand::PRODUCT_NAME,
        crate::brand::PRODUCT_NAME,
    )
}

pub(crate) fn parse_token_assignment(raw: &str) -> Result<(String, Option<String>), String> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err("token must use NAME=VALUE".into());
    };
    if key.is_empty() {
        return Err("token name must not be empty".into());
    }
    Ok((key.to_string(), Some(value.to_string())))
}

pub(crate) fn parse_env_assignment(raw: &str) -> Result<(String, String), String> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err("env must use KEY=VALUE".into());
    };
    if key.is_empty() {
        return Err("env key must not be empty".into());
    }
    if key.contains('\0') || value.contains('\0') {
        return Err("env must not contain NUL bytes".into());
    }
    Ok((key.to_string(), value.to_string()))
}

pub enum CommandOutcome {
    Handled(i32),
    NotCli,
}

pub(super) fn print_read_response(response: &serde_json::Value) -> std::io::Result<i32> {
    if response.get("error").is_some() {
        eprintln!("{response}");
        return Ok(1);
    }
    if let Some(text) = response["result"]["read"]["text"].as_str() {
        print!("{text}");
    }
    Ok(0)
}

pub(crate) fn maybe_run_machine(args: &[String]) -> Option<std::io::Result<CommandOutcome>> {
    target::maybe_run(args)
}

pub fn maybe_run(args: &[String]) -> std::io::Result<CommandOutcome> {
    let Some(command) = args.get(1).map(|arg| arg.as_str()) else {
        return Ok(CommandOutcome::NotCli);
    };

    if spec::print_requested_help(args)? {
        return Ok(CommandOutcome::Handled(0));
    }

    if args.len() == 2 {
        if let Some(group) = api_group(command) {
            eprintln!("{}", projection::group_commands(&group));
            return Ok(CommandOutcome::Handled(2));
        }
    }

    let exit_code = match command {
        "server" => {
            let Some(exit_code) = server::run_server_command(&args[2..])? else {
                return Ok(CommandOutcome::NotCli);
            };
            exit_code
        }
        "api" => api::run_api_command(&args[2..])?,
        "accounts" => accounts::run_accounts_command(&args[2..])?,
        "status" => status::run_status_command(&args[2..])?,
        "completion" | "completions" => completion::run_completion_command(&args[2..])?,
        "config" => run_config_command(&args[2..])?,
        "channel" => run_channel_command(&args[2..])?,
        "machine" => machine::run_machine_command(&args[2..])?,
        "workspace" => workspace::run_workspace_command(&args[2..])?,
        "worktree" => worktree::run_worktree_command(&args[2..])?,
        "tab" => tab::run_tab_command(&args[2..])?,
        "notification" => notification::run_notification_command(&args[2..])?,
        "gram" => gram::run_gram_command(&args[2..])?,
        "guest" => guest::run_guest_command(&args[2..])?,
        "owner-access" => owner_access::run_owner_access_command(&args[2..])?,
        "agent" => agent::run_agent_command(&args[2..])?,
        "fence" => fence::run_fence_command(&args[2..])?,
        "terminal" => run_terminal_command(&args[2..])?,
        "pair" => pair::run_pair_command(&args[2..])?,
        "pane" => pane::run_pane_command(&args[2..])?,
        "show" => show::run_show_command(&args[2..])?,
        "plugin" => plugin::run_plugin_command(&args[2..])?,
        "integration" => integration::run_integration_command(&args[2..])?,
        "session" => run_session_command(&args[2..])?,
        _ => return Ok(CommandOutcome::NotCli),
    };

    Ok(CommandOutcome::Handled(exit_code))
}

/// API-backed command groups, which list their commands when run without one.
fn api_group(name: &str) -> Option<clap::Command> {
    Some(match name {
        "workspace" => workspace_bindings::command(),
        "worktree" => worktree::command(),
        "tab" => tab::command(),
        "notification" => notification::command(),
        "agent" => agent::command(),
        "pane" => pane::command(),
        "plugin" => plugin::command(),
        _ => return None,
    })
}

fn run_channel_command(args: &[String]) -> std::io::Result<i32> {
    match args.first().map(|arg| arg.as_str()) {
        Some("set") => channel_set(&args[1..]),
        Some("show") if args.len() == 1 => {
            let config = crate::config::Config::load().config;
            println!("{}", config.update.channel.as_str());
            Ok(0)
        }
        Some("help" | "--help" | "-h") => {
            print_channel_help();
            Ok(0)
        }
        _ => {
            print_channel_help();
            Ok(2)
        }
    }
}

fn channel_set(args: &[String]) -> std::io::Result<i32> {
    let Some(channel) = parse_channel_set_arg(args) else {
        eprintln!(
            "usage: {} channel set <stable|preview>",
            crate::brand::cli_name()
        );
        return Ok(2);
    };

    if let Some(reason) = channel_set_rejection(
        channel,
        crate::update::preview_channel_rejection_for_current_install(),
    ) {
        eprintln!("{reason}.");
        return Ok(1);
    }

    let path = crate::config::config_path();
    let content = if path.exists() {
        std::fs::read_to_string(&path)?
    } else {
        String::new()
    };
    if let Err(err) = content.parse::<toml::Value>() {
        eprintln!(
            "config file at {} is invalid TOML: {err}. Fix it before changing the update channel.",
            path.display()
        );
        return Ok(1);
    }

    let updated = crate::config::upsert_section_value(
        &content,
        "update",
        "channel",
        &format!("\"{channel}\""),
    );
    if let Err(err) = updated.parse::<toml::Value>() {
        eprintln!(
            "changing the update channel would make {} invalid TOML: {err}; leaving config unchanged",
            path.display()
        );
        return Ok(1);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, updated)?;
    println!(
        "{} update channel set to {channel} in {}.",
        crate::brand::PRODUCT_NAME,
        path.display()
    );

    match channel_set_install_action(
        crate::update::package_manager_channel_update_guidance_for_current_install(),
    ) {
        ChannelSetInstallAction::PrintGuidance(guidance) => {
            println!("{guidance}");
            return Ok(0);
        }
        ChannelSetInstallAction::RunSelfUpdate => {}
    }

    crate::platform::end_cli_output();
    if let Err(err) = crate::update::self_update(crate::update::SelfUpdateOptions::default()) {
        eprintln!("update failed: {err}");
        eprintln!("Run `{} update` to retry.", crate::brand::cli_name());
        return Ok(1);
    }

    Ok(0)
}

fn parse_channel_set_arg(args: &[String]) -> Option<&str> {
    let channel = args.first().map(|arg| arg.as_str())?;
    if args.len() == 1 && matches!(channel, "stable" | "preview") {
        Some(channel)
    } else {
        None
    }
}

/// Refuse before persisting a channel the update will not follow: HerdrUp publishes
/// no stable channel, so writing `stable` would only make every later update refuse.
fn channel_set_rejection(channel: &str, install_rejection: Option<&'static str>) -> Option<String> {
    if channel == "stable" {
        return Some(crate::update::stable_channel_refusal());
    }

    install_rejection.map(str::to_string)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelSetInstallAction {
    RunSelfUpdate,
    PrintGuidance(&'static str),
}

fn channel_set_install_action(
    package_manager_guidance: Option<&'static str>,
) -> ChannelSetInstallAction {
    match package_manager_guidance {
        Some(guidance) => ChannelSetInstallAction::PrintGuidance(guidance),
        None => ChannelSetInstallAction::RunSelfUpdate,
    }
}

fn print_channel_help() {
    let cli = crate::brand::cli_name();
    eprintln!("{cli} channel commands:");
    eprintln!("  {cli} channel show                  print the configured update channel");
    eprintln!("  {cli} channel set <stable|preview>  choose the update channel");
}

fn run_config_command(args: &[String]) -> std::io::Result<i32> {
    let Some(subcommand) = args.first().map(|arg| arg.as_str()) else {
        print_config_help();
        return Ok(2);
    };

    match subcommand {
        "check" => config_check(&args[1..]),
        "reset-keys" => config_reset_keys(&args[1..]),
        "help" | "--help" | "-h" => {
            print_config_help();
            Ok(0)
        }
        _ => {
            print_config_help();
            Ok(2)
        }
    }
}

fn config_check(args: &[String]) -> std::io::Result<i32> {
    let cli = crate::brand::cli_name();
    match args {
        [] => {}
        [flag] if matches!(flag.as_str(), "help" | "--help" | "-h") => {
            eprintln!("usage: {cli} config check");
            return Ok(0);
        }
        _ => {
            eprintln!("usage: {cli} config check");
            return Ok(2);
        }
    }

    let diagnostics = crate::config::Config::load().diagnostics;
    if diagnostics.is_empty() {
        println!("config: ok");
    } else {
        println!("config: issues found");
        for diagnostic in &diagnostics {
            println!("{diagnostic}");
        }
    }

    Ok(i32::from(!diagnostics.is_empty()))
}

fn config_reset_keys(args: &[String]) -> std::io::Result<i32> {
    if !args.is_empty() {
        eprintln!("usage: {} config reset-keys", crate::brand::cli_name());
        return Ok(2);
    }

    let path = crate::config::config_path();
    if !path.exists() {
        println!(
            "No config file found at {}. Built-in v2 keybindings already apply.",
            path.display()
        );
        return Ok(0);
    }

    let content = std::fs::read_to_string(&path)?;
    let parsed = match content.parse::<toml::Value>() {
        Ok(value) => value,
        Err(err) => {
            eprintln!(
                "config file at {} is invalid TOML: {err}. Fix it manually or move it aside to use defaults.",
                path.display()
            );
            return Ok(1);
        }
    };
    let Some(table) = parsed.as_table() else {
        eprintln!(
            "config file at {} is invalid TOML: top-level config must be a table.",
            path.display()
        );
        return Ok(1);
    };

    if !table.contains_key("keys") {
        println!(
            "No [keys] config found in {}. Built-in v2 keybindings already apply.",
            path.display()
        );
        return Ok(0);
    }

    let (updated, removed) = crate::config::remove_keybinding_config_sections(&content);
    if !removed {
        eprintln!(
            "could not safely remove keybinding config from {} without rewriting comments; edit the file manually or remove the top-level keys setting.",
            path.display()
        );
        return Ok(1);
    }
    if let Err(err) = updated.parse::<toml::Value>() {
        eprintln!(
            "removing keybinding config would make {} invalid TOML: {err}; leaving config unchanged",
            path.display()
        );
        return Ok(1);
    }

    let backup_path = key_config_backup_path(&path);
    std::fs::copy(&path, &backup_path)?;
    std::fs::write(&path, updated)?;

    println!("Created backup: {}", backup_path.display());
    println!(
        "Removed [keys], [keys.indexed], and [[keys.command]] from {}.",
        path.display()
    );
    println!(
        "Built-in v2 keybindings will apply after {} restarts or reloads config.",
        crate::brand::PRODUCT_NAME
    );
    println!(
        "If a {} server is running, run `{} server reload-config` to apply this now.",
        crate::brand::PRODUCT_NAME,
        crate::brand::cli_name()
    );
    println!(
        "To restore: cp {} {}",
        backup_path.display(),
        path.display()
    );
    Ok(0)
}

fn key_config_backup_path(path: &std::path::Path) -> std::path::PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.toml");
    path.with_file_name(format!("{file_name}.bak-keybind-v2-{timestamp}"))
}

fn run_terminal_command(args: &[String]) -> std::io::Result<i32> {
    let Some(subcommand) = args.first().map(|arg| arg.as_str()) else {
        print_terminal_help();
        return Ok(2);
    };

    match subcommand {
        "attach" => terminal_attach(&args[1..]),
        "session" => terminal_session(&args[1..]),
        "title" => terminal_title(&args[1..]),
        "help" | "--help" | "-h" => {
            print_terminal_help();
            Ok(0)
        }
        _ => {
            print_terminal_help();
            Ok(2)
        }
    }
}

fn run_session_command(args: &[String]) -> std::io::Result<i32> {
    let Some(subcommand) = args.first().map(|arg| arg.as_str()) else {
        print_session_help();
        return Ok(2);
    };

    match subcommand {
        "list" => session_list(&args[1..]),
        "attach" => session_attach_help(&args[1..]),
        "stop" => session_stop(&args[1..]),
        "delete" => session_delete(&args[1..]),
        "help" | "--help" | "-h" => {
            print_session_help();
            Ok(0)
        }
        _ => {
            print_session_help();
            Ok(2)
        }
    }
}

fn session_attach_help(args: &[String]) -> std::io::Result<i32> {
    let cli = crate::brand::cli_name();
    if matches!(
        args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        eprintln!("usage: {cli} session attach <name>");
        return Ok(0);
    }
    eprintln!("usage: {cli} session attach <name>");
    Ok(2)
}

fn session_list(args: &[String]) -> std::io::Result<i32> {
    let usage = format!("usage: {} session list [--json]", crate::brand::cli_name());
    let json = match parse_session_json_only(args, &usage) {
        Ok(json) => json,
        Err(code) => return Ok(code),
    };

    let sessions = crate::session::list_sessions()?;
    if json {
        _print_json(&serde_json::json!({
            "sessions": sessions,
        }));
    } else {
        print_session_table(&sessions);
    }
    Ok(0)
}

fn session_stop_usage() -> String {
    format!(
        "usage: {} session stop <name> [--json] [--force] [--timeout <MS>]",
        crate::brand::cli_name()
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionStopOptions {
    name: String,
    json: bool,
    force: bool,
    timeout: std::time::Duration,
}

fn parse_session_stop_args(args: &[String]) -> Result<SessionStopOptions, String> {
    let mut name = None;
    let mut json = false;
    let mut force = false;
    let mut timeout = crate::session::STOP_WAIT_TIMEOUT;
    let mut options_ended = false;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        if !options_ended && arg == "--" {
            options_ended = true;
            index += 1;
            continue;
        }
        if !options_ended && arg == "--json" {
            json = true;
            index += 1;
            continue;
        }
        if !options_ended && arg == "--force" {
            force = true;
            index += 1;
            continue;
        }
        if !options_ended && arg == "--timeout" {
            let Some(value) = args.get(index + 1) else {
                return Err("missing value for --timeout".to_string());
            };
            let timeout_ms = parse_u64_flag("--timeout", value).map_err(|err| err.to_string())?;
            timeout = crate::session::validate_stop_timeout_ms(timeout_ms)?;
            index += 2;
            continue;
        }
        if !options_ended {
            if let Some(value) = arg.strip_prefix("--timeout=") {
                let timeout_ms =
                    parse_u64_flag("--timeout", value).map_err(|err| err.to_string())?;
                timeout = crate::session::validate_stop_timeout_ms(timeout_ms)?;
                index += 1;
                continue;
            }
        }
        if name.is_none() {
            name = Some(arg.clone());
            index += 1;
        } else {
            return Err(session_stop_usage());
        }
    }

    let Some(name) = name else {
        return Err(session_stop_usage());
    };
    Ok(SessionStopOptions {
        name,
        json,
        force,
        timeout,
    })
}

fn session_stop(args: &[String]) -> std::io::Result<i32> {
    let options = match parse_session_stop_args(args) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("{err}");
            let usage = session_stop_usage();
            if err != usage {
                eprintln!("{usage}");
            }
            return Ok(2);
        }
    };

    let target = match crate::session::parse_target_name(&options.name) {
        Ok(target) => target,
        Err(message) => {
            print_session_error("invalid_session_name", &message);
            return Ok(1);
        }
    };
    if let Err(message) = stop_guard::check(
        &crate::session::api_socket_path_for(target.as_deref()),
        &format!(
            "from session name {}",
            target
                .as_deref()
                .unwrap_or(crate::session::DEFAULT_SESSION_NAME)
        ),
        options.force,
    ) {
        print_session_error("stop_refused_hosting_server", &message);
        return Ok(1);
    }
    match crate::session::stop_session_with_timeout(target.as_deref(), options.timeout) {
        Ok(session) => {
            if options.json {
                _print_json(&serde_json::json!({
                    "stopped": true,
                    "session": session,
                }));
            } else {
                println!("stopped session {}", session.name);
            }
            Ok(0)
        }
        Err(message) => {
            print_session_error("session_stop_failed", &message);
            Ok(1)
        }
    }
}

fn session_delete(args: &[String]) -> std::io::Result<i32> {
    let usage = format!(
        "usage: {} session delete <name> [--json]",
        crate::brand::cli_name()
    );
    let (name, json) = match parse_session_name_and_json(args, &usage) {
        Ok(parsed) => parsed,
        Err(code) => return Ok(code),
    };

    match crate::session::delete_session(&name) {
        Ok(session) => {
            if json {
                _print_json(&serde_json::json!({
                    "deleted": true,
                    "session": session,
                }));
            } else {
                println!("deleted session {}", session.name);
            }
            Ok(0)
        }
        Err(message) => {
            print_session_error("session_delete_failed", &message);
            Ok(1)
        }
    }
}

fn terminal_attach(args: &[String]) -> std::io::Result<i32> {
    let usage = format!(
        "usage: {} terminal attach <terminal_id> [--takeover]",
        crate::brand::cli_name()
    );
    let (terminal_id, takeover) = match parse_attach_target(args, &usage) {
        Ok(parsed) => parsed,
        Err(code) => return Ok(code),
    };
    crate::client::run_terminal_attach(terminal_id, takeover)?;
    Ok(0)
}

fn terminal_session(args: &[String]) -> std::io::Result<i32> {
    match args.first().map(|arg| arg.as_str()) {
        Some("control") => terminal_session_control(&args[1..]),
        Some("observe") => terminal_session_observe(&args[1..]),
        Some("help" | "--help" | "-h") => {
            eprintln!("{}", terminal_session_control_usage());
            eprintln!("{}", terminal_session_observe_usage());
            Ok(0)
        }
        _ => {
            eprintln!("{}", terminal_session_control_usage());
            eprintln!("{}", terminal_session_observe_usage());
            Ok(2)
        }
    }
}

fn terminal_session_control(args: &[String]) -> std::io::Result<i32> {
    let options = match parse_terminal_session_options(
        args,
        &terminal_session_control_usage(),
        "control",
        true,
    )? {
        Ok(options) => options,
        Err(code) => return Ok(code),
    };

    crate::client::run_terminal_session_control(
        options.target,
        options.takeover,
        options.cols,
        options.rows,
    )?;
    Ok(0)
}

fn terminal_session_observe(args: &[String]) -> std::io::Result<i32> {
    let options = match parse_terminal_session_options(
        args,
        &terminal_session_observe_usage(),
        "observe",
        false,
    )? {
        Ok(options) => options,
        Err(code) => return Ok(code),
    };

    crate::client::run_terminal_session_observe(options.target, options.cols, options.rows)?;
    Ok(0)
}

struct TerminalSessionOptions {
    target: String,
    cols: u16,
    rows: u16,
    takeover: bool,
}

fn parse_terminal_session_options(
    args: &[String],
    usage: &str,
    command: &str,
    allow_takeover: bool,
) -> std::io::Result<Result<TerminalSessionOptions, i32>> {
    if matches!(
        args.first().map(|arg| arg.as_str()),
        Some("help" | "--help" | "-h")
    ) {
        eprintln!("{usage}");
        return Ok(Err(0));
    }
    let Some(target) = args.first() else {
        eprintln!("{usage}");
        return Ok(Err(2));
    };

    let mut cols = 120;
    let mut rows = 40;
    let mut takeover = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--takeover" if allow_takeover => {
                takeover = true;
                i += 1;
            }
            "--cols" => {
                let Some(value) = args.get(i + 1) else {
                    eprintln!("{usage}");
                    return Ok(Err(2));
                };
                cols = parse_terminal_dimension(value, "--cols")?;
                i += 2;
            }
            "--rows" => {
                let Some(value) = args.get(i + 1) else {
                    eprintln!("{usage}");
                    return Ok(Err(2));
                };
                rows = parse_terminal_dimension(value, "--rows")?;
                i += 2;
            }
            "help" | "--help" | "-h" => {
                eprintln!("{usage}");
                return Ok(Err(0));
            }
            other => {
                eprintln!("unknown terminal session {command} option: {other}");
                eprintln!("{usage}");
                return Ok(Err(2));
            }
        }
    }

    Ok(Ok(TerminalSessionOptions {
        target: target.clone(),
        cols,
        rows,
        takeover,
    }))
}

fn parse_terminal_dimension(raw: &str, flag: &str) -> std::io::Result<u16> {
    let parsed = raw.parse::<u16>().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{flag} must be an integer between 1 and {}", u16::MAX),
        )
    })?;
    if parsed == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{flag} must be greater than 0"),
        ));
    }
    Ok(parsed)
}

fn terminal_title(args: &[String]) -> std::io::Result<i32> {
    title::run(args)
}

pub(super) fn parse_attach_target(args: &[String], usage: &str) -> Result<(String, bool), i32> {
    let Some(target) = args.first() else {
        eprintln!("{usage}");
        return Err(2);
    };
    let mut takeover = false;
    for arg in &args[1..] {
        match arg.as_str() {
            "--takeover" => takeover = true,
            "help" | "--help" | "-h" => {
                eprintln!("{usage}");
                return Err(0);
            }
            other => {
                eprintln!("unknown option: {other}");
                return Err(2);
            }
        }
    }
    Ok((target.clone(), takeover))
}

pub(super) fn print_response(response: &serde_json::Value) -> std::io::Result<i32> {
    if response.get("error").is_some() {
        eprintln!("{}", serde_json::to_string(response).unwrap());
        return Ok(1);
    }

    println!("{}", serde_json::to_string(response).unwrap());
    Ok(0)
}

/// Sends a parsed request and prints its JSON response; parse failures never connect.
fn run_json_request(request: Result<Request, projection::ParseError>) -> std::io::Result<i32> {
    let request = match request {
        Ok(request) => request,
        Err(projection::ParseError::Usage(message)) => {
            eprintln!("{message}");
            return Ok(2);
        }
        Err(projection::ParseError::Io(error)) => return Err(error),
        Err(projection::ParseError::Clap(error)) => return print_clap_error(&error),
    };
    print_response(&send_request(&request)?)
}

/// Prints a Clap diagnostic or help page and returns its exit code.
pub(super) fn print_clap_error(error: &clap::Error) -> std::io::Result<i32> {
    crate::platform::begin_cli_output();
    error.print()?;
    Ok(error.exit_code())
}

pub(super) fn send_ok_request(method: Method) -> std::io::Result<i32> {
    let response = send_request(&Request {
        id: "cli:request".into(),
        method,
    })?;

    if response.get("error").is_some() {
        eprintln!("{}", serde_json::to_string(&response).unwrap());
        return Ok(1);
    }

    Ok(0)
}

pub(super) fn send_request(request: &Request) -> std::io::Result<serde_json::Value> {
    let client = target::api_client()?;
    ensure_server_protocol_compatible(&client, &request.id)?;
    client
        .request_value(request)
        .map_err(|err| map_server_not_running_or_io(err, &request.id, &client))
}

/// Like [`send_request`], but sends nothing and answers `None` unless the
/// server's `ping` capabilities pass `supported`. For request fields an older
/// server would silently ignore.
pub(super) fn send_request_if_supported(
    request: &Request,
    supported: impl FnOnce(&ServerCapabilities) -> bool,
) -> std::io::Result<Option<serde_json::Value>> {
    let client = target::api_client()?;
    let status = ensure_server_protocol_compatible(&client, &request.id)?;
    if !status.capabilities.as_ref().is_some_and(supported) {
        return Ok(None);
    }
    client
        .request_value(request)
        .map(Some)
        .map_err(|err| map_server_not_running_or_io(err, &request.id, &client))
}

pub(super) fn send_request_unchecked(request: &Request) -> std::io::Result<serde_json::Value> {
    let client = target::api_client()?;
    client
        .request_value(request)
        .map_err(|err| map_server_not_running_or_io(err, &request.id, &client))
}

fn ensure_server_protocol_compatible(
    client: &ApiClient,
    request_id: &str,
) -> std::io::Result<crate::api::RuntimeStatus> {
    let status = target::server_status(client)
        .map_err(|err| map_server_not_running_or_io(err, request_id, client))?;
    let server_protocol = status
        .protocol
        .ok_or_else(|| std::io::Error::other("server ping did not include a protocol version"))?;
    let Some(response) =
        protocol_guard::mismatch_response(request_id, server_protocol, &target::restart_guidance())
    else {
        return Ok(status);
    };

    eprintln!(
        "{}",
        serde_json::to_string(&response).map_err(std::io::Error::other)?
    );
    Err(protocol_guard::reported_error())
}

pub(crate) fn protocol_mismatch_was_reported(err: &std::io::Error) -> bool {
    protocol_guard::was_reported(err)
}

pub(crate) fn server_not_running_was_reported(err: &std::io::Error) -> bool {
    server_not_running::was_reported(err)
}

/// Returns the `ErrorResponse` carried by a `server_not_running` marker, if any,
/// so the edge that surfaces the error can print it exactly once (deferred
/// printing: recovering callers like plugin offline fallback print nothing).
pub(crate) fn server_not_running_reported_response(
    err: &std::io::Error,
) -> Option<&crate::api::schema::ErrorResponse> {
    server_not_running::reported_response(err)
}

/// True when an io::Error indicates nothing is listening on the API socket.
/// Classify by `ErrorKind` only: Windows named pipes surface different raw
/// errno values than Unix domain sockets but the same error kinds.
pub(super) fn server_not_running_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

/// Maps an `ApiClientError` from a socket command into the io::Error that
/// bubbles up to `main`. A dead-server connect failure is reported as a
/// friendly `server_not_running` JSON error plus a recognizable marker; all
/// other errors fall through unchanged so existing handling is preserved.
fn map_server_not_running_or_io(
    err: ApiClientError,
    request_id: &str,
    client: &ApiClient,
) -> std::io::Error {
    if target::is_remote() {
        return target::remote_error(api_client_error_to_io(err));
    }
    match err {
        ApiClientError::Io(io_err) if server_not_running_error(&io_err) => {
            server_not_running::reported_error(server_not_running::response(
                request_id,
                &client.socket_path(),
            ))
        }
        err => api_client_error_to_io(err),
    }
}

fn api_client_error_to_io(err: ApiClientError) -> std::io::Error {
    match err {
        ApiClientError::Io(err) => err,
        err => std::io::Error::other(err),
    }
}

pub(super) fn normalize_workspace_id(value: &str) -> String {
    value.to_string()
}

pub(super) fn normalize_tab_id(value: &str) -> String {
    value.to_string()
}

pub(super) fn normalize_pane_id(value: &str) -> String {
    value.to_string()
}

pub(super) fn parse_u32_flag(flag: &str, value: &str) -> std::io::Result<u32> {
    value
        .parse::<u32>()
        .map_err(|_| std::io::Error::other(format!("invalid value for {flag}: {value}")))
}

pub(super) fn parse_u64_flag(flag: &str, value: &str) -> std::io::Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| std::io::Error::other(format!("invalid value for {flag}: {value}")))
}

/// Expand `--flag=value` tokens into separate `--flag` and `value` tokens so
/// the hand-rolled subcommand parsers accept the same `--flag=value` form the
/// clap-generated help and completions imply. Only `value_options` are split:
/// boolean and unknown options keep their attached value so they still reach
/// the parser's unknown-option branch.
pub(super) fn expand_equals_args(args: &[String], value_options: &[&str]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(args.len());
    for arg in args {
        match arg.split_once('=') {
            Some((flag, value)) if value_options.contains(&flag) => {
                expanded.push(flag.to_string());
                expanded.push(value.to_string());
            }
            _ => expanded.push(arg.clone()),
        }
    }
    expanded
}

fn parse_session_json_only(args: &[String], usage: &str) -> Result<bool, i32> {
    match args {
        [] => Ok(false),
        [flag] if flag == "--json" => Ok(true),
        _ => {
            eprintln!("{usage}");
            Err(2)
        }
    }
}

fn parse_session_name_and_json(args: &[String], usage: &str) -> Result<(String, bool), i32> {
    let mut name = None;
    let mut json = false;
    let mut options_ended = false;
    for arg in args {
        if !options_ended && arg == "--" {
            options_ended = true;
        } else if !options_ended && arg == "--json" {
            json = true;
        } else if name.is_none() {
            name = Some(arg.clone());
        } else {
            eprintln!("{usage}");
            return Err(2);
        }
    }

    let Some(name) = name else {
        eprintln!("{usage}");
        return Err(2);
    };
    Ok((name, json))
}

fn print_session_table(sessions: &[crate::session::SessionInfo]) {
    println!("{:<20} {:<8} {:<48} socket", "name", "status", "directory");
    for session in sessions {
        println!(
            "{:<20} {:<8} {:<48} {}",
            session.name,
            if session.connection_error.is_some() {
                "unavailable"
            } else if session.running {
                "running"
            } else {
                "stopped"
            },
            session.session_dir,
            session.socket_path
        );
        if let Some(error) = &session.connection_error {
            println!("  {error}");
        }
    }
}

fn print_session_error(code: &str, message: &str) {
    eprintln!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "error": {
                "code": code,
                "message": message,
            }
        }))
        .unwrap()
    );
}

fn print_config_help() {
    let cli = crate::brand::cli_name();
    eprintln!("{cli} config commands:");
    eprintln!("  {cli} config check  validate config.toml and print diagnostics");
    eprintln!("  {cli} config reset-keys  back up config.toml and remove custom keybindings");
}

fn print_terminal_help() {
    let cli = crate::brand::cli_name();
    eprintln!("{cli} terminal commands:");
    eprintln!("  {cli} terminal attach <terminal_id> [--takeover]");
    eprintln!("  {cli} terminal session control <target> [--takeover] [--cols N] [--rows N]");
    eprintln!("  {cli} terminal session observe <target> [--cols N] [--rows N]");
    eprintln!("  {cli} terminal title set <title>");
    eprintln!("  {cli} terminal title clear");
    eprintln!("  detach from direct attach with ctrl+b q; send literal ctrl+b with ctrl+b ctrl+b");
}

fn print_session_help() {
    let cli = crate::brand::cli_name();
    eprintln!("{cli} session commands:");
    eprintln!("  {cli} session list [--json]");
    eprintln!("  {cli} session attach <name>");
    eprintln!("  {cli} session stop <name> [--json] [--force] [--timeout <MS>]");
    eprintln!("  {cli} session delete <name> [--json]");
    eprintln!("  use 'default' as <name> to target the default session for stop");
    eprintln!("  inside a pane, stop refuses the session hosting it unless --force is given");
}

fn _print_json<T: Serialize>(value: &T) {
    println!("{}", serde_json::to_string(value).unwrap());
}

/// The account name this process runs as, read through `env`.
///
/// Unix shells set `USER` (`LOGNAME` on some); Windows sets `USERNAME` and `USERPROFILE`
/// instead, and a Win32-OpenSSH session has no `USER` at all. The profile or home
/// directory's last component is the last resort. Empty values count as unset.
fn login_user_from_env(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<String> {
    let named = |name: &str| {
        env(name)
            .map(|value| value.to_string_lossy().into_owned())
            .filter(|value| !value.is_empty())
    };
    let home_component = |name: &str| {
        named(name).and_then(|home| {
            home.rsplit(['/', '\\'])
                .find(|component| !component.is_empty() && !component.ends_with(':'))
                .map(str::to_string)
        })
    };
    named("USER")
        .or_else(|| named("LOGNAME"))
        .or_else(|| named("USERNAME"))
        .or_else(|| home_component("USERPROFILE"))
        .or_else(|| home_component("HOME"))
}

#[cfg(test)]
mod tests {
    fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name| {
            vars.iter()
                .find(|(var, _)| var == name)
                .map(|(_, value)| value.into())
        }
    }

    #[test]
    fn login_user_prefers_user_then_logname_then_username() {
        let all = [
            ("USER", "alice"),
            ("LOGNAME", "bob"),
            ("USERNAME", "carol"),
            ("USERPROFILE", r"C:\Users\dave"),
        ];
        assert_eq!(
            super::login_user_from_env(env_of(&all)),
            Some("alice".into())
        );
        assert_eq!(
            super::login_user_from_env(env_of(&all[1..])),
            Some("bob".into())
        );
        assert_eq!(
            super::login_user_from_env(env_of(&all[2..])),
            Some("carol".into())
        );
    }

    #[test]
    fn login_user_falls_back_to_the_profile_directory_name() {
        assert_eq!(
            super::login_user_from_env(env_of(&[("USERPROFILE", r"C:\Users\warez\")])),
            Some("warez".into())
        );
        assert_eq!(
            super::login_user_from_env(env_of(&[("HOME", "/c/Users/warez")])),
            Some("warez".into())
        );
        assert_eq!(
            super::login_user_from_env(env_of(&[("USER", ""), ("USERPROFILE", r"C:\Users\ann")])),
            Some("ann".into())
        );
    }

    #[test]
    fn login_user_is_unknown_when_nothing_names_it() {
        assert_eq!(super::login_user_from_env(env_of(&[])), None);
        assert_eq!(
            super::login_user_from_env(env_of(&[("USERPROFILE", r"C:\")])),
            None
        );
    }

    #[test]
    fn parses_channel_set_argument() {
        assert_eq!(
            super::parse_channel_set_arg(&["preview".to_string()]),
            Some("preview")
        );
        assert_eq!(
            super::parse_channel_set_arg(&["stable".to_string()]),
            Some("stable")
        );
        assert_eq!(super::parse_channel_set_arg(&["nightly".to_string()]), None);
        assert_eq!(
            super::parse_channel_set_arg(&["preview".to_string(), "stable".to_string()]),
            None
        );
    }

    #[test]
    fn channel_set_refuses_stable_and_applies_package_rejection_to_preview() {
        assert_eq!(
            super::channel_set_rejection("preview", Some("no preview")).as_deref(),
            Some("no preview")
        );
        assert_eq!(super::channel_set_rejection("preview", None), None);
        let stable = super::channel_set_rejection("stable", None)
            .expect("HerdrUp publishes no stable channel to switch to");
        assert!(
            stable.contains(crate::update::FORK_INSTALL_COMMAND),
            "stable refusal does not name the fork installer: {stable}"
        );
    }

    #[test]
    fn channel_set_skips_self_update_for_package_manager_guidance() {
        assert_eq!(
            super::channel_set_install_action(Some("use package manager")),
            super::ChannelSetInstallAction::PrintGuidance("use package manager")
        );
        assert_eq!(
            super::channel_set_install_action(None),
            super::ChannelSetInstallAction::RunSelfUpdate
        );
    }

    #[test]
    fn session_name_parser_accepts_option_terminator() {
        for name in ["-h", "--json"] {
            assert_eq!(
                super::parse_session_name_and_json(&["--".to_string(), name.to_string()], "usage",),
                Ok((name.to_string(), false))
            );
        }
    }

    #[test]
    fn session_stop_parser_handles_timeout_force_json_and_option_terminator() {
        let to_args = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

        assert_eq!(
            super::parse_session_stop_args(&to_args(&["work"])).unwrap(),
            super::SessionStopOptions {
                name: "work".to_string(),
                json: false,
                force: false,
                timeout: crate::session::STOP_WAIT_TIMEOUT,
            }
        );
        assert_eq!(
            super::parse_session_stop_args(&to_args(&[
                "work",
                "--json",
                "--force",
                "--timeout",
                "90000"
            ]))
            .unwrap(),
            super::SessionStopOptions {
                name: "work".to_string(),
                json: true,
                force: true,
                timeout: std::time::Duration::from_secs(90),
            }
        );
        assert_eq!(
            super::parse_session_stop_args(&to_args(&["--timeout=250", "work"])).unwrap(),
            super::SessionStopOptions {
                name: "work".to_string(),
                json: false,
                force: false,
                timeout: std::time::Duration::from_millis(250),
            }
        );
        assert_eq!(
            super::parse_session_stop_args(&to_args(&["--", "--timeout=250"])).unwrap(),
            super::SessionStopOptions {
                name: "--timeout=250".to_string(),
                json: false,
                force: false,
                timeout: crate::session::STOP_WAIT_TIMEOUT,
            }
        );
        for invalid in [
            &[][..],
            &["work", "--timeout"][..],
            &["work", "--timeout", "0"][..],
            &["work", "--timeout=bad"][..],
            &["work", "extra"][..],
        ] {
            assert!(
                super::parse_session_stop_args(&to_args(invalid)).is_err(),
                "expected invalid args to fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn parse_env_assignment_accepts_empty_values() {
        assert_eq!(
            super::parse_env_assignment("HERDR_ROLE=").unwrap(),
            ("HERDR_ROLE".to_string(), String::new())
        );
    }

    #[test]
    fn parse_env_assignment_requires_key_value_separator() {
        assert_eq!(
            super::parse_env_assignment("HERDR_ROLE").unwrap_err(),
            "env must use KEY=VALUE"
        );
    }

    #[test]
    fn maps_dead_server_connect_failure_to_friendly_error() {
        use crate::api::client::{ApiClient, ApiClientError};

        let client = ApiClient::local();
        let socket = client.socket_path().display().to_string();

        // The helper does NOT print; it returns a recognizable marker carrying
        // the ErrorResponse so the surfacing edge can print it exactly once.
        let mapped = super::map_server_not_running_or_io(
            ApiClientError::Io(std::io::Error::from(std::io::ErrorKind::NotFound)),
            "cli:workspace:create",
            &client,
        );

        let response = super::server_not_running::reported_response(&mapped)
            .expect("dead-server connect failure should carry a server_not_running response");
        assert_eq!(response.id, "cli:workspace:create");
        assert_eq!(response.error.code, "server_not_running");
        assert!(response.error.message.contains(&socket));

        // The mapping is recognizable without string matching.
        assert!(super::server_not_running::was_reported(&mapped));
    }

    #[test]
    fn classifier_ignores_unrelated_io_kinds() {
        use crate::api::client::{ApiClient, ApiClientError};

        let client = ApiClient::local();
        let mapped = super::map_server_not_running_or_io(
            ApiClientError::Io(std::io::Error::from(std::io::ErrorKind::TimedOut)),
            "cli:workspace:create",
            &client,
        );
        assert!(!super::server_not_running::was_reported(&mapped));
    }

    #[test]
    fn expand_equals_args_splits_value_options_only() {
        // Known value options split; values may contain `=`. Boolean and
        // unknown options keep the attached form so parsers still reject them.
        let args = vec![
            "--match=a=b".to_string(),
            "name=value".to_string(),
            "--raw=value".to_string(),
            "--bogus=value".to_string(),
            "--timeout=5000".to_string(),
        ];
        assert_eq!(
            super::expand_equals_args(&args, &["--match", "--timeout"]),
            vec![
                "--match",
                "a=b",
                "name=value",
                "--raw=value",
                "--bogus=value",
                "--timeout",
                "5000",
            ]
        );
    }
}
