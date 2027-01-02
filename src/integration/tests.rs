use super::command::*;
use super::config_edit::*;
use super::env::*;
use super::file_ops::*;
use super::registry::*;
use super::targets::*;
#[cfg(windows)]
use super::test_support::symlink_file;
use super::types::*;
use super::version::*;
use super::*;

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

#[test]
fn windows_powershell_encoded_hook_command_preserves_script_invocation() {
    use base64::Engine;

    let hook_path = Path::new(r"C:\Users\O'Neil λ\App Data\hooks\herdr-agent-state.ps1");
    let command = powershell_encoded_hook_command(hook_path, "session");
    let encoded = command
        .strip_prefix("powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand ")
        .expect("encoded PowerShell command");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("base64 payload");
    let mut chunks = bytes.chunks_exact(2);
    let utf16 = chunks
        .by_ref()
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect::<Vec<_>>();
    assert!(chunks.remainder().is_empty(), "UTF-16LE payload");
    assert_eq!(
        String::from_utf16(&utf16).expect("PowerShell script"),
        r"& 'C:\Users\O''Neil λ\App Data\hooks\herdr-agent-state.ps1' session"
    );
}

#[cfg(windows)]
#[test]
fn windows_antigravity_cli_hook_command_uses_encoded_powershell() {
    let hook_path = Path::new(r"C:\Users\reporter\.gemini\config\hooks\herdr-agent-state.ps1");
    assert_eq!(
        antigravity_cli_hook_command(hook_path, "session"),
        powershell_encoded_hook_command(hook_path, "session")
    );
}

#[test]
fn extract_version_triple_parses_common_outputs() {
    assert_eq!(extract_version_triple("0.14.0"), Some((0, 14, 0)));
    assert_eq!(extract_version_triple("v1.2.3"), Some((1, 2, 3)));
    assert_eq!(
        extract_version_triple("kimi-code 0.14.0 (linux/x64)"),
        Some((0, 14, 0))
    );
    assert_eq!(extract_version_triple("0.14"), Some((0, 14, 0)));
    assert_eq!(extract_version_triple("0.14.1-beta.2"), Some((0, 14, 1)));
    assert_eq!(extract_version_triple("no version here"), None);
    assert_eq!(extract_version_triple(""), None);
}

#[test]
fn extract_version_triple_orders_versions() {
    let old = extract_version_triple("0.12.1").unwrap();
    let min = extract_version_triple(KIMI_MIN_VERSION).unwrap();
    let new = extract_version_triple("0.15.0").unwrap();
    assert!(old < min);
    assert!(min <= min);
    assert!(min < new);
}

#[test]
fn agent_version_requirement_only_set_for_kimi() {
    let requirement = agent_version_requirement(crate::api::schema::IntegrationTarget::Kimi)
        .expect("kimi must have a version requirement");
    assert_eq!(requirement.binary, "kimi");
    assert_eq!(requirement.min_version, KIMI_MIN_VERSION);
    assert!(agent_version_requirement(crate::api::schema::IntegrationTarget::Claude).is_none());
    assert!(agent_version_requirement(crate::api::schema::IntegrationTarget::Codex).is_none());
}

#[test]
fn enforce_agent_version_warns_when_binary_missing() {
    let requirement = AgentVersionRequirement {
        label: "kimi code",
        binary: "herdr-test-binary-that-does-not-exist",
        args: &["--version"],
        min_version: "0.14.0",
    };
    let warning = enforce_agent_version(&requirement)
        .expect("missing binary must not fail the install")
        .expect("missing binary must produce a warning");
    assert!(warning.contains("could not run"));
    assert!(warning.contains("0.14.0"));
}

#[cfg(unix)]
#[test]
fn enforce_agent_version_rejects_old_version() {
    // `echo` is looked up in PATH, which other tests replace.
    let _lock = integration_env_lock();
    let requirement = AgentVersionRequirement {
        label: "kimi code",
        binary: "echo",
        args: &["0.12.1"],
        min_version: "0.14.0",
    };
    let err = enforce_agent_version(&requirement).expect_err("old version must fail the install");
    let message = err.to_string();
    assert!(message.contains("0.12.1"));
    assert!(message.contains("0.14.0"));
    assert!(message.contains("upgrade"));
}

#[cfg(unix)]
#[test]
fn enforce_agent_version_accepts_current_version() {
    let _lock = integration_env_lock();
    let requirement = AgentVersionRequirement {
        label: "kimi code",
        binary: "echo",
        args: &["0.14.0"],
        min_version: "0.14.0",
    };
    let result =
        enforce_agent_version(&requirement).expect("matching version must not fail the install");
    assert!(result.is_none(), "matching version must not warn");
}

fn clear_integration_path_env() {
    std::env::remove_var(PI_CODING_AGENT_DIR_ENV_VAR);
    std::env::remove_var(OMP_CONFIG_DIR_ENV_VAR);
    std::env::remove_var(CLAUDE_CONFIG_DIR_ENV_VAR);
    std::env::remove_var(CODEX_HOME_ENV_VAR);
    std::env::remove_var(COPILOT_HOME_ENV_VAR);
    std::env::remove_var(KIMI_CODE_HOME_ENV_VAR);
    std::env::remove_var("OPENCODE_CONFIG_DIR");
    std::env::remove_var("XDG_CONFIG_HOME");
    std::env::remove_var("XDG_STATE_HOME");
    #[cfg(windows)]
    std::env::remove_var("APPDATA");
    std::env::remove_var(QODERCLI_CONFIG_DIR_ENV_VAR);
    std::env::remove_var(QWEN_HOME_ENV_VAR);
    std::env::remove_var(CURSOR_CONFIG_DIR_ENV_VAR);
    std::env::remove_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR);
    std::env::remove_var(GROK_CONFIG_DIR_ENV_VAR);
    std::env::remove_var(GROK_HOME_ENV_VAR);
}

fn kimi_hook_command(hook_path: &Path, action: &str) -> String {
    hook_command(hook_path, Some(action))
}

fn kimi_config_hooks(config: &str) -> Vec<toml::Value> {
    let parsed: toml::Value = toml::from_str(config).unwrap();
    parsed
        .get("hooks")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn assert_kimi_hook(
    config: &str,
    hook_path: &Path,
    event: &str,
    matcher: Option<&str>,
    action: &str,
) {
    let command = kimi_hook_command(hook_path, action);
    let hooks = kimi_config_hooks(config);
    assert!(
        hooks.iter().any(|hook| {
            hook.get("event").and_then(toml::Value::as_str) == Some(event)
                && hook.get("matcher").and_then(toml::Value::as_str) == matcher
                && hook.get("command").and_then(toml::Value::as_str) == Some(command.as_str())
                && hook.get("timeout").and_then(toml::Value::as_integer) == Some(10)
        }),
        "missing kimi hook for {event} ({matcher:?}) -> {action}"
    );
}

fn unique_base() -> PathBuf {
    clear_integration_path_env();
    unique_base_without_clearing_env()
}

fn unique_base_without_clearing_env() -> PathBuf {
    std::env::temp_dir().join(format!(
        "herdr-integration-install-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[cfg(windows)]
#[test]
fn home_dir_uses_userprofile_when_home_is_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let previous_home = std::env::var_os("HOME");
    let previous_userprofile = std::env::var_os("USERPROFILE");
    std::env::remove_var("HOME");
    std::env::set_var("USERPROFILE", &base);

    assert_eq!(home_dir().unwrap(), base);

    if let Some(home) = previous_home {
        std::env::set_var("HOME", home);
    }
    if let Some(userprofile) = previous_userprofile {
        std::env::set_var("USERPROFILE", userprofile);
    } else {
        std::env::remove_var("USERPROFILE");
    }
}

#[cfg(windows)]
#[test]
fn windows_devin_dir_uses_appdata_without_xdg_override() {
    let previous_appdata;
    {
        let _lock = integration_env_lock();
        previous_appdata = std::env::var_os("APPDATA");
        let previous_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let base = unique_base();
        let appdata = base.join("appdata");
        let xdg = base.join("xdg");
        std::env::set_var("APPDATA", &appdata);

        assert_eq!(devin_dir().unwrap(), appdata.join("devin"));

        std::env::set_var("XDG_CONFIG_HOME", &xdg);
        assert_eq!(devin_dir().unwrap(), xdg.join("devin"));

        if let Some(value) = previous_xdg {
            std::env::set_var("XDG_CONFIG_HOME", value);
        } else {
            std::env::remove_var("XDG_CONFIG_HOME");
        }
    }
    {
        let _lock = integration_env_lock();
        assert_eq!(std::env::var_os("APPDATA"), previous_appdata);
    }
}

#[cfg(windows)]
#[test]
fn windows_supports_portable_integrations() {
    use crate::api::schema::IntegrationTarget;

    assert!(integration_target_supported(IntegrationTarget::Hermes));
    assert!(integration_target_supported(IntegrationTarget::Cursor));
    assert!(integration_target_supported(IntegrationTarget::Devin));
    assert!(integration_target_supported(IntegrationTarget::Mastracode));
    assert!(integration_target_supported(IntegrationTarget::Grok));

    assert!(integration_target_supported(IntegrationTarget::Pi));
    assert!(integration_target_supported(IntegrationTarget::Omp));
    assert!(integration_target_supported(IntegrationTarget::Claude));
    assert!(integration_target_supported(IntegrationTarget::Codex));
    assert!(integration_target_supported(IntegrationTarget::Copilot));
    assert!(integration_target_supported(IntegrationTarget::Opencode));
    assert!(integration_target_supported(IntegrationTarget::Kilo));
    assert!(integration_target_supported(IntegrationTarget::Droid));
    assert!(integration_target_supported(IntegrationTarget::Kimi));
    assert!(integration_target_supported(IntegrationTarget::Qodercli));
    assert!(integration_target_supported(IntegrationTarget::Qwen));
}

#[cfg(windows)]
#[test]
fn windows_availability_includes_native_integrations() {
    use crate::api::schema::IntegrationTarget;

    let _lock = integration_env_lock();
    let base = unique_base();
    let bin = base.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let original_path = std::env::var_os("PATH");
    std::env::set_var("PATH", &bin);

    fs::write(bin.join("pi.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("omp.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("opencode.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("kilo.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("hermes.exe"), "").unwrap();
    fs::write(bin.join("cursor-agent.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("devin.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("mastracode.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("grok.cmd"), "@echo off\r\n").unwrap();

    assert!(integration_target_available(IntegrationTarget::Pi));
    assert!(integration_target_available(IntegrationTarget::Omp));
    assert!(integration_target_available(IntegrationTarget::Opencode));
    assert!(integration_target_available(IntegrationTarget::Kilo));
    assert!(integration_target_available(IntegrationTarget::Hermes));
    assert!(integration_target_available(IntegrationTarget::Cursor));
    assert!(integration_target_available(IntegrationTarget::Devin));
    assert!(integration_target_available(IntegrationTarget::Mastracode));
    assert!(integration_target_available(IntegrationTarget::Grok));

    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
#[cfg(unix)]
fn command_available_requires_executable_file_on_path() {
    use std::os::unix::fs::PermissionsExt;

    let _lock = integration_env_lock();
    let base = unique_base();
    let bin = base.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let original_path = std::env::var_os("PATH");
    std::env::set_var("PATH", &bin);

    let command = bin.join("claude");
    fs::write(&command, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!command_available("claude"));

    fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(command_available("claude"));

    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
#[cfg(windows)]
fn command_available_finds_windows_command_shims_on_path() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let bin = base.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let original_path = std::env::var_os("PATH");
    std::env::set_var("PATH", &bin);

    fs::write(bin.join("claude.cmd"), "@echo off\r\n").unwrap();
    assert!(command_available("claude"));

    fs::write(bin.join("codex.exe"), "").unwrap();
    assert!(command_available("codex"));

    assert!(!command_available("missing-agent"));

    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
#[cfg(windows)]
fn qodercli_availability_checks_windows_aliases() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let bin = base.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let original_path = std::env::var_os("PATH");
    std::env::set_var("PATH", &bin);

    fs::write(bin.join("qoder.cmd"), "@echo off\r\n").unwrap();

    assert!(integration_target_available(
        crate::api::schema::IntegrationTarget::Qodercli
    ));

    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
#[cfg(windows)]
fn hermes_layout_makes_target_available() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let local_app_data = base.join("local-app-data");
    let hermes_bin = local_app_data.join("hermes").join("bin");
    fs::create_dir_all(&hermes_bin).unwrap();
    fs::write(hermes_bin.join("hermes.exe"), "").unwrap();
    let original_hermes_home = std::env::var_os(HERMES_HOME_ENV_VAR);
    let original_home = std::env::var_os("HOME");
    let original_local_app_data = std::env::var_os("LOCALAPPDATA");
    let original_path = std::env::var_os("PATH");
    std::env::remove_var(HERMES_HOME_ENV_VAR);
    std::env::remove_var("HOME");
    std::env::set_var("LOCALAPPDATA", &local_app_data);
    std::env::set_var("PATH", "");

    assert!(hermes_install_layout_available());
    assert!(integration_target_available(
        crate::api::schema::IntegrationTarget::Hermes
    ));

    if let Some(hermes_home) = original_hermes_home {
        std::env::set_var(HERMES_HOME_ENV_VAR, hermes_home);
    } else {
        std::env::remove_var(HERMES_HOME_ENV_VAR);
    }
    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    if let Some(local_app_data) = original_local_app_data {
        std::env::set_var("LOCALAPPDATA", local_app_data);
    } else {
        std::env::remove_var("LOCALAPPDATA");
    }
    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn codex_availability_finds_standalone_binary_under_codex_home() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let bin = home
        .join(".codex/packages/standalone/releases/0.137.0-test")
        .join("bin");
    fs::create_dir_all(&bin).unwrap();
    let binary = bin.join(codex_executable_name());
    fs::write(&binary, "").unwrap();
    make_executable(&binary).unwrap();
    let original_home = std::env::var_os("HOME");
    let original_path = std::env::var_os("PATH");
    std::env::set_var("HOME", &home);
    std::env::set_var("PATH", "");

    assert!(integration_target_available(
        crate::api::schema::IntegrationTarget::Codex
    ));

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn integration_recommendations_mark_standalone_codex_available() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let bin = home
        .join(".codex/packages/standalone/releases/0.137.0-test")
        .join("bin");
    fs::create_dir_all(&bin).unwrap();
    let binary = bin.join(codex_executable_name());
    fs::write(&binary, "").unwrap();
    make_executable(&binary).unwrap();
    let original_home = std::env::var_os("HOME");
    let original_path = std::env::var_os("PATH");
    std::env::set_var("HOME", &home);
    std::env::set_var("PATH", "");

    let codex = integration_recommendations()
        .into_iter()
        .find(|recommendation| {
            recommendation.target == crate::api::schema::IntegrationTarget::Codex
        })
        .expect("codex recommendation should be present");

    assert!(codex.available);
    assert_eq!(codex.state, IntegrationStatusKind::NotInstalled);
    assert!(codex.needs_install());

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    if let Some(path) = original_path {
        std::env::set_var("PATH", path);
    } else {
        std::env::remove_var("PATH");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn integration_recommendation_installs_available_or_outdated_targets() {
    let mut recommendation = IntegrationRecommendation {
        target: crate::api::schema::IntegrationTarget::Claude,
        label: "claude",
        command: "claude",
        available: false,
        path: PathBuf::from("/tmp/herdr-agent-state.sh"),
        state: IntegrationStatusKind::NotInstalled,
    };
    assert!(!recommendation.needs_install());

    recommendation.available = true;
    assert!(recommendation.needs_install());

    recommendation.available = false;
    recommendation.state = IntegrationStatusKind::Outdated;
    assert!(recommendation.needs_install());

    recommendation.available = true;
    recommendation.state = IntegrationStatusKind::Current;
    assert!(!recommendation.needs_install());
}

#[test]
fn install_pi_writes_embedded_asset_to_pi_extensions_dir() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".pi/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    std::env::set_var("HOME", &home);

    let path = install_pi().unwrap();
    let content = fs::read_to_string(&path).unwrap();

    assert_eq!(path, ext_dir.join(PI_EXTENSION_INSTALL_NAME));
    assert_eq!(content, rendered_pi_extension_asset());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_pi_creates_extensions_dir_when_agent_dir_exists() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let agent_dir = home.join(".pi/agent");
    fs::create_dir_all(&agent_dir).unwrap();
    std::env::set_var("HOME", &home);

    let path = install_pi().unwrap();

    assert_eq!(
        path,
        agent_dir.join("extensions").join(PI_EXTENSION_INSTALL_NAME)
    );
    assert!(path.is_file());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_pi_uses_pi_coding_agent_dir_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agent_dir = base.join("custom-pi-agent");
    let ext_dir = agent_dir.join("extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    std::env::set_var(PI_CODING_AGENT_DIR_ENV_VAR, &agent_dir);

    let path = install_pi().unwrap();

    assert_eq!(path, ext_dir.join(PI_EXTENSION_INSTALL_NAME));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_pi_expands_tilde_in_pi_coding_agent_dir_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join("custom-pi-agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var(PI_CODING_AGENT_DIR_ENV_VAR, "~/custom-pi-agent");

    let path = install_pi().unwrap();

    assert_eq!(path, ext_dir.join(PI_EXTENSION_INSTALL_NAME));

    std::env::remove_var("HOME");
    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_writes_embedded_asset_to_omp_extensions_dir() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".omp/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_omp().unwrap();
    let content = fs::read_to_string(&installed.extension_path).unwrap();

    assert_eq!(
        installed.extension_path,
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME)
    );
    assert!(!installed.removed_legacy_pi_extension);
    assert_eq!(content, rendered_omp_extension_asset());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_removes_legacy_pi_integration_from_omp_extensions_dir() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".omp/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    let legacy_path = ext_dir.join(PI_EXTENSION_INSTALL_NAME);
    fs::write(&legacy_path, PI_EXTENSION_ASSET).unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_omp().unwrap();

    assert_eq!(
        installed.extension_path,
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME)
    );
    assert!(installed.removed_legacy_pi_extension);
    assert!(!legacy_path.exists());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_preserves_non_herdr_file_with_pi_install_name() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".omp/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    let user_path = ext_dir.join(PI_EXTENSION_INSTALL_NAME);
    fs::write(&user_path, "// user extension\n").unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_omp().unwrap();

    assert_eq!(
        installed.extension_path,
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME)
    );
    assert!(!installed.removed_legacy_pi_extension);
    assert_eq!(
        fs::read_to_string(user_path).unwrap(),
        "// user extension\n"
    );

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_uses_pi_config_dir_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join("custom-omp/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var(OMP_CONFIG_DIR_ENV_VAR, "custom-omp");

    let installed = install_omp().unwrap();

    assert_eq!(
        installed.extension_path,
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME)
    );
    assert!(!installed.removed_legacy_pi_extension);

    std::env::remove_var("HOME");
    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_refuses_shared_pi_extension_directory() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agent_dir = base.join("shared-agent");
    let ext_dir = agent_dir.join("extensions");
    let pi_extension = ext_dir.join(PI_EXTENSION_INSTALL_NAME);
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(&pi_extension, PI_EXTENSION_ASSET).unwrap();
    std::env::set_var(PI_CODING_AGENT_DIR_ENV_VAR, &agent_dir);
    std::env::set_var(OMP_CONFIG_DIR_ENV_VAR, "ignored-omp-config");

    let err = install_omp().unwrap_err().to_string();

    assert!(err.contains("Pi and OMP resolve to the same extension directory"));
    assert!(err.contains(&ext_dir.display().to_string()));
    assert!(pi_extension.is_file());
    assert!(!ext_dir.join(OMP_EXTENSION_INSTALL_NAME).exists());

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_creates_extensions_dir_when_agent_dir_exists() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let agent_dir = home.join(".omp/agent");
    let ext_dir = agent_dir.join("extensions");
    fs::create_dir_all(&agent_dir).unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_omp().unwrap();

    assert_eq!(
        installed.extension_path,
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME)
    );
    assert!(ext_dir.is_dir());
    assert!(!installed.removed_legacy_pi_extension);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_omp_removes_embedded_extension_when_present() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".omp/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME),
        OMP_EXTENSION_ASSET,
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_omp().unwrap();

    assert_eq!(
        result.extension_path,
        ext_dir.join(OMP_EXTENSION_INSTALL_NAME)
    );
    assert!(result.removed_extension);
    assert!(!result.extension_path.exists());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_omp_errors_when_extension_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_omp().unwrap_err().to_string();

    assert!(err.contains("omp extension directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_pi_removes_embedded_extension_when_present() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".pi/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(ext_dir.join(PI_EXTENSION_INSTALL_NAME), PI_EXTENSION_ASSET).unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_pi().unwrap();

    assert_eq!(
        result.extension_path,
        ext_dir.join(PI_EXTENSION_INSTALL_NAME)
    );
    assert!(result.removed_extension);
    assert!(!result.extension_path.exists());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn outdated_integrations_treat_missing_version_marker_as_legacy() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".pi/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    let extension_path = ext_dir.join(PI_EXTENSION_INSTALL_NAME);
    fs::write(&extension_path, "// installed by herdr\n").unwrap();
    std::env::set_var("HOME", &home);

    let outdated = outdated_installed_integrations();

    assert_eq!(outdated.len(), 1);
    assert_eq!(
        outdated[0].target,
        crate::api::schema::IntegrationTarget::Pi
    );
    assert_eq!(outdated[0].path, extension_path);
    assert_eq!(outdated[0].installed_version, None);
    assert_eq!(outdated[0].expected_version, PI_INTEGRATION_VERSION);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn outdated_integrations_detect_previous_pi_version() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".pi/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    let extension_path = ext_dir.join(PI_EXTENSION_INSTALL_NAME);
    fs::write(
        &extension_path,
        "// HERDR_INTEGRATION_ID=pi\n// HERDR_INTEGRATION_VERSION=4\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let outdated = outdated_installed_integrations();

    assert_eq!(outdated.len(), 1);
    assert_eq!(
        outdated[0].target,
        crate::api::schema::IntegrationTarget::Pi
    );
    assert_eq!(outdated[0].path, extension_path);
    assert_eq!(outdated[0].installed_version, Some(4));
    assert_eq!(outdated[0].expected_version, PI_INTEGRATION_VERSION);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn outdated_integrations_detect_previous_omp_version() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".omp/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    let extension_path = ext_dir.join(OMP_EXTENSION_INSTALL_NAME);
    fs::write(
        &extension_path,
        "// HERDR_INTEGRATION_ID=omp\n// HERDR_INTEGRATION_VERSION=4\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let outdated = outdated_installed_integrations();

    assert_eq!(outdated.len(), 1);
    assert_eq!(
        outdated[0].target,
        crate::api::schema::IntegrationTarget::Omp
    );
    assert_eq!(outdated[0].path, extension_path);
    assert_eq!(outdated[0].installed_version, Some(4));
    assert_eq!(outdated[0].expected_version, OMP_INTEGRATION_VERSION);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn outdated_integrations_accept_current_version_marker() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let ext_dir = home.join(".pi/agent/extensions");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(ext_dir.join(PI_EXTENSION_INSTALL_NAME), PI_EXTENSION_ASSET).unwrap();
    std::env::set_var("HOME", &home);

    assert!(outdated_installed_integrations().is_empty());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_pi_errors_when_extension_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_pi().unwrap_err().to_string();

    assert!(err.contains("pi extension directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_claude_writes_hook_and_updates_settings() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let claude_dir = home.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::write(
        claude_dir.join("settings.json"),
        r#"{"permissions":{"allow":["Read"]},"hooks":{}}"#,
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_claude().unwrap();
    let hook_content = fs::read_to_string(&installed.hook_path).unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();

    assert_eq!(
        installed.hook_path,
        claude_dir.join("hooks").join(CLAUDE_HOOK_INSTALL_NAME)
    );
    assert!(hook_content.starts_with(&rendered_claude_hook_asset()));
    assert!(settings["permissions"]["allow"].is_array());
    assert_eq!(
        settings["hooks"]["SessionStart"][0]["matcher"],
        "^(startup|resume|clear|compact|fork)$"
    );
    assert!(settings["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .contains(" session"));
    assert!(settings["hooks"].get("UserPromptSubmit").is_none());
    assert!(settings["hooks"].get("PreToolUse").is_none());
    assert!(settings["hooks"].get("PermissionRequest").is_none());
    assert!(settings["hooks"].get("PostToolUse").is_none());
    assert!(settings["hooks"].get("PostToolUseFailure").is_none());
    assert!(settings["hooks"].get("SubagentStop").is_none());
    assert!(settings["hooks"].get("Stop").is_none());
    assert!(settings["hooks"].get("SessionEnd").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_claude_uses_claude_config_dir_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let claude_dir = base.join("custom-claude");
    fs::create_dir_all(&claude_dir).unwrap();
    std::env::set_var(CLAUDE_CONFIG_DIR_ENV_VAR, &claude_dir);

    let installed = install_claude().unwrap();

    assert_eq!(installed.settings_path, claude_dir.join("settings.json"));
    assert_eq!(
        installed.hook_path,
        claude_dir.join("hooks").join(CLAUDE_HOOK_INSTALL_NAME)
    );

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// The commands a session start runs, from a Claude settings or Codex hooks file.
#[cfg(unix)]
fn session_start_commands(path: &Path) -> Vec<String> {
    let config: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    config["hooks"]["SessionStart"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|entry| entry["hooks"].as_array().unwrap())
        .map(|hook| hook["command"].as_str().unwrap().to_string())
        .collect()
}

/// Config homes below `base` whose `file` is one shared file. Returns that file.
#[cfg(unix)]
fn share_config_file(base: &Path, homes: &[&Path], file: &str) -> PathBuf {
    let shared = base.join(file);
    fs::create_dir_all(base).unwrap();
    fs::write(&shared, "{}").unwrap();
    for home in homes {
        fs::create_dir_all(home).unwrap();
        std::os::unix::fs::symlink(&shared, home.join(file)).unwrap();
    }
    shared
}

#[cfg(unix)]
#[test]
fn claude_homes_that_share_settings_get_one_session_hook() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [default, fourth, fifth] =
        [".claude", ".c4", ".c5"].map(|name| base.join("it's home").join(name));
    let settings = share_config_file(&base, &[&default, &fourth, &fifth], "settings.json");
    std::env::set_var("HOME", base.join("it's home"));
    let hook = |home: &Path| home.join("hooks").join(CLAUDE_HOOK_INSTALL_NAME);
    let command = |home: &Path| hook_command(&hook(home), Some("session"));

    for home in [&fourth, &fifth, &default] {
        ensure_claude_session_hook(home).unwrap();
    }
    assert_eq!(session_start_commands(&settings), [command(&fourth)]);

    // An explicit install refreshes the script of its own home, so its hook
    // takes over instead of joining the other one.
    install_claude().unwrap();
    assert_eq!(session_start_commands(&settings), [command(&default)]);

    // A hook whose script is gone reports nothing, so it does not count.
    fs::remove_file(hook(&default)).unwrap();
    ensure_claude_session_hook(&fifth).unwrap();
    assert!(session_start_commands(&settings).contains(&command(&fifth)));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn codex_homes_that_share_hooks_get_one_session_hook() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let homes = [base.join("codex-1"), base.join("codex-2")];
    let hooks = share_config_file(&base, &[&homes[0], &homes[1]], "hooks.json");

    for home in &homes {
        std::env::set_var(CODEX_HOME_ENV_VAR, home);
        install_codex().unwrap();
    }
    assert_eq!(
        session_start_commands(&hooks),
        [hook_command(
            &homes[1].join(CODEX_HOOK_INSTALL_NAME),
            Some("session")
        )]
    );

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// Installs two homes that share `file` and a hook of the user, then uninstalls
/// each of them while the other one stays.
#[cfg(unix)]
fn check_uninstall_leaves_the_hook_of_the_home_that_stays(
    home_env: &str,
    file: &str,
    script: &str,
    install: fn(),
    uninstall: fn(),
) {
    let base = unique_base();
    let homes = [base.join("it's home 1"), base.join("it's home 2")];
    let shared = share_config_file(&base, &[&homes[0], &homes[1]], file);
    let own = json!({"hooks": {"SessionStart": [
        {"hooks": [{"type": "command", "command": "echo mine"}]}
    ]}});
    fs::write(&shared, own.to_string()).unwrap();
    let run = |home: &Path, action: fn()| {
        std::env::set_var(home_env, home);
        action();
    };
    let expected = |home: &Path| {
        [
            "echo mine".to_string(),
            hook_command(&home.join(script), Some("session")),
        ]
    };

    for (stays, leaves) in [(&homes[0], &homes[1]), (&homes[1], &homes[0])] {
        run(stays, install);
        run(leaves, install);
        assert_eq!(session_start_commands(&shared), expected(leaves));
        run(leaves, uninstall);
        assert_eq!(session_start_commands(&shared), expected(stays));
        assert!(stays.join(script).is_file());
        assert!(!leaves.join(script).exists());
    }

    // A home that gave its hook away leaves: the other one keeps it, and later
    // does not hand it to a script that is gone.
    run(&homes[0], install);
    run(&homes[1], uninstall);
    assert_eq!(session_start_commands(&shared), expected(&homes[0]));
    run(&homes[0], uninstall);
    assert_eq!(session_start_commands(&shared), ["echo mine"]);

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn claude_uninstall_leaves_the_hook_of_the_home_that_stays() {
    let _lock = integration_env_lock();
    check_uninstall_leaves_the_hook_of_the_home_that_stays(
        CLAUDE_CONFIG_DIR_ENV_VAR,
        "settings.json",
        "hooks/herdr-agent-state.sh",
        || drop(install_claude().unwrap()),
        || drop(uninstall_claude().unwrap()),
    );
}

#[cfg(unix)]
#[test]
fn codex_uninstall_leaves_the_hook_of_the_home_that_stays() {
    let _lock = integration_env_lock();
    check_uninstall_leaves_the_hook_of_the_home_that_stays(
        CODEX_HOME_ENV_VAR,
        "hooks.json",
        "herdr-agent-state.sh",
        || drop(install_codex().unwrap()),
        || drop(uninstall_codex().unwrap()),
    );
}

#[cfg(unix)]
#[test]
fn claude_uninstall_hands_the_hook_only_to_a_home_that_still_uses_the_settings() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let homes = ["stays", "moved", "broken", "leaves"].map(|name| base.join(name));
    let [stays, moved, broken, leaves] = &homes;
    let settings = share_config_file(&base, &[stays, moved, broken, leaves], "settings.json");
    let hook = |home: &Path| home.join("hooks").join(CLAUDE_HOOK_INSTALL_NAME);
    for home in &homes {
        install_claude_in(home).unwrap();
    }
    fs::remove_file(moved.join("settings.json")).unwrap();
    fs::write(moved.join("settings.json"), "{}").unwrap();
    fs::remove_file(hook(broken)).unwrap();

    std::env::set_var(CLAUDE_CONFIG_DIR_ENV_VAR, leaves);
    uninstall_claude().unwrap();
    assert_eq!(
        session_start_commands(&settings),
        [hook_command(&hook(stays), Some("session"))]
    );

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// Homes can share the folder with the hook script as well as the settings.
#[cfg(unix)]
#[test]
fn claude_uninstall_keeps_a_script_that_another_home_runs() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [stays, leaves] = ["stays", "leaves"].map(|name| base.join(name));
    let settings = share_config_file(&base, &[&stays, &leaves], "settings.json");
    fs::create_dir(stays.join("hooks")).unwrap();
    std::os::unix::fs::symlink(stays.join("hooks"), leaves.join("hooks")).unwrap();
    install_claude_in(&stays).unwrap();
    install_claude_in(&leaves).unwrap();
    let script = stays.join("hooks").join(CLAUDE_HOOK_INSTALL_NAME);

    // The second uninstall finds nothing of its own left to remove.
    std::env::set_var(CLAUDE_CONFIG_DIR_ENV_VAR, &leaves);
    for _ in 0..2 {
        uninstall_claude().unwrap();
        assert_eq!(
            session_start_commands(&settings),
            [hook_command(&script, Some("session"))]
        );
        assert!(script.is_file());
    }

    std::env::set_var(CLAUDE_CONFIG_DIR_ENV_VAR, &stays);
    uninstall_claude().unwrap();
    assert!(!claude_session_hook_installed(&stays));
    assert!(!script.exists());

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// Unlike `!exists()`, this is false for a link that leads nowhere.
#[cfg(unix)]
fn is_gone(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
}

/// An agent whose config homes can share the hook script through a symlink.
#[cfg(unix)]
struct ScriptSharing {
    target: crate::api::schema::IntegrationTarget,
    home_env: &'static str,
    config: &'static str,
    script: &'static str,
    /// What is a symlink in the home: the folder of the script or the script.
    link: &'static str,
}

#[cfg(unix)]
const CLAUDE_SHARING: ScriptSharing = ScriptSharing {
    target: crate::api::schema::IntegrationTarget::Claude,
    home_env: CLAUDE_CONFIG_DIR_ENV_VAR,
    config: "settings.json",
    script: "hooks/herdr-agent-state.sh",
    link: "hooks",
};

#[cfg(unix)]
const CODEX_SHARING: ScriptSharing = ScriptSharing {
    target: crate::api::schema::IntegrationTarget::Codex,
    home_env: CODEX_HOME_ENV_VAR,
    config: "hooks.json",
    script: "herdr-agent-state.sh",
    link: "herdr-agent-state.sh",
};

#[cfg(unix)]
impl ScriptSharing {
    /// Makes `homes`, with the script of each in `owner`. Every config file has
    /// a hook of the user; it is one file for all homes when `share_config`.
    fn create(&self, base: &Path, homes: &[&Path], owner: &Path, share_config: bool) {
        let own = json!({"hooks": {"SessionStart": [
            {"hooks": [{"type": "command", "command": "echo mine"}]}
        ]}})
        .to_string();
        if self.link == self.script {
            fs::create_dir_all(owner).unwrap();
        } else {
            fs::create_dir_all(owner.join(self.link)).unwrap();
        }
        if share_config {
            share_config_file(base, homes, self.config);
            fs::write(base.join(self.config), &own).unwrap();
        }
        for home in homes {
            fs::create_dir_all(home).unwrap();
            if !share_config {
                fs::write(home.join(self.config), &own).unwrap();
            }
            if *home != owner {
                std::os::unix::fs::symlink(owner.join(self.link), home.join(self.link)).unwrap();
            }
        }
    }

    fn install(&self, home: &Path) {
        std::env::set_var(self.home_env, home);
        install_target(self.target).unwrap();
    }

    fn uninstall(&self, home: &Path) -> String {
        std::env::set_var(self.home_env, home);
        uninstall_target(self.target).unwrap().join("\n")
    }

    fn status(&self, home: &Path) -> IntegrationStatus {
        std::env::set_var(self.home_env, home);
        installed_integration_statuses()
            .into_iter()
            .find(|status| status.target == self.target)
            .unwrap()
    }

    /// The commands that run in `home` when its hook is `hook_home`'s.
    fn check_commands(&self, home: &Path, hook_home: Option<&Path>) {
        let mut expected = vec!["echo mine".to_string()];
        if let Some(hook_home) = hook_home {
            let script = hook_home.join(self.script);
            assert!(script.is_file(), "{} is gone", script.display());
            expected.push(hook_command(&script, Some("session")));
        }
        assert_eq!(session_start_commands(&home.join(self.config)), expected);
    }

    /// Two homes share the script. Each leaves first once, and the script lies
    /// in the first home or outside both.
    fn check_the_last_uninstall_removes_the_script(&self, share_config: bool) {
        for (stays, leaves) in [(0, 1), (1, 0)] {
            for in_first_home in [true, false] {
                let base = unique_base();
                let homes = [base.join("it's home 1"), base.join("it's home 2")];
                let owner = if in_first_home {
                    homes[0].clone()
                } else {
                    base.join("shared")
                };
                self.create(&base, &[&homes[0], &homes[1]], &owner, share_config);
                self.install(&homes[0]);
                self.install(&homes[1]);
                let (stays, leaves) = (&homes[stays], &homes[leaves]);

                // The second uninstall finds nothing of its own left to remove.
                let has_own_link = self.link == self.script && *leaves != owner;
                for again in [false, true] {
                    let messages = self.uninstall(leaves);
                    self.check_commands(stays, Some(stays));
                    self.check_commands(leaves, share_config.then_some(stays.as_path()));
                    assert_eq!(is_gone(&leaves.join(self.script)), has_own_link);
                    let expected = if has_own_link && again {
                        "hook found at"
                    } else {
                        ": another config home uses it"
                    };
                    assert!(messages.contains(expected), "{messages}");
                }

                for _ in 0..2 {
                    self.uninstall(stays);
                    self.check_commands(stays, None);
                    self.check_commands(leaves, None);
                    for home in [&owner, stays, leaves] {
                        assert!(is_gone(&home.join(self.script)));
                    }
                }

                clear_integration_path_env();
                let _ = fs::remove_dir_all(base);
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn claude_uninstall_keeps_a_shared_script_that_other_settings_run() {
    let _lock = integration_env_lock();
    CLAUDE_SHARING.check_the_last_uninstall_removes_the_script(false);
}

#[cfg(unix)]
#[test]
fn codex_uninstall_keeps_a_shared_script_that_other_settings_run() {
    let _lock = integration_env_lock();
    CODEX_SHARING.check_the_last_uninstall_removes_the_script(false);
}

#[cfg(unix)]
#[test]
fn claude_uninstall_from_all_homes_that_share_everything_leaves_no_hook() {
    let _lock = integration_env_lock();
    CLAUDE_SHARING.check_the_last_uninstall_removes_the_script(true);
}

#[cfg(unix)]
#[test]
fn codex_uninstall_from_all_homes_that_share_everything_leaves_no_hook() {
    let _lock = integration_env_lock();
    CODEX_SHARING.check_the_last_uninstall_removes_the_script(true);
}

/// Older versions did not list the homes that share a script.
#[cfg(unix)]
#[test]
fn claude_uninstall_keeps_a_shared_script_with_an_unlisted_home() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [older, leaves] = ["older", "leaves"].map(|name| base.join(name));
    let owner = base.join("shared");
    CLAUDE_SHARING.create(&base, &[&older, &leaves], &owner, false);
    CLAUDE_SHARING.install(&older);
    fs::write(
        owner.join(CLAUDE_SHARING.script),
        rendered_claude_hook_asset(),
    )
    .unwrap();
    CLAUDE_SHARING.install(&leaves);

    let messages = CLAUDE_SHARING.uninstall(&leaves);
    CLAUDE_SHARING.check_commands(&older, Some(&older));
    CLAUDE_SHARING.check_commands(&leaves, None);
    assert!(messages.contains("another one may use it"), "{messages}");

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// The link of a home that left stays while the link of another home leads
/// through it, and goes with that one.
#[cfg(unix)]
#[test]
fn codex_uninstall_keeps_a_link_that_another_home_follows() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [owner, middle, follows] = ["owner", "middle", "follows"].map(|name| base.join(name));
    let homes = [&owner, &middle, &follows];
    CODEX_SHARING.create(&base, &homes.map(PathBuf::as_path), &owner, false);
    let script = |home: &Path| home.join(CODEX_SHARING.script);
    fs::remove_file(script(&follows)).unwrap();
    std::os::unix::fs::symlink(script(&middle), script(&follows)).unwrap();
    for home in homes {
        CODEX_SHARING.install(home);
    }

    CODEX_SHARING.uninstall(&middle);
    CODEX_SHARING.check_commands(&follows, Some(&follows));
    CODEX_SHARING.uninstall(&follows);
    CODEX_SHARING.check_commands(&owner, Some(&owner));
    assert!(is_gone(&script(&middle)));
    assert!(is_gone(&script(&follows)));
    CODEX_SHARING.uninstall(&owner);
    assert!(is_gone(&script(&owner)));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn codex_uninstall_defers_links_when_a_peer_config_is_unreadable() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [peer, leaves, owner] = ["peer", "leaves", "owner"].map(|name| base.join(name));
    CODEX_SHARING.create(&base, &[&peer, &leaves], &owner, true);
    CODEX_SHARING.install(&peer);
    CODEX_SHARING.install(&leaves);
    let config = peer.join(CODEX_SHARING.config);
    let commands = fs::read(&config).unwrap();
    fs::remove_file(&config).unwrap();
    // A directory cannot be read as a config, even by root.
    fs::create_dir(&config).unwrap();
    let message = CODEX_SHARING.uninstall(&leaves);
    fs::remove_dir(&config).unwrap();
    fs::write(&config, commands).unwrap();
    CODEX_SHARING.check_commands(&peer, Some(&leaves));
    assert!(message.contains("retry uninstall"), "{message}");
    fs::write(&config, "{}").unwrap();
    CODEX_SHARING.uninstall(&leaves);
    assert!(is_gone(&leaves.join(CODEX_SHARING.script)));
    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn codex_uninstall_keeps_user_links_but_removes_the_terminal_script() {
    let _lock = integration_env_lock();
    for depth in [2, if cfg!(target_os = "linux") { 40 } else { 3 }] {
        let base = unique_base();
        let home = base.join("home");
        fs::create_dir_all(&home).unwrap();
        let entry = home.join(CODEX_SHARING.script);
        let target = base.join("generated");
        let mut next = target.clone();
        let mut user_links = Vec::new();
        for n in 1..depth {
            let link = base.join(format!("choice-{n}"));
            std::os::unix::fs::symlink(&next, &link).unwrap();
            user_links.push(link.clone());
            next = link;
        }
        std::os::unix::fs::symlink(&next, &entry).unwrap();
        CODEX_SHARING.install(&home);
        assert!(target.is_file());
        CODEX_SHARING.uninstall(&home);
        assert!(is_gone(&entry));
        assert!(is_gone(&target));
        assert!(user_links.iter().all(|link| link.is_symlink()));
        clear_integration_path_env();
        let _ = fs::remove_dir_all(base);
    }
}

#[cfg(unix)]
#[test]
fn codex_uninstall_retries_installed_intermediate_links() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let _lock = integration_env_lock();
    for blocked in ["middle", "owner"] {
        let base = unique_base();
        let [home, middle, owner] = ["home", "middle", "owner"].map(|name| base.join(name));
        let script = |dir: &Path| dir.join(CODEX_SHARING.script);
        CODEX_SHARING.create(&base, &[&middle, &home], &owner, false);
        fs::remove_file(script(&home)).unwrap();
        symlink(script(&middle), script(&home)).unwrap();
        CODEX_SHARING.install(&middle);
        CODEX_SHARING.install(&home);
        CODEX_SHARING.uninstall(&middle);
        CODEX_SHARING.check_commands(&home, Some(&home));

        let dir = base.join(blocked);
        let mode = fs::metadata(&dir).unwrap().permissions();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let can_write = fs::write(dir.join("probe"), "").is_ok();
        std::env::set_var(CODEX_SHARING.home_env, &home);
        let result = uninstall_target(CODEX_SHARING.target);
        fs::set_permissions(&dir, mode).unwrap();
        if can_write {
            result.unwrap();
        } else {
            assert!(result.is_err());
            CODEX_SHARING.uninstall(&home);
        }
        for path in [&home, &middle, &owner] {
            assert!(
                is_gone(&script(path)),
                "{blocked}: {} remains",
                path.display()
            );
        }
        clear_integration_path_env();
        let _ = fs::remove_dir_all(base);
    }
}

#[cfg(unix)]
#[test]
fn codex_uninstall_can_retry_a_failed_target_removal() {
    use std::os::unix::fs::PermissionsExt;

    let _lock = integration_env_lock();
    let base = unique_base();
    let [home, owner] = ["home", "owner"].map(|name| base.join(name));
    CODEX_SHARING.create(&base, &[&home], &owner, false);
    CODEX_SHARING.install(&home);
    let entry = home.join(CODEX_SHARING.script);
    let target = owner.join(CODEX_SHARING.script);
    let permissions = fs::metadata(&owner).unwrap().permissions();
    fs::set_permissions(&owner, fs::Permissions::from_mode(0o555)).unwrap();
    // Privileged runners can remove the file even here.
    let can_write = fs::write(owner.join("probe"), "").is_ok();
    let result = uninstall_target(CODEX_SHARING.target);
    fs::set_permissions(&owner, permissions).unwrap();
    if can_write {
        result.unwrap();
    } else {
        assert!(result.is_err());
        assert!(entry.is_file(), "the retry lost its route to the script");
        CODEX_SHARING.uninstall(&home);
    }
    assert!(is_gone(&entry));
    assert!(is_gone(&target));
    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn claude_uninstall_distinguishes_a_separate_same_named_script() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    CLAUDE_SHARING.create(&base, &[&home], &home, false);
    CLAUDE_SHARING.install(&home);
    let custom = home.join("custom").join(CLAUDE_HOOK_INSTALL_NAME);
    fs::create_dir_all(custom.parent().unwrap()).unwrap();
    fs::write(&custom, "echo custom").unwrap();
    let file = home.join("settings.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let command = hook_command(&custom, Some("session"));
    settings["hooks"]["SessionStart"]
        .as_array_mut()
        .unwrap()
        .push(json!({"hooks":[{"type":"command","command":command}]}));
    fs::write(&file, settings.to_string()).unwrap();
    CLAUDE_SHARING.uninstall(&home);
    assert!(is_gone(&home.join(CLAUDE_SHARING.script)));
    assert_eq!(fs::read_to_string(custom).unwrap(), "echo custom");
    assert!(session_start_commands(&file).contains(&command));
    assert_eq!(
        CLAUDE_SHARING.status(&home).state,
        IntegrationStatusKind::NotInstalled
    );
    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// The uninstall of a script from an older version says which file is left, and
/// once that is deleted a new install can be uninstalled completely.
#[cfg(unix)]
#[test]
fn claude_uninstall_tells_how_to_finish_with_an_older_script() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [home, owner] = ["home", "shared"].map(|name| base.join(name));
    let script = owner.join(CLAUDE_SHARING.script);
    CLAUDE_SHARING.create(&base, &[&home], &owner, false);
    fs::write(&script, rendered_claude_hook_asset()).unwrap();
    CLAUDE_SHARING.install(&home);

    let messages = CLAUDE_SHARING.uninstall(&home);
    let real = fs::canonicalize(&script).unwrap();
    let hint = format!("if none does, delete {}", real.display());
    assert!(messages.contains(&hint), "{messages}");

    fs::remove_file(real).unwrap();
    CLAUDE_SHARING.install(&home);
    CLAUDE_SHARING.uninstall(&home);
    assert!(is_gone(&script));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// The state that the hook `command` reports to Herdr when a session starts.
#[cfg(unix)]
fn state_reported_at_session_start(base: &Path, command: &str) -> Option<String> {
    use std::io::BufRead;

    let payload = base.join("payload.json");
    fs::write(
        &payload,
        r#"{"hook_event_name":"SessionStart","session_id":"s1"}"#,
    )
    .unwrap();
    // macOS temp dirs are too long for a Unix socket path.
    let unique = base.file_name().unwrap().to_string_lossy().into_owned();
    let socket = PathBuf::from(format!(
        "/tmp/herdr-v4-{}.sock",
        unique.trim_start_matches("herdr-integration-install-test-")
    ));
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let status = std::process::Command::new("sh")
        .args(["-c", command])
        .stdin(fs::File::open(&payload).unwrap())
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .env("HERDR_SOCKET_PATH", &socket)
        .status()
        .unwrap();
    assert!(status.success());
    // A report waits in the listener's backlog after the hook exits.
    let accepted = listener.accept();
    let _ = fs::remove_file(&socket);
    let (stream, _) = accepted.ok()?;
    stream.set_nonblocking(false).unwrap();
    let mut line = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut line)
        .unwrap();
    let request: Value = serde_json::from_str(&line).unwrap();
    request["params"]["state"].as_str().map(str::to_string)
}

#[cfg(unix)]
#[test]
fn shared_settings_hand_a_version_4_hook_back_with_the_action_it_accepts() {
    let _lock = integration_env_lock();
    for (agent, version_4) in [
        (
            &CLAUDE_SHARING,
            include_str!("../../tests/fixtures/integration/claude-hook-v4.sh"),
        ),
        (
            &CODEX_SHARING,
            include_str!("../../tests/fixtures/integration/codex-hook-v4.sh"),
        ),
    ] {
        let base = unique_base();
        let [first, second] = ["first", "second"].map(|name| base.join(name));
        share_config_file(&base, &[&first, &second], agent.config);
        agent.install(&first);
        let peer = second.join(agent.script);
        let unrelated = base.join("unrelated").join(agent.script);
        fs::create_dir_all(peer.parent().unwrap()).unwrap();
        fs::create_dir_all(unrelated.parent().unwrap()).unwrap();
        fs::write(&peer, version_4).unwrap();
        fs::write(&unrelated, "#!/bin/sh\n").unwrap();
        let shared = base.join(agent.config);
        let mine = hook_command(&unrelated, Some("idle"));
        let current = hook_command(&first.join(agent.script), Some("session"));
        let old = hook_command(&peer, Some("idle"));
        let hooks = [mine.clone(), current.clone(), old.clone()]
            .map(|command| json!({"type": "command", "command": command}));
        let config = json!({"hooks": {"SessionStart": [{"hooks": hooks}]}});
        fs::write(&shared, config.to_string()).unwrap();
        for home in [&first, &second] {
            let status = agent.status(home);
            assert_eq!(status.state, IntegrationStatusKind::Outdated);
            assert_eq!(status.installed_version, Some(4));
            assert_eq!(status.path, second.join(agent.script));
        }
        agent.install(&first);
        assert_eq!(agent.status(&first).state, IntegrationStatusKind::Current);
        assert_eq!(agent.status(&second).state, IntegrationStatusKind::Current);
        assert_eq!(session_start_commands(&shared), [mine.clone(), current]);
        agent.uninstall(&first);
        assert_eq!(session_start_commands(&shared), [mine.clone(), old.clone()]);
        assert_eq!(
            state_reported_at_session_start(&base, &old).as_deref(),
            Some("idle")
        );
        // It reports no session, so setup must still offer a hook that does.
        if matches!(agent.target, crate::api::schema::IntegrationTarget::Claude) {
            assert!(!claude_session_hook_installed(&second));
        }
        let status = agent.status(&second);
        assert_eq!(status.state, IntegrationStatusKind::Outdated);
        assert_eq!(status.path, peer);

        // An older herdr installs the peer again before the first home leaves.
        // The peer already runs its hooks, so they stay as they are.
        agent.install(&first);
        let mut config: Value =
            serde_json::from_str(&fs::read_to_string(&shared).unwrap()).unwrap();
        let peer_entry = json!({"hooks": [{"type": "command", "command": old, "timeout": 10}]});
        config["hooks"]["Stop"] = json!([peer_entry]);
        let start = config["hooks"]["SessionStart"].as_array_mut().unwrap();
        start.push(peer_entry.clone());
        fs::write(&shared, config.to_string()).unwrap();
        agent.uninstall(&first);
        assert_eq!(session_start_commands(&shared), [mine, old]);
        let config: Value = serde_json::from_str(&fs::read_to_string(&shared).unwrap()).unwrap();
        assert_eq!(config["hooks"]["Stop"], json!([peer_entry]));
        clear_integration_path_env();
        let _ = fs::remove_dir_all(base);
    }
}

#[cfg(unix)]
#[test]
fn linked_home_recognizes_its_own_unmarked_hook_only() {
    let _lock = integration_env_lock();
    for agent in [&CLAUDE_SHARING, &CODEX_SHARING] {
        let base = unique_base();
        let [home, alias, other] = ["home", "alias", "other"].map(|name| base.join(name));
        let script = home.join(agent.script);
        let config = home.join(agent.config);
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, "#!/bin/sh\n").unwrap();
        register_start_hook(&config, &script, "idle");
        std::os::unix::fs::symlink(&home, &alias).unwrap();
        let status = agent.status(&alias);
        assert_eq!(status.state, IntegrationStatusKind::Outdated);
        assert_eq!(status.installed_version, None);
        assert_eq!(status.path, script);

        let unrelated = other.join(agent.script);
        fs::create_dir_all(unrelated.parent().unwrap()).unwrap();
        fs::copy(&script, &unrelated).unwrap();
        register_start_hook(&config, &unrelated, "idle");
        assert_eq!(
            agent.status(&alias).state,
            IntegrationStatusKind::NotInstalled
        );
        clear_integration_path_env();
        let _ = fs::remove_dir_all(base);
    }
}

/// Before the participant list, an old peer could use the owner's script
/// without leaving any record in the owner's home.
#[cfg(unix)]
#[test]
fn legacy_owner_uninstall_preserves_the_unlisted_peer_hook() {
    let _lock = integration_env_lock();
    for agent in [&CLAUDE_SHARING, &CODEX_SHARING] {
        for reinstall in [false, true] {
            let base = unique_base();
            let [owner, peer] = ["owner", "peer"].map(|name| base.join(name));
            agent.create(&base, &[&owner, &peer], &owner, false);
            agent.install(&owner);
            agent.install(&peer);
            let script = owner.join(agent.script);
            let old = fs::read_to_string(&script).unwrap();
            let (before_list, _) = old.split_once("# HERDR_SHARED_BY=").unwrap();
            fs::write(&script, before_list).unwrap();
            if reinstall {
                agent.install(&owner);
            }
            let messages = agent.uninstall(&owner);
            agent.check_commands(&owner, None);
            agent.check_commands(&peer, Some(&peer));
            let removed = agent.status(&owner);
            assert_eq!(removed.state, IntegrationStatusKind::NotInstalled);
            assert_eq!(removed.installed_version, None);
            assert_eq!(agent.status(&peer).state, IntegrationStatusKind::Current);

            // Only the peer should be told to update an older retained script.
            fs::write(&script, "# HERDR_INTEGRATION_VERSION=1\n").unwrap();
            assert_eq!(agent.status(&peer).state, IntegrationStatusKind::Outdated);
            assert_eq!(
                agent.status(&owner).state,
                IntegrationStatusKind::NotInstalled
            );
            assert!(!outdated_installed_integrations()
                .iter()
                .any(|status| status.target == agent.target));
            let hint = format!(
                "if none does, delete {}",
                fs::canonicalize(&script).unwrap().display()
            );
            assert!(messages.contains(&hint), "{messages}");
            clear_integration_path_env();
            let _ = fs::remove_dir_all(base);
        }
    }
}

/// The folder of the script looks like a config home, but it is not the only
/// one that an older version can have installed the script for.
#[cfg(unix)]
#[test]
fn claude_uninstall_keeps_an_older_script_that_lies_in_another_home() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [owner, older, newer] = ["owner", "older", "newer"].map(|name| base.join(name));
    CLAUDE_SHARING.create(&base, &[&owner, &older, &newer], &owner, false);
    CLAUDE_SHARING.install(&older);
    let script = owner.join(CLAUDE_SHARING.script);
    fs::write(&script, rendered_claude_hook_asset()).unwrap();

    CLAUDE_SHARING.install(&newer);
    CLAUDE_SHARING.uninstall(&newer);
    CLAUDE_SHARING.check_commands(&older, Some(&older));

    // The list names the homes that this version installs, although it can lack
    // others.
    CLAUDE_SHARING.install(&newer);
    CLAUDE_SHARING.install(&owner);
    CLAUDE_SHARING.uninstall(&owner);
    CLAUDE_SHARING.check_commands(&newer, Some(&newer));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn claude_uninstall_keeps_a_script_shared_with_a_nested_home() {
    let _lock = integration_env_lock();
    // Whether the inner home leaves first, and whether an older version
    // installed it.
    for (inner_leaves, older) in [(true, false), (false, false), (false, true)] {
        let base = unique_base();
        let outer = base.join("outer");
        let inner = outer.join("profiles/inner");
        CLAUDE_SHARING.create(&base, &[&inner, &outer], &inner, false);
        CLAUDE_SHARING.install(&inner);
        let script = inner.join(CLAUDE_SHARING.script);
        if older {
            fs::write(&script, rendered_claude_hook_asset()).unwrap();
        }
        CLAUDE_SHARING.install(&outer);

        let (stays, leaves) = if inner_leaves {
            (&outer, &inner)
        } else {
            (&inner, &outer)
        };
        CLAUDE_SHARING.uninstall(leaves);
        CLAUDE_SHARING.check_commands(stays, Some(stays));
        let messages = CLAUDE_SHARING.uninstall(stays);
        if older {
            assert!(script.is_file());
            assert!(messages.contains("if none does, delete"), "{messages}");
        } else {
            assert!(is_gone(&script));
        }

        clear_integration_path_env();
        let _ = fs::remove_dir_all(base);
    }
}

/// A home that was installed through another path of it still runs its hook, so
/// it does not count as gone.
#[cfg(unix)]
#[test]
fn claude_uninstall_names_the_path_that_a_home_was_installed_through() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [home, alias, other] = ["home", "alias", "other"].map(|name| base.join(name));
    let owner = base.join("shared");
    CLAUDE_SHARING.create(&base, &[&home, &other], &owner, false);
    std::os::unix::fs::symlink(&home, &alias).unwrap();
    CLAUDE_SHARING.install(&alias);
    CLAUDE_SHARING.install(&other);

    let messages = CLAUDE_SHARING.uninstall(&home);
    let script = alias.join(CLAUDE_SHARING.script);
    let reason = format!("this config home runs it as {}", script.display());
    assert!(messages.contains(&reason), "{messages}");
    CLAUDE_SHARING.uninstall(&other);
    CLAUDE_SHARING.check_commands(&alias, Some(&alias));
    CLAUDE_SHARING.uninstall(&alias);
    CLAUDE_SHARING.check_commands(&alias, None);
    assert!(is_gone(&owner.join(CLAUDE_SHARING.script)));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

/// Two homes that share the script wait for the hook that a third one has.
#[cfg(unix)]
#[test]
fn claude_uninstall_keeps_a_shared_script_for_a_home_that_waits_for_the_hook() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let [leaves, waits, active] = ["leaves", "waits", "active"].map(|name| base.join(name));
    CLAUDE_SHARING.create(&base, &[&leaves, &waits, &active], &leaves, true);
    fs::remove_file(active.join("hooks")).unwrap();
    for home in [&leaves, &waits, &active] {
        CLAUDE_SHARING.install(home);
    }

    CLAUDE_SHARING.uninstall(&leaves);
    CLAUDE_SHARING.check_commands(&active, Some(&active));
    CLAUDE_SHARING.uninstall(&active);
    CLAUDE_SHARING.check_commands(&waits, Some(&waits));
    CLAUDE_SHARING.uninstall(&waits);
    CLAUDE_SHARING.check_commands(&waits, None);
    assert!(!leaves.join(CLAUDE_SHARING.script).exists());

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

// The Windows CI job runs only tests with `windows_` in the name.
#[test]
fn a_hook_command_names_its_script_on_windows_and_unix() {
    for (shell, script, command) in [
        (
            HookShell::PowerShell,
            r"C:\Users\O'Neil λ\.claude\hooks\herdr-agent-state.ps1",
            r#"powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Users\O'Neil λ\.claude\hooks\herdr-agent-state.ps1" session"#,
        ),
        (
            HookShell::Bash,
            "/home/o'neil λ/.claude/hooks/herdr-agent-state.sh",
            r#"bash '/home/o'"'"'neil λ/.claude/hooks/herdr-agent-state.sh' session"#,
        ),
    ] {
        assert_eq!(shell.command(Path::new(script), Some("session")), command);
        assert_eq!(shell.script(command, "session"), Some(script.into()));
        // Commands the user wrote around the script are not herdr's.
        assert_eq!(shell.script(&format!("{command} session"), "session"), None);
        assert_eq!(shell.script(&format!("echo; {command}"), "session"), None);
    }
}

#[test]
fn a_home_counts_the_hook_of_another_home_on_windows_and_unix() {
    let base = unique_base_without_clearing_env();
    let [first, second] = ["first", "second"].map(|name| base.join("it's home").join(name));
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    let script = install_claude_in(&first).unwrap().hook_path;
    let second_script = second.join("hooks").join(CLAUDE_HOOK_INSTALL_NAME);
    let status = || {
        integration_status_at(
            crate::api::schema::IntegrationTarget::Claude,
            second_script.clone(),
            CLAUDE_INTEGRATION_VERSION,
        )
    };
    fs::copy(first.join("settings.json"), second.join("settings.json")).unwrap();

    assert!(claude_session_hook_installed(&second));
    assert_eq!(status().state, IntegrationStatusKind::Current);
    assert_eq!(status().path, script);
    fs::remove_file(script).unwrap();
    assert!(!claude_session_hook_installed(&second));
    assert_eq!(status().state, IntegrationStatusKind::NotInstalled);

    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_claude_is_idempotent_for_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let claude_dir = home.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    std::env::set_var("HOME", &home);

    install_claude().unwrap();
    install_claude().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(claude_dir.join("settings.json")).unwrap())
            .unwrap();
    assert_eq!(
        settings["hooks"]["SessionStart"].as_array().unwrap().len(),
        1
    );
    assert!(settings["hooks"].get("UserPromptSubmit").is_none());
    assert!(settings["hooks"].get("PreToolUse").is_none());
    assert!(settings["hooks"].get("PermissionRequest").is_none());
    assert!(settings["hooks"].get("PostToolUse").is_none());
    assert!(settings["hooks"].get("PostToolUseFailure").is_none());
    assert!(settings["hooks"].get("SubagentStop").is_none());
    assert!(settings["hooks"].get("Stop").is_none());
    assert!(settings["hooks"].get("SessionEnd").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_claude_removes_deprecated_completion_hooks_and_preserves_user_hooks() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let claude_dir = home.join(".claude");
    let hooks_dir = claude_dir.join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join(CLAUDE_HOOK_INSTALL_NAME);
    let settings = serde_json::json!({
        "hooks": {
            "PostToolUse": [{
                "matcher": "*",
                "hooks": [
                    {"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10},
                    {"type": "command", "command": "echo keep-post", "timeout": 10}
                ]
            }],
            "PostToolUseFailure": [{
                "matcher": "*",
                "hooks": [
                    {"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10},
                    {"type": "command", "command": "echo keep-failure", "timeout": 10}
                ]
            }],
            "SubagentStop": [{
                "matcher": "*",
                "hooks": [
                    {"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10},
                    {"type": "command", "command": "echo keep-subagent", "timeout": 10}
                ]
            }],
            "SessionEnd": [{
                "matcher": "*",
                "hooks": [
                    {"type": "command", "command": format!("bash '{}' release", hook_path.display()), "timeout": 10},
                    {"type": "command", "command": "echo keep-session-end", "timeout": 10}
                ]
            }]
        }
    });
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_string(&settings).unwrap(),
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_claude().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(claude_dir.join("settings.json")).unwrap())
            .unwrap();
    assert_eq!(
        settings["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "echo keep-post"
    );
    assert_eq!(
        settings["hooks"]["PostToolUseFailure"][0]["hooks"][0]["command"],
        "echo keep-failure"
    );
    assert_eq!(
        settings["hooks"]["SubagentStop"][0]["hooks"][0]["command"],
        "echo keep-subagent"
    );
    assert_eq!(
        settings["hooks"]["SessionEnd"][0]["hooks"][0]["command"],
        "echo keep-session-end"
    );
    assert!(settings["hooks"].get("UserPromptSubmit").is_none());
    assert!(settings["hooks"].get("PreToolUse").is_none());
    assert!(settings["hooks"].get("Stop").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

fn register_start_hook(config: &Path, script: &Path, action: &str) {
    let command = hook_command(script, Some(action));
    let settings = json!({"hooks": {"SessionStart": [
        {"hooks": [{"type": "command", "command": command}]}
    ]}});
    fs::write(config, settings.to_string()).unwrap();
}

#[test]
fn claude_v9_integration_status_is_outdated_until_reinstalled() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let claude_hooks_dir = home.join(".claude").join("hooks");
    fs::create_dir_all(&claude_hooks_dir).unwrap();
    let hook_path = claude_hooks_dir.join(CLAUDE_HOOK_INSTALL_NAME);
    register_start_hook(&home.join(".claude/settings.json"), &hook_path, "session");
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=claude\n# HERDR_INTEGRATION_VERSION=9\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let statuses = installed_integration_statuses();
    let claude = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Claude)
        .unwrap();

    assert_eq!(claude.path, hook_path);
    assert_eq!(claude.installed_version, Some(9));
    assert_eq!(claude.expected_version, CLAUDE_INTEGRATION_VERSION);
    assert_eq!(claude.state, IntegrationStatusKind::Outdated);

    install_claude().unwrap();
    let status = integration_status_at(
        crate::api::schema::IntegrationTarget::Claude,
        hook_path,
        CLAUDE_INTEGRATION_VERSION,
    );
    assert_eq!(status.installed_version, Some(CLAUDE_INTEGRATION_VERSION));
    assert_eq!(status.state, IntegrationStatusKind::Current);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn claude_v2_integration_status_is_outdated() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let claude_hooks_dir = home.join(".claude").join("hooks");
    fs::create_dir_all(&claude_hooks_dir).unwrap();
    let hook_path = claude_hooks_dir.join(CLAUDE_HOOK_INSTALL_NAME);
    register_start_hook(&home.join(".claude/settings.json"), &hook_path, "idle");
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=claude\n# HERDR_INTEGRATION_VERSION=2\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let statuses = installed_integration_statuses();
    let claude = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Claude)
        .unwrap();

    assert_eq!(claude.path, hook_path);
    assert_eq!(claude.installed_version, Some(2));
    assert_eq!(claude.expected_version, CLAUDE_INTEGRATION_VERSION);
    assert_eq!(claude.state, IntegrationStatusKind::Outdated);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn windows_hooks_decode_stdin_as_utf8() {
    // Windows PowerShell decodes `[Console]::In` with the console input code
    // page, which corrupts UTF-8 hook payloads on non-UTF-8 locales such as
    // Korean Windows (CP949) and makes the hook silently drop the session.
    // Every bundled PowerShell hook must read the raw stdin stream as UTF-8.
    // See #5253.
    for (name, asset) in [
        (
            "antigravity_cli",
            include_str!("assets/antigravity_cli/herdr-agent-state.ps1"),
        ),
        (
            "claude",
            include_str!("assets/claude/herdr-agent-state.ps1"),
        ),
        ("codex", include_str!("assets/codex/herdr-agent-state.ps1")),
        (
            "copilot",
            include_str!("assets/copilot/herdr-agent-state.ps1"),
        ),
        (
            "cursor",
            include_str!("assets/cursor/herdr-agent-state.ps1"),
        ),
        ("devin", include_str!("assets/devin/herdr-agent-state.ps1")),
        ("droid", include_str!("assets/droid/herdr-agent-state.ps1")),
        ("grok", include_str!("assets/grok/herdr-agent-state.ps1")),
        ("kimi", include_str!("assets/kimi/herdr-agent-state.ps1")),
        (
            "letta",
            include_str!("assets/letta/herdr-agent-session.ps1"),
        ),
        (
            "mastracode",
            include_str!("assets/mastracode/herdr-agent-state.ps1"),
        ),
        (
            "qodercli",
            include_str!("assets/qodercli/herdr-agent-state.ps1"),
        ),
        ("qwen", include_str!("assets/qwen/herdr-agent-session.ps1")),
    ] {
        assert!(
            !asset.contains("[Console]::In.ReadToEnd()"),
            "{name} hook must not decode stdin with the console input code page"
        );
        assert!(
            asset.contains("[Console]::OpenStandardInput()")
                && asset.contains("[System.Text.Encoding]::UTF8"),
            "{name} hook must decode raw stdin as UTF-8"
        );
    }
}

#[cfg(windows)]
#[test]
fn claude_windows_hook_reports_utf8_session_path() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(home.join(".claude")).unwrap();
    let previous_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &home);
    let installed = install_claude().unwrap();

    let capture = base.join("args.txt");
    let fake_herdr = base.join("herdr-capture.ps1");
    fs::write(
        &fake_herdr,
        "$capture = $env:HERDR_TEST_CAPTURE\n[System.IO.File]::WriteAllText($capture, ($args -join \"`n\"), [System.Text.UTF8Encoding]::new($false))\n",
    )
    .unwrap();

    // A Korean profile path: decoded with a non-UTF-8 console input code page
    // (CP949 on Korean Windows) it garbles the JSON and the hook exits silently.
    let transcript = "C:\\Users\\\u{d55c}\u{ae00}\\transcript.jsonl";
    let payload = format!(
        r#"{{"hook_event_name":"SessionStart","session_id":"claude-session","transcript_path":{}}}"#,
        serde_json::to_string(transcript).unwrap()
    );

    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&installed.hook_path)
        .arg("session")
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .env("HERDR_BIN_PATH", &fake_herdr)
        .env("HERDR_TEST_CAPTURE", &capture)
        .env_remove("CURSOR_VERSION")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "hook failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let args = fs::read_to_string(&capture).unwrap();
    assert!(args.contains("report-agent-session"), "captured: {args}");
    assert!(args.contains("--agent-session-id"), "captured: {args}");
    assert!(args.contains("claude-session"), "captured: {args}");
    assert!(args.contains(transcript), "captured: {args}");

    if let Some(home) = previous_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_claude_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let claude_dir = home.join(".claude");
    let hooks_dir = claude_dir.join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join(CLAUDE_HOOK_INSTALL_NAME);
    fs::write(&hook_path, CLAUDE_HOOK_ASSET).unwrap();
    let settings = serde_json::json!({
        "hooks": {
            "SessionStart": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' idle", hook_path.display()), "timeout": 10}]
            }],
            "UserPromptSubmit": [{
                "matcher": "*",
                "hooks": [
                    {"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10},
                    {"type": "command", "command": "echo keep", "timeout": 10}
                ]
            }],
            "PermissionRequest": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' blocked", hook_path.display()), "timeout": 10}]
            }],
            "PostToolUse": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10}]
            }],
            "PostToolUseFailure": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10}]
            }],
            "SubagentStop": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10}]
            }],
            "Stop": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' idle", hook_path.display()), "timeout": 10}]
            }],
            "SessionEnd": [{
                "matcher": "*",
                "hooks": [{"type": "command", "command": format!("bash '{}' release", hook_path.display()), "timeout": 10}]
            }]
        }
    });
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_string(&settings).unwrap(),
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_claude().unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(claude_dir.join("settings.json")).unwrap())
            .unwrap();

    assert!(result.updated_settings);
    assert_eq!(
        fs::read_to_string(&result.hook_path).unwrap(),
        CLAUDE_HOOK_ASSET
    );
    assert_eq!(
        settings["hooks"]["UserPromptSubmit"][0]["hooks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        settings["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
        "echo keep"
    );
    assert!(settings["hooks"].get("PermissionRequest").is_none());
    assert!(settings["hooks"].get("SessionStart").is_none());
    assert!(settings["hooks"].get("PostToolUse").is_none());
    assert!(settings["hooks"].get("PostToolUseFailure").is_none());
    assert!(settings["hooks"].get("SubagentStop").is_none());
    assert!(settings["hooks"].get("Stop").is_none());
    assert!(settings["hooks"].get("SessionEnd").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_claude_errors_when_claude_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_claude().unwrap_err().to_string();

    assert!(err.contains("claude directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn codex_v2_integration_status_is_outdated() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let hook_path = codex_dir.join(CODEX_HOOK_INSTALL_NAME);
    register_start_hook(&codex_dir.join("hooks.json"), &hook_path, "idle");
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=codex\n# HERDR_INTEGRATION_VERSION=2\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let statuses = installed_integration_statuses();
    let codex = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Codex)
        .unwrap();

    assert_eq!(codex.path, hook_path);
    assert_eq!(codex.installed_version, Some(2));
    assert_eq!(codex.expected_version, CODEX_INTEGRATION_VERSION);
    assert_eq!(codex.state, IntegrationStatusKind::Outdated);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_codex_writes_hook_and_updates_hooks_and_config() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(codex_dir.join("config.toml"), "model = \"gpt-5.4\"\n").unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_codex().unwrap();
    let hook_content = fs::read_to_string(&installed.hook_path).unwrap();
    let hooks: Value =
        serde_json::from_str(&fs::read_to_string(&installed.hooks_path).unwrap()).unwrap();
    let config = fs::read_to_string(&installed.config_path).unwrap();

    assert_eq!(installed.hook_path, codex_dir.join(CODEX_HOOK_INSTALL_NAME));
    assert_eq!(installed.hooks_path, codex_dir.join("hooks.json"));
    assert_eq!(installed.config_path, codex_dir.join("config.toml"));
    assert!(hook_content.starts_with(&rendered_codex_hook_asset()));
    assert!(hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .contains(" session"));
    assert!(hooks["hooks"].get("UserPromptSubmit").is_none());
    assert!(hooks["hooks"].get("PreToolUse").is_none());
    assert!(hooks["hooks"].get("PermissionRequest").is_none());
    assert!(hooks["hooks"].get("Stop").is_none());
    assert!(hooks["hooks"].get("Interrupt").is_none());
    assert!(config.contains("model = \"gpt-5.4\""));
    assert!(config.contains("[features]"));
    assert!(config.contains("hooks = true"));
    assert!(!config.contains("codex_hooks"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_codex_uses_codex_home_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let codex_dir = base.join("custom-codex");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(codex_dir.join("config.toml"), "model = \"gpt-5.4\"\n").unwrap();
    std::env::set_var(CODEX_HOME_ENV_VAR, &codex_dir);

    let installed = install_codex().unwrap();

    assert_eq!(installed.hook_path, codex_dir.join(CODEX_HOOK_INSTALL_NAME));
    assert_eq!(installed.hooks_path, codex_dir.join("hooks.json"));
    assert_eq!(installed.config_path, codex_dir.join("config.toml"));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_codex_is_idempotent_for_hook_entries_and_feature_flag() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(
        codex_dir.join("config.toml"),
        "[features]\ncodex_hooks = false\nother = true\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_codex().unwrap();
    install_codex().unwrap();

    let hooks: Value =
        serde_json::from_str(&fs::read_to_string(codex_dir.join("hooks.json")).unwrap()).unwrap();
    let config = fs::read_to_string(codex_dir.join("config.toml")).unwrap();

    assert_eq!(hooks["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    assert!(hooks["hooks"].get("UserPromptSubmit").is_none());
    assert!(hooks["hooks"].get("PreToolUse").is_none());
    assert!(hooks["hooks"].get("PermissionRequest").is_none());
    assert!(hooks["hooks"].get("Stop").is_none());
    assert!(hooks["hooks"].get("Interrupt").is_none());
    assert_eq!(config.matches("hooks = true").count(), 1);
    assert!(!config.contains("codex_hooks"));
    assert!(config.contains("other = true"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_codex_only_migrates_top_level_feature_flags() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(
            codex_dir.join("config.toml"),
            "profile = \"work\"\n\n[profiles.work.features]\nhooks = false\ncodex_hooks = false\n\n[features]\ncodex_hooks = true\nother = true\n",
        )
        .unwrap();
    std::env::set_var("HOME", &home);

    install_codex().unwrap();

    let config = fs::read_to_string(codex_dir.join("config.toml")).unwrap();

    assert!(config.contains("[profiles.work.features]\nhooks = false\ncodex_hooks = false"));
    assert!(config.contains("[features]\nhooks = true\nother = true"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_codex_removes_turn_status_hooks_from_previous_integration() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let hook_path = codex_dir.join(CODEX_HOOK_INSTALL_NAME);
    let hook = |action| json!({"type": "command", "command": hook_command(&hook_path, Some(action)), "timeout": 10});
    let hooks = json!({
        "hooks": {
            "SessionStart": [{"hooks": [hook("session")]}],
            "UserPromptSubmit": [{"hooks": [
                hook("working"),
                {"type": "command", "command": "echo keep", "timeout": 10}
            ]}],
            "Stop": [{"hooks": [hook("idle")]}],
            "Interrupt": [{"hooks": [hook("idle")]}]
        }
    });
    fs::write(
        codex_dir.join("hooks.json"),
        serde_json::to_string(&hooks).unwrap(),
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_codex().unwrap();

    let hooks: Value =
        serde_json::from_str(&fs::read_to_string(codex_dir.join("hooks.json")).unwrap()).unwrap();
    assert_eq!(hooks["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    assert_eq!(
        hooks["hooks"]["UserPromptSubmit"][0]["hooks"],
        json!([{"type": "command", "command": "echo keep", "timeout": 10}])
    );
    assert!(hooks["hooks"].get("Stop").is_none());
    assert!(hooks["hooks"].get("Interrupt").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_codex_removes_herdr_hooks_and_leaves_config_alone() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let hook_path = codex_dir.join(CODEX_HOOK_INSTALL_NAME);
    fs::write(&hook_path, CODEX_HOOK_ASSET).unwrap();
    let hooks = serde_json::json!({
        "hooks": {
            "SessionStart": [{"hooks": [{"type": "command", "command": format!("bash '{}' idle", hook_path.display()), "timeout": 10}]}],
            "UserPromptSubmit": [{"hooks": [
                {"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10},
                {"type": "command", "command": "echo keep", "timeout": 10}
            ]}],
            "PreToolUse": [{"hooks": [{"type": "command", "command": format!("bash '{}' working", hook_path.display()), "timeout": 10}]}],
            "PermissionRequest": [{"hooks": [{"type": "command", "command": format!("bash '{}' blocked", hook_path.display()), "timeout": 10}]}],
            "Stop": [{"hooks": [{"type": "command", "command": format!("bash '{}' idle", hook_path.display()), "timeout": 10}]}],
            "Interrupt": [{"hooks": [{"type": "command", "command": format!("bash '{}' idle", hook_path.display()), "timeout": 10}]}]
        }
    });
    fs::write(
        codex_dir.join("hooks.json"),
        serde_json::to_string(&hooks).unwrap(),
    )
    .unwrap();
    fs::write(
        codex_dir.join("config.toml"),
        "[features]\nhooks = true\nother = true\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_codex().unwrap();
    let hooks: Value =
        serde_json::from_str(&fs::read_to_string(codex_dir.join("hooks.json")).unwrap()).unwrap();
    let config = fs::read_to_string(codex_dir.join("config.toml")).unwrap();

    assert!(result.updated_hooks);
    assert_eq!(
        fs::read_to_string(&result.hook_path).unwrap(),
        CODEX_HOOK_ASSET
    );
    assert!(hooks["hooks"].get("SessionStart").is_none());
    assert!(hooks["hooks"].get("PreToolUse").is_none());
    assert!(hooks["hooks"].get("PermissionRequest").is_none());
    assert!(hooks["hooks"].get("Stop").is_none());
    assert!(hooks["hooks"].get("Interrupt").is_none());
    assert_eq!(
        hooks["hooks"]["UserPromptSubmit"][0]["hooks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        hooks["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
        "echo keep"
    );
    assert!(config.contains("hooks = true"));
    assert!(config.contains("other = true"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_codex_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_codex().unwrap_err().to_string();

    assert!(err.contains("codex config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_kimi_writes_hook_and_updates_config() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let kimi_dir = home.join(".kimi-code");
    fs::create_dir_all(&kimi_dir).unwrap();
    fs::write(
            kimi_dir.join("config.toml"),
            "default_model = \"moonshot\"\n\n[[hooks]]\nevent = \"Notification\"\nmatcher = \"task.completed\"\ncommand = \"echo keep\"\ntimeout = 3\n",
        )
        .unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_kimi().unwrap();
    let hook_content = fs::read_to_string(&installed.hook_path).unwrap();
    let config = fs::read_to_string(&installed.config_path).unwrap();
    let hooks = kimi_config_hooks(&config);

    assert_eq!(
        installed.hook_path,
        kimi_dir.join("hooks").join(KIMI_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.config_path, kimi_dir.join("config.toml"));
    assert_eq!(hook_content, KIMI_HOOK_ASSET);
    assert_eq!(hooks.len(), KIMI_HOOK_EVENTS.len() + 1);
    assert!(config.contains("default_model = \"moonshot\""));
    assert!(config.contains("command = \"echo keep\""));
    assert!(config.contains(KIMI_CONFIG_BLOCK_BEGIN));
    assert!(config.contains(KIMI_CONFIG_BLOCK_END));
    for (event, matcher, action) in KIMI_HOOK_EVENTS {
        assert_kimi_hook(&config, &installed.hook_path, event, matcher, action);
    }

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn kimi_question_hooks_report_blocked_until_the_question_finishes() {
    assert!(KIMI_HOOK_EVENTS.contains(&(
        "PreToolUse",
        Some(KIMI_ASK_USER_QUESTION_MATCHER),
        "blocked",
    )));
    assert!(KIMI_HOOK_EVENTS.contains(&(
        "PostToolUse",
        Some(KIMI_ASK_USER_QUESTION_MATCHER),
        "working",
    )));
    assert!(KIMI_HOOK_EVENTS.contains(&(
        "PostToolUseFailure",
        Some(KIMI_ASK_USER_QUESTION_MATCHER),
        "working",
    )));
    assert!(KIMI_HOOK_EVENTS.contains(&("PreToolUse", Some(KIMI_OTHER_TOOL_MATCHER), "working",)));
}

#[test]
fn install_kimi_uses_kimi_code_home_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let kimi_dir = base.join("custom-kimi");
    fs::create_dir_all(&kimi_dir).unwrap();
    std::env::set_var(KIMI_CODE_HOME_ENV_VAR, &kimi_dir);

    let installed = install_kimi().unwrap();

    assert_eq!(
        installed.hook_path,
        kimi_dir.join("hooks").join(KIMI_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.config_path, kimi_dir.join("config.toml"));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_kimi_is_idempotent_for_config_block() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let kimi_dir = home.join(".kimi-code");
    fs::create_dir_all(&kimi_dir).unwrap();
    std::env::set_var("HOME", &home);

    install_kimi().unwrap();
    install_kimi().unwrap();

    let config = fs::read_to_string(kimi_dir.join("config.toml")).unwrap();
    let hooks = kimi_config_hooks(&config);

    assert_eq!(config.matches(KIMI_CONFIG_BLOCK_BEGIN).count(), 1);
    assert_eq!(config.matches(KIMI_CONFIG_BLOCK_END).count(), 1);
    assert_eq!(hooks.len(), KIMI_HOOK_EVENTS.len());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_kimi_removes_hook_and_config_block_preserves_other_hooks() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let kimi_dir = home.join(".kimi-code");
    fs::create_dir_all(&kimi_dir).unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_kimi().unwrap();
    fs::write(
            &installed.config_path,
            format!(
                "default_model = \"moonshot\"\n\n[[hooks]]\nevent = \"Notification\"\ncommand = \"echo keep\"\n\n{}",
                fs::read_to_string(&installed.config_path).unwrap()
            ),
        )
        .unwrap();

    let result = uninstall_kimi().unwrap();
    let config = fs::read_to_string(kimi_dir.join("config.toml")).unwrap();
    let hooks = kimi_config_hooks(&config);

    assert!(result.removed_hook_file);
    assert!(result.updated_config);
    assert!(!result.hook_path.exists());
    assert!(config.contains("default_model = \"moonshot\""));
    assert!(config.contains("command = \"echo keep\""));
    assert!(!config.contains(KIMI_CONFIG_BLOCK_BEGIN));
    assert!(!config.contains(KIMI_CONFIG_BLOCK_END));
    assert_eq!(hooks.len(), 1);
    assert_eq!(
        hooks[0].get("event").and_then(toml::Value::as_str),
        Some("Notification")
    );

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_kimi_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_kimi().unwrap_err().to_string();

    assert!(err.contains("kimi code config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_copilot_writes_hook_and_updates_settings() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let copilot_dir = home.join(".copilot");
    fs::create_dir_all(&copilot_dir).unwrap();
    let hook_path = copilot_dir.join("hooks").join(COPILOT_HOOK_INSTALL_NAME);
    let stale_session_start_command = format!(
        "bash {}",
        shell_single_quote(&hook_path.display().to_string())
    );
    fs::write(
            copilot_dir.join("settings.json"),
            format!(
                r#"{{"theme":"dark","hooks":{{"PreToolUse":[{{"type":"command","command":"echo keep","timeoutSec":10}}],"sessionStart":[{{"type":"command","bash":{},"timeoutSec":10}}]}}}}"#,
                serde_json::to_string(&stale_session_start_command).unwrap()
            ),
        )
        .unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_copilot().unwrap();
    let hook_content = fs::read_to_string(&installed.hook_path).unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();

    assert_eq!(
        installed.hook_path,
        copilot_dir.join("hooks").join(COPILOT_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.settings_path, copilot_dir.join("settings.json"));
    assert_eq!(hook_content, COPILOT_HOOK_ASSET);
    assert_eq!(settings["theme"], "dark");
    assert_eq!(settings["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert_eq!(settings["hooks"]["PreToolUse"][0]["command"], "echo keep");
    assert!(settings["hooks"]["SessionStart"][0][direct_command_field()]
        .as_str()
        .unwrap()
        .contains(COPILOT_HOOK_INSTALL_NAME));
    for event in COPILOT_REMOVED_LIFECYCLE_HOOK_EVENTS {
        if let Some(entries) = settings["hooks"].get(event) {
            assert!(
                !entries.to_string().contains(COPILOT_HOOK_INSTALL_NAME),
                "expected herdr hooks.{event} entries to be removed"
            );
        }
    }
    assert!(settings["hooks"].get("sessionStart").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn copilot_v1_integration_status_is_outdated() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let copilot_hooks_dir = home.join(".copilot").join("hooks");
    fs::create_dir_all(&copilot_hooks_dir).unwrap();
    let hook_path = copilot_hooks_dir.join(COPILOT_HOOK_INSTALL_NAME);
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=copilot\n# HERDR_INTEGRATION_VERSION=1\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let statuses = installed_integration_statuses();
    let copilot = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Copilot)
        .unwrap();

    assert_eq!(copilot.path, hook_path);
    assert_eq!(copilot.installed_version, Some(1));
    assert_eq!(copilot.expected_version, COPILOT_INTEGRATION_VERSION);
    assert_eq!(copilot.state, IntegrationStatusKind::Outdated);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_copilot_uses_copilot_home_env_and_is_idempotent() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let copilot_dir = base.join("custom-copilot");
    fs::create_dir_all(&copilot_dir).unwrap();
    std::env::set_var(COPILOT_HOME_ENV_VAR, &copilot_dir);

    let installed = install_copilot().unwrap();
    install_copilot().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(copilot_dir.join("settings.json")).unwrap())
            .unwrap();

    assert_eq!(
        installed.hook_path,
        copilot_dir.join("hooks").join(COPILOT_HOOK_INSTALL_NAME)
    );
    assert_eq!(
        settings["hooks"]["SessionStart"].as_array().unwrap().len(),
        1
    );
    for event in COPILOT_REMOVED_LIFECYCLE_HOOK_EVENTS {
        assert!(
            settings["hooks"].get(event).is_none(),
            "expected hooks.{event} to be absent"
        );
    }
    assert!(settings["hooks"].get("sessionStart").is_none());

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_copilot_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let copilot_dir = home.join(".copilot");
    let hooks_dir = copilot_dir.join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join(COPILOT_HOOK_INSTALL_NAME);
    fs::write(&hook_path, COPILOT_HOOK_ASSET).unwrap();
    let command = format!(
        "bash {}",
        shell_single_quote(&hook_path.display().to_string())
    );
    let settings = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {"type": "command", direct_command_field(): command, "timeoutSec": 10},
                {"type": "command", "command": "echo keep", "timeoutSec": 10}
            ],
            "PostToolUse": [{"type": "command", direct_command_field(): command, "timeoutSec": 10}],
            "notification": [{
                "type": "command",
                "matcher": "permission_prompt|elicitation_dialog|agent_idle",
                direct_command_field(): command,
                "timeoutSec": 10
            }]
        }
    });
    fs::write(
        copilot_dir.join("settings.json"),
        serde_json::to_string(&settings).unwrap(),
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_copilot().unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(copilot_dir.join("settings.json")).unwrap())
            .unwrap();

    assert!(result.removed_hook_file);
    assert!(result.updated_settings);
    assert!(!result.hook_path.exists());
    assert_eq!(settings["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert_eq!(settings["hooks"]["PreToolUse"][0]["command"], "echo keep");
    assert!(settings["hooks"].get("PostToolUse").is_none());
    assert!(settings["hooks"].get("notification").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_copilot_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_copilot().unwrap_err().to_string();

    assert!(err.contains("copilot config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_devin_writes_hook_and_updates_settings() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let xdg_config = base.join("xdg");
    let devin_dir = xdg_config.join("devin");
    fs::create_dir_all(&devin_dir).unwrap();
    fs::write(
        devin_dir.join("config.json"),
        r#"{"theme_mode":"dark","hooks":{}}"#,
    )
    .unwrap();
    std::env::set_var("XDG_CONFIG_HOME", &xdg_config);
    std::env::set_var("HOME", base.join("home"));

    let installed = install_devin().unwrap();
    let hook_content = fs::read_to_string(&installed.hook_path).unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();

    assert_eq!(installed.hook_path, devin_dir.join(DEVIN_HOOK_INSTALL_NAME));
    assert_eq!(installed.settings_path, devin_dir.join("config.json"));
    assert_eq!(hook_content, DEVIN_HOOK_ASSET);
    assert_eq!(settings["theme_mode"], "dark");
    for (event, action) in DEVIN_HOOK_EVENTS {
        let command = settings["hooks"][event][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(
            command.contains(DEVIN_HOOK_INSTALL_NAME) && command.ends_with(action),
            "expected devin {event} hook command to end with {action}, got {command}"
        );
    }

    clear_integration_path_env();
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_devin_is_idempotent_for_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let xdg_config = base.join("xdg");
    let devin_dir = xdg_config.join("devin");
    fs::create_dir_all(&devin_dir).unwrap();
    std::env::set_var("XDG_CONFIG_HOME", &xdg_config);
    std::env::set_var("HOME", base.join("home"));

    install_devin().unwrap();
    install_devin().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(devin_dir.join("config.json")).unwrap()).unwrap();
    for (event, _) in DEVIN_HOOK_EVENTS {
        assert_eq!(
            settings["hooks"][event].as_array().unwrap().len(),
            1,
            "expected hooks.{event} to be idempotent"
        );
    }

    clear_integration_path_env();
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_devin_removes_legacy_lifecycle_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let xdg_config = base.join("xdg");
    let devin_dir = xdg_config.join("devin");
    fs::create_dir_all(&devin_dir).unwrap();
    std::env::set_var("XDG_CONFIG_HOME", &xdg_config);
    std::env::set_var("HOME", base.join("home"));

    let hook_path = devin_dir.join(DEVIN_HOOK_INSTALL_NAME);
    let mut hooks = Map::new();
    for (event, action) in DEVIN_REMOVED_LIFECYCLE_HOOK_EVENTS {
        hooks.insert(
            event.to_string(),
            json!([
                {
                    "hooks": [{
                        "type": "command",
                        "command": hook_command(&hook_path, Some(action)),
                        "timeout": 10
                    }]
                }
            ]),
        );
    }
    fs::write(
        devin_dir.join("config.json"),
        serde_json::to_string_pretty(&json!({ "hooks": hooks })).unwrap(),
    )
    .unwrap();

    install_devin().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(devin_dir.join("config.json")).unwrap()).unwrap();
    for (event, action) in DEVIN_REMOVED_LIFECYCLE_HOOK_EVENTS {
        let legacy_command = hook_command(&hook_path, Some(action));
        let entries = settings["hooks"][event].as_array();
        assert!(
            entries.is_none_or(|entries| {
                entries.iter().all(|entry| {
                    entry
                        .get("hooks")
                        .and_then(Value::as_array)
                        .is_none_or(|hooks| {
                            hooks.iter().all(|hook| {
                                hook.get("command").and_then(Value::as_str)
                                    != Some(legacy_command.as_str())
                            })
                        })
                })
            }),
            "expected legacy devin {event} -> {action} hook to be removed"
        );

        if !DEVIN_HOOK_EVENTS
            .iter()
            .any(|(installed_event, _)| installed_event == &event)
        {
            continue;
        }

        let session_command = hook_command(&hook_path, Some("session"));
        let entries = entries.unwrap();
        assert!(
            entries.iter().any(|entry| {
                entry
                    .get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hooks| {
                        hooks.iter().any(|hook| {
                            hook.get("command").and_then(Value::as_str)
                                == Some(session_command.as_str())
                        })
                    })
            }),
            "expected devin {event} session hook to be installed"
        );
    }

    clear_integration_path_env();
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_devin_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let xdg_config = base.join("xdg");
    let devin_dir = xdg_config.join("devin");
    fs::create_dir_all(&devin_dir).unwrap();
    std::env::set_var("XDG_CONFIG_HOME", &xdg_config);
    std::env::set_var("HOME", base.join("home"));

    install_devin().unwrap();

    let hook_path = devin_dir.join(DEVIN_HOOK_INSTALL_NAME);
    let mut settings: Value =
        serde_json::from_str(&fs::read_to_string(devin_dir.join("config.json")).unwrap()).unwrap();
    settings["hooks"]["UserPromptSubmit"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "matcher": "*",
            "hooks": [{
                "type": "command",
                "command": "echo keep",
                "timeout": 10
            }]
        }));
    fs::write(
        devin_dir.join("config.json"),
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();

    let result = uninstall_devin().unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(devin_dir.join("config.json")).unwrap()).unwrap();

    assert!(result.removed_hook_file);
    assert!(result.updated_settings);
    assert!(!hook_path.exists());
    assert_eq!(
        settings["hooks"]["UserPromptSubmit"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        settings["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
        "echo keep"
    );
    assert!(settings["hooks"].get("SessionStart").is_none());
    assert!(settings["hooks"].get("PreToolUse").is_none());
    assert!(settings["hooks"].get("PermissionRequest").is_none());
    assert!(settings["hooks"].get("Stop").is_none());
    assert!(settings["hooks"].get("SessionEnd").is_none());

    clear_integration_path_env();
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_devin_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let xdg_config = base.join("xdg");
    fs::create_dir_all(&xdg_config).unwrap();
    std::env::set_var("XDG_CONFIG_HOME", &xdg_config);
    std::env::set_var("HOME", base.join("home"));

    let err = install_devin().unwrap_err().to_string();
    assert!(err.contains("devin config directory not found"));

    clear_integration_path_env();
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_droid_writes_hook_to_settings_and_cleans_legacy_hooks_json() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let droid_dir = home.join(".factory");
    let legacy_hook_path = droid_dir.join("hooks").join(DROID_HOOK_INSTALL_NAME);
    fs::create_dir_all(legacy_hook_path.parent().unwrap()).unwrap();
    fs::create_dir_all(&droid_dir).unwrap();
    let legacy_command = format!(
        "bash {}",
        shell_single_quote(&legacy_hook_path.display().to_string())
    );
    fs::write(
            droid_dir.join("hooks.json"),
            format!(
                r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"command","command":{},"timeout":10}}]}}],"PreToolUse":[{{"matcher":"Read","hooks":[{{"type":"command","command":"echo keep","timeout":10}}]}}]}}}}"#,
                serde_json::to_string(&legacy_command).unwrap(),
            ),
        )
        .unwrap();
    fs::write(
        droid_dir.join("settings.json"),
        r#"{"theme":"factory-dark"}"#,
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_droid().unwrap();
    let hook_content = fs::read_to_string(&installed.hook_path).unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();
    let legacy_hooks: Value =
        serde_json::from_str(&fs::read_to_string(&installed.hooks_path).unwrap()).unwrap();

    assert_eq!(
        installed.hook_path,
        droid_dir.join("hooks").join(DROID_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.hooks_path, droid_dir.join("hooks.json"));
    assert_eq!(installed.settings_path, droid_dir.join("settings.json"));
    assert!(installed.updated_legacy_hooks);
    assert_eq!(hook_content, DROID_HOOK_ASSET);
    assert_eq!(settings["theme"], "factory-dark");
    assert!(settings["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .contains(DROID_HOOK_INSTALL_NAME));
    assert!(settings["hooks"]["SessionStart"][0]
        .get("matcher")
        .is_none());
    for (event, action) in DROID_HOOK_EVENTS {
        let command = settings["hooks"][event][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(
            command.contains(DROID_HOOK_INSTALL_NAME) && command.ends_with(action),
            "expected droid {event} hook command to end with {action}, got {command}"
        );
    }
    assert_eq!(legacy_hooks["hooks"]["PreToolUse"][0]["matcher"], "Read");
    assert!(legacy_hooks["hooks"].get("SessionStart").is_none());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_droid_is_idempotent_for_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let droid_dir = home.join(".factory");
    fs::create_dir_all(&droid_dir).unwrap();
    std::env::set_var("HOME", &home);

    install_droid().unwrap();
    install_droid().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(droid_dir.join("settings.json")).unwrap())
            .unwrap();
    for (event, _) in DROID_HOOK_EVENTS {
        assert_eq!(
            settings["hooks"][event].as_array().unwrap().len(),
            1,
            "expected hooks.{event} to be idempotent"
        );
    }

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn droid_v1_integration_status_is_outdated() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let droid_hooks_dir = home.join(".factory").join("hooks");
    fs::create_dir_all(&droid_hooks_dir).unwrap();
    let hook_path = droid_hooks_dir.join(DROID_HOOK_INSTALL_NAME);
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=droid\n# HERDR_INTEGRATION_VERSION=1\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let statuses = installed_integration_statuses();
    let droid = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Droid)
        .unwrap();

    assert_eq!(droid.path, hook_path);
    assert_eq!(droid.installed_version, Some(1));
    assert_eq!(droid.expected_version, DROID_INTEGRATION_VERSION);
    assert_eq!(droid.state, IntegrationStatusKind::Outdated);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_droid_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let droid_dir = home.join(".factory");
    let hooks_dir = droid_dir.join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join(DROID_HOOK_INSTALL_NAME);
    fs::write(&hook_path, DROID_HOOK_ASSET).unwrap();
    let command = format!(
        "bash {}",
        shell_single_quote(&hook_path.display().to_string())
    );
    fs::write(
            droid_dir.join("hooks.json"),
            format!(
                r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"command","command":{},"timeout":10}},{{"type":"command","command":"echo keep","timeout":10}}]}}],"PreToolUse":[{{"matcher":"Read","hooks":[{{"type":"command","command":"echo read","timeout":10}}]}}]}}}}"#,
                serde_json::to_string(&command).unwrap(),
            ),
        )
        .unwrap();
    fs::write(
            droid_dir.join("settings.json"),
            format!(
                r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"command","command":{},"timeout":10}}]}}],"PostToolUse":[{{"matcher":"Edit","hooks":[{{"type":"command","command":"echo post","timeout":10}}]}}]}}}}"#,
                serde_json::to_string(&command).unwrap(),
            ),
        )
        .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_droid().unwrap();
    let hooks: Value =
        serde_json::from_str(&fs::read_to_string(droid_dir.join("hooks.json")).unwrap()).unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(droid_dir.join("settings.json")).unwrap())
            .unwrap();

    assert!(result.removed_hook_file);
    assert!(result.updated_hooks);
    assert!(result.updated_settings);
    assert!(!result.hook_path.exists());
    assert_eq!(
        hooks["hooks"]["SessionStart"][0]["hooks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "echo keep"
    );
    assert_eq!(hooks["hooks"]["PreToolUse"][0]["matcher"], "Read");
    assert!(settings["hooks"].get("SessionStart").is_none());
    assert_eq!(settings["hooks"]["PostToolUse"][0]["matcher"], "Edit");

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_droid_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_droid().unwrap_err().to_string();

    assert!(err.contains("droid config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

struct ConfigPathEnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);

impl ConfigPathEnvGuard {
    fn new() -> Self {
        Self(
            [
                "HOME",
                "OPENCODE_CONFIG_DIR",
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
            ]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect(),
        )
    }
}

impl Drop for ConfigPathEnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[test]
fn config_dirs_follow_xdg_and_opencode_override_precedence() {
    let _lock = integration_env_lock();
    let _env = ConfigPathEnvGuard::new();
    let base = unique_base_without_clearing_env();
    std::env::remove_var("OPENCODE_CONFIG_DIR");
    std::env::remove_var("XDG_CONFIG_HOME");
    let home = base.join("home");
    let xdg = base.join("xdg");
    let custom = base.join("custom");
    std::env::set_var("HOME", &home);

    assert_eq!(opencode_dir().unwrap(), home.join(".config/opencode"));
    assert_eq!(kilo_dir().unwrap(), home.join(".config/kilo"));

    std::env::set_var("XDG_CONFIG_HOME", "");
    std::env::set_var("OPENCODE_CONFIG_DIR", "");
    assert_eq!(opencode_dir().unwrap(), home.join(".config/opencode"));
    assert_eq!(kilo_dir().unwrap(), home.join(".config/kilo"));

    std::env::set_var("XDG_CONFIG_HOME", &xdg);
    assert_eq!(opencode_dir().unwrap(), xdg.join("opencode"));
    assert_eq!(kilo_dir().unwrap(), xdg.join("kilo"));

    std::env::set_var("OPENCODE_CONFIG_DIR", &custom);
    assert_eq!(opencode_dir().unwrap(), custom);
    assert_eq!(kilo_dir().unwrap(), xdg.join("kilo"));

    std::env::remove_var("XDG_CONFIG_HOME");
    assert_eq!(opencode_dir().unwrap(), custom);

    std::env::set_var("OPENCODE_CONFIG_DIR", "~/literal-opencode");
    assert_eq!(opencode_dir().unwrap(), PathBuf::from("~/literal-opencode"));

    std::env::remove_var("OPENCODE_CONFIG_DIR");
    std::env::set_var("XDG_CONFIG_HOME", "~/literal-xdg");
    assert_eq!(
        opencode_dir().unwrap(),
        PathBuf::from("~/literal-xdg/opencode")
    );
    assert_eq!(kilo_dir().unwrap(), PathBuf::from("~/literal-xdg/kilo"));
}

#[test]
fn install_opencode_and_kilo_use_xdg_config_home() {
    let _lock = integration_env_lock();
    let _env = ConfigPathEnvGuard::new();
    let base = unique_base_without_clearing_env();
    std::env::remove_var("OPENCODE_CONFIG_DIR");
    let home = base.join("home");
    let xdg = base.join("xdg");
    fs::create_dir_all(xdg.join("opencode")).unwrap();
    fs::create_dir_all(xdg.join("kilo")).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", &xdg);
    std::env::set_var("XDG_STATE_HOME", base.join("state"));

    let opencode = install_opencode().unwrap();
    let kilo = install_kilo().unwrap();
    assert_eq!(
        opencode.plugin_path,
        xdg.join("opencode/plugins")
            .join(OPENCODE_PLUGIN_INSTALL_NAME)
    );
    assert_eq!(
        kilo.plugin_path,
        xdg.join("kilo/plugin").join(KILO_PLUGIN_INSTALL_NAME)
    );
    assert!(opencode.plugin_path.is_file());
    assert!(opencode.tui_plugin_path.is_file());
    assert!(kilo.plugin_path.is_file());
    assert!(!home.join(".config").exists());

    let statuses = installed_integration_statuses();
    for (target, path) in [
        (
            crate::api::schema::IntegrationTarget::Opencode,
            &opencode.plugin_path,
        ),
        (
            crate::api::schema::IntegrationTarget::Kilo,
            &kilo.plugin_path,
        ),
    ] {
        let status = statuses
            .iter()
            .find(|status| status.target == target)
            .unwrap();
        assert_eq!(&status.path, path);
        assert_eq!(status.state, IntegrationStatusKind::Current);
    }

    let removed_opencode = uninstall_opencode().unwrap();
    let removed_kilo = uninstall_kilo().unwrap();
    assert_eq!(removed_opencode.plugin_path, opencode.plugin_path);
    assert_eq!(removed_kilo.plugin_path, kilo.plugin_path);
    assert!(removed_opencode.removed_plugin);
    assert!(removed_kilo.removed_plugin);

    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_opencode_writes_server_and_tui_plugins() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let opencode_dir = home.join(".config/opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_opencode().unwrap();

    assert_eq!(
        installed.plugin_path,
        opencode_dir
            .join("plugins")
            .join(OPENCODE_PLUGIN_INSTALL_NAME)
    );
    assert_eq!(
        fs::read_to_string(&installed.plugin_path).unwrap(),
        OPENCODE_PLUGIN_ASSET
    );
    assert_eq!(
        installed.tui_plugin_path,
        opencode_dir.join(OPENCODE_TUI_PLUGIN_INSTALL_NAME)
    );
    assert_eq!(
        fs::read_to_string(&installed.tui_plugin_path).unwrap(),
        OPENCODE_TUI_PLUGIN_ASSET
    );
    assert_eq!(installed.tui_config_path, opencode_dir.join("tui.jsonc"));
    let tui_config: Value =
        serde_json::from_str(&fs::read_to_string(&installed.tui_config_path).unwrap()).unwrap();
    assert_eq!(tui_config["plugin"], json!([OPENCODE_TUI_PLUGIN_SPEC]));
    let cli_config_path = installed
        .cli_config_path
        .expect("cli.json should be created when OpenCode has nothing to migrate");
    assert_eq!(cli_config_path, opencode_dir.join("cli.json"));
    let cli_config: Value =
        serde_json::from_str(&fs::read_to_string(&cli_config_path).unwrap()).unwrap();
    assert_eq!(cli_config["plugins"], json!([OPENCODE_V2_TUI_PLUGIN_SPEC]));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn opencode_reuses_json_registration_in_symlinked_config_directory() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let dotfiles = base.join("dotfiles");
    let dir = home.join(".config/opencode");
    fs::create_dir_all(home.join(".config")).unwrap();
    fs::create_dir_all(&dotfiles).unwrap();
    std::os::unix::fs::symlink(&dotfiles, &dir).unwrap();
    std::env::set_var("HOME", &home);
    let json_path = dir.join("tui.json");
    let original = "{\n  // User preferences\n  \"theme\":\"system\",\n  \"plugin\":[\"other\",[\"./herdr-tui-session.js\",{\"enabled\":true}]]\n}\n";
    fs::write(&json_path, original).unwrap();

    for _ in 0..2 {
        let installed = install_opencode().unwrap();
        assert_eq!(installed.tui_config_path, json_path);
        assert!(installed.cli_config_path.is_none());
        assert!(!dir.join("tui.jsonc").exists());
        assert_eq!(fs::read_to_string(&json_path).unwrap(), original);
        assert_eq!(
            integration_status_at(
                crate::api::schema::IntegrationTarget::Opencode,
                installed.plugin_path,
                OPENCODE_INTEGRATION_VERSION,
            )
            .state,
            IntegrationStatusKind::Current
        );
    }

    // Older installs may have registered the same plugin in both files.
    let jsonc_path = dir.join("tui.jsonc");
    fs::write(
        &jsonc_path,
        r#"{"plugin":["./herdr-tui-session.js","another"]}"#,
    )
    .unwrap();
    assert_eq!(install_opencode().unwrap().tui_config_path, jsonc_path);
    let result = uninstall_opencode().unwrap();
    assert_eq!(
        result.updated_tui_configs,
        vec![jsonc_path.clone(), json_path.clone()]
    );
    let json = fs::read_to_string(&json_path).unwrap();
    assert!(json.contains("// User preferences"));
    assert!(!json.contains("herdr-tui-session.js"));
    assert!(json.contains("\"other\""));
    assert!(json.contains("\"system\""));
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(jsonc_path).unwrap()).unwrap(),
        json!({"plugin":["another"]})
    );
    assert!(uninstall_opencode().unwrap().updated_tui_configs.is_empty());
    assert_eq!(fs::read_link(&dir).unwrap(), dotfiles);
    assert!(!result.plugin_path.exists());
    assert!(!result.tui_plugin_path.exists());
    std::env::remove_var("HOME");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn opencode_install_defers_v2_registration_while_migration_pending() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let opencode_dir = home.join(".config/opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    fs::write(opencode_dir.join("tui.json"), "{}").unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_opencode().unwrap();

    assert!(installed.cli_config_path.is_none());
    assert!(!opencode_dir.join("cli.json").exists());
    assert!(opencode_dir
        .join(OPENCODE_V2_TUI_PLUGIN_DIR)
        .join("tui.js")
        .is_file());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn opencode_v2_install_status_and_uninstall_preserve_cli_preferences() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let dir = home.join(".config/opencode");
    fs::create_dir_all(&dir).unwrap();
    std::env::set_var("HOME", &home);
    let cli = dir.join("cli.json");
    fs::write(
        &cli,
        r#"{"theme":{"name":"catppuccin"},"plugins":["other"]}"#,
    )
    .unwrap();
    let installed = install_opencode().unwrap();
    assert_eq!(installed.cli_config_path, Some(cli.clone()));
    let status = || {
        integration_status_at(
            crate::api::schema::IntegrationTarget::Opencode,
            installed.plugin_path.clone(),
            OPENCODE_INTEGRATION_VERSION,
        )
        .state
    };
    assert_eq!(status(), IntegrationStatusKind::Current);
    let entry = dir.join(OPENCODE_V2_TUI_PLUGIN_DIR).join("tui.js");
    assert_eq!(
        fs::read_to_string(&entry).unwrap(),
        OPENCODE_V2_TUI_PLUGIN_ASSET
    );
    fs::remove_file(&entry).unwrap();
    assert_eq!(status(), IntegrationStatusKind::Outdated);
    install_opencode().unwrap();
    super::opencode_config::remove_cli_plugin(&dir, OPENCODE_V2_TUI_PLUGIN_SPEC).unwrap();
    assert_eq!(status(), IntegrationStatusKind::Outdated);
    install_opencode().unwrap();
    uninstall_opencode().unwrap();
    assert!(!entry.exists());
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(cli).unwrap()).unwrap(),
        json!({"theme":{"name":"catppuccin"},"plugins":["other"]})
    );
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn opencode_hard_link_rejection_precedes_install_and_uninstall_asset_changes() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let dir = home.join(".config/opencode");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    std::env::set_var("HOME", &home);
    let plugin = dir.join("plugins").join(OPENCODE_PLUGIN_INSTALL_NAME);
    fs::write(&plugin, "previous integration").unwrap();
    let config = dir.join("cli.json");
    let original = r#"{"plugins":["./herdr-opencode"],"theme":"system"}"#;
    fs::write(&config, original).unwrap();
    let alias = base.join("linked-config");
    fs::hard_link(&config, &alias).unwrap();
    let target = crate::api::schema::IntegrationTarget::Opencode;
    for error in [
        install_target(target).unwrap_err(),
        uninstall_target(target).unwrap_err(),
    ] {
        assert!(error.to_string().contains("multiple hard links"));
        assert!(error.to_string().contains("cli.json"));
    }
    assert_eq!(fs::read_to_string(&plugin).unwrap(), "previous integration");
    assert_eq!(fs::read_to_string(&alias).unwrap(), original);
    assert_eq!(crate::platform::config_file_link_count(&config).unwrap(), 2);
    assert!(!dir.join("tui.jsonc").exists());
    assert!(!dir.join(OPENCODE_V2_TUI_PLUGIN_DIR).exists());
    std::env::remove_var("HOME");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn opencode_json_config_validation_precedes_asset_changes() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let dir = home.join(".config/opencode");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    std::env::set_var("HOME", &home);
    let plugin = dir.join("plugins").join(OPENCODE_PLUGIN_INSTALL_NAME);
    fs::write(&plugin, "previous integration").unwrap();
    let config = dir.join("tui.json");
    fs::write(&config, r#"{"plugin":{}}"#).unwrap();
    assert!(install_opencode()
        .unwrap_err()
        .to_string()
        .contains("plugin list"));
    assert_eq!(fs::read_to_string(&plugin).unwrap(), "previous integration");
    let original = r#"{"plugin":["./herdr-tui-session.js"]}"#;
    fs::write(&config, original).unwrap();
    let alias = base.join("linked-config");
    fs::hard_link(&config, &alias).unwrap();
    for error in [
        install_opencode().unwrap_err(),
        uninstall_opencode().unwrap_err(),
    ] {
        assert!(error.to_string().contains("multiple hard links"));
        assert!(error.to_string().contains("tui.json"));
    }
    assert_eq!(fs::read_to_string(&plugin).unwrap(), "previous integration");
    assert_eq!(fs::read_to_string(&alias).unwrap(), original);
    assert!(!dir.join("tui.jsonc").exists());
    assert!(!dir.join(OPENCODE_TUI_PLUGIN_INSTALL_NAME).exists());
    std::env::remove_var("HOME");
    fs::remove_dir_all(base).unwrap();
}

#[cfg(windows)]
#[test]
fn opencode_recovery_copy_blocks_retry_before_parsing_or_asset_changes() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let dir = home.join(".config/opencode");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    std::env::set_var("HOME", &home);
    let plugin = dir.join("plugins").join(OPENCODE_PLUGIN_INSTALL_NAME);
    fs::write(&plugin, "previous integration").unwrap();
    let config = dir.join("cli.json");
    let backup = dir.join("cli.json.herdr-backup");
    let original = r#"{"plugins":["./herdr-opencode"],"theme":"system"}"#;
    fs::write(&backup, original).unwrap();
    let target = crate::api::schema::IntegrationTarget::Opencode;
    for contents in [Some("{"), Some(original), None] {
        if let Some(contents) = contents {
            fs::write(&config, contents).unwrap();
        } else {
            fs::remove_file(&config).unwrap();
        }
        for error in [
            install_target(target).unwrap_err(),
            uninstall_target(target).unwrap_err(),
        ] {
            assert!(error.to_string().contains("recovery copy"), "{error}");
            assert!(error.to_string().contains("cli.json.herdr-backup"));
        }
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);
        if contents.is_none() {
            assert!(!config.exists());
        }
    }
    // A symlink invocation must discover the referent's recovery copy too.
    let referent = base.join("preferences.json");
    fs::write(&referent, "{").unwrap();
    let linked_backup = base.join("preferences.json.herdr-backup");
    fs::rename(&backup, &linked_backup).unwrap();
    if symlink_file(&referent, &config) {
        let link_before = fs::read_link(&config).unwrap();
        let error = install_target(target).unwrap_err();
        assert!(error.to_string().contains("preferences.json.herdr-backup"));
        assert_eq!(fs::read_link(&config).unwrap(), link_before);
    }
    assert_eq!(fs::read_to_string(&plugin).unwrap(), "previous integration");
    assert!(!dir.join("tui.jsonc").exists());
    assert!(!dir.join(OPENCODE_V2_TUI_PLUGIN_DIR).exists());
    std::env::remove_var("HOME");
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn opencode_invalid_cli_config_does_not_overwrite_existing_plugins() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let dir = home.join(".config/opencode");
    fs::create_dir_all(dir.join("plugins")).unwrap();
    std::env::set_var("HOME", &home);
    let plugin = dir.join("plugins").join(OPENCODE_PLUGIN_INSTALL_NAME);
    fs::write(&plugin, "previous integration").unwrap();
    fs::write(dir.join("cli.json"), r#"{"plugins":{}}"#).unwrap();
    assert!(install_opencode().is_err());
    assert_eq!(fs::read_to_string(plugin).unwrap(), "previous integration");
    assert!(!dir.join("tui.jsonc").exists());
    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn opencode_status_requires_the_tui_plugin_and_config_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let opencode_dir = home.join(".config/opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    std::env::set_var("HOME", &home);
    let installed = install_opencode().unwrap();
    let status = || {
        integration_status_at(
            crate::api::schema::IntegrationTarget::Opencode,
            installed.plugin_path.clone(),
            OPENCODE_INTEGRATION_VERSION,
        )
        .state
    };

    assert_eq!(status(), IntegrationStatusKind::Current);
    fs::remove_file(&installed.tui_plugin_path).unwrap();
    assert_eq!(status(), IntegrationStatusKind::Outdated);
    fs::write(&installed.tui_plugin_path, OPENCODE_TUI_PLUGIN_ASSET).unwrap();
    super::opencode_config::remove_tui_plugin(&opencode_dir, OPENCODE_TUI_PLUGIN_SPEC).unwrap();
    assert_eq!(status(), IntegrationStatusKind::Outdated);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_opencode_removes_plugins_and_managed_tui_config_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let opencode_dir = home.join(".config/opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    std::env::set_var("HOME", &home);
    let installed = install_opencode().unwrap();

    let result = uninstall_opencode().unwrap();

    assert!(result.removed_plugin);
    assert!(result.removed_tui_plugin);
    assert_eq!(
        result.updated_tui_configs,
        vec![installed.tui_config_path.clone()]
    );
    assert!(!result.plugin_path.exists());
    assert!(!result.tui_plugin_path.exists());
    assert!(installed.tui_config_path.exists());
    let tui_config: Value =
        serde_json::from_str(&fs::read_to_string(&installed.tui_config_path).unwrap()).unwrap();
    assert_eq!(tui_config, json!({}));
    assert_eq!(installed.plugin_path, result.plugin_path);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_opencode_invalid_tui_config_does_not_write_plugins() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let opencode_dir = home.join(".config/opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    fs::write(opencode_dir.join("tui.jsonc"), r#"{"plugin":{}}"#).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_opencode().unwrap_err().to_string();

    assert!(err.contains("plugin list"));
    assert!(!opencode_dir
        .join("plugins")
        .join(OPENCODE_PLUGIN_INSTALL_NAME)
        .exists());
    assert!(!opencode_dir.join(OPENCODE_TUI_PLUGIN_INSTALL_NAME).exists());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_opencode_removes_plugins_when_tui_config_is_invalid() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let opencode_dir = home.join(".config/opencode");
    let plugins_dir = opencode_dir.join("plugins");
    fs::create_dir_all(&plugins_dir).unwrap();
    let plugin_path = plugins_dir.join(OPENCODE_PLUGIN_INSTALL_NAME);
    let tui_plugin_path = opencode_dir.join(OPENCODE_TUI_PLUGIN_INSTALL_NAME);
    fs::write(&plugin_path, OPENCODE_PLUGIN_ASSET).unwrap();
    fs::write(&tui_plugin_path, OPENCODE_TUI_PLUGIN_ASSET).unwrap();
    fs::write(opencode_dir.join("tui.jsonc"), "{\"plugin\":").unwrap();
    let json_path = opencode_dir.join("tui.json");
    fs::write(
        &json_path,
        r#"{"plugin":["./herdr-tui-session.js","other"]}"#,
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let err = uninstall_opencode().unwrap_err().to_string();

    assert!(err.contains("failed to parse OpenCode TUI config"));
    assert!(!plugin_path.exists());
    assert!(!tui_plugin_path.exists());
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(json_path).unwrap()).unwrap(),
        json!({"plugin":["other"]})
    );

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_opencode_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_opencode().unwrap_err().to_string();

    assert!(err.contains("opencode config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_kilo_writes_plugin_to_plugin_dir() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let kilo_dir = home.join(".config/kilo");
    fs::create_dir_all(&kilo_dir).unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_kilo().unwrap();
    let plugin_content = fs::read_to_string(&installed.plugin_path).unwrap();

    assert_eq!(
        installed.plugin_path,
        kilo_dir.join("plugin").join(KILO_PLUGIN_INSTALL_NAME)
    );
    assert_eq!(plugin_content, KILO_PLUGIN_ASSET);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_kilo_removes_plugin_when_present() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let kilo_plugin_dir = home.join(".config/kilo/plugin");
    fs::create_dir_all(&kilo_plugin_dir).unwrap();
    fs::write(
        kilo_plugin_dir.join(KILO_PLUGIN_INSTALL_NAME),
        KILO_PLUGIN_ASSET,
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_kilo().unwrap();

    assert!(result.removed_plugin);
    assert!(!result.plugin_path.exists());

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_kilo_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_kilo().unwrap_err().to_string();

    assert!(err.contains("kilo config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_hermes_writes_plugin_and_enables_it() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(hermes_dir.join("config.yaml"), "model:\n  provider: auto\n").unwrap();
    std::env::set_var("HOME", &home);

    let installed = install_hermes().unwrap();
    let manifest = fs::read_to_string(
        installed
            .plugin_dir
            .join(HERMES_PLUGIN_MANIFEST_INSTALL_NAME),
    )
    .unwrap();
    let init =
        fs::read_to_string(installed.plugin_dir.join(HERMES_PLUGIN_INIT_INSTALL_NAME)).unwrap();
    let config = fs::read_to_string(&installed.config_path).unwrap();

    assert_eq!(
        installed.plugin_dir,
        hermes_dir.join("plugins").join(HERMES_PLUGIN_INSTALL_NAME)
    );
    assert_eq!(manifest, HERMES_PLUGIN_MANIFEST_ASSET);
    assert_eq!(init, HERMES_PLUGIN_INIT_ASSET);
    assert!(config.contains("plugins:\n  enabled:\n    - herdr-agent-state"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_hermes_is_idempotent_for_enabled_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins:\n  enabled:\n    - herdr-agent-state\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_hermes().unwrap();
    install_hermes().unwrap();

    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();
    assert_eq!(config.matches("herdr-agent-state").count(), 1);

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_hermes_preserves_flat_plugin_list() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins:\n  - platforms/discord\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_hermes().unwrap();

    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();
    assert_eq!(
        config,
        "plugins:\n  - herdr-agent-state\n  - platforms/discord\n"
    );

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_hermes_converts_flow_plugin_list_to_block_list() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins: [platforms/discord]\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_hermes().unwrap();

    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();
    assert_eq!(
        config,
        "plugins:\n  - herdr-agent-state\n  - platforms/discord\n"
    );

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_hermes_converts_inline_enabled_list_to_block_list() {
    let config = update_hermes_enabled_plugin("plugins:\n  enabled: [example-plugin]\n", true);
    assert_eq!(
        config,
        "plugins:\n  enabled:\n    - herdr-agent-state\n    - example-plugin\n"
    );
}

#[test]
fn install_hermes_preserves_indentless_enabled_list() {
    let input = "plugins:\n  enabled:\n  - example-plugin\n  disabled:\n  - other-plugin\n";
    let actual = update_hermes_enabled_plugin(input, true);
    assert_eq!(
        actual,
        "plugins:\n  enabled:\n  - herdr-agent-state\n  - example-plugin\n  disabled:\n  - other-plugin\n",
        "new plugin must share the existing sequence indentation"
    );
}

#[test]
fn hermes_block_sequences_preserve_indentation_comments_and_siblings() {
    for key_indent in [2, 4] {
        for item_indent in [key_indent, key_indent + 2, key_indent + 4] {
            let key_padding = " ".repeat(key_indent);
            let item_padding = " ".repeat(item_indent);
            let header = format!("plugins:\n{key_padding}enabled: # selected plugins\n");
            let tail = format!(
                "{item_padding}# existing plugin\n{item_padding}- 'example-plugin' # keep\n\n{key_padding}disabled:\n{key_padding}- herdr-agent-state\nmodel: example"
            );
            let input = format!("{header}{tail}");
            let expected = format!("{header}{item_padding}- herdr-agent-state\n{tail}");
            let installed = update_hermes_enabled_plugin(&input, true);
            assert_eq!(installed, expected);
            assert_eq!(update_hermes_enabled_plugin(&installed, true), installed);
            assert_eq!(update_hermes_enabled_plugin(&installed, false), input);
            assert_eq!(update_hermes_enabled_plugin(&input, false), input);
        }
    }
    for indent in [0, 2, 4] {
        let padding = " ".repeat(indent);
        let input = format!(
            "plugins: # selected\n# keep comment\n{padding}- other-plugin\nmodel: example\n"
        );
        let installed = update_hermes_enabled_plugin(&input, true);
        assert_eq!(installed, format!("plugins: # selected\n{padding}- herdr-agent-state\n# keep comment\n{padding}- other-plugin\nmodel: example\n"));
        assert_eq!(update_hermes_enabled_plugin(&installed, true), installed);
        assert_eq!(update_hermes_enabled_plugin(&installed, false), input);
    }
}

#[test]
fn hermes_sequence_membership_is_scoped_to_direct_enabled_items() {
    for input in [
        "plugins:\n  disabled:\n  - herdr-agent-state\n  enabled:\n  - other\n",
        "plugins:\n  enabled:\n    - options:\n        - herdr-agent-state\n",
    ] {
        let expected = input.replacen(
            "  enabled:\n",
            if input.contains("options:") {
                "  enabled:\n    - herdr-agent-state\n"
            } else {
                "  enabled:\n  - herdr-agent-state\n"
            },
            1,
        );
        let installed = update_hermes_enabled_plugin(input, true);
        assert_eq!(installed, expected);
        assert_eq!(update_hermes_enabled_plugin(&installed, false), input);
        assert_eq!(update_hermes_enabled_plugin(input, false), input);
    }
}

#[test]
fn install_hermes_does_not_treat_disabled_as_a_flat_plugin_list() {
    let input = "plugins:\n    disabled:\n    - herdr-agent-state\nmodel: example\n";
    let installed = update_hermes_enabled_plugin(input, true);
    assert_eq!(installed, "plugins:\n    enabled:\n      - herdr-agent-state\n    disabled:\n    - herdr-agent-state\nmodel: example\n");
    assert_eq!(update_hermes_enabled_plugin(&installed, true), installed);
    let uninstalled = update_hermes_enabled_plugin(&installed, false);
    assert_eq!(
        uninstalled,
        "plugins:\n    enabled: []\n    disabled:\n    - herdr-agent-state\nmodel: example\n"
    );
    assert_eq!(
        update_hermes_enabled_plugin(&uninstalled, false),
        uninstalled
    );
}

#[test]
fn uninstall_hermes_keeps_empty_sequences_and_removes_duplicate_direct_items() {
    for (input, expected) in [
        ("plugins:\n  enabled: # keep\n  - 'herdr-agent-state'\n  - herdr-agent-state # duplicate\n  disabled: []\n", "plugins:\n  enabled: [] # keep\n  disabled: []\n"),
        ("plugins: # keep\n- herdr-agent-state\n", "plugins: [] # keep\n"),
        ("plugins:\n    enabled: [herdr-agent-state, herdr-agent-state] # keep\n", "plugins:\n    enabled: [] # keep\n"),
    ] {
        let uninstalled = update_hermes_enabled_plugin(input, false);
        assert_eq!(uninstalled, expected);
        assert_eq!(update_hermes_enabled_plugin(&uninstalled, false), uninstalled);
    }
}

#[test]
fn uninstall_hermes_preserves_bare_sequence_items() {
    for (header, indent) in [
        ("plugins:\n", ""),
        ("plugins:\n", "  "),
        ("plugins:\n  enabled:\n", "  "),
        ("plugins:\n  enabled:\n", "    "),
    ] {
        for indicator in ["-", "-   ", "- # keep"] {
            let remaining = format!("{indent}{indicator}\n{indent}  other-plugin\n");
            for plugin_first in [true, false] {
                let plugin = format!("{indent}- herdr-agent-state\n");
                let input = if plugin_first {
                    format!("{header}{plugin}{remaining}model: example\n")
                } else {
                    format!("{header}{remaining}{plugin}model: example\n")
                };
                let expected = format!("{header}{remaining}model: example\n");
                let uninstalled = update_hermes_enabled_plugin(&input, false);
                assert_eq!(uninstalled, expected, "input: {input}");
                assert_eq!(update_hermes_enabled_plugin(&uninstalled, false), expected);
                let installed = update_hermes_enabled_plugin(&uninstalled, true);
                assert_eq!(
                    installed,
                    format!("{header}{plugin}{remaining}model: example\n")
                );
            }
        }
    }
}

#[test]
fn uninstall_hermes_preserves_bare_item_in_config_file() {
    let _lock = integration_env_lock();
    let base = unique_base();
    fs::create_dir_all(&base).unwrap();
    std::env::set_var(HERMES_HOME_ENV_VAR, &base);
    let config_path = base.join("config.yaml");
    let remaining =
        "plugins:\n  enabled:\n  -\n    other-plugin\n  disabled:\n  - disabled-plugin\n";
    fs::write(&config_path, remaining).unwrap();
    install_hermes().unwrap();

    let result = uninstall_hermes().unwrap();
    assert!(result.removed_plugin_dir);
    assert!(result.updated_config);
    assert_eq!(fs::read_to_string(&config_path).unwrap(), remaining);
    assert!(!uninstall_hermes().unwrap().updated_config);

    std::env::remove_var(HERMES_HOME_ENV_VAR);
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn uninstall_hermes_preserves_empty_sequence_node_properties() {
    for properties in [
        "&selected",
        "!!seq &selected",
        "&selected !!seq",
        "!<tag:yaml.org,2002:seq> &selected",
    ] {
        for (header, indent, alias) in [
            ("plugins:", "  ", "other: *selected\n"),
            ("plugins:\n  enabled:", "    ", "  disabled: *selected\n"),
        ] {
            let input =
                format!("{header} {properties} # keep\n{indent}- herdr-agent-state\n{alias}");
            let expected = format!("{header} {properties} [] # keep\n{alias}");
            let uninstalled = update_hermes_enabled_plugin(&input, false);
            assert_eq!(uninstalled, expected);
            assert_eq!(update_hermes_enabled_plugin(&uninstalled, false), expected);
            assert_eq!(update_hermes_enabled_plugin(&uninstalled, true), input);

            let flow =
                format!("{header} {properties} [herdr-agent-state, other-plugin] # keep\n{alias}");
            assert_eq!(
                update_hermes_enabled_plugin(&flow, false),
                format!("{header} {properties} # keep\n{indent}- other-plugin\n{alias}")
            );
        }
    }
}

#[test]
fn hermes_bare_plugin_items_use_the_continued_scalar() {
    for (header, indent) in [
        ("plugins:\n", ""),
        ("plugins:\n", "  "),
        ("plugins:\n  enabled:\n", "  "),
        ("plugins:\n  enabled:\n", "    "),
    ] {
        for indicator in ["-", "-   ", "- # plugin"] {
            for value in [
                "herdr-agent-state",
                "'herdr-agent-state'",
                "\"herdr-agent-state\" # installed",
            ] {
                let plugin = format!("{indent}{indicator}\n{indent}  {value}\n");
                let other = format!("{indent}-\n{indent}  other-plugin\n");
                for plugin_first in [true, false] {
                    let items = if plugin_first {
                        format!("{plugin}{other}")
                    } else {
                        format!("{other}{plugin}")
                    };
                    let input = format!("{header}{items}model: example\n");
                    assert_eq!(update_hermes_enabled_plugin(&input, true), input);
                    let expected = format!("{header}{other}model: example\n");
                    assert_eq!(update_hermes_enabled_plugin(&input, false), expected);
                    assert_eq!(update_hermes_enabled_plugin(&expected, false), expected);
                }
            }
        }
    }
    let input = "plugins:\n  enabled:\n  - # plugin\n    # keep comment\n\n    herdr-agent-state\n  - herdr-agent-state # duplicate\n  # keep trailing comment\n  disabled: []\n";
    assert_eq!(
        update_hermes_enabled_plugin(input, false),
        "plugins:\n  enabled: []\n    # keep comment\n\n  # keep trailing comment\n  disabled: []\n"
    );
}

#[test]
fn hermes_does_not_match_scalar_prefixes_or_nested_continuations() {
    for item in [
        "  - herdr-agent-state\n    other\n",
        "  -\n    herdr-agent-state\n    other\n",
        "  -\n    - herdr-agent-state\n",
    ] {
        let input = format!("plugins:\n  enabled:\n{item}  disabled: []\n");
        assert_eq!(update_hermes_enabled_plugin(&input, false), input);
        let installed = update_hermes_enabled_plugin(&input, true);
        assert_eq!(
            installed,
            format!("plugins:\n  enabled:\n  - herdr-agent-state\n{item}  disabled: []\n")
        );
        assert_eq!(update_hermes_enabled_plugin(&installed, false), input);
    }
}

#[test]
fn hermes_flow_sequence_edits_keep_following_comments() {
    for (input, expected) in [
        ("plugins: [other] # selected\n# keep following comment\nmodel: example\n", "plugins: # selected\n  - herdr-agent-state\n  - other\n# keep following comment\nmodel: example\n"),
        ("plugins:\n    enabled: [other] # selected\n    # keep following comment\n    disabled: []\n", "plugins:\n    enabled: # selected\n      - herdr-agent-state\n      - other\n    # keep following comment\n    disabled: []\n"),
    ] {
        assert_eq!(update_hermes_enabled_plugin(input, true), expected);
        assert_eq!(update_hermes_enabled_plugin(expected, true), expected);
    }
}

#[test]
fn hermes_install_and_uninstall_are_idempotent_with_indentless_config() {
    let _lock = integration_env_lock();
    let base = unique_base();
    fs::create_dir_all(&base).unwrap();
    std::env::set_var(HERMES_HOME_ENV_VAR, &base);
    let input = "plugins:\n  enabled:\n  - example-plugin\n  disabled:\n  - other-plugin\n";
    let config_path = base.join("config.yaml");
    fs::write(&config_path, input).unwrap();

    let installed = install_hermes().unwrap();
    let first = fs::read_to_string(&config_path).unwrap();
    assert_eq!(first, "plugins:\n  enabled:\n  - herdr-agent-state\n  - example-plugin\n  disabled:\n  - other-plugin\n");
    assert!(installed
        .plugin_dir
        .join(HERMES_PLUGIN_INIT_INSTALL_NAME)
        .is_file());
    install_hermes().unwrap();
    assert_eq!(fs::read_to_string(&config_path).unwrap(), first);

    let uninstalled = uninstall_hermes().unwrap();
    assert!(uninstalled.removed_plugin_dir);
    assert!(uninstalled.updated_config);
    assert_eq!(fs::read_to_string(&config_path).unwrap(), input);
    let again = uninstall_hermes().unwrap();
    assert!(!again.removed_plugin_dir);
    assert!(!again.updated_config);
    assert_eq!(fs::read_to_string(&config_path).unwrap(), input);

    std::env::remove_var(HERMES_HOME_ENV_VAR);
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn install_hermes_preserves_quoted_inline_enabled_items() {
    let config =
        update_hermes_enabled_plugin("plugins:\n  enabled: [\"null\", 'foo: bar']\n", true);
    assert_eq!(
        config,
        "plugins:\n  enabled:\n    - herdr-agent-state\n    - \"null\"\n    - 'foo: bar'\n"
    );
}

#[test]
fn install_hermes_preserves_inline_enabled_comment() {
    let config = update_hermes_enabled_plugin(
        "plugins:\n  enabled: [example-plugin] # managed locally\n",
        true,
    );
    assert_eq!(
        config,
        "plugins:\n  enabled: # managed locally\n    - herdr-agent-state\n    - example-plugin\n"
    );
}

#[test]
fn install_hermes_preserves_inline_plugins_comment() {
    let config =
        update_hermes_enabled_plugin("plugins: [platforms/discord] # managed locally\n", true);
    assert_eq!(
        config,
        "plugins: # managed locally\n  - herdr-agent-state\n  - platforms/discord\n"
    );
}

#[test]
fn install_hermes_is_idempotent_for_inline_enabled_list_entry() {
    let config = update_hermes_enabled_plugin(
        "plugins:\n  enabled: [herdr-agent-state, example-plugin]\n",
        true,
    );
    assert_eq!(
        config,
        "plugins:\n  enabled: [herdr-agent-state, example-plugin]\n"
    );
}

#[test]
fn install_hermes_is_idempotent_for_quoted_flat_plugin_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins:\n  - \"herdr-agent-state\" # installed by herdr\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    install_hermes().unwrap();

    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();
    assert_eq!(
        config,
        "plugins:\n  - \"herdr-agent-state\" # installed by herdr\n"
    );

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_hermes_removes_plugin_and_enabled_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    let plugin_dir = hermes_dir.join("plugins").join(HERMES_PLUGIN_INSTALL_NAME);
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join(HERMES_PLUGIN_INIT_INSTALL_NAME),
        HERMES_PLUGIN_INIT_ASSET,
    )
    .unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins:\n  enabled:\n    - other-plugin\n    - herdr-agent-state\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_hermes().unwrap();
    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();

    assert!(result.removed_plugin_dir);
    assert!(result.updated_config);
    assert!(!plugin_dir.exists());
    assert!(config.contains("    - other-plugin"));
    assert!(!config.contains("herdr-agent-state"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_hermes_preserves_flat_plugin_list() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    let plugin_dir = hermes_dir.join("plugins").join(HERMES_PLUGIN_INSTALL_NAME);
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join(HERMES_PLUGIN_INIT_INSTALL_NAME),
        HERMES_PLUGIN_INIT_ASSET,
    )
    .unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins:\n  - other-plugin\n  - herdr-agent-state\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_hermes().unwrap();
    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();

    assert!(result.removed_plugin_dir);
    assert!(result.updated_config);
    assert_eq!(config, "plugins:\n  - other-plugin\n");

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_hermes_removes_flow_plugin_list_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    let plugin_dir = hermes_dir.join("plugins").join(HERMES_PLUGIN_INSTALL_NAME);
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join(HERMES_PLUGIN_INIT_INSTALL_NAME),
        HERMES_PLUGIN_INIT_ASSET,
    )
    .unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins: [other-plugin, herdr-agent-state]\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_hermes().unwrap();
    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();

    assert!(result.removed_plugin_dir);
    assert!(result.updated_config);
    assert_eq!(config, "plugins:\n  - other-plugin\n");

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_hermes_removes_inline_enabled_list_entry() {
    let config = update_hermes_enabled_plugin(
        "plugins:\n  enabled: [example-plugin, herdr-agent-state]\n",
        false,
    );
    assert_eq!(config, "plugins:\n  enabled:\n    - example-plugin\n");
}

#[test]
fn uninstall_hermes_preserves_quoted_inline_enabled_items() {
    let config = update_hermes_enabled_plugin(
        "plugins:\n  enabled: ['foo: bar', herdr-agent-state]\n",
        false,
    );
    assert_eq!(config, "plugins:\n  enabled:\n    - 'foo: bar'\n");
}

#[test]
fn uninstall_hermes_converts_single_inline_enabled_entry_to_empty_list() {
    let config = update_hermes_enabled_plugin("plugins:\n  enabled: [herdr-agent-state]\n", false);
    assert_eq!(config, "plugins:\n  enabled: []\n");
}

#[test]
fn uninstall_hermes_removes_commented_flat_plugin_entry() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let hermes_dir = home.join(".hermes");
    let plugin_dir = hermes_dir.join("plugins").join(HERMES_PLUGIN_INSTALL_NAME);
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join(HERMES_PLUGIN_INIT_INSTALL_NAME),
        HERMES_PLUGIN_INIT_ASSET,
    )
    .unwrap();
    fs::write(
        hermes_dir.join("config.yaml"),
        "plugins:\n  - other-plugin\n  - herdr-agent-state # installed by herdr\n",
    )
    .unwrap();
    std::env::set_var("HOME", &home);

    let result = uninstall_hermes().unwrap();
    let config = fs::read_to_string(hermes_dir.join("config.yaml")).unwrap();

    assert!(result.removed_plugin_dir);
    assert!(result.updated_config);
    assert_eq!(config, "plugins:\n  - other-plugin\n");

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_hermes_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let err = install_hermes().unwrap_err().to_string();

    assert!(err.contains("hermes config directory not found"));

    std::env::remove_var("HOME");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn bundled_integration_asset_versions_match_expected_versions() {
    for (name, asset, expected_version) in [
        ("pi", PI_EXTENSION_ASSET, PI_INTEGRATION_VERSION),
        ("omp", OMP_EXTENSION_ASSET, OMP_INTEGRATION_VERSION),
        ("claude", CLAUDE_HOOK_ASSET, CLAUDE_INTEGRATION_VERSION),
        ("codex", CODEX_HOOK_ASSET, CODEX_INTEGRATION_VERSION),
        ("kimi", KIMI_HOOK_ASSET, KIMI_INTEGRATION_VERSION),
        ("copilot", COPILOT_HOOK_ASSET, COPILOT_INTEGRATION_VERSION),
        ("devin", DEVIN_HOOK_ASSET, DEVIN_INTEGRATION_VERSION),
        ("droid", DROID_HOOK_ASSET, DROID_INTEGRATION_VERSION),
        (
            "opencode",
            OPENCODE_PLUGIN_ASSET,
            OPENCODE_INTEGRATION_VERSION,
        ),
        ("kilo", KILO_PLUGIN_ASSET, KILO_INTEGRATION_VERSION),
        (
            "hermes",
            HERMES_PLUGIN_INIT_ASSET,
            HERMES_INTEGRATION_VERSION,
        ),
        (
            "qodercli",
            QODERCLI_HOOK_ASSET,
            QODERCLI_INTEGRATION_VERSION,
        ),
        ("cursor", CURSOR_HOOK_ASSET, CURSOR_INTEGRATION_VERSION),
        (
            "antigravity_cli",
            ANTIGRAVITY_CLI_HOOK_ASSET,
            ANTIGRAVITY_CLI_INTEGRATION_VERSION,
        ),
        (
            "mastracode",
            MASTRACODE_HOOK_ASSET,
            MASTRACODE_INTEGRATION_VERSION,
        ),
        ("grok", GROK_HOOK_ASSET, GROK_INTEGRATION_VERSION),
    ] {
        assert_eq!(
            parse_integration_version(asset),
            Some(expected_version),
            "{name} asset version must match its integration version constant"
        );
    }
}

#[test]
fn bundled_integration_assets_report_session_refs() {
    assert!(PI_EXTENSION_ASSET.contains("agent_session_path"));
    assert!(PI_EXTENSION_ASSET.contains("agent_session_id"));
    assert!(PI_EXTENSION_ASSET.contains("ctx?.mode !== \"tui\""));
    assert!(PI_EXTENSION_ASSET.contains("pane.report_agent_session"));
    assert!(PI_EXTENSION_ASSET.contains("pane.report_agent\""));
    assert!(PI_EXTENSION_ASSET.contains("pi.on(\"agent_start\""));
    assert!(PI_EXTENSION_ASSET.contains("pi.on(\"agent_settled\""));
    assert!(!PI_EXTENSION_ASSET.contains("pi.on(\"session_shutdown\""));
    assert!(OMP_EXTENSION_ASSET.contains("agent_session_path"));
    assert!(OMP_EXTENSION_ASSET.contains("agent_session_id"));
    assert!(OMP_EXTENSION_ASSET.contains("ctx?.hasUI !== true"));
    assert!(OMP_EXTENSION_ASSET.contains("pane.report_agent_session"));
    assert!(OMP_EXTENSION_ASSET.contains("pane.report_agent\""));
    assert!(OMP_EXTENSION_ASSET.contains("pi.on(\"agent_start\""));
    assert!(OMP_EXTENSION_ASSET.contains("pi.on(\"agent_end\""));
    assert!(OMP_EXTENSION_ASSET.contains("pi.on(\"session_shutdown\""));
    assert!(OMP_EXTENSION_ASSET.contains("pane.report_agent_control"));
    assert!(OMP_EXTENSION_ASSET.contains("pi.events.on(\"topics:control\""));
    assert!(OMP_EXTENSION_ASSET.contains("const TOPICS_CONTROL_GETTER = \"currentTopicsControl\""));
    assert!(
        CLAUDE_HOOK_ASSET.contains("agent_session_id")
            || CLAUDE_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        CLAUDE_HOOK_ASSET.contains("agent_session_path")
            || CLAUDE_HOOK_ASSET.contains("--agent-session-path")
    );
    assert!(CLAUDE_HOOK_ASSET.contains("agent_id"));
    assert!(
        CLAUDE_HOOK_ASSET.contains("session_start_source")
            || CLAUDE_HOOK_ASSET.contains("--session-start-source")
    );
    assert!(
        CLAUDE_HOOK_ASSET.contains("pane.report_agent_session")
            || CLAUDE_HOOK_ASSET.contains("report-agent-session")
    );
    assert!(!CLAUDE_HOOK_ASSET.contains("\"state\": action"));
    assert!(!CLAUDE_HOOK_ASSET.contains("pane.release_agent"));
    assert!(
        CODEX_HOOK_ASSET.contains("HERDR_HOOK_INPUT_FILE")
            || CODEX_HOOK_ASSET.contains("In.ReadToEnd")
    );
    assert!(
        CODEX_HOOK_ASSET.contains("agent_session_id")
            || CODEX_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        CODEX_HOOK_ASSET.contains("agent_session_path")
            || CODEX_HOOK_ASSET.contains("--agent-session-path")
    );
    assert!(
        CODEX_HOOK_ASSET.contains("session_start_source")
            || CODEX_HOOK_ASSET.contains("--session-start-source")
    );
    assert!(CODEX_HOOK_ASSET.contains("CODEX_THREAD_ID"));
    assert!(
        CODEX_HOOK_ASSET.contains("pane.report_agent_session")
            || CODEX_HOOK_ASSET.contains("report-agent-session")
    );
    assert!(!CODEX_HOOK_ASSET.contains("\"state\": action"));
    assert!(!CODEX_HOOK_ASSET.contains("pane.release_agent"));
    // The Windows assets speak the same protocol through the `herdr pane …` CLI
    // instead of a JSON-RPC write over the unix socket, so the substring that proves
    // a session ref is reported is spelled differently per platform. These are the
    // same platform alternatives CLAUDE_HOOK_ASSET and CODEX_HOOK_ASSET above already
    // carry; the harnesses below were simply missed, and the whole test failed fast
    // (0.028 s) the first time Windows ran it (#174). Each pair is mutually
    // exclusive — the unix spelling is absent from the .ps1 and vice versa — so
    // neither platform's assertion is weakened into one the other could satisfy.
    assert!(
        KIMI_HOOK_ASSET.contains("source\": \"herdr:kimi")
            || KIMI_HOOK_ASSET.contains("--source herdr:kimi")
    );
    assert!(
        KIMI_HOOK_ASSET.contains("agent_session_id")
            || KIMI_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        KIMI_HOOK_ASSET.contains("method = \"pane.report_agent_session\"")
            || KIMI_HOOK_ASSET.contains("pane report-agent-session")
    );
    assert!(
        KIMI_HOOK_ASSET.contains("params[\"session_start_source\"] = \"startup\"")
            || KIMI_HOOK_ASSET.contains("--session-start-source startup")
    );
    assert!(
        KIMI_HOOK_ASSET.contains("method = \"pane.report_agent\"")
            || KIMI_HOOK_ASSET.contains("pane report-agent $env:HERDR_PANE_ID")
    );
    assert!(
        KIMI_HOOK_ASSET.contains("params[\"state\"] = action")
            || KIMI_HOOK_ASSET.contains("--state $Action")
    );
    assert!(!KIMI_HOOK_ASSET.contains("pane.release_agent"));
    assert!(
        COPILOT_HOOK_ASSET.contains("agent_session_id")
            || COPILOT_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        COPILOT_HOOK_ASSET.contains("pane.report_agent_session")
            || COPILOT_HOOK_ASSET.contains("pane report-agent-session")
    );
    assert!(!COPILOT_HOOK_ASSET.contains("\"state\":"));
    assert!(!COPILOT_HOOK_ASSET.contains("pane.release_agent"));
    // The unix asset takes its session list through the HERDR_DEVIN_LIST_JSON
    // injection hook; the Windows asset has no injection point and invokes
    // `devin list --format json` directly. Both spellings prove the same
    // session-list fallback exists.
    assert!(
        DEVIN_HOOK_ASSET.contains("HERDR_DEVIN_LIST_JSON")
            || DEVIN_HOOK_ASSET.contains("devin list --format json")
    );
    assert!(
        DEVIN_HOOK_ASSET.contains("\"method\": \"pane.report_agent_session\"")
            || DEVIN_HOOK_ASSET.contains("pane report-agent-session")
    );
    assert!(!DEVIN_HOOK_ASSET.contains("\"method\": \"pane.report_agent\""));
    assert!(!DEVIN_HOOK_ASSET.contains("\"state\":"));
    assert!(!DEVIN_HOOK_ASSET.contains("pane.release_agent"));
    assert!(
        DEVIN_HOOK_ASSET.contains("agent_session_id")
            || DEVIN_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        DROID_HOOK_ASSET.contains("agent_session_id")
            || DROID_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        DROID_HOOK_ASSET.contains("pane.report_agent_session")
            || DROID_HOOK_ASSET.contains("pane report-agent-session")
    );
    assert!(!DROID_HOOK_ASSET.contains("\"state\": action"));
    assert!(!DROID_HOOK_ASSET.contains("pane.release_agent"));
    assert!(OPENCODE_PLUGIN_ASSET.contains("properties?.sessionID"));
    assert!(OPENCODE_PLUGIN_ASSET.contains("params.agent_session_id = sessionID"));
    assert!(OPENCODE_PLUGIN_ASSET.contains("pane.report_agent_session"));
    assert!(OPENCODE_PLUGIN_ASSET.contains("reportState"));
    assert!(!OPENCODE_PLUGIN_ASSET.contains("pane.release_agent"));
    assert!(KILO_PLUGIN_ASSET.contains("SOURCE = \"herdr:kilo\""));
    assert!(KILO_PLUGIN_ASSET.contains("AGENT = \"kilo\""));
    assert!(KILO_PLUGIN_ASSET.contains("pane.report_agent_session"));
    assert!(KILO_PLUGIN_ASSET.contains("session_start_source: \"startup\""));
    assert!(KILO_PLUGIN_ASSET.contains("reportState"));
    assert!(!KILO_PLUGIN_ASSET.contains("pane.release_agent"));
    assert!(QODERCLI_HOOK_ASSET.contains("HERDR_PANE_ID"));
    assert!(QODERCLI_HOOK_ASSET.contains("session_id"));
    assert!(QODERCLI_HOOK_ASSET.contains("report-agent-session"));
    assert!(QODERCLI_HOOK_ASSET.contains("--agent-session-id"));
    assert!(!QODERCLI_HOOK_ASSET.contains("report-agent\""));
    assert!(!QODERCLI_HOOK_ASSET.contains("release-agent"));
    assert!(CURSOR_HOOK_ASSET.contains("HERDR_INTEGRATION_ID=cursor"));
    assert!(CURSOR_HOOK_ASSET.contains("conversation_id"));
    assert!(CURSOR_HOOK_ASSET.contains("conversationId"));
    assert!(CURSOR_HOOK_ASSET.contains("sessionId"));
    assert!(
        CURSOR_HOOK_ASSET.contains("agent_session_id")
            || CURSOR_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        CURSOR_HOOK_ASSET.contains("pane.report_agent_session")
            || CURSOR_HOOK_ASSET.contains("pane report-agent-session")
    );
    assert!(CURSOR_HOOK_ASSET.contains("hook_event_name"));
    assert!(CURSOR_HOOK_ASSET.contains("sessionStart"));
    assert!(!CURSOR_HOOK_ASSET.contains("\"state\":"));
    assert!(!CURSOR_HOOK_ASSET.contains("pane.release_agent"));
    assert!(MASTRACODE_HOOK_ASSET.contains("HERDR_INTEGRATION_ID=mastracode"));
    assert!(MASTRACODE_HOOK_ASSET.contains("HERDR_INTEGRATION_VERSION=3"));
    assert!(MASTRACODE_HOOK_ASSET.contains("session_id"));
    assert!(!MASTRACODE_HOOK_ASSET.contains("run_id"));
    assert!(
        MASTRACODE_HOOK_ASSET.contains("agent_session_id")
            || MASTRACODE_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        MASTRACODE_HOOK_ASSET.contains("pane.report_agent_session")
            || MASTRACODE_HOOK_ASSET.contains("report-agent-session")
    );
    assert!(
        MASTRACODE_HOOK_ASSET.contains("session_start_source")
            || MASTRACODE_HOOK_ASSET.contains("--session-start-source")
    );
    assert!(
        MASTRACODE_HOOK_ASSET.contains("pane.report_agent")
            || MASTRACODE_HOOK_ASSET.contains("\"report-agent\"")
    );
    assert!(GROK_HOOK_ASSET.contains("HERDR_INTEGRATION_ID=grok"));
    assert!(GROK_HOOK_ASSET.contains("GROK_SESSION_ID"));
    assert!(GROK_HOOK_ASSET.contains("sessionId"));
    assert!(
        GROK_HOOK_ASSET.contains("agent_session_id")
            || GROK_HOOK_ASSET.contains("--agent-session-id")
    );
    assert!(
        GROK_HOOK_ASSET.contains("pane.report_agent_session")
            || GROK_HOOK_ASSET.contains("pane report-agent-session")
    );
    assert!(GROK_HOOK_ASSET.contains("herdr:grok"));
    assert!(!GROK_HOOK_ASSET.contains("\"state\":"));
    assert!(!GROK_HOOK_ASSET.contains("pane.release_agent"));
}

#[test]
fn process_owned_integration_assets_do_not_report_release() {
    for (name, asset) in [
        ("pi", PI_EXTENSION_ASSET),
        ("omp", OMP_EXTENSION_ASSET),
        ("mastracode", MASTRACODE_HOOK_ASSET),
        ("kimi", KIMI_HOOK_ASSET),
        ("kilo", KILO_PLUGIN_ASSET),
        ("hermes", HERMES_PLUGIN_INIT_ASSET),
    ] {
        assert!(
            !asset.contains("pane.release_agent"),
            "{name} process exit should own lifecycle release"
        );
    }
}

#[test]
fn pi_extension_refreshes_session_ref_before_agent_start_state() {
    let agent_start = PI_EXTENSION_ASSET
        .find("pi.on(\"agent_start\", (_event, ctx)")
        .expect("pi extension should receive agent_start context");
    let handler = &PI_EXTENSION_ASSET[agent_start..];
    let update_session = handler
        .find("updateSessionRef(ctx);")
        .expect("pi extension should refresh the active session on agent_start");
    let report_session = handler
        .find("void reportSession();")
        .expect("pi extension should report the refreshed session before state");
    let publish_state = handler
        .find("publishState();")
        .expect("pi extension should publish working state after refreshing session");

    assert!(update_session < report_session);
    assert!(report_session < publish_state);
}

#[test]
fn omp_extension_refreshes_session_ref_before_agent_start_state() {
    let agent_start = OMP_EXTENSION_ASSET
        .find("pi.on(\"agent_start\", (_event, ctx)")
        .expect("omp extension should receive agent_start context");
    let handler = &OMP_EXTENSION_ASSET[agent_start..];
    let update_session = handler
        .find("updateSessionRef(ctx);")
        .expect("omp extension should refresh the active session on agent_start");
    let report_session = handler
        .find("void reportSession();")
        .expect("omp extension should report the refreshed session before state");
    let publish_state = handler
        .find("publishState();")
        .expect("omp extension should publish working state after refreshing session");

    assert!(update_session < report_session);
    assert!(report_session < publish_state);
}

fn omp_handler(event: &str) -> &'static str {
    let start = OMP_EXTENSION_ASSET
        .find(&format!("pi.on(\"{event}\""))
        .unwrap_or_else(|| panic!("omp extension registers {event} handler"));
    let rest = &OMP_EXTENSION_ASSET[start..];
    let end = rest[1..]
        .find("\n\n  pi.")
        .map(|offset| offset + 1)
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn omp_root_activation_requires_ui_context() {
    let activator = OMP_EXTENSION_ASSET
        .find("function activateRootSession(ctx: any, sessionStartSource = \"startup\"): boolean")
        .expect("omp extension should centralize root session activation");
    let helper = &OMP_EXTENSION_ASSET[activator..];
    let non_ui_guard = helper
        .find("ctx?.hasUI !== true")
        .expect("omp extension checks UI context before activating");
    let root_session = helper
        .find("rootSession = true;")
        .expect("omp extension activates root session after UI guard");
    let session_report = helper
        .find("void reportSession(sessionStartSource);")
        .expect("omp extension reports root session");

    assert!(non_ui_guard < root_session);
    assert!(root_session < session_report);
}

#[test]
fn omp_session_start_and_switch_use_root_activation() {
    let session_start = OMP_EXTENSION_ASSET
        .find("pi.on(\"session_start\", (_event, ctx)")
        .expect("omp extension registers session_start handler");
    let session_start_handler = &OMP_EXTENSION_ASSET[session_start..];
    session_start_handler
        .find("if (!activateRootSession(ctx))")
        .expect("omp session_start handler should activate root session");

    let session_switch = OMP_EXTENSION_ASSET
        .find("pi.on(\"session_switch\", (event, ctx)")
        .expect("omp extension registers session_switch handler");
    let session_switch_handler = &OMP_EXTENSION_ASSET[session_switch..];
    session_switch_handler
        .find("if (!activateRootSession(ctx, event?.reason || \"resume\"))")
        .expect("omp session_switch handler should activate root session with switch reason");
}

#[test]
fn omp_session_reports_include_start_source() {
    let report_session = OMP_EXTENSION_ASSET
        .find("function reportSession(sessionStartSource = \"startup\"): Promise<void>")
        .expect("omp extension should label session reports with a lifecycle source");
    let helper = &OMP_EXTENSION_ASSET[report_session..];
    let session_source = helper
        .find("session_start_source: sessionStartSource")
        .expect("omp session reports should include the lifecycle source");
    let session_ref = helper
        .find("...sessionRef")
        .expect("omp session reports should include the native session ref");

    assert!(session_source < session_ref);
}

#[test]
fn omp_session_reports_bind_leaf_and_process_identity() {
    assert!(OMP_EXTENSION_ASSET.contains("getLeafId?.()"));
    assert!(OMP_EXTENSION_ASSET.contains("agent_session_cursor: currentAgentSessionCursor"));
    assert!(OMP_EXTENSION_ASSET.contains("agent_process_pid: process.pid"));
    for event in [
        "session_branch",
        "session_tree",
        "session_compact",
        "auto_compaction_end",
    ] {
        assert!(OMP_EXTENSION_ASSET.contains(&format!("\"{event}\"")));
    }
}

#[test]
fn omp_runtime_events_can_activate_root_session_after_resume() {
    for event in [
        "agent_start",
        "tool_approval_requested",
        "tool_approval_resolved",
        "tool_execution_start",
        "tool_execution_end",
    ] {
        let handler = omp_handler(event);
        handler
            .find("!rootSession && !activateRootSession(ctx)")
            .unwrap_or_else(|| panic!("omp {event} handler should recover missing root session"));
    }
}

#[test]
fn omp_ask_and_approval_events_report_blocked_state() {
    let approval_handler = omp_handler("tool_approval_requested");
    approval_handler
        .find("activateBlocked(label);")
        .expect("approval requests should block the pane");

    let approval_resolved = omp_handler("tool_approval_resolved");
    approval_resolved
        .find("deactivateBlocked();")
        .expect("approval resolution should unblock the pane");

    let ask_handler = omp_handler("tool_execution_start");
    ask_handler
        .find("event?.toolName !== \"ask\"")
        .expect("tool execution handler should only treat Ask as blocked");
    ask_handler
        .find("activateBlocked(askBlockedMessage(event.args));")
        .expect("Ask start should block the pane");

    let ask_end_handler = omp_handler("tool_execution_end");
    ask_end_handler
        .find("event?.toolName !== \"ask\"")
        .expect("tool execution end should only treat Ask as blocked");
    ask_end_handler
        .find("deactivateBlocked();")
        .expect("Ask end should unblock the pane");
}

#[test]
fn install_qodercli_writes_hook_and_updates_settings() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let qoder_dir = base.join(".qoder");
    fs::create_dir_all(&qoder_dir).unwrap();
    fs::write(
        qoder_dir.join("settings.json"),
        r#"{"permissions":{"allow":["Read"]},"hooks":{}}"#,
    )
    .unwrap();
    std::env::set_var(QODERCLI_CONFIG_DIR_ENV_VAR, &qoder_dir);

    let installed = install_qodercli().unwrap();

    assert_eq!(
        installed.hook_path,
        qoder_dir.join("hooks").join(QODERCLI_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.settings_path, qoder_dir.join("settings.json"));
    assert!(installed.hook_path.is_file());

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();
    let hooks = settings
        .get("hooks")
        .and_then(Value::as_object)
        .expect("hooks should be present");
    for (event, action) in QODERCLI_HOOK_EVENTS {
        assert!(
            hooks.contains_key(event),
            "expected hooks.{event} to be registered"
        );
        let command = hooks[event][0]["hooks"][0]["command"].as_str().unwrap();
        assert!(
            command.contains(QODERCLI_HOOK_INSTALL_NAME) && command.ends_with(action),
            "expected qodercli {event} hook command to end with {action}, got {command}"
        );
    }
    // Pre-existing settings keys must be preserved.
    assert!(settings.get("permissions").is_some());

    std::env::remove_var(QODERCLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_qodercli_is_idempotent_for_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let qoder_dir = base.join(".qoder");
    fs::create_dir_all(&qoder_dir).unwrap();
    std::env::set_var(QODERCLI_CONFIG_DIR_ENV_VAR, &qoder_dir);

    install_qodercli().unwrap();
    install_qodercli().unwrap();

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(qoder_dir.join("settings.json")).unwrap())
            .unwrap();
    let hooks = settings.get("hooks").and_then(Value::as_object).unwrap();
    for (event, _) in QODERCLI_HOOK_EVENTS {
        let entries = hooks.get(event).and_then(Value::as_array).unwrap();
        assert_eq!(
            entries.len(),
            1,
            "expected hooks.{event} to contain exactly one entry, got {entries:?}"
        );
    }

    std::env::remove_var(QODERCLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_qodercli_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let qoder_dir = base.join(".qoder");
    fs::create_dir_all(&qoder_dir).unwrap();
    std::env::set_var(QODERCLI_CONFIG_DIR_ENV_VAR, &qoder_dir);

    install_qodercli().unwrap();
    // Inject a foreign hook entry the user might have configured by hand.
    let mut settings: Value =
        serde_json::from_str(&fs::read_to_string(qoder_dir.join("settings.json")).unwrap())
            .unwrap();
    settings["hooks"]["SessionStart"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "matcher": "*",
            "hooks": [{"type": "command", "command": "echo user-defined"}],
        }));
    fs::write(
        qoder_dir.join("settings.json"),
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();

    let result = uninstall_qodercli().unwrap();
    assert!(result.removed_hook_file);
    assert!(result.updated_settings);

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(qoder_dir.join("settings.json")).unwrap())
            .unwrap();
    let hooks = settings.get("hooks").and_then(Value::as_object).unwrap();
    let remaining = hooks.get("SessionStart").and_then(Value::as_array).unwrap();
    assert_eq!(remaining.len(), 1);
    let cmd = remaining[0]["hooks"][0]["command"].as_str().unwrap();
    assert_eq!(cmd, "echo user-defined");

    std::env::remove_var(QODERCLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_qodercli_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let missing = base.join(".qoder");
    std::env::set_var(QODERCLI_CONFIG_DIR_ENV_VAR, &missing);

    let err = install_qodercli().unwrap_err().to_string();
    assert!(
        err.contains("qodercli config directory not found"),
        "unexpected error: {err}"
    );

    std::env::remove_var(QODERCLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_qwen_writes_session_hook_and_preserves_settings() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let qwen_dir = base.join(".qwen");
    fs::create_dir_all(&qwen_dir).unwrap();
    fs::write(
        qwen_dir.join("settings.json"),
        r#"{"permissions":{"allow":["Read"]},"hooks":{}}"#,
    )
    .unwrap();
    std::env::set_var(QWEN_HOME_ENV_VAR, &qwen_dir);

    let installed = install_qwen().unwrap();

    assert_eq!(
        installed.hook_path,
        qwen_dir.join("hooks").join(QWEN_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.settings_path, qwen_dir.join("settings.json"));
    assert!(installed.hook_path.is_file());

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();
    let entries = settings["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["matcher"], "*");
    assert_eq!(entries[0]["hooks"][0]["timeout"], 10_000);
    let command = entries[0]["hooks"][0]["command"].as_str().unwrap();
    assert!(command.contains(QWEN_HOOK_INSTALL_NAME));
    assert!(command.ends_with("session"));
    assert!(settings.get("permissions").is_some());
    let hook_asset = fs::read_to_string(&installed.hook_path).unwrap();
    assert!(hook_asset.contains("HERDR_INTEGRATION_ID=qwen"));
    assert!(hook_asset.contains("HERDR_INTEGRATION_VERSION=2"));
    assert!(hook_asset.contains("herdr:qwen"));

    install_qwen().unwrap();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&installed.settings_path).unwrap()).unwrap();
    assert_eq!(
        settings["hooks"]["SessionStart"].as_array().unwrap().len(),
        1
    );

    std::env::remove_var(QWEN_HOME_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_qwen_removes_only_herdr_hook() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let qwen_dir = base.join(".qwen");
    fs::create_dir_all(&qwen_dir).unwrap();
    std::env::set_var(QWEN_HOME_ENV_VAR, &qwen_dir);

    install_qwen().unwrap();
    let settings_path = qwen_dir.join("settings.json");
    let mut settings: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    settings["hooks"]["SessionStart"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "matcher": "resume",
            "hooks": [{"type": "command", "command": "echo user-defined"}],
        }));
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();

    let result = uninstall_qwen().unwrap();
    assert!(result.removed_hook_file);
    assert!(result.updated_settings);

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    let remaining = settings["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["hooks"][0]["command"], "echo user-defined");

    std::env::remove_var(QWEN_HOME_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_qwen_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let missing = base.join(".qwen");
    std::env::set_var(QWEN_HOME_ENV_VAR, &missing);

    let err = install_qwen().unwrap_err().to_string();
    assert!(err.contains("qwen code config directory not found"));

    std::env::remove_var(QWEN_HOME_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_and_uninstall_letta_preserve_unrelated_settings_and_hooks() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let letta_dir = home.join(".letta");
    fs::create_dir_all(&letta_dir).unwrap();
    let settings_path = letta_dir.join("settings.json");
    fs::write(
        &settings_path,
        r#"{"theme":"dark","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo user"}]}]}}"#,
    )
    .unwrap();
    let previous_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &home);

    let installed = install_letta().unwrap();
    assert_eq!(
        installed.hook_path,
        letta_dir.join("hooks").join(LETTA_HOOK_INSTALL_NAME)
    );
    let first_install = fs::read_to_string(&settings_path).unwrap();
    let settings: Value = serde_json::from_str(&first_install).unwrap();
    let entries = settings["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["hooks"][0]["command"], "echo user");
    assert!(entries[1].get("matcher").is_none());
    assert_eq!(entries[1]["hooks"][0]["timeout"], LETTA_HOOK_TIMEOUT_MS);
    assert_eq!(entries[1]["hooks"][0]["quiet"], true);
    assert!(entries[1]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .ends_with("session"));
    assert_eq!(settings["theme"], "dark");

    install_letta().unwrap();
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), first_install);

    let result = uninstall_letta().unwrap();
    assert!(result.removed_hook_file);
    assert!(result.updated_settings);
    assert!(!installed.hook_path.exists());
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(settings["theme"], "dark");
    let remaining = settings["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["hooks"][0]["command"], "echo user");

    if let Some(home) = previous_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn letta_session_hook_is_silent_and_encodes_default_conversation() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(home.join(".letta")).unwrap();
    let previous_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &home);
    let installed = install_letta().unwrap();

    let capture = base.join("args.txt");
    let fake_herdr = base.join("herdr");
    fs::write(
        &fake_herdr,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
            capture.display()
        ),
    )
    .unwrap();
    let mut permissions = fs::metadata(&fake_herdr).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&fake_herdr, permissions).unwrap();

    let mut child = Command::new("sh")
        .arg(&installed.hook_path)
        .arg("session")
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .env("HERDR_SOCKET_PATH", "/tmp/herdr.sock")
        .env("HERDR_BIN_PATH", &fake_herdr)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"event_type":"SessionStart","conversation_id":"default","agent_id":"agent-123","is_new_session":false}"#,
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    let args = fs::read_to_string(capture).unwrap();
    assert!(args.contains("report-agent-session w1:p2"));
    assert!(args.contains("--source herdr:letta --agent letta"));
    assert!(args.contains("--agent-session-id default:agent-123"));
    assert!(args.contains("--session-start-source resume"));

    if let Some(home) = previous_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_letta_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    let previous_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &home);

    let err = install_letta().unwrap_err().to_string();
    assert!(err.contains("letta code config directory not found"));

    if let Some(home) = previous_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_letta_does_not_publish_hook_when_settings_are_invalid() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home = base.join("home");
    let letta_dir = home.join(".letta");
    fs::create_dir_all(&letta_dir).unwrap();
    fs::write(letta_dir.join("settings.json"), "not json").unwrap();
    let previous_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &home);

    assert!(install_letta().is_err());
    assert!(!letta_dir
        .join("hooks")
        .join(LETTA_HOOK_INSTALL_NAME)
        .exists());

    if let Some(home) = previous_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn letta_staged_install_can_restore_the_prior_file() {
    let base = unique_base();
    fs::create_dir_all(&base).unwrap();
    let target = base.join("settings.json");
    fs::write(&target, "old").unwrap();

    let (staged, backup) = prepare_letta_install_file(&target, b"new", false, true).unwrap();
    let had_original = publish_letta_install_file(&target, &staged, &backup).unwrap();
    assert!(had_original);
    assert_eq!(fs::read_to_string(&target).unwrap(), "new");

    rollback_letta_install_file(&target, &backup, had_original).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "old");
    assert!(!backup.exists());

    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_cursor_writes_hook_and_updates_hooks_json() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let cursor_dir = base.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    fs::write(
        cursor_dir.join("hooks.json"),
        r#"{"version":1,"hooks":{"stop":[{"command":"echo keep-me"}]}}"#,
    )
    .unwrap();
    std::env::set_var(CURSOR_CONFIG_DIR_ENV_VAR, &cursor_dir);

    let installed = install_cursor().unwrap();

    assert_eq!(
        installed.hook_path,
        cursor_dir.join(CURSOR_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.hooks_path, cursor_dir.join("hooks.json"));
    assert_eq!(
        fs::read_to_string(&installed.hook_path).unwrap(),
        CURSOR_HOOK_ASSET
    );

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(cursor_dir.join("hooks.json")).unwrap()).unwrap();
    let hooks = hooks_file.get("hooks").and_then(Value::as_object).unwrap();
    let session_start = hooks.get("sessionStart").and_then(Value::as_array).unwrap();
    assert_eq!(session_start.len(), 1);
    assert_eq!(
        session_start[0].get("command").and_then(Value::as_str),
        Some(hook_command(&installed.hook_path, Some("session")).as_str())
    );
    assert!(hooks.get("beforeSubmitPrompt").is_none());
    assert!(hooks.get("beforeShellExecution").is_none());
    let stop = hooks.get("stop").and_then(Value::as_array).unwrap();
    assert_eq!(stop.len(), 1);
    assert_eq!(
        stop[0].get("command").and_then(Value::as_str),
        Some("echo keep-me")
    );

    std::env::remove_var(CURSOR_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_cursor_is_idempotent_for_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let cursor_dir = base.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    std::env::set_var(CURSOR_CONFIG_DIR_ENV_VAR, &cursor_dir);

    install_cursor().unwrap();
    install_cursor().unwrap();

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(cursor_dir.join("hooks.json")).unwrap()).unwrap();
    let hooks = hooks_file.get("hooks").and_then(Value::as_object).unwrap();
    let session_start = hooks.get("sessionStart").and_then(Value::as_array).unwrap();
    assert_eq!(session_start.len(), 1);

    std::env::remove_var(CURSOR_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_cursor_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let cursor_dir = base.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    std::env::set_var(CURSOR_CONFIG_DIR_ENV_VAR, &cursor_dir);

    install_cursor().unwrap();
    let mut hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(cursor_dir.join("hooks.json")).unwrap()).unwrap();
    hooks_file["hooks"]["beforeSubmitPrompt"] = json!([{ "command": "echo user-defined" }]);
    fs::write(
        cursor_dir.join("hooks.json"),
        serde_json::to_string_pretty(&hooks_file).unwrap(),
    )
    .unwrap();

    let result = uninstall_cursor().unwrap();
    assert!(result.removed_hook_file);
    assert!(result.updated_hooks);
    assert!(!cursor_dir.join(CURSOR_HOOK_INSTALL_NAME).is_file());

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(cursor_dir.join("hooks.json")).unwrap()).unwrap();
    let hooks = hooks_file.get("hooks").and_then(Value::as_object).unwrap();
    assert!(!hooks.contains_key("sessionStart"));
    assert!(hooks.contains_key("beforeSubmitPrompt"));

    std::env::remove_var(CURSOR_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_cursor_uses_cursor_config_dir_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let cursor_dir = base.join("custom-cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    std::env::set_var(CURSOR_CONFIG_DIR_ENV_VAR, &cursor_dir);

    let installed = install_cursor().unwrap();

    assert_eq!(
        installed.hook_path,
        cursor_dir.join(CURSOR_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.hooks_path, cursor_dir.join("hooks.json"));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn cursor_v1_integration_status_is_outdated() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let cursor_dir = base.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    let hook_path = cursor_dir.join(CURSOR_HOOK_INSTALL_NAME);
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=cursor\n# HERDR_INTEGRATION_VERSION=1\n",
    )
    .unwrap();
    std::env::set_var(CURSOR_CONFIG_DIR_ENV_VAR, &cursor_dir);

    let statuses = installed_integration_statuses();
    let cursor = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Cursor)
        .expect("cursor integration status");
    assert_eq!(cursor.installed_version, Some(1));
    assert_eq!(cursor.expected_version, CURSOR_INTEGRATION_VERSION);
    assert_eq!(cursor.state, IntegrationStatusKind::Outdated);

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_cursor_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let missing = base.join(".cursor");
    std::env::set_var(CURSOR_CONFIG_DIR_ENV_VAR, &missing);

    let err = install_cursor().unwrap_err().to_string();
    assert!(
        err.contains("cursor config directory not found"),
        "unexpected error: {err}"
    );

    std::env::remove_var(CURSOR_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_mastracode_writes_hook_and_updates_hooks_json() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let original_home = std::env::var_os("HOME");
    let mastracode_dir = base.join(".mastracode");
    fs::create_dir_all(&mastracode_dir).unwrap();
    fs::write(
        mastracode_dir.join("hooks.json"),
        r#"{"PostToolUse":[{"type":"command","command":"echo keep-me"}]}"#,
    )
    .unwrap();
    std::env::set_var("HOME", &base);

    let installed = install_mastracode().unwrap();

    assert_eq!(
        installed.hook_path,
        mastracode_dir
            .join("hooks")
            .join(MASTRACODE_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.hooks_path, mastracode_dir.join("hooks.json"));
    assert_eq!(
        fs::read_to_string(&installed.hook_path).unwrap(),
        MASTRACODE_HOOK_ASSET
    );

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(mastracode_dir.join("hooks.json")).unwrap())
            .unwrap();
    let hooks = hooks_file.as_object().unwrap();
    for (event, action) in MASTRACODE_HOOK_EVENTS {
        let entries = hooks.get(event).and_then(Value::as_array).unwrap();
        assert_eq!(entries.len(), 1, "{event} should have one Herdr hook");
        let command = entries[0].get("command").and_then(Value::as_str).unwrap();
        assert_eq!(
            command,
            mastracode_hook_command(&installed.hook_path, action)
        );
        assert_eq!(
            entries[0].get("type").and_then(Value::as_str),
            Some("command")
        );
        assert_eq!(
            entries[0].get("timeout").and_then(Value::as_u64),
            Some(MASTRACODE_HOOK_TIMEOUT_MS)
        );
    }
    assert_eq!(
        hooks["PostToolUse"][0]
            .get("command")
            .and_then(Value::as_str),
        Some("echo keep-me")
    );

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

fn grok_session_command(config: &Value) -> String {
    config["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .expect("grok SessionStart command")
        .to_string()
}

#[test]
fn install_grok_writes_hook_and_config() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join(".grok");
    fs::create_dir_all(&grok_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);

    let installed = install_grok().unwrap();

    let hooks_dir = grok_dir.join("hooks");
    assert_eq!(installed.hook_path, hooks_dir.join(GROK_HOOK_INSTALL_NAME));
    assert_eq!(
        installed.config_path,
        hooks_dir.join(GROK_HOOK_CONFIG_INSTALL_NAME)
    );
    assert_eq!(
        fs::read_to_string(&installed.hook_path).unwrap(),
        GROK_HOOK_ASSET
    );

    let config: Value =
        serde_json::from_str(&fs::read_to_string(&installed.config_path).unwrap()).unwrap();
    assert_eq!(config, grok_hook_config(&installed.hook_path));
    let session_start = config["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(session_start.len(), 1);
    let command = grok_session_command(&config);
    #[cfg(windows)]
    assert_eq!(command, hook_command(&installed.hook_path, Some("session")));
    #[cfg(not(windows))]
    {
        assert!(command.starts_with("sh "));
        assert!(command.contains("herdr-agent-state.sh"));
        assert!(command.ends_with(" session"));
    }

    std::env::remove_var(GROK_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_mastracode_removes_v1_lifecycle_hooks() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let original_home = std::env::var_os("HOME");
    let mastracode_dir = base.join(".mastracode");
    let hook_path = mastracode_dir
        .join("hooks")
        .join(MASTRACODE_HOOK_INSTALL_NAME);
    fs::create_dir_all(&mastracode_dir).unwrap();
    fs::write(
        mastracode_dir.join("hooks.json"),
        serde_json::to_string(&json!({
            "SessionStart": [{
                "type": "command",
                "command": hook_command(&hook_path, Some("idle")),
                "timeout": MASTRACODE_HOOK_TIMEOUT_MS
            }],
            "SessionEnd": [{
                "type": "command",
                "command": hook_command(&hook_path, Some("release")),
                "timeout": MASTRACODE_HOOK_TIMEOUT_MS
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    std::env::set_var("HOME", &base);

    install_mastracode().unwrap();

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(mastracode_dir.join("hooks.json")).unwrap())
            .unwrap();
    let hooks = hooks_file.as_object().unwrap();
    assert!(!hooks.contains_key("SessionEnd"));
    let session_start = hooks["SessionStart"].as_array().unwrap();
    assert_eq!(session_start.len(), 1);
    assert_eq!(
        session_start[0]["command"].as_str().unwrap(),
        mastracode_hook_command(&hook_path, "session")
    );

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_mastracode_is_idempotent_for_hook_entries() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let original_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &base);

    install_mastracode().unwrap();
    install_mastracode().unwrap();

    let hooks_file: Value = serde_json::from_str(
        &fs::read_to_string(base.join(".mastracode").join("hooks.json")).unwrap(),
    )
    .unwrap();
    let hooks = hooks_file.as_object().unwrap();
    for (event, _) in MASTRACODE_HOOK_EVENTS {
        assert_eq!(hooks.get(event).and_then(Value::as_array).unwrap().len(), 1);
    }

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_grok_is_idempotent() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join(".grok");
    fs::create_dir_all(&grok_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);

    install_grok().unwrap();
    let first =
        fs::read_to_string(grok_dir.join("hooks").join(GROK_HOOK_CONFIG_INSTALL_NAME)).unwrap();
    install_grok().unwrap();
    let second =
        fs::read_to_string(grok_dir.join("hooks").join(GROK_HOOK_CONFIG_INSTALL_NAME)).unwrap();
    assert_eq!(first, second);

    std::env::remove_var(GROK_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_mastracode_removes_herdr_hooks_and_preserves_others() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let original_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &base);

    install_mastracode().unwrap();
    let hooks_path = base.join(".mastracode").join("hooks.json");
    let mut hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(&hooks_path).unwrap()).unwrap();
    hooks_file["UserPromptSubmit"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "type": "command", "command": "echo user-defined" }));
    fs::write(
        &hooks_path,
        serde_json::to_string_pretty(&hooks_file).unwrap(),
    )
    .unwrap();

    let result = uninstall_mastracode().unwrap();
    assert!(result.removed_hook_file);
    assert!(result.updated_hooks);
    assert!(!base
        .join(".mastracode")
        .join("hooks")
        .join(MASTRACODE_HOOK_INSTALL_NAME)
        .is_file());

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(&hooks_path).unwrap()).unwrap();
    let hooks = hooks_file.as_object().unwrap();
    for (event, _) in MASTRACODE_HOOK_EVENTS {
        if event == "UserPromptSubmit" {
            continue;
        }
        assert!(!hooks.contains_key(event), "{event} should be removed");
    }
    let user_prompt_submit = hooks
        .get("UserPromptSubmit")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(user_prompt_submit.len(), 1);
    assert_eq!(
        user_prompt_submit[0].get("command").and_then(Value::as_str),
        Some("echo user-defined")
    );

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_grok_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    // Deliberately do not create the ~/.grok directory ahead of time: the
    // installer must refuse instead of conjuring a config dir for an agent
    // that is not installed.
    let missing = base.join(".grok");
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &missing);

    let err = install_grok().unwrap_err().to_string();
    assert!(
        err.contains("grok config directory not found"),
        "unexpected error: {err}"
    );

    std::env::remove_var(GROK_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_grok_removes_files() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join(".grok");
    fs::create_dir_all(&grok_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);

    install_grok().unwrap();
    let result = uninstall_grok().unwrap();
    assert!(result.removed_hook_file);
    assert!(result.removed_config_file);
    assert!(!result.hook_path.is_file());
    assert!(!result.config_path.is_file());

    // Uninstalling again is a no-op.
    let again = uninstall_grok().unwrap();
    assert!(!again.removed_hook_file);
    assert!(!again.removed_config_file);

    std::env::remove_var(GROK_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_grok_uses_grok_config_dir_env() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join("custom-grok");
    fs::create_dir_all(&grok_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);

    let installed = install_grok().unwrap();

    let hooks_dir = grok_dir.join("hooks");
    assert_eq!(installed.hook_path, hooks_dir.join(GROK_HOOK_INSTALL_NAME));
    assert_eq!(
        installed.config_path,
        hooks_dir.join(GROK_HOOK_CONFIG_INSTALL_NAME)
    );

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_mastracode_errors_when_event_value_not_array() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let original_home = std::env::var_os("HOME");
    let mastracode_dir = base.join(".mastracode");
    fs::create_dir_all(&mastracode_dir).unwrap();
    fs::write(mastracode_dir.join("hooks.json"), r#"{"SessionStart":{}}"#).unwrap();
    std::env::set_var("HOME", &base);

    let err = install_mastracode().unwrap_err().to_string();
    assert!(
        err.contains("hook entries for SessionStart must be an array"),
        "unexpected error: {err}"
    );

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_mastracode_errors_when_event_value_not_array() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let original_home = std::env::var_os("HOME");
    let mastracode_dir = base.join(".mastracode");
    fs::create_dir_all(&mastracode_dir).unwrap();
    fs::write(mastracode_dir.join("hooks.json"), r#"{"SessionStart":{}}"#).unwrap();
    std::env::set_var("HOME", &base);

    let err = uninstall_mastracode().unwrap_err().to_string();
    assert!(
        err.contains("hook entries for SessionStart must be an array"),
        "unexpected error: {err}"
    );

    if let Some(home) = original_home {
        std::env::set_var("HOME", home);
    } else {
        std::env::remove_var("HOME");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_antigravity_cli_writes_hook_and_updates_hooks_json() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agy_dir = base.join(".gemini").join("config");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::write(
        agy_dir.join("hooks.json"),
        r#"{"lint-checker":{"PreInvocation":[{"type":"command","command":"echo keep-me"}]}}"#,
    )
    .unwrap();
    std::env::set_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR, &agy_dir);

    let installed = install_antigravity_cli().unwrap();

    assert_eq!(
        installed.hook_path,
        agy_dir
            .join("hooks")
            .join(ANTIGRAVITY_CLI_HOOK_INSTALL_NAME)
    );
    assert_eq!(installed.hooks_path, agy_dir.join("hooks.json"));
    assert_eq!(
        fs::read_to_string(&installed.hook_path).unwrap(),
        rendered_antigravity_cli_hook_asset()
    );

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(agy_dir.join("hooks.json")).unwrap()).unwrap();
    let hooks = hooks_file.as_object().unwrap();

    // Herdr entries live under a named hook block; Antigravity CLI rejects a
    // file whose top level maps event names straight to arrays.
    let block = hooks
        .get(ANTIGRAVITY_CLI_HOOK_BLOCK_NAME)
        .and_then(Value::as_object)
        .unwrap();

    for (event, action) in ANTIGRAVITY_CLI_HOOK_EVENTS {
        let entries = block.get(event).and_then(Value::as_array).unwrap();
        assert_eq!(entries.len(), 1, "{event} should hold one Herdr entry");
        let handler = &entries[0];

        // Handlers must be a flat list; the matcher/hooks wrapper is only
        // valid for tool events and invalidates the whole file here.
        assert!(
            handler.get("matcher").is_none() && handler.get("hooks").is_none(),
            "{event} must be a flat handler, got {handler}"
        );

        assert_eq!(handler.get("type").and_then(Value::as_str), Some("command"));
        assert_eq!(
            handler.get("timeout").and_then(Value::as_u64),
            Some(ANTIGRAVITY_CLI_HOOK_TIMEOUT_SEC)
        );
        let command = handler.get("command").and_then(Value::as_str).unwrap();
        assert_eq!(
            command,
            antigravity_cli_hook_command(&installed.hook_path, action)
        );
    }

    // The integration is session-only. Antigravity CLI cannot express blocked
    // state, skips PostInvocation on interruption, and fires Stop at end of
    // turn rather than process exit, so Herdr never claims lifecycle authority
    // here and screen detection owns agent state.
    for event in ["PreToolUse", "PostToolUse", "PostInvocation", "Stop"] {
        assert!(
            block.get(event).is_none(),
            "{event} must not be registered; lifecycle stays with screen detection"
        );
    }

    // Other named hooks are left untouched.
    assert_eq!(
        hooks
            .get("lint-checker")
            .and_then(|block| block.get("PreInvocation"))
            .and_then(Value::as_array)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("command"))
            .and_then(Value::as_str),
        Some("echo keep-me")
    );

    std::env::remove_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

/// A restored pane must run agy the way it was launched, for example still
/// with `--dangerously-skip-permissions`, so the hook reports a resume command
/// built from the running agy's own session flags.
#[cfg(unix)]
#[test]
fn antigravity_cli_hook_resume_command_keeps_agy_session_flags() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    // Other tests change PATH, which finds the shell started here.
    let _lock = integration_env_lock();
    let base = unique_base_without_clearing_env();
    fs::create_dir_all(&base).unwrap();
    let hook = base.join(ANTIGRAVITY_CLI_HOOK_INSTALL_NAME);
    fs::write(&hook, ANTIGRAVITY_CLI_HOOK_ASSET).unwrap();
    let payload = base.join("payload.json");
    // agy runs its hooks as child processes, so this stand-in runs the hook as
    // its child too; the kernel starts it as `sh <dir>/agy <flags>`.
    let fake_agy = base.join("agy");
    fs::write(
        &fake_agy,
        "#!/bin/sh\nsh \"$HOOK\" session < \"$PAYLOAD\" > /dev/null\n",
    )
    .unwrap();
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o755)).unwrap();
    // macOS temp dirs are too long for a Unix socket path, so reuse the
    // unique `<pid>-<nanos>` suffix under /tmp.
    let unique = base.file_name().unwrap().to_string_lossy().into_owned();
    let socket = PathBuf::from(format!(
        "/tmp/herdr-agy-{}.sock",
        unique.trim_start_matches("herdr-integration-install-test-")
    ));
    let listener = UnixListener::bind(&socket).unwrap();

    // `launch` is agy's argv after the command name; None runs the hook with no
    // agy among its ancestors.
    let report = |launch: Option<&[&str]>, conversation_id: &str| -> Value {
        fs::write(
            &payload,
            json!({ "conversationId": conversation_id }).to_string(),
        )
        .unwrap();
        let mut command = match launch {
            Some(args) => {
                let mut command = Command::new(&fake_agy);
                command.args(args);
                command
            }
            None => {
                let mut command = Command::new("sh");
                command
                    .arg(&hook)
                    .arg("session")
                    .stdin(fs::File::open(&payload).unwrap())
                    .stdout(std::process::Stdio::null());
                command
            }
        };
        let mut child = command
            .env("HOOK", &hook)
            .env("PAYLOAD", &payload)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p2")
            .env("HERDR_SOCKET_PATH", &socket)
            .spawn()
            .unwrap();

        // Read while the hook runs, as Herdr does: a report larger than the
        // socket buffer (8 KiB on macOS) blocks the hook until it is read.
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("the hook did not report the session: {err}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let mut request = String::new();
        stream.read_to_string(&mut request).unwrap();
        assert!(child.wait().unwrap().success());
        let request: Value = serde_json::from_str(request.trim()).unwrap();
        assert_eq!(request["method"], "pane.report_agent_session");
        assert_eq!(request["params"]["agent_session_id"], conversation_id);
        request
    };

    // The old conversation, the project and the prompts are not session
    // flags, even a prompt that looks like a flag; a value Herdr cannot carry
    // is dropped, and flags after the first non-flag argument are not agy's.
    let request = report(
        Some(&[
            "--dangerously-skip-permissions",
            "--model",
            "gemini-x",
            "--effort=high",
            "--conversation=old-id",
            "--project",
            "p1",
            "-i",
            "--sandbox",
            "--mode",
            "it's",
            "first-prompt",
            "--sandbox",
        ]),
        "conv-123",
    );
    assert_eq!(
        request["params"]["resume_argv"],
        json!([
            "agy",
            "--dangerously-skip-permissions",
            "--model",
            "gemini-x",
            "--effort",
            "high",
            "--conversation",
            "conv-123"
        ])
    );

    // Without agy's own argv the command is unknown, so none is reported and
    // an earlier one is kept.
    let request = report(None, "conv-123");
    assert!(request["params"].get("resume_argv").is_none());

    assert_agy_resume_boundaries(|flags, conversation_id| {
        report(Some(flags), conversation_id)["params"]
            .get("resume_argv")
            .map(|argv| serde_json::from_value(argv.clone()).unwrap())
    });

    let _ = fs::remove_file(&socket);
    let _ = fs::remove_dir_all(base);
}

/// agy runs a subagent in the root's process, so the hook also runs for the
/// subagent's invocations; those carry the root as `rootConversationId` and
/// must not move the pane to the subagent's conversation.
#[cfg(unix)]
#[test]
fn antigravity_cli_hook_reports_only_the_root_conversation() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    // Other tests change PATH, which finds the shell started here.
    let _lock = integration_env_lock();
    let base = unique_base_without_clearing_env();
    fs::create_dir_all(&base).unwrap();
    let hook = base.join(ANTIGRAVITY_CLI_HOOK_INSTALL_NAME);
    fs::write(&hook, ANTIGRAVITY_CLI_HOOK_ASSET).unwrap();
    let unique = base.file_name().unwrap().to_string_lossy().into_owned();
    let socket = PathBuf::from(format!(
        "/tmp/herdr-agy-root-{}.sock",
        unique.trim_start_matches("herdr-integration-install-test-")
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();

    // Runs the hook to completion, then returns the session it reported, if
    // any. A report waits in the listener's backlog after the hook exits.
    let reported = |payload: Value| -> Option<String> {
        let path = base.join("payload.json");
        fs::write(&path, payload.to_string()).unwrap();
        let status = Command::new("sh")
            .arg(&hook)
            .arg("session")
            .stdin(fs::File::open(&path).unwrap())
            .stdout(std::process::Stdio::null())
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p2")
            .env("HERDR_SOCKET_PATH", &socket)
            .status()
            .unwrap();
        assert!(status.success());
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                let mut request = String::new();
                stream.read_to_string(&mut request).unwrap();
                let request: Value = serde_json::from_str(request.trim()).unwrap();
                Some(
                    request["params"]["agent_session_id"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                )
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(err) => panic!("accept failed: {err}"),
        }
    };

    assert_eq!(
        reported(json!({ "conversationId": "root-1", "rootConversationId": "root-1" })),
        Some("root-1".to_owned())
    );
    assert_eq!(
        reported(json!({ "conversationId": "sub-1", "rootConversationId": "root-1" })),
        None
    );
    // agy versions without the field keep reporting every conversation.
    assert_eq!(
        reported(json!({ "conversationId": "root-2" })),
        Some("root-2".to_owned())
    );

    let _ = fs::remove_file(&socket);
    let _ = fs::remove_dir_all(base);
}

/// Both agy hooks carry exactly the commands Herdr's validator accepts, and
/// still report the session when they leave the command out. `report` runs a
/// hook under an agy launched with `flags` and returns the reported command.
fn assert_agy_resume_boundaries(mut report: impl FnMut(&[&str], &str) -> Option<Vec<String>>) {
    // A command carrying every flag the hook keeps restores the conversation
    // once, together with Herdr's own restore of it. The flags come from the
    // hook's own declaration, so a newly kept flag is tested here too.
    let kept = |declaration: &str| -> Vec<String> {
        let lines: Vec<&str> = ANTIGRAVITY_CLI_HOOK_ASSET.lines().collect();
        let start = lines
            .iter()
            .position(|line| {
                line.trim_start()
                    .trim_start_matches('$')
                    .replace('_', "")
                    .to_ascii_lowercase()
                    .starts_with(declaration)
            })
            .unwrap_or_else(|| panic!("the hook declares {declaration}"));
        // The list runs to its closing bracket, which may be on a later line.
        let rest = lines[start..].join("\n");
        let open = rest
            .find(['{', '('])
            .unwrap_or_else(|| panic!("{declaration} is a bracketed list"));
        let close = rest[open..]
            .find(['}', ')'])
            .map(|offset| open + offset)
            .unwrap_or_else(|| panic!("{declaration} closes its list"));
        let names: Vec<String> = rest[open + 1..close]
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| {
                item.strip_prefix('"')
                    .and_then(|item| item.strip_suffix('"'))
                    .filter(|name| !name.contains('"'))
                    .unwrap_or_else(|| panic!("{declaration} lists quoted names, not {item:?}"))
                    .to_owned()
            })
            .collect();
        assert!(!names.is_empty(), "{declaration}");
        names
    };
    let mut every_kept_flag: Vec<String> = kept("keepswitches")
        .into_iter()
        .map(|name| format!("--{name}"))
        .collect();
    for name in kept("keepvalues") {
        every_kept_flag.extend([format!("--{name}"), format!("{name}-value")]);
    }
    let every_kept_flag: Vec<&str> = every_kept_flag.iter().map(String::as_str).collect();
    let argv = report(&every_kept_flag, "conv-1").expect("the hook reports the command");
    let expected: Vec<String> = std::iter::once("agy")
        .chain(every_kept_flag.iter().copied())
        .chain(["--conversation", "conv-1"])
        .map(String::from)
        .collect();
    assert_eq!(argv, expected);
    let resume = crate::agent_resume::ReportedAgentResume {
        source: "herdr:antigravity_cli".into(),
        agent: "agy".into(),
        argv,
    };
    assert_eq!(
        resume.plan(Path::new("/project")).dedupe_key,
        crate::agent_resume::dedupe_key(
            "herdr:antigravity_cli",
            "agy",
            &crate::agent_resume::AgentSessionRef::id("conv-1").unwrap()
        ),
        "{:?}",
        resume.argv
    );

    let sandboxes = |count: usize| vec!["--sandbox"; count];
    let long_id = |len: usize| "c".repeat(len);
    let cases: Vec<(Vec<&str>, String)> = vec![
        (sandboxes(61), "conv-1".into()),
        (sandboxes(62), "conv-1".into()),
        (Vec::new(), long_id(8192 - "agy--conversation".len())),
        (Vec::new(), long_id(8193 - "agy--conversation".len())),
        (Vec::new(), "conv-it's".into()),
        (Vec::new(), "conv\u{7}1".into()),
        (Vec::new(), "conv\u{85}1".into()),
    ];
    let mut accepted = 0;
    for (flags, conversation_id) in &cases {
        let expected: Vec<String> = std::iter::once("agy")
            .chain(flags.iter().copied())
            .chain(["--conversation", conversation_id.as_str()])
            .map(String::from)
            .collect();
        let reported = report(flags, conversation_id);
        if crate::agent_resume::validate_resume_argv(&expected).is_ok() {
            accepted += 1;
            assert_eq!(reported, Some(expected));
        } else {
            assert_eq!(
                reported,
                None,
                "{} flags, id {conversation_id:?}",
                flags.len()
            );
        }
    }
    assert_eq!(
        accepted, 2,
        "each limit has one accepted and one refused case"
    );
}

/// The PowerShell hook finds agy's command line through CIM; a stand-in
/// `Get-CimInstance` hands it a fixed agy command line.
#[cfg(windows)]
#[test]
fn antigravity_cli_windows_hook_resume_command_follows_the_validator() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // Other tests change PATH, which finds the shell started here.
    let _lock = integration_env_lock();
    let base = unique_base_without_clearing_env();
    fs::create_dir_all(&base).unwrap();
    let hook = base.join(ANTIGRAVITY_CLI_HOOK_INSTALL_NAME);
    fs::write(&hook, ANTIGRAVITY_CLI_HOOK_ASSET).unwrap();
    let wrapper = base.join("under-agy.ps1");
    fs::write(
        &wrapper,
        "function Get-CimInstance { [pscustomobject]@{ CommandLine = $env:HERDR_TEST_AGY_COMMAND_LINE; ParentProcessId = 0 } }\n& $env:HERDR_TEST_HOOK session\n",
    )
    .unwrap();
    let capture = base.join("args.json");
    let fake_herdr = base.join("herdr-capture.ps1");
    fs::write(
        &fake_herdr,
        "[System.IO.File]::WriteAllText($env:HERDR_TEST_CAPTURE, (ConvertTo-Json -InputObject @($args) -Compress), [System.Text.UTF8Encoding]::new($false))\n",
    )
    .unwrap();

    assert_agy_resume_boundaries(|flags, conversation_id| {
        let _ = fs::remove_file(&capture);
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&wrapper)
            .env("HERDR_TEST_HOOK", &hook)
            .env(
                "HERDR_TEST_AGY_COMMAND_LINE",
                format!("C:\\tools\\agy.exe {}", flags.join(" ")),
            )
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p2")
            .env("HERDR_BIN_PATH", &fake_herdr)
            .env("HERDR_TEST_CAPTURE", &capture)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(
                json!({ "conversationId": conversation_id })
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "hook failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let args: Vec<String> =
            serde_json::from_str(&fs::read_to_string(&capture).unwrap()).unwrap();
        assert!(args.contains(&"report-agent-session".to_string()));
        assert!(args.contains(&conversation_id.to_string()));
        let separator = args.iter().position(|arg| arg == "--")?;
        Some(args[separator + 1..].to_vec())
    });

    let _ = fs::remove_dir_all(base);
}

#[test]
fn antigravity_cli_v5_install_is_outdated_until_reinstalled() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agy_dir = base.join(".gemini").join("config");
    let hook_dir = agy_dir.join("hooks");
    fs::create_dir_all(&hook_dir).unwrap();
    fs::write(
        hook_dir.join(ANTIGRAVITY_CLI_HOOK_INSTALL_NAME),
        rendered_antigravity_cli_hook_asset().replace(
            &format!("HERDR_INTEGRATION_VERSION={ANTIGRAVITY_CLI_INTEGRATION_VERSION}"),
            "HERDR_INTEGRATION_VERSION=5",
        ),
    )
    .unwrap();
    std::env::set_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR, &agy_dir);

    let status = || {
        installed_integration_statuses()
            .into_iter()
            .find(|status| status.target == crate::api::schema::IntegrationTarget::AntigravityCli)
            .expect("antigravity cli integration status")
    };
    let outdated = status();
    assert_eq!(outdated.state, IntegrationStatusKind::Outdated);
    assert_eq!(outdated.installed_version, Some(5));
    assert_eq!(
        outdated.expected_version,
        ANTIGRAVITY_CLI_INTEGRATION_VERSION
    );

    install_antigravity_cli().unwrap();
    assert_eq!(status().state, IntegrationStatusKind::Current);

    std::env::remove_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_antigravity_cli_rewrites_stale_herdr_block() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agy_dir = base.join(".gemini").join("config");
    fs::create_dir_all(&agy_dir).unwrap();
    // An older Herdr install claimed lifecycle authority, wrapped events in
    // matcher/hooks, and left entries Antigravity CLI now rejects.
    fs::write(
        agy_dir.join("hooks.json"),
        r#"{"herdr":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"stale"}]}],"PostInvocation":[{"type":"command","command":"stale idle"}],"Legacy":[]}}"#,
    )
    .unwrap();
    std::env::set_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR, &agy_dir);

    install_antigravity_cli().unwrap();

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(agy_dir.join("hooks.json")).unwrap()).unwrap();
    let block = hooks_file
        .get(ANTIGRAVITY_CLI_HOOK_BLOCK_NAME)
        .and_then(Value::as_object)
        .unwrap();

    // The block is Herdr-owned and rewritten wholesale, so a stale lifecycle
    // install is migrated to the session events rather than merged with.
    assert_eq!(
        block.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["PreInvocation", "SessionStart"],
        "stale lifecycle events should be gone"
    );
    let entries = block
        .get("PreInvocation")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].get("hooks").is_none());
    assert!(entries[0]
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|command| command != "stale" && command != "stale idle"));

    std::env::remove_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn install_antigravity_cli_errors_when_config_dir_missing() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agy_dir = base.join(".gemini").join("config");
    std::env::set_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR, &agy_dir);

    let err = install_antigravity_cli().unwrap_err();
    assert!(err.to_string().contains("install antigravity cli first"));
    assert!(!agy_dir.exists(), "install must not create the config dir");

    std::env::remove_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn grok_v1_integration_status_is_outdated() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join(".grok");
    let hooks_dir = grok_dir.join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);
    let hook_path = hooks_dir.join(GROK_HOOK_INSTALL_NAME);
    fs::write(
        &hook_path,
        "#!/bin/sh\n# HERDR_INTEGRATION_ID=grok\n# HERDR_INTEGRATION_VERSION=1\n",
    )
    .unwrap();
    fs::write(
        hooks_dir.join(GROK_HOOK_CONFIG_INSTALL_NAME),
        serde_json::to_string(&grok_hook_config(&hook_path)).unwrap(),
    )
    .unwrap();

    let grok = installed_integration_statuses()
        .into_iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Grok)
        .expect("grok integration status");
    assert_eq!(grok.installed_version, Some(1));
    assert_eq!(grok.expected_version, GROK_INTEGRATION_VERSION);
    assert_eq!(grok.state, IntegrationStatusKind::Outdated);

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn grok_v2_integration_status_is_current() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join(".grok");
    fs::create_dir_all(&grok_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);
    // A real install writes both the hook script and hooks/herdr.json.
    install_grok().unwrap();

    let statuses = installed_integration_statuses();
    let grok = statuses
        .iter()
        .find(|status| status.target == crate::api::schema::IntegrationTarget::Grok)
        .expect("grok integration status");
    assert_eq!(grok.state, IntegrationStatusKind::Current);
    assert_eq!(grok.installed_version, Some(GROK_INTEGRATION_VERSION));

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn grok_status_reports_outdated_when_hook_config_missing_or_broken() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let grok_dir = base.join(".grok");
    fs::create_dir_all(&grok_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &grok_dir);
    install_grok().unwrap();
    let config_path = grok_dir.join("hooks").join(GROK_HOOK_CONFIG_INSTALL_NAME);

    let grok_state = || {
        installed_integration_statuses()
            .into_iter()
            .find(|status| status.target == crate::api::schema::IntegrationTarget::Grok)
            .expect("grok integration status")
            .state
    };

    // Missing config: grok never runs the hook, so the install is not current.
    fs::remove_file(&config_path).unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // Corrupt config.
    fs::write(&config_path, "{not json").unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // Config that no longer references the hook script.
    fs::write(
        &config_path,
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo other"}]}]}}"#,
    )
    .unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // Config that mentions the script name without invoking it, and one that
    // invokes it without the required `session` action: both are
    // nonfunctional, so neither may report current.
    fs::write(
        &config_path,
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo herdr-agent-state.sh"}]}]}}"#,
    )
    .unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);
    let hook_path = grok_dir.join("hooks").join(GROK_HOOK_INSTALL_NAME);
    fs::write(
        &config_path,
        format!(
            r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"command","command":"sh '{}'"}}]}}]}}}}"#,
            hook_path.display()
        ),
    )
    .unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // Correct command but not a command-type hook: grok will not execute it.
    let session_command = grok_session_command(&grok_hook_config(&hook_path));
    fs::write(
        &config_path,
        format!(
            r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"http","command":{}}}]}}]}}}}"#,
            serde_json::to_string(&session_command).unwrap()
        ),
    )
    .unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // A matcher can prevent the expected hook from running.
    let mut config = grok_hook_config(&hook_path);
    config["hooks"]["SessionStart"][0]["matcher"] = json!("(");
    fs::write(&config_path, serde_json::to_string(&config).unwrap()).unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // A malformed sibling group makes grok reject the event's hook groups.
    let mut config = grok_hook_config(&hook_path);
    config["hooks"]["SessionStart"]
        .as_array_mut()
        .unwrap()
        .push(json!({}));
    fs::write(&config_path, serde_json::to_string(&config).unwrap()).unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Outdated);

    // Reinstall repairs both files.
    install_grok().unwrap();
    assert_eq!(grok_state(), IntegrationStatusKind::Current);

    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn uninstall_antigravity_cli_removes_hooks_json_entries_and_hook_file() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let agy_dir = base.join(".gemini").join("config");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::write(
        agy_dir.join("hooks.json"),
        r#"{"lint-checker":{"PreInvocation":[{"type":"command","command":"echo keep-me"}]}}"#,
    )
    .unwrap();
    std::env::set_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR, &agy_dir);

    // Install first
    let installed = install_antigravity_cli().unwrap();
    assert!(installed.hook_path.is_file());

    // Uninstall
    let result = uninstall_antigravity_cli().unwrap();
    assert!(result.removed_hook_file);
    assert!(!installed.hook_path.is_file());
    assert!(result.updated_hooks);

    let hooks_file: Value =
        serde_json::from_str(&fs::read_to_string(agy_dir.join("hooks.json")).unwrap()).unwrap();
    let hooks = hooks_file.as_object().unwrap();

    // The Herdr block is gone and unrelated named hooks survive.
    assert!(hooks.get(ANTIGRAVITY_CLI_HOOK_BLOCK_NAME).is_none());
    assert!(hooks.contains_key("lint-checker"));

    std::env::remove_var(ANTIGRAVITY_CLI_CONFIG_DIR_ENV_VAR);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn grok_dir_honors_grok_home_after_config_dir_seam() {
    let _lock = integration_env_lock();
    let base = unique_base();
    let home_dir = base.join("grok-home");
    fs::create_dir_all(&home_dir).unwrap();
    std::env::remove_var(GROK_CONFIG_DIR_ENV_VAR);
    std::env::set_var(GROK_HOME_ENV_VAR, &home_dir);

    // The grok CLI reads its config (and hooks/) from $GROK_HOME, so the
    // integration must install there too.
    let installed = install_grok().unwrap();
    assert_eq!(
        installed.hook_path,
        home_dir.join("hooks").join(GROK_HOOK_INSTALL_NAME)
    );

    // The herdr-level test seam still wins over GROK_HOME when set.
    let seam_dir = base.join("seam");
    fs::create_dir_all(&seam_dir).unwrap();
    std::env::set_var(GROK_CONFIG_DIR_ENV_VAR, &seam_dir);
    let installed = install_grok().unwrap();
    assert_eq!(
        installed.hook_path,
        seam_dir.join("hooks").join(GROK_HOOK_INSTALL_NAME)
    );

    std::env::remove_var(GROK_HOME_ENV_VAR);
    clear_integration_path_env();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn rendered_reply_hint_assets_embed_single_source_without_placeholder() {
    let full = reply_hint::encode_json_ascii(&reply_hint::full_hint());
    let omp = reply_hint::encode_json_ascii(&reply_hint::omp_hint());

    for (name, rendered, expected) in [
        ("pi", rendered_pi_extension_asset(), full.as_str()),
        ("omp", rendered_omp_extension_asset(), omp.as_str()),
        ("claude", rendered_claude_hook_asset(), full.as_str()),
        ("codex", rendered_codex_hook_asset(), full.as_str()),
        (
            "antigravity_cli",
            rendered_antigravity_cli_hook_asset(),
            full.as_str(),
        ),
    ] {
        assert!(
            !rendered.contains(reply_hint::REPLY_HINT_PLACEHOLDER),
            "{name} asset still has an unrendered reply hint placeholder"
        );
        assert!(
            rendered.contains(expected),
            "{name} asset did not embed the expected single-source reply hint"
        );
    }
}

#[test]
fn apply_pane_base_env_reflects_agent_reply_hint_toggle() {
    let _lock = integration_env_lock();
    let prev = env::agent_reply_hint_enabled();

    set_agent_reply_hint_enabled(true);
    let mut cmd_on = portable_pty::CommandBuilder::new("sh");
    apply_pane_base_env(&mut cmd_on);
    assert_eq!(
        cmd_on.get_env(env::HERDR_REPLY_HINT_ENV_VAR),
        Some(std::ffi::OsStr::new("1"))
    );

    set_agent_reply_hint_enabled(false);
    let mut cmd_off = portable_pty::CommandBuilder::new("sh");
    apply_pane_base_env(&mut cmd_off);
    assert_eq!(
        cmd_off.get_env(env::HERDR_REPLY_HINT_ENV_VAR),
        Some(std::ffi::OsStr::new("0"))
    );

    set_agent_reply_hint_enabled(prev);
}

#[cfg(unix)]
#[test]
fn claude_codex_and_antigravity_hooks_emit_reply_hint_only_when_hosted_and_enabled() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    let _lock = integration_env_lock();
    let base = unique_base();
    fs::create_dir_all(&base).unwrap();
    // A short fixed root: macOS's temp dir is too long for a socket path.
    let sock_path = PathBuf::from(format!("/tmp/herdr-hint-{}.sock", std::process::id()));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(false).unwrap();

    let (tx, rx) = mpsc::channel::<Value>();
    let server_sock = sock_path.clone();
    let server = std::thread::spawn(move || {
        let mut accepted = 0usize;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(&stream);
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                if let Ok(req) = serde_json::from_str::<Value>(&line) {
                    if req.get("method").and_then(Value::as_str) == Some("shutdown") {
                        let _ = stream.write_all(b"{}\n");
                        break;
                    }
                    let _ = tx.send(req);
                }
            }
            let _ = stream.write_all(b"{}\n");
            accepted += 1;
            if accepted > 20 {
                break;
            }
        }
    });

    let write_hook = |name: &str, body: String| -> PathBuf {
        let path = base.join(name);
        fs::write(&path, body).unwrap();
        make_executable(&path).unwrap();
        path
    };

    let claude_hook = write_hook("claude.sh", rendered_claude_hook_asset());
    let codex_hook = write_hook("codex.sh", rendered_codex_hook_asset());
    let agy_hook = write_hook("agy.sh", rendered_antigravity_cli_hook_asset());

    let run_hook =
        |hook: &Path, action: &str, payload: &str, extra_env: &[(&str, &str)], hosted: bool| {
            let mut cmd = Command::new(hook);
            cmd.arg(action)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .env_remove("HERDR_ENV")
                .env_remove("HERDR_SOCKET_PATH")
                .env_remove("HERDR_PANE_ID")
                .env_remove("HERDR_REPLY_HINT")
                .env_remove("HERDR_AGENT_MESSAGES")
                .env_remove("GITMOOT_ORG_ROLE")
                .env_remove("CURSOR_VERSION")
                .env_remove("CODEX_THREAD_ID")
                .env_remove("CLAUDE_CODE_ENTRYPOINT");
            if hosted {
                cmd.env("HERDR_ENV", "1")
                    .env("HERDR_SOCKET_PATH", &sock_path)
                    .env("HERDR_PANE_ID", "w1:p1");
            }
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            let mut child = cmd.spawn().unwrap();
            let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "hook {} failed: {}",
                hook.display(),
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };

    let expected_full = reply_hint::full_hint();

    // 1. Claude Code: hosted + enabled -> emits additionalContext AND reports session.
    let claude_payload = r#"{"hook_event_name":"SessionStart","session_id":"sess-c1","transcript_path":"/tmp/c1.jsonl","source":"startup"}"#;
    let out = run_hook(&claude_hook, "session", claude_payload, &[], true);
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert_eq!(
        parsed["hookSpecificOutput"]["additionalContext"],
        expected_full
    );
    let report = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(report["method"], "pane.report_agent_session");
    assert_eq!(report["params"]["agent"], "claude");

    // Claude Code: disabled -> no hint, session still reported.
    let out_off = run_hook(
        &claude_hook,
        "session",
        claude_payload,
        &[("HERDR_REPLY_HINT", "0")],
        true,
    );
    assert!(out_off.trim().is_empty());
    let report_off = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(report_off["params"]["agent_session_id"], "sess-c1");

    // Claude Code: outside Herdr -> no hint, no report.
    let out_ext = run_hook(&claude_hook, "session", claude_payload, &[], false);
    assert!(out_ext.trim().is_empty());

    // Claude Code: headless SDK helper -> no hint, session still reported.
    let out_sdk = run_hook(
        &claude_hook,
        "session",
        claude_payload,
        &[("CLAUDE_CODE_ENTRYPOINT", "sdk-cli")],
        true,
    );
    assert!(out_sdk.trim().is_empty());
    let _ = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();

    // 2. Codex: hosted + enabled -> emits additionalContext AND reports session.
    let codex_payload = r#"{"hook_event_name":"SessionStart","session_id":"sess-x1","transcript_path":"/tmp/x1.jsonl","source":"startup"}"#;
    let out = run_hook(&codex_hook, "session", codex_payload, &[], true);
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert_eq!(
        parsed["hookSpecificOutput"]["additionalContext"],
        expected_full
    );
    let report = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(report["method"], "pane.report_agent_session");
    assert_eq!(report["params"]["agent"], "codex");

    // Codex: disabled -> no hint, session still reported.
    let out_off = run_hook(
        &codex_hook,
        "session",
        codex_payload,
        &[("HERDR_REPLY_HINT", "0")],
        true,
    );
    assert!(out_off.trim().is_empty());
    let _ = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();

    // Codex: outside Herdr -> no hint.
    let out_ext = run_hook(&codex_hook, "session", codex_payload, &[], false);
    assert!(out_ext.trim().is_empty());

    // 3. Antigravity CLI: SessionStart -> emits injectSteps; PreInvocation -> `{}`.
    let agy_payload = r#"{"conversationId":"conv-a1","transcriptPath":"/tmp/a1.jsonl"}"#;
    let out = run_hook(&agy_hook, "session_start", agy_payload, &[], true);
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        parsed["injectSteps"][0]["systemMessage"]["systemMessage"],
        expected_full
    );

    // Antigravity CLI: disabled -> `{}`.
    let out_off = run_hook(
        &agy_hook,
        "session_start",
        agy_payload,
        &[("HERDR_REPLY_HINT", "0")],
        true,
    );
    assert_eq!(
        serde_json::from_str::<Value>(out_off.trim()).unwrap(),
        json!({})
    );

    // Antigravity CLI: outside Herdr -> `{}`.
    let out_ext = run_hook(&agy_hook, "session_start", agy_payload, &[], false);
    assert_eq!(
        serde_json::from_str::<Value>(out_ext.trim()).unwrap(),
        json!({})
    );

    // Antigravity CLI: subagent -> `{}`.
    let agy_subagent = r#"{"conversationId":"conv-child","rootConversationId":"conv-root"}"#;
    let out_sub = run_hook(&agy_hook, "session_start", agy_subagent, &[], true);
    assert_eq!(
        serde_json::from_str::<Value>(out_sub.trim()).unwrap(),
        json!({})
    );

    // Antigravity CLI: PreInvocation (`session`) -> `{}` + reports session.
    let out_pre = run_hook(&agy_hook, "session", agy_payload, &[], true);
    assert_eq!(
        serde_json::from_str::<Value>(out_pre.trim()).unwrap(),
        json!({})
    );
    let report = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(report["params"]["agent"], "agy");

    // Shut down mock server cleanly.
    if let Ok(mut client) = std::os::unix::net::UnixStream::connect(&server_sock) {
        let _ = client.write_all(b"{\"method\":\"shutdown\"}\n");
    }
    let _ = server.join();
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn rendered_ps1_reply_hint_assets_are_pure_ascii() {
    let full = reply_hint::full_hint();
    for (name, template) in [
        (
            "claude.ps1",
            include_str!("assets/claude/herdr-agent-state.ps1"),
        ),
        (
            "codex.ps1",
            include_str!("assets/codex/herdr-agent-state.ps1"),
        ),
        (
            "antigravity_cli.ps1",
            include_str!("assets/antigravity_cli/herdr-agent-state.ps1"),
        ),
    ] {
        let rendered = render_session_hints(template, &full);
        assert!(
            !rendered.contains(reply_hint::REPLY_HINT_PLACEHOLDER),
            "{name} still has an unrendered placeholder"
        );
        assert!(
            !rendered.contains(agent_messages_hint::AGENT_MESSAGES_HINT_PLACEHOLDER),
            "{name} still has an unrendered agent messages hint placeholder"
        );
        assert!(
            rendered.is_ascii(),
            "{name} contains non-ASCII bytes that Windows PowerShell 5.1 would misread"
        );
        assert!(
            rendered.contains("ConvertTo-AsciiJson"),
            "{name} must ASCII-escape stdout JSON for Windows PowerShell 5.1"
        );
    }
}

#[cfg(unix)]
#[test]
fn reply_hint_argv_cases_and_macos_standin() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};

    let _lock = integration_env_lock();
    let base = unique_base();
    fs::create_dir_all(&base).unwrap();
    let sock_path = PathBuf::from(format!("/tmp/herdr-argv-{}.sock", std::process::id()));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();

    let py_dir = base.join("py");
    let bin_dir = base.join("bin");
    fs::create_dir_all(&py_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // Fake `ps` for the macOS stand-in path.
    let fake_ps = bin_dir.join("ps");
    fs::write(&fake_ps, "#!/bin/sh\necho 1\n").unwrap();
    make_executable(&fake_ps).unwrap();

    // Stand-in sitecustomize.py that supplies deterministic process argv via
    // /proc (linux), KERN_PROCARGS2 sysctl (darwin), or fails all process reads.
    fs::write(
        py_dir.join("sitecustomize.py"),
        r#"
import builtins
import ctypes
import io
import json
import os
import struct
import sys

mode = os.environ.get("HERDR_TEST_PROC_MODE", "")
argv = json.loads(os.environ.get("HERDR_TEST_ARGV_JSON", "[]"))
target_pid = os.getppid()

if mode:
    real_open = builtins.open

    def fake_open(path, *args, **kwargs):
        s = os.fspath(path) if isinstance(path, (str, bytes, os.PathLike)) else ""
        if isinstance(s, bytes):
            s = s.decode("utf-8", "replace")
        if s.startswith("/proc/"):
            if mode == "linux":
                if s == f"/proc/{target_pid}/cmdline":
                    data = b"\0".join(a.encode("utf-8") for a in argv) + b"\0"
                    return io.BytesIO(data)
                if s == f"/proc/{target_pid}/stat":
                    comm = os.path.basename(argv[0]) if argv else "proc"
                    return io.BytesIO(f"{target_pid} ({comm}) S 1 1 1 0 0 0\n".encode("utf-8"))
            raise FileNotFoundError(s)
        return real_open(path, *args, **kwargs)

    builtins.open = fake_open

if mode == "unreadable":
    # A real macOS runner would otherwise read its own processes with sysctl.
    sys.platform = "linux"

if mode == "darwin":
    sys.platform = "darwin"
    payload = (
        struct.pack("i", len(argv))
        + (argv[0].encode("utf-8") if argv else b"")
        + b"\0\0"
        + b"\0".join(a.encode("utf-8") for a in argv)
        + b"\0"
    )

    class FakeLibC:
        def sysctl(self, mib, miblen, buf, sizep, newp, newlen):
            size_ptr = ctypes.cast(sizep, ctypes.POINTER(ctypes.c_size_t))
            if buf is None:
                size_ptr[0] = len(payload)
                return 0
            ctypes.memmove(buf, payload, len(payload))
            size_ptr[0] = len(payload)
            return 0

    real_cdll = ctypes.CDLL

    def fake_cdll(name, *args, **kwargs):
        if name is None:
            return FakeLibC()
        return real_cdll(name, *args, **kwargs)

    ctypes.CDLL = fake_cdll
"#,
    )
    .unwrap();

    let write_hook = |name: &str, body: String| -> PathBuf {
        let path = base.join(name);
        fs::write(&path, body).unwrap();
        make_executable(&path).unwrap();
        path
    };

    let codex_hook = write_hook("codex.sh", rendered_codex_hook_asset());
    let agy_hook = write_hook("agy.sh", rendered_antigravity_cli_hook_asset());
    let claude_hook = write_hook("claude.sh", rendered_claude_hook_asset());

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let darwin_path = format!("{}:{orig_path}", bin_dir.display());
    let expected_full = reply_hint::full_hint();

    let run_case =
        |hook: &Path, action: &str, payload: &str, mode: &str, argv: &[&str]| -> String {
            let mut cmd = Command::new(hook);
            cmd.arg(action)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .env_remove("HERDR_REPLY_HINT")
                .env_remove("HERDR_AGENT_MESSAGES")
                .env_remove("GITMOOT_ORG_ROLE")
                .env_remove("CURSOR_VERSION")
                .env_remove("CODEX_THREAD_ID")
                .env_remove("CLAUDE_CODE_ENTRYPOINT")
                .env("HERDR_ENV", "1")
                .env("HERDR_SOCKET_PATH", &sock_path)
                .env("HERDR_PANE_ID", "w1:p1")
                .env("PYTHONPATH", &py_dir)
                .env("HERDR_TEST_PROC_MODE", mode)
                .env("HERDR_TEST_ARGV_JSON", serde_json::to_string(argv).unwrap());
            if mode == "darwin" {
                cmd.env("PATH", &darwin_path);
            }
            let mut child = cmd.spawn().unwrap();
            let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "hook {} failed for {:?} ({mode}): {}",
                hook.display(),
                argv,
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };

    let codex_payload = r#"{"hook_event_name":"SessionStart","session_id":"sess-x1","transcript_path":"/tmp/x1.jsonl","source":"startup"}"#;
    let codex_cases: &[(&str, &[&str], bool)] = &[
        ("linux", &["codex", "exec", "hi"], false),
        ("linux", &["codex", "e", "hi"], false),
        ("linux", &["codex", "-a", "never", "exec", "hi"], false),
        (
            "linux",
            &["codex", "--ask-for-approval", "never", "exec", "hi"],
            false,
        ),
        ("linux", &["codex", "-m", "gpt-5", "exec", "hi"], false),
        ("linux", &["codex", "--model", "gpt-5", "exec", "hi"], false),
        (
            "linux",
            &["codex", "-c", "model=gpt-5", "exec", "hi"],
            false,
        ),
        (
            "linux",
            &["codex", "--config", "model=gpt-5", "exec", "hi"],
            false,
        ),
        (
            "linux",
            &[
                "codex",
                "-C",
                "/tmp",
                "-p",
                "work",
                "-s",
                "read-only",
                "exec",
                "hi",
            ],
            false,
        ),
        (
            "linux",
            &[
                "codex",
                "--add-dir",
                "/tmp",
                "--enable",
                "f",
                "--disable",
                "g",
                "review",
            ],
            false,
        ),
        (
            "linux",
            &[
                "codex",
                "--remote",
                "ws://127.0.0.1:8080",
                "--remote-auth-token-env",
                "T",
                "exec-server",
            ],
            false,
        ),
        ("linux", &["codex", "-i", "shot.png", "exec", "hi"], false),
        (
            "linux",
            &["codex", "--local-provider", "ollama", "app-server"],
            false,
        ),
        ("linux", &["codex", "-m=gpt-5", "exec", "hi"], false),
        (
            "linux",
            &[
                "codex",
                "--dangerously-bypass-hook-trust",
                "-a",
                "never",
                "exec",
                "hi",
            ],
            false,
        ),
        (
            "linux",
            &["node", "/usr/local/bin/codex", "-m", "gpt-5", "exec", "hi"],
            false,
        ),
        ("linux", &["codex"], true),
        ("linux", &["codex", "-m", "gpt-5"], true),
        ("linux", &["codex", "-a", "never", "fix the bug"], true),
        (
            "linux",
            &["codex", "-c", "model=gpt-5", "resume", "--last"],
            true,
        ),
        ("linux", &["codex", "--", "exec"], true),
        ("linux", &["codex", "-m", "exec"], true),
        ("darwin", &["codex", "exec", "hi"], false),
        ("darwin", &["codex", "-a", "never", "exec", "hi"], false),
        ("darwin", &["codex", "-m", "gpt-5"], true),
        ("linux", &["codex", "app-server", "--managed-daemon"], false),
        (
            "darwin",
            &[
                "node",
                "/usr/local/bin/codex",
                "app-server",
                "--managed-daemon",
            ],
            false,
        ),
        ("unreadable", &["codex"], false),
    ];

    for (mode, argv, expect_hint) in codex_cases {
        let out = run_case(&codex_hook, "session", codex_payload, mode, argv);
        // The process behind all Codex windows does not know which pane a chat
        // is in. Everything else reports, also when nothing can be read.
        let reported = std::iter::from_fn(|| listener.accept().ok()).count() > 0;
        assert_eq!(
            reported,
            !argv.contains(&"app-server"),
            "codex {mode} {argv:?}"
        );
        if *expect_hint {
            let parsed: Value = serde_json::from_str(out.trim()).unwrap_or_else(|e| {
                panic!("codex {mode} {argv:?} expected JSON hint, got {out:?}: {e}")
            });
            assert_eq!(
                parsed["hookSpecificOutput"]["additionalContext"], expected_full,
                "codex {mode} {argv:?}"
            );
        } else {
            assert!(
                out.trim().is_empty(),
                "codex {mode} {argv:?} must not emit hint, got {out:?}"
            );
        }
    }

    let agy_payload = r#"{"conversationId":"conv-a1","transcriptPath":"/tmp/a1.jsonl"}"#;
    let agy_cases: &[(&str, &[&str], bool)] = &[
        ("linux", &["agy", "-p", "hi"], false),
        ("linux", &["agy", "--print", "hi"], false),
        ("linux", &["agy", "--prompt", "hi"], false),
        ("linux", &["agy", "--model=gemini-3-pro", "-p", "hi"], false),
        (
            "linux",
            &["agy", "--model", "gemini-3-pro", "-p", "hi"],
            false,
        ),
        ("linux", &["agy", "--add-dir", "/x", "--print", "hi"], false),
        (
            "linux",
            &[
                "agy",
                "--dangerously-skip-permissions",
                "--effort",
                "high",
                "--prompt",
                "hi",
            ],
            false,
        ),
        (
            "linux",
            &[
                "node",
                "/usr/local/bin/agy",
                "--model",
                "gemini-3-pro",
                "-p",
                "hi",
            ],
            false,
        ),
        ("linux", &["agy"], true),
        ("linux", &["agy", "--model", "gemini-3-pro"], true),
        (
            "linux",
            &["agy", "--add-dir", "/x", "--conversation", "conv-1"],
            true,
        ),
        ("linux", &["agy", "--model", "-p"], true),
        ("linux", &["agy", "--", "-p"], true),
        (
            "darwin",
            &["agy", "--model", "gemini-3-pro", "-p", "hi"],
            false,
        ),
        ("darwin", &["agy", "--model", "gemini-3-pro"], true),
        ("unreadable", &["agy"], false),
    ];

    for (mode, argv, expect_hint) in agy_cases {
        let out = run_case(&agy_hook, "session_start", agy_payload, mode, argv);
        let parsed: Value = serde_json::from_str(out.trim())
            .unwrap_or_else(|e| panic!("agy {mode} {argv:?} invalid JSON {out:?}: {e}"));
        if *expect_hint {
            assert_eq!(
                parsed["injectSteps"][0]["systemMessage"]["systemMessage"], expected_full,
                "agy {mode} {argv:?}"
            );
        } else {
            assert_eq!(parsed, json!({}), "agy {mode} {argv:?} must not emit hint");
        }
    }

    let claude_payload = r#"{"hook_event_name":"SessionStart","session_id":"sess-c1","transcript_path":"/tmp/c1.jsonl","source":"startup"}"#;
    let claude_cases: &[(&str, &[&str], bool)] = &[
        ("linux", &["claude", "-p", "hi"], false),
        ("linux", &["claude", "--print", "hi"], false),
        ("linux", &["claude", "--print=text", "hi"], false),
        ("linux", &["claude", "--bare", "hi"], false),
        ("linux", &["claude", "--model", "opus", "-p", "hi"], false),
        (
            "linux",
            &["claude", "--add-dir", "/x", "--print", "hi"],
            false,
        ),
        ("linux", &["claude", "hi", "-p"], false),
        (
            "linux",
            &[
                "node",
                "/usr/local/bin/claude",
                "--model",
                "opus",
                "-p",
                "hi",
            ],
            false,
        ),
        ("linux", &["claude"], true),
        ("linux", &["claude", "--model", "opus"], true),
        ("linux", &["claude", "--resume", "sess-1"], true),
        ("linux", &["claude", "--model", "-p"], true),
        ("linux", &["claude", "--append-system-prompt", "-p"], true),
        ("linux", &["claude", "--", "-p"], true),
        ("darwin", &["claude", "-p", "hi"], false),
        ("darwin", &["claude", "--model", "opus", "-p", "hi"], false),
        ("darwin", &["claude", "--model", "opus"], true),
        ("unreadable", &["claude"], false),
    ];

    for (mode, argv, expect_hint) in claude_cases {
        let out = run_case(&claude_hook, "session", claude_payload, mode, argv);
        if *expect_hint {
            let parsed: Value = serde_json::from_str(out.trim()).unwrap_or_else(|e| {
                panic!("claude {mode} {argv:?} expected JSON hint, got {out:?}: {e}")
            });
            assert_eq!(
                parsed["hookSpecificOutput"]["additionalContext"], expected_full,
                "claude {mode} {argv:?}"
            );
        } else {
            assert!(
                out.trim().is_empty(),
                "claude {mode} {argv:?} must not emit hint, got {out:?}"
            );
        }
    }

    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_dir_all(base);
}

/// The PowerShell hooks find the agent's command line through CIM. The stand-in
/// shows the hook's own shell first and the agent as its parent.
#[cfg(windows)]
#[test]
fn windows_hooks_emit_reply_hint_for_chats_and_not_for_one_off_runs() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // Other tests change PATH, which finds the shell started here.
    let _lock = integration_env_lock();
    let base = unique_base_without_clearing_env();
    fs::create_dir_all(&base).unwrap();
    let wrapper = base.join("under-agent.ps1");
    fs::write(
        &wrapper,
        r#"function Get-CimInstance {
    if ("$args" -match "ProcessId=$PID\b") {
        [pscustomobject]@{ CommandLine = "powershell -NoProfile -File hook.ps1 session"; ParentProcessId = 4 }
    } else {
        [pscustomobject]@{ CommandLine = $env:HERDR_TEST_COMMAND_LINE; ParentProcessId = 0 }
    }
}
& $env:HERDR_TEST_HOOK $env:HERDR_TEST_ACTION
"#,
    )
    .unwrap();
    let fake_herdr = base.join("herdr-nothing.ps1");
    let reported = base.join("reported");
    fs::write(
        &fake_herdr,
        "Set-Content -LiteralPath $env:HERDR_TEST_REPORTED -Value 1\n",
    )
    .unwrap();

    // `None`: the command line cannot be read, so nothing may be added.
    type Cases = &'static [(Option<&'static str>, bool)];
    let claude: Cases = &[
        (Some(r#""C:\Program Files\claude.exe" --model opus"#), true),
        (Some("claude.exe --model -p"), true),
        (
            Some(r#"claude.exe --append-system-prompt "say \"hi\" -p""#),
            true,
        ),
        (Some("claude.exe -- -p"), true),
        (Some("claude.exe --model opus -p hi"), false),
        (
            Some(r#""C:\Program Files\nodejs\node.exe" "C:\Jo Li\claude" --print=text hi"#),
            false,
        ),
        (None, false),
    ];
    let codex: Cases = &[
        (Some(r#""C:\Program Files\codex.exe""#), true),
        (Some("codex.exe -m exec"), true),
        (Some("codex.exe -- exec"), true),
        (Some(r#"codex.exe -C "C:\Jo Li" exec hi"#), false),
        (Some("codex.exe --config=a=b review"), false),
        (Some("codex.exe app-server --managed-daemon"), false),
        (None, false),
    ];
    let agy: Cases = &[
        (Some(r#""C:\Program Files\agy.exe""#), true),
        (Some("agy.exe --model -p"), true),
        (Some("agy.exe --model gemini-3-pro -p hi"), false),
        (None, false),
    ];
    let session = json!({
        "hook_event_name": "SessionStart",
        "session_id": "sess-1",
        "transcript_path": r"C:\tmp\1.jsonl",
        "source": "startup",
    });
    let hint = reply_hint::full_hint();
    let for_session = json!({
        "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": hint}
    });
    let for_agy = json!({"injectSteps": [{"systemMessage": {"systemMessage": hint}}]});

    for (name, asset, action, payload, cases, with_hint, without_hint) in [
        (
            "claude",
            rendered_claude_hook_asset(),
            "session",
            &session,
            claude,
            &for_session,
            None,
        ),
        (
            "codex",
            rendered_codex_hook_asset(),
            "session",
            &session,
            codex,
            &for_session,
            None,
        ),
        (
            "agy",
            rendered_antigravity_cli_hook_asset(),
            "session_start",
            &json!({"conversationId": "conv-1"}),
            agy,
            &for_agy,
            Some(json!({})),
        ),
    ] {
        let hook = base.join(format!("{name}.ps1"));
        fs::write(&hook, asset).unwrap();
        for (command_line, expect_hint) in cases {
            let mut command = Command::new("powershell");
            command
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(&wrapper)
                .env_remove("HERDR_REPLY_HINT")
                .env_remove("HERDR_AGENT_MESSAGES")
                .env_remove("CURSOR_VERSION")
                .env_remove("CODEX_THREAD_ID")
                .env_remove("CLAUDE_CODE_ENTRYPOINT")
                .env_remove("HERDR_TEST_COMMAND_LINE")
                .env("HERDR_TEST_HOOK", &hook)
                .env("HERDR_TEST_ACTION", action)
                .env("HERDR_ENV", "1")
                .env("HERDR_PANE_ID", "w1:p2")
                .env("HERDR_BIN_PATH", &fake_herdr)
                .env("HERDR_TEST_REPORTED", &reported)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(command_line) = command_line {
                command.env("HERDR_TEST_COMMAND_LINE", command_line);
            }
            let mut child = command.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(payload.to_string().as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            let case = format!("{name} {command_line:?}");
            assert!(
                output.status.success(),
                "{case}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let has_reported = fs::remove_file(&reported).is_ok();
            if name == "codex" {
                let app_server = command_line.is_some_and(|line| line.contains("app-server"));
                assert_eq!(has_reported, !app_server, "{case}: session report");
            }
            let printed = String::from_utf8(output.stdout).unwrap();
            let parsed: Option<Value> = (!printed.trim().is_empty()).then(|| {
                serde_json::from_str(printed.trim())
                    .unwrap_or_else(|error| panic!("{case}: {error}: {printed:?}"))
            });
            let expected = if *expect_hint {
                Some(with_hint)
            } else {
                without_hint.as_ref()
            };
            assert_eq!(parsed.as_ref(), expected, "{case}");
        }
    }

    let _ = fs::remove_dir_all(base);
}

#[test]
fn rendered_agent_messages_hint_assets_embed_single_source_without_placeholder() {
    let expected = reply_hint::encode_json_ascii(&agent_messages_hint::hint());

    for (name, rendered) in [
        ("pi", rendered_pi_extension_asset()),
        ("omp", rendered_omp_extension_asset()),
        ("claude", rendered_claude_hook_asset()),
        ("codex", rendered_codex_hook_asset()),
        ("antigravity_cli", rendered_antigravity_cli_hook_asset()),
    ] {
        assert!(
            !rendered.contains(agent_messages_hint::AGENT_MESSAGES_HINT_PLACEHOLDER),
            "{name} asset still has an unrendered agent messages hint placeholder"
        );
        assert!(
            rendered.contains(&expected),
            "{name} asset did not embed the expected single-source agent messages hint"
        );
    }
}

#[test]
fn apply_pane_base_env_keeps_agent_messages_off_by_default_and_toggle_sets_it() {
    let _lock = integration_env_lock();
    let mut cmd_default = portable_pty::CommandBuilder::new("sh");
    cmd_default.env(env::HERDR_AGENT_MESSAGES_ENV_VAR, "1");
    apply_pane_base_env(&mut cmd_default);
    assert_eq!(cmd_default.get_env(env::HERDR_AGENT_MESSAGES_ENV_VAR), None);

    let mut cmd_enabled = portable_pty::CommandBuilder::new("sh");
    env::apply_pane_agent_messages_env(&mut cmd_enabled, true);
    assert_eq!(
        cmd_enabled.get_env(env::HERDR_AGENT_MESSAGES_ENV_VAR),
        Some(std::ffi::OsStr::new("1"))
    );

    env::apply_pane_agent_messages_env(&mut cmd_enabled, false);
    assert_eq!(cmd_enabled.get_env(env::HERDR_AGENT_MESSAGES_ENV_VAR), None);
}

#[cfg(unix)]
#[test]
fn claude_codex_and_antigravity_hooks_emit_agent_messages_hint_when_enabled_and_not_seat() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};

    let _lock = integration_env_lock();
    let base = unique_base();
    fs::create_dir_all(&base).unwrap();
    let sock_path = PathBuf::from(format!("/tmp/herdr-msg-hint-{}.sock", std::process::id()));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();

    let write_hook = |name: &str, body: String| -> PathBuf {
        let path = base.join(name);
        fs::write(&path, body).unwrap();
        make_executable(&path).unwrap();
        path
    };

    let claude_hook = write_hook("claude.sh", rendered_claude_hook_asset());
    let codex_hook = write_hook("codex.sh", rendered_codex_hook_asset());
    let agy_hook = write_hook("agy.sh", rendered_antigravity_cli_hook_asset());

    let run_hook = |hook: &Path, action: &str, payload: &str, extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(hook);
        cmd.arg(action)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("HERDR_REPLY_HINT")
            .env_remove("HERDR_AGENT_MESSAGES")
            .env_remove("GITMOOT_ORG_ROLE")
            .env_remove("CURSOR_VERSION")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("CLAUDE_CODE_ENTRYPOINT")
            .env("HERDR_ENV", "1")
            .env("HERDR_SOCKET_PATH", &sock_path)
            .env("HERDR_PANE_ID", "w1:p1");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "hook {} failed: {}",
            hook.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let reply = reply_hint::full_hint();
    let messages = agent_messages_hint::hint();
    let combined = format!("{reply}\n\n{messages}");

    // 1. Claude Code & Codex share the SessionStart additionalContext JSON shape.
    let claude_payload = r#"{"hook_event_name":"SessionStart","session_id":"sess-c1","transcript_path":"/tmp/c1.jsonl","source":"startup"}"#;
    let codex_payload = r#"{"hook_event_name":"SessionStart","session_id":"sess-x1","transcript_path":"/tmp/x1.jsonl","source":"startup"}"#;
    for (name, hook, payload) in [
        ("claude", &claude_hook, claude_payload),
        ("codex", &codex_hook, codex_payload),
    ] {
        let out_unset = run_hook(hook, "session", payload, &[]);
        let expected_unset = json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": reply,
            }
        });
        assert_eq!(
            serde_json::from_str::<Value>(out_unset.trim()).unwrap(),
            expected_unset,
            "{name} with HERDR_AGENT_MESSAGES unset"
        );

        let out_on = run_hook(hook, "session", payload, &[("HERDR_AGENT_MESSAGES", "1")]);
        assert_eq!(
            serde_json::from_str::<Value>(out_on.trim()).unwrap(),
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": combined,
                }
            }),
            "{name} with HERDR_AGENT_MESSAGES=1"
        );

        let out_seat = run_hook(
            hook,
            "session",
            payload,
            &[
                ("HERDR_AGENT_MESSAGES", "1"),
                ("GITMOOT_ORG_ROLE", "herdr-app"),
            ],
        );
        assert_eq!(
            out_seat, out_unset,
            "{name} with GITMOOT_ORG_ROLE set must be byte-identical to unset"
        );

        let out_zero = run_hook(hook, "session", payload, &[("HERDR_AGENT_MESSAGES", "0")]);
        assert_eq!(
            out_zero, out_unset,
            "{name} with HERDR_AGENT_MESSAGES=0 must be byte-identical to unset"
        );

        let out_msg_only = run_hook(
            hook,
            "session",
            payload,
            &[("HERDR_REPLY_HINT", "0"), ("HERDR_AGENT_MESSAGES", "1")],
        );
        assert_eq!(
            serde_json::from_str::<Value>(out_msg_only.trim()).unwrap(),
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": messages,
                }
            }),
            "{name} with HERDR_REPLY_HINT=0 and HERDR_AGENT_MESSAGES=1"
        );

        let out_seat_msg_only = run_hook(
            hook,
            "session",
            payload,
            &[
                ("HERDR_REPLY_HINT", "0"),
                ("HERDR_AGENT_MESSAGES", "1"),
                ("GITMOOT_ORG_ROLE", "herdr-app"),
            ],
        );
        assert!(
            out_seat_msg_only.trim().is_empty(),
            "{name} with HERDR_REPLY_HINT=0 and GITMOOT_ORG_ROLE set must emit nothing"
        );
    }

    // 2. Antigravity CLI uses SessionStart injectSteps.
    let agy_payload = r#"{"conversationId":"conv-a1","transcriptPath":"/tmp/a1.jsonl"}"#;
    let agy_unset = run_hook(&agy_hook, "session_start", agy_payload, &[]);
    assert_eq!(
        serde_json::from_str::<Value>(agy_unset.trim()).unwrap(),
        json!({
            "injectSteps": [
                {"systemMessage": {"systemMessage": reply}},
            ],
        }),
        "antigravity_cli with HERDR_AGENT_MESSAGES unset"
    );

    let agy_on = run_hook(
        &agy_hook,
        "session_start",
        agy_payload,
        &[("HERDR_AGENT_MESSAGES", "1")],
    );
    assert_eq!(
        serde_json::from_str::<Value>(agy_on.trim()).unwrap(),
        json!({
            "injectSteps": [
                {"systemMessage": {"systemMessage": combined}},
            ],
        }),
        "antigravity_cli with HERDR_AGENT_MESSAGES=1"
    );

    let agy_seat = run_hook(
        &agy_hook,
        "session_start",
        agy_payload,
        &[
            ("HERDR_AGENT_MESSAGES", "1"),
            ("GITMOOT_ORG_ROLE", "herdr-app"),
        ],
    );
    assert_eq!(
        agy_seat, agy_unset,
        "antigravity_cli with GITMOOT_ORG_ROLE set must be byte-identical to unset"
    );

    let agy_msg_only = run_hook(
        &agy_hook,
        "session_start",
        agy_payload,
        &[("HERDR_REPLY_HINT", "0"), ("HERDR_AGENT_MESSAGES", "1")],
    );
    assert_eq!(
        serde_json::from_str::<Value>(agy_msg_only.trim()).unwrap(),
        json!({
            "injectSteps": [
                {"systemMessage": {"systemMessage": messages}},
            ],
        }),
        "antigravity_cli with HERDR_REPLY_HINT=0 and HERDR_AGENT_MESSAGES=1"
    );

    let agy_seat_msg_only = run_hook(
        &agy_hook,
        "session_start",
        agy_payload,
        &[
            ("HERDR_REPLY_HINT", "0"),
            ("HERDR_AGENT_MESSAGES", "1"),
            ("GITMOOT_ORG_ROLE", "herdr-app"),
        ],
    );
    assert_eq!(
        serde_json::from_str::<Value>(agy_seat_msg_only.trim()).unwrap(),
        json!({}),
        "antigravity_cli with HERDR_REPLY_HINT=0 and GITMOOT_ORG_ROLE set must emit empty JSON"
    );

    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_dir_all(base);
}
