use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
use base64::Engine;

pub(crate) fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// The command a person runs to install the Claude integration into the config
/// home `dir`.
pub(crate) fn claude_install_command(dir: &Path) -> String {
    let dir = dir.display().to_string();
    #[cfg(windows)]
    {
        format!(
            "$env:CLAUDE_CONFIG_DIR='{}'; herdr integration install claude",
            dir.replace('\'', "''")
        )
    }

    #[cfg(not(windows))]
    {
        format!(
            "CLAUDE_CONFIG_DIR={} herdr integration install claude",
            shell_single_quote(&dir)
        )
    }
}

/// The shell a hook command starts its script with.
#[derive(Clone, Copy)]
pub(crate) enum HookShell {
    PowerShell,
    Bash,
}

impl HookShell {
    const NATIVE: Self = if cfg!(windows) {
        Self::PowerShell
    } else {
        Self::Bash
    };

    pub(crate) fn command(self, hook_path: &Path, action: Option<&str>) -> String {
        let path = hook_path.display().to_string();
        let mut command = match self {
            Self::PowerShell => format!(
                "powershell -NoProfile -ExecutionPolicy Bypass -File {}",
                windows_command_quote(&path)
            ),
            Self::Bash => format!("bash {}", shell_single_quote(&path)),
        };
        if let Some(action) = action {
            command.push(' ');
            command.push_str(action);
        }
        command
    }

    /// The script `command` runs, when it is one `Self::command` wrote for `action`.
    pub(crate) fn script(self, command: &str, action: &str) -> Option<PathBuf> {
        let invocation = command.strip_suffix(action)?.strip_suffix(' ')?;
        let script = match self {
            Self::PowerShell => invocation
                .strip_prefix("powershell -NoProfile -ExecutionPolicy Bypass -File \"")?
                .strip_suffix('"')?
                .replace("\\\"", "\""),
            Self::Bash => invocation
                .strip_prefix("bash '")?
                .strip_suffix('\'')?
                .replace("'\"'\"'", "'"),
        };
        let script = PathBuf::from(script);
        (self.command(&script, Some(action)) == command).then_some(script)
    }
}

pub(crate) fn hook_command(hook_path: &Path, action: Option<&str>) -> String {
    HookShell::NATIVE.command(hook_path, action)
}

/// The script `command` runs, when it is one `hook_command` wrote for `action`.
pub(crate) fn hook_command_script(command: &str, action: &str) -> Option<PathBuf> {
    HookShell::NATIVE.script(command, action)
}

#[cfg(any(windows, test))]
pub(crate) fn powershell_encoded_hook_command(hook_path: &Path, action: &str) -> String {
    let path = hook_path.display().to_string().replace('\'', "''");
    let script = format!("& '{path}' {action}");
    let encoded_script = script
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let encoded = base64::engine::general_purpose::STANDARD.encode(encoded_script);
    format!("powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}")
}

pub(crate) fn legacy_bash_hook_command(hook_path: &Path, action: Option<&str>) -> String {
    HookShell::Bash.command(hook_path, action)
}

fn windows_command_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\\\""))
}
