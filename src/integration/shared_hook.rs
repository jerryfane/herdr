//! Config homes can share one settings file through symlinks. The file runs one
//! session hook, that of the home installed last. The script of that home lists
//! the scripts it took over from, so that its uninstall can hand the hook back
//! to a home that stays.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::file_ops::make_executable;

/// A comment in shell and in PowerShell. A JSON array of paths follows it.
const OTHER_HOOKS_MARKER: &str = "# HERDR_OTHER_HOOKS=";

/// Writes the hook script `content` to `hook_path`. `active` are the hooks that
/// the settings run until now.
pub(crate) fn write_session_hook(
    hook_path: &Path,
    mut content: String,
    active: &[PathBuf],
) -> io::Result<()> {
    let mut others = Vec::new();
    for script in active {
        for other in std::iter::once(script.clone()).chain(other_hooks(script)) {
            if other != hook_path && !others.contains(&other) {
                others.push(other);
            }
        }
    }
    if !others.is_empty() {
        content.push_str(OTHER_HOOKS_MARKER);
        content.push_str(&serde_json::to_string(&others)?);
        content.push('\n');
    }
    fs::write(hook_path, content)?;
    make_executable(hook_path)
}

/// The hook that runs again once the one at `hook_path`, installed for the
/// config home `dir`, is uninstalled: the last installed one that still exists
/// and whose home still uses the same `config_file`.
pub(crate) fn hook_to_hand_back(
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
) -> Option<PathBuf> {
    let depth = hook_path.strip_prefix(dir).ok()?.components().count();
    other_hooks(hook_path).into_iter().find(|script| {
        script.is_file()
            && script.ancestors().nth(depth).is_some_and(|home| {
                !is_same_file(home, dir)
                    && is_same_file(&home.join(config_file), &dir.join(config_file))
            })
    })
}

/// Whether `active` run the script at `hook_path`, under this or another path:
/// homes can share the script too.
pub(crate) fn runs_script(active: &[PathBuf], hook_path: &Path) -> bool {
    active.iter().any(|script| is_same_file(script, hook_path))
}

/// The scripts listed in `script`, last installed first.
fn other_hooks(script: &Path) -> Vec<PathBuf> {
    fs::read_to_string(script)
        .ok()
        .and_then(|content| {
            let list = content
                .lines()
                .find_map(|line| line.strip_prefix(OTHER_HOOKS_MARKER))?;
            serde_json::from_str(list).ok()
        })
        .unwrap_or_default()
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}
