//! Config homes can share one settings file through symlinks. The file runs one
//! session hook, that of the home installed last. The script of that home lists
//! the scripts it took over from, so that its uninstall can hand the hook back
//! to a home that stays.
//!
//! Homes can share the script as well, with or without the settings. A script
//! outside the config home lists the homes that installed it, so that only the
//! last one to leave deletes it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::config_edit::session_hook_scripts;
use super::file_ops::{make_executable, remove_file_if_exists};

/// Comments in shell and in PowerShell. A JSON array of paths follows each.
const OTHER_HOOKS_MARKER: &str = "# HERDR_OTHER_HOOKS=";
const SHARED_BY_MARKER: &str = "# HERDR_SHARED_BY=";

/// Writes the hook script `content` to `hook_path` for the config home `dir`.
/// `active` are the hooks that its `config_file` runs until now.
pub(crate) fn write_session_hook(
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
    mut content: String,
    active: &[PathBuf],
) -> io::Result<()> {
    let mut others = Vec::new();
    // The script itself is there already when another home shares it.
    for script in active.iter().map(PathBuf::as_path).chain([hook_path]) {
        for other in std::iter::once(script.to_path_buf()).chain(other_hooks(script)) {
            if other != hook_path && !others.contains(&other) {
                others.push(other);
            }
        }
    }
    if !others.is_empty() {
        content.push_str(&note(OTHER_HOOKS_MARKER, &others)?);
    }

    let existed = hook_path.is_file();
    let mut users = listed(hook_path, SHARED_BY_MARKER);
    if !existed {
        // Only a file that exists shows where its path leads.
        fs::write(hook_path, "")?;
    }
    if let Some(real) = script_outside(dir, hook_path) {
        // A script without a list can belong to a home nobody can name, unless
        // it lies in that home. It stays without one, and is then never deleted.
        let owner_known =
            home_of(&real, dir, hook_path).is_some_and(|owner| owner.join(config_file).is_file());
        if users.is_none() && (!existed || owner_known) {
            users = Some(Vec::new());
        }
        if let Some(users) = &mut users {
            if !users.iter().any(|user| user == hook_path) {
                users.push(hook_path.to_path_buf());
            }
        }
    }
    if let Some(users) = users.filter(|users| !users.is_empty()) {
        content.push_str(&note(SHARED_BY_MARKER, &users)?);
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
    other_hooks(hook_path).into_iter().find(|script| {
        script.is_file()
            && home_of(script, dir, hook_path).is_some_and(|home| {
                !is_same_file(home, dir)
                    && is_same_file(&home.join(config_file), &dir.join(config_file))
            })
    })
}

/// Takes the config home `dir` out of the lists in the scripts, once its hook is
/// out of the `config_file`, which now runs `active`. Returns why the script at
/// `hook_path` has to stay, if it does.
pub(crate) fn leave_shared_script(
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
    active: &[PathBuf],
) -> io::Result<Option<&'static str>> {
    for script in active {
        for listing in std::iter::once(script.clone()).chain(other_hooks(script)) {
            forget_home(&listing, dir, hook_path)?;
        }
    }

    let outside = script_outside(dir, hook_path);
    let users = listed(hook_path, SHARED_BY_MARKER);
    let users_known = outside.is_none() || users.is_some();
    let used = active.iter().any(|script| is_same_file(script, hook_path))
        || users.into_iter().flatten().chain(outside).any(|script| {
            home_of(&script, dir, hook_path).is_some_and(|home| {
                !is_same_file(home, dir) && has_hook(home, dir, hook_path, config_file)
            })
        });
    let reason = if used {
        "another config home uses it"
    } else if !users_known {
        "it is outside this config home and another one may use it"
    } else {
        return Ok(None);
    };
    forget_home(hook_path, dir, hook_path)?;
    Ok(Some(reason))
}

/// Deletes the script, and the link when `hook_path` is one.
pub(crate) fn remove_script(hook_path: &Path) -> io::Result<bool> {
    let removed = match fs::canonicalize(hook_path) {
        Ok(real) => remove_file_if_exists(&real)?,
        Err(_) => false,
    };
    Ok(remove_file_if_exists(hook_path)? | removed)
}

/// Whether the config home `home` runs the script at `hook_path`, or gets it
/// back once the hook it shares with other homes is uninstalled. A config that
/// cannot be read may run it.
fn has_hook(home: &Path, dir: &Path, hook_path: &Path, config_file: &str) -> bool {
    let content = match fs::read_to_string(home.join(config_file)) {
        Ok(content) => content,
        Err(err) => return err.kind() != io::ErrorKind::NotFound,
    };
    let Ok(config) = serde_json::from_str::<Value>(&content) else {
        return true;
    };
    let Some(name) = hook_path.file_name().and_then(|name| name.to_str()) else {
        return true;
    };
    session_hook_scripts(&config, name).iter().any(|script| {
        is_same_file(script, hook_path)
            || other_hooks(script).iter().any(|other| {
                home_of(other, dir, hook_path).is_some_and(|other| is_same_file(other, home))
            })
    })
}

/// Takes the config home `dir` out of the lists in `script`.
fn forget_home(script: &Path, dir: &Path, hook_path: &Path) -> io::Result<()> {
    let Ok(content) = fs::read_to_string(script) else {
        return Ok(());
    };
    let mut updated = content.clone();
    for marker in [OTHER_HOOKS_MARKER, SHARED_BY_MARKER] {
        if let Some(mut scripts) = list_in(&content, marker) {
            let old = note(marker, &scripts)?;
            scripts.retain(|script| {
                !home_of(script, dir, hook_path).is_some_and(|home| is_same_file(home, dir))
            });
            updated = updated.replace(&old, &note(marker, &scripts)?);
        }
    }
    if updated != content {
        fs::write(script, updated)?;
    }
    Ok(())
}

/// Where the script at `hook_path` lies, when that is outside the config home
/// `dir`.
fn script_outside(dir: &Path, hook_path: &Path) -> Option<PathBuf> {
    let real = fs::canonicalize(hook_path).ok()?;
    let home = fs::canonicalize(dir).ok()?;
    (!real.starts_with(home)).then_some(real)
}

/// The config home of `script`, which lies in it as `hook_path` lies in `dir`.
fn home_of<'a>(script: &'a Path, dir: &Path, hook_path: &Path) -> Option<&'a Path> {
    let depth = hook_path.strip_prefix(dir).ok()?.components().count();
    script.ancestors().nth(depth)
}

/// The scripts that `script` took over from, last installed first.
fn other_hooks(script: &Path) -> Vec<PathBuf> {
    listed(script, OTHER_HOOKS_MARKER).unwrap_or_default()
}

fn listed(script: &Path, marker: &str) -> Option<Vec<PathBuf>> {
    list_in(&fs::read_to_string(script).ok()?, marker)
}

fn list_in(content: &str, marker: &str) -> Option<Vec<PathBuf>> {
    let list = content.lines().find_map(|line| line.strip_prefix(marker))?;
    serde_json::from_str(list).ok()
}

fn note(marker: &str, scripts: &[PathBuf]) -> io::Result<String> {
    Ok(format!("{marker}{}\n", serde_json::to_string(scripts)?))
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}
