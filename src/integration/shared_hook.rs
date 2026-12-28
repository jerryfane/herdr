//! Config homes can share one settings file through symlinks. The file runs one
//! session hook, that of the home installed last. The script of that home lists
//! the scripts it took over from, so that its uninstall can hand the hook back
//! to a home that stays.
//!
//! Homes can share the script as well, with or without the settings. The script
//! lists the homes that installed it, so that only the last one to leave
//! deletes it. Scripts of older versions have no list. Installing over one
//! starts a list that says so, and a home that only links to such a script does
//! not delete it. The home it lies in does: nothing on disk tells whether other
//! homes link to an old script, and nearly always none does.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::config_edit::session_hook_scripts;
use super::file_ops::{make_executable, remove_file_if_exists, remove_legacy_bash_hook_file};
use super::types::ScriptRemoval;

/// Comments in shell and in PowerShell. A JSON array of paths follows each.
const OTHER_HOOKS_MARKER: &str = "# HERDR_OTHER_HOOKS=";
const SHARED_BY_MARKER: &str = "# HERDR_SHARED_BY=";
/// Follows a list that began on a script without one.
const UNLISTED_HOMES_NOTE: &str = "# HERDR_SHARED_BY can lack homes of an older version\n";

/// Writes the hook script `content` to `hook_path`. `active` are the hooks that
/// the config file of its home runs until now.
pub(crate) fn write_session_hook(
    hook_path: &Path,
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

    let mut users = listed(hook_path, SHARED_BY_MARKER).unwrap_or_default();
    if !users.iter().any(|user| user == hook_path) {
        users.push(hook_path.to_path_buf());
    }
    content.push_str(&note(SHARED_BY_MARKER, &users)?);
    if can_lack_homes(hook_path) {
        content.push_str(UNLISTED_HOMES_NOTE);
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

/// Uninstalls the script at `hook_path` once the hook of the config home `dir`
/// is out of the `config_file`, which now runs `active`. Takes the home out of
/// the lists in the scripts, and deletes what no other home uses.
pub(crate) fn uninstall_script(
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
    active: &[PathBuf],
) -> io::Result<ScriptRemoval> {
    let same_home = active
        .iter()
        .find(|script| home_of(script, dir, hook_path).is_some_and(|home| is_same_file(home, dir)));
    if let Some(script) = same_home {
        return Ok(ScriptRemoval::Kept {
            script: hook_path.to_path_buf(),
            reason: format!(
                "this config home runs it as {}, so uninstall it through that path",
                script.display()
            ),
        });
    }

    for script in active {
        for listing in std::iter::once(script.clone()).chain(other_hooks(script)) {
            forget_home(&listing, dir, hook_path)?;
        }
    }

    let outside = script_outside(dir, hook_path);
    let homes_unknown = outside.is_some() && can_lack_homes(hook_path);
    let users = listed(hook_path, SHARED_BY_MARKER).unwrap_or_default();
    let mut running = active.to_vec();
    for user in users.iter().chain(&outside) {
        running.extend(scripts_of_other_home(user, dir, hook_path, config_file));
    }
    running.retain(|script| is_same_file(script, hook_path));
    let used: Vec<PathBuf> = running.iter().flat_map(|script| links(script)).collect();
    let mut unused = links(hook_path);
    unused.retain(|file| !used.contains(file));

    let keep = |reason: String| -> io::Result<ScriptRemoval> {
        let script = outside.unwrap_or_else(|| hook_path.to_path_buf());
        forget_home(&script, dir, hook_path)?;
        Ok(ScriptRemoval::Kept { script, reason })
    };
    if homes_unknown && !unused.is_empty() {
        let files: Vec<String> = unused.iter().map(|f| f.display().to_string()).collect();
        return keep(format!(
            "an older herdr did not list the config homes that share it and another one may use it; if none does, delete {}",
            files.join(" and ")
        ));
    }
    let mut removed = false;
    for file in &unused {
        removed |= remove_file_if_exists(file)?;
    }
    if !running.is_empty() {
        return keep("another config home uses it".to_string());
    }
    removed |= remove_legacy_bash_hook_file(hook_path)?;
    Ok(if removed {
        ScriptRemoval::Removed
    } else {
        ScriptRemoval::NotFound
    })
}

/// The files that `script` leads through: its own path, then what each link
/// points to. The last one is the script itself.
fn links(script: &Path) -> Vec<PathBuf> {
    let locate = |path: &Path| {
        let folder = fs::canonicalize(path.parent()?).ok()?;
        Some(folder.join(path.file_name()?))
    };
    std::iter::successors(locate(script), |link| {
        locate(&link.parent()?.join(fs::read_link(link).ok()?))
    })
    // Links can form a loop. Linux follows at most this many.
    .take(40)
    .collect()
}

/// The scripts that the config home of the script `user` runs, or gets back
/// once the hook it shares with other homes is uninstalled. None when that home
/// is `dir`. A config that cannot be read may run `user`.
fn scripts_of_other_home(
    user: &Path,
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
) -> Vec<PathBuf> {
    let Some(home) = home_of(user, dir, hook_path).filter(|home| !is_same_file(home, dir)) else {
        return Vec::new();
    };
    let config = match fs::read_to_string(home.join(config_file)) {
        Ok(content) => serde_json::from_str::<Value>(&content).ok(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => None,
    };
    let name = hook_path.file_name().and_then(|name| name.to_str());
    let (Some(config), Some(name)) = (config, name) else {
        return vec![user.to_path_buf()];
    };
    let mut scripts = session_hook_scripts(&config, name);
    let waiting: Vec<PathBuf> = scripts
        .iter()
        .flat_map(|script| other_hooks(script))
        .filter(|other| {
            home_of(other, dir, hook_path).is_some_and(|other| is_same_file(other, home))
        })
        .collect();
    scripts.extend(waiting);
    scripts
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

/// Where the script at `hook_path` lies, when a link leads there from its place
/// in the config home `dir`.
fn script_outside(dir: &Path, hook_path: &Path) -> Option<PathBuf> {
    let real = fs::canonicalize(hook_path).ok()?;
    let own = fs::canonicalize(dir)
        .ok()?
        .join(hook_path.strip_prefix(dir).ok()?);
    (real != own).then_some(real)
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

/// Whether homes can use the script at `script` that its list does not name.
fn can_lack_homes(script: &Path) -> bool {
    match fs::read_to_string(script) {
        Ok(content) => {
            list_in(&content, SHARED_BY_MARKER).is_none() || content.contains(UNLISTED_HOMES_NOTE)
        }
        Err(err) => err.kind() != io::ErrorKind::NotFound,
    }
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
