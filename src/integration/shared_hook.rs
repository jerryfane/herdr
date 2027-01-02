//! Config homes can share one settings file through symlinks. The file runs one
//! session hook, that of the home installed last. The script of that home lists
//! the scripts it took over from, so that its uninstall can hand the hook back
//! to a home that stays.
//!
//! Homes can share the script as well, with or without the settings. The script
//! lists the homes that installed it, so that only the last one to leave
//! deletes it. Scripts of older versions have no list. Installing over one
//! starts a list that says so. Even the home holding that script cannot tell
//! whether another older home links to it. Remove the settings, but leave the
//! file with instructions for finishing the cleanup.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::config_edit::{session_hook_scripts, SESSION_START_ACTIONS};
use super::file_ops::{make_executable, remove_file_if_exists, remove_legacy_bash_hook_file};
use super::types::ScriptRemoval;

/// Comments in shell and in PowerShell. A JSON array of paths follows each.
const OTHER_HOOKS_MARKER: &str = "# HERDR_OTHER_HOOKS=";
const SHARED_BY_MARKER: &str = "# HERDR_SHARED_BY=";
/// Follows a list that began on a script without one.
const UNLISTED_HOMES_NOTE: &str = "# HERDR_SHARED_BY can lack homes of an older version\n";

/// The list and the information about its completeness must describe the same file.
fn participants(path: &Path) -> io::Result<(Vec<PathBuf>, bool)> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(err) => return Err(err),
    };
    let users = list_in(&content, SHARED_BY_MARKER);
    let incomplete = users.is_none() || content.contains(UNLISTED_HOMES_NOTE);
    Ok((users.unwrap_or_default(), incomplete))
}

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

    let (mut users, incomplete) = participants(hook_path)?;
    if !users.iter().any(|user| user == hook_path) {
        users.push(hook_path.to_path_buf());
    }
    content.push_str(&note(SHARED_BY_MARKER, &users)?);
    if incomplete {
        content.push_str(UNLISTED_HOMES_NOTE);
    }
    fs::write(hook_path, content)?;
    make_executable(hook_path)
}

/// The hook that runs again once the one at `hook_path`, installed for the
/// config home `dir`, is uninstalled: the last installed one that still exists
/// and whose home still uses the same `config_file`. Comes with the action to
/// run it with.
pub(crate) fn hook_to_hand_back(
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
) -> Option<(PathBuf, &'static str)> {
    let script = other_hooks(hook_path).into_iter().find(|script| {
        script.is_file()
            && home_of(script, dir, hook_path).is_some_and(|home| {
                !is_same_file(home, dir)
                    && is_same_file(&home.join(config_file), &dir.join(config_file))
            })
    })?;
    let action = session_start_action(&script);
    Some((script, action))
}

/// The action that `script` accepts when a session starts. Scripts from before
/// session reporting exit at once for `session`. Their version does not tell:
/// version 5 exists with and without it. So read the check in the script, a
/// line like `working|idle|blocked|release) ;;`.
fn session_start_action(script: &Path) -> &'static str {
    let content = fs::read_to_string(script).unwrap_or_default();
    let accepted = content
        .lines()
        .find_map(|line| line.trim().strip_suffix(") ;;"));
    SESSION_START_ACTIONS
        .iter()
        .copied()
        .find(|action| accepted.is_some_and(|list| list.split('|').any(|item| item == *action)))
        .unwrap_or("session")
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
    let same_home = active.iter().find(|script| {
        is_same_file(script, hook_path)
            && home_of(script, dir, hook_path).is_some_and(|home| is_same_file(home, dir))
    });
    if let Some(script) = same_home {
        return Ok(ScriptRemoval::Kept {
            script: hook_path.to_path_buf(),
            reason: format!(
                "this config home runs it as {}, so uninstall it through that path",
                script.display()
            ),
        });
    }

    let outside = script_outside(dir, hook_path);
    let (users, incomplete) = participants(hook_path)?;
    let mut running = active.to_vec();
    for user in users.iter().chain(&outside) {
        let Some(scripts) = scripts_of_other_home(user, dir, hook_path, config_file) else {
            // The peer might name any entry in the chain, not just its own.
            return Ok(ScriptRemoval::Kept {
                script: hook_path.to_path_buf(),
                reason: format!("could not read another config home's {config_file}; retry uninstall when it is readable"),
            });
        };
        running.extend(scripts);
    }
    running.retain(|script| is_same_file(script, hook_path));
    let mut used = HashSet::new();
    for script in &running {
        used.extend(links(script)?);
    }
    let chain = links(hook_path)?;
    let keep_entry = chain.first().is_some_and(|file| used.contains(file));
    for script in active {
        for listing in std::iter::once(script.clone()).chain(other_hooks(script)) {
            forget_home(&listing, dir, hook_path, keep_entry)?;
        }
    }
    // Traversal establishes dependencies, not ownership. Only installed entry points
    // and the generated script itself are ours to remove.
    let mut owned: HashSet<_> = users
        .iter()
        .filter_map(|script| entry_path(script).ok())
        .collect();
    if let Some(first) = chain.first() {
        owned.insert(first.clone());
    }
    if let Some(target) = &outside {
        owned.insert(target.clone());
    }
    let unused: Vec<_> = chain
        .into_iter()
        .filter(|file| owned.contains(file) && !used.contains(file))
        .collect();

    let keep = |reason: String| -> io::Result<ScriptRemoval> {
        let script = outside.unwrap_or_else(|| hook_path.to_path_buf());
        forget_home(&script, dir, hook_path, keep_entry)?;
        Ok(ScriptRemoval::Kept { script, reason })
    };
    if incomplete && !unused.is_empty() {
        let files: Vec<String> = unused.iter().map(|f| f.display().to_string()).collect();
        return keep(format!(
            "an older herdrup did not list the config homes that share it and another one may use it; if none does, delete {}",
            files.join(" and ")
        ));
    }
    let mut removed = remove_unused(&unused)?;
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

/// The last script holds the list of installed links. Keep it until all installed
/// intermediates are gone, and preserve the route to that list if removal fails.
fn remove_unused(files: &[PathBuf]) -> io::Result<bool> {
    let Some((entry, rest)) = files.split_first() else {
        return Ok(false);
    };
    let Some((last, middle)) = rest.split_last() else {
        return remove_file_if_exists(entry);
    };
    let mut removed = Vec::new();
    let result = (|| {
        for link in middle {
            let target = fs::read_link(link)?;
            if remove_file_if_exists(link)? {
                removed.push((link, target));
            }
        }
        remove_file_if_exists(last)
    })();
    let last_removed = match result {
        Ok(done) => done,
        Err(err) => {
            for (link, target) in removed.into_iter().rev() {
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, link)?;
                #[cfg(windows)]
                std::os::windows::fs::symlink_file(target, link)?;
            }
            return Err(err);
        }
    };
    Ok(remove_file_if_exists(entry)? || last_removed || !removed.is_empty())
}

/// The files that `script` leads through: its own path, then what each link
/// points to. The last one is the script itself.
fn links(script: &Path) -> io::Result<Vec<PathBuf>> {
    let mut chain = Vec::new();
    let mut path = script.to_path_buf();
    loop {
        let file = match entry_path(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(err),
        };
        if chain.contains(&file) {
            return Err(io::Error::other("loop in hook symlinks"));
        }
        let metadata = match fs::symlink_metadata(&file) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(err),
        };
        if !metadata.is_symlink() {
            chain.push(file);
            break;
        }
        path = file.with_file_name(fs::read_link(&file)?);
        chain.push(file);
    }
    Ok(chain)
}

fn entry_path(path: &Path) -> io::Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing hook directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing hook name"))?;
    Ok(fs::canonicalize(parent)?.join(name))
}

/// The scripts that the config home of the script `user` runs, or gets back
/// once the hook it shares with other homes is uninstalled. None when that home
/// is `dir`. Return `None` when the peer's commands are unknown.
fn scripts_of_other_home(
    user: &Path,
    dir: &Path,
    hook_path: &Path,
    config_file: &str,
) -> Option<Vec<PathBuf>> {
    let Some(home) = home_of(user, dir, hook_path).filter(|home| !is_same_file(home, dir)) else {
        return Some(Vec::new());
    };
    let config = match fs::read_to_string(home.join(config_file)) {
        Ok(content) => serde_json::from_str::<Value>(&content).ok()?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let name = hook_path.file_name()?.to_str()?;
    let mut scripts = session_hook_scripts(&config, name);
    let waiting: Vec<PathBuf> = scripts
        .iter()
        .flat_map(|script| other_hooks(script))
        .filter(|other| {
            home_of(other, dir, hook_path).is_some_and(|other| is_same_file(other, home))
        })
        .collect();
    scripts.extend(waiting);
    Some(scripts)
}

/// Takes the config home `dir` out of the lists in `script`.
fn forget_home(script: &Path, dir: &Path, hook_path: &Path, keep_entry: bool) -> io::Result<()> {
    let Ok(content) = fs::read_to_string(script) else {
        return Ok(());
    };
    let mut updated = content.clone();
    for marker in [OTHER_HOOKS_MARKER, SHARED_BY_MARKER] {
        // A remaining command may traverse a departed home's link. Remember who
        // installed that link until the last command using it is removed.
        if marker == SHARED_BY_MARKER && keep_entry && is_same_file(script, hook_path) {
            continue;
        }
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
    fs::read_to_string(script)
        .ok()
        .and_then(|content| list_in(&content, OTHER_HOOKS_MARKER))
        .unwrap_or_default()
}

fn list_in(content: &str, marker: &str) -> Option<Vec<PathBuf>> {
    let list = content.lines().find_map(|line| line.strip_prefix(marker))?;
    serde_json::from_str(list).ok()
}

fn note(marker: &str, scripts: &[PathBuf]) -> io::Result<String> {
    Ok(format!("{marker}{}\n", serde_json::to_string(scripts)?))
}

pub(super) fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}
