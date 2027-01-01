//! What belongs beside an installed herdr: the name `herdrup` for the same
//! binary, and the Gitmoot release this build was tested with, when the signed
//! manifest names one under `companions.gitmoot`.
//!
//! The one path for `herdr update`, the in-app update's guard and the
//! background update check. It runs only after herdr itself is in place, and
//! whatever fails here is one line for the user, never a failed update.
//! `install.sh` follows the same rules on a first install.
//!
//! Gitmoot is left out while `agent_messages.enabled` is off. A `gitmoot` the
//! user has is never touched. Ours is the regular file in
//! herdr's own folder whose checksum is in `<state dir>/gitmoot.sha256`, which
//! is written only when we put a file there.

use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{verify, AssetRef};
use crate::checksum::file_sha256;

pub(super) const GITMOOT_RELEASE_ROOT: &str =
    "https://github.com/gitmoot/gitmoot/releases/download/";
const GITMOOT: &str = "gitmoot";
const MARKER_FILE: &str = "gitmoot.sha256";

/// Complete the install at `herdr`. Blocks for the download: never call it on
/// the server's main loop.
pub(super) fn complete(companions: &serde_json::Value, herdr: &Path, say: impl FnMut(String)) {
    let messages = crate::config::Config::load().config.agent_messages.enabled;
    complete_for(messages, companions, herdr, say);
}

/// Gitmoot comes along only for `messages` between agents.
fn complete_for(
    messages: bool,
    companions: &serde_json::Value,
    herdr: &Path,
    mut say: impl FnMut(String),
) {
    let Some(bin_dir) = herdr.parent() else {
        return;
    };
    if let Err(err) = link_herdrup(herdr) {
        say(format!(
            "could not add the name herdrup in {}: {err}",
            bin_dir.display()
        ));
    }
    if !messages {
        return;
    }
    let places = Places {
        bin_dir: bin_dir.to_path_buf(),
        marker: crate::config::state_dir().join(MARKER_FILE),
        search: search_dirs(),
    };
    let result = Gitmoot::from_manifest(companions).and_then(|wanted| match wanted {
        Some(wanted) => install_gitmoot(&wanted, &places, |path| {
            say(format!("downloading Gitmoot {}...", wanted.version));
            super::fetch_asset(&wanted.url, wanted.size, path, |_| {})
        }),
        None => Ok(None),
    });
    match result {
        Ok(Some(installed)) => say(installed),
        Ok(None) => {}
        Err(err) => say(format!("Gitmoot was not installed: {err}")),
    }
}

/// `herdrup` starts the same binary, unless something else has that name.
fn link_herdrup(herdr: &Path) -> io::Result<()> {
    if herdr.file_name() != Some(std::ffi::OsStr::new("herdr")) {
        return Ok(());
    }
    match std::os::unix::fs::symlink("herdr", herdr.with_file_name("herdrup")) {
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

struct Gitmoot {
    version: String,
    url: String,
    sha256: String,
    size: u64,
}

impl Gitmoot {
    /// `None` when the manifest names no Gitmoot, or none for this platform.
    fn from_manifest(companions: &serde_json::Value) -> Result<Option<Self>, String> {
        #[derive(Deserialize)]
        struct Part {
            version: String,
            assets: std::collections::BTreeMap<String, AssetRef>,
        }
        let Some(part) = companions.get(GITMOOT) else {
            return Ok(None);
        };
        let mut part = Part::deserialize(part)
            .map_err(|err| format!("its part of the manifest is invalid: {err}"))?;
        let Some(asset) = part.assets.remove(&verify::platform_asset_key()) else {
            return Ok(None);
        };
        if !asset
            .url
            .starts_with(&format!("{GITMOOT_RELEASE_ROOT}{}/", part.version))
        {
            return Err(format!("{} is not its release", asset.url));
        }
        let sha256 = asset
            .sha256
            .filter(|sha256| verify::is_hex(sha256, 64))
            .ok_or("the manifest has no valid checksum for it")?
            .to_ascii_lowercase();
        let size = asset
            .size
            .filter(|size| (1..=verify::MAX_ASSET_BYTES).contains(size))
            .ok_or("the manifest has no valid size for it")?;
        Ok(Some(Self {
            version: part.version,
            url: asset.url,
            sha256,
            size,
        }))
    }
}

struct Places {
    /// The folder herdr is installed in.
    bin_dir: PathBuf,
    /// The checksums of the `gitmoot` we put in `bin_dir`, one per line.
    marker: PathBuf,
    /// Where else the user may have his own.
    search: Vec<PathBuf>,
}

/// PATH, and the usual folders a service's short PATH leaves out.
fn search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.extend(["go/bin", "bin", ".local/bin"].map(|dir| home.join(dir)));
    }
    dirs.extend(["/usr/local/bin", "/opt/homebrew/bin"].map(PathBuf::from));
    dirs
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Put `wanted` in place where the rules allow it. Returns the line to tell
/// the user, or `None` when there was nothing to do.
fn install_gitmoot(
    wanted: &Gitmoot,
    places: &Places,
    fetch: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<Option<String>, String> {
    let target = places.bin_dir.join(GITMOOT);
    let marker = match std::fs::read_to_string(&places.marker) {
        Ok(marker) => Some(marker),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("can't read {}: {err}", places.marker.display())),
    };
    let replaced = match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            let Some(marker) = marker.filter(|_| meta.is_file()) else {
                return Ok(None);
            };
            let installed = file_sha256(&target)
                .map_err(|err| format!("can't read {}: {err}", target.display()))?;
            if installed == wanted.sha256 || !marker.lines().any(|line| line == installed) {
                return Ok(None);
            }
            Some(installed)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // A marker without the file: the user removed it, so it stays away.
            if marker.is_some()
                || places
                    .search
                    .iter()
                    .any(|dir| is_executable(&dir.join(GITMOOT)))
            {
                return Ok(None);
            }
            None
        }
        Err(err) => return Err(format!("can't read {}: {err}", target.display())),
    };

    let temp = places
        .bin_dir
        .join(format!(".gitmoot-update-{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    let result = fetch(&temp)
        .and_then(|()| super::check_asset(&temp, wanted.size, &wanted.sha256))
        .and_then(|()| {
            activate(&temp, &target, wanted, replaced.as_deref(), &places.marker)
                .map_err(|err| format!("can't put it in {}: {err}", places.bin_dir.display()))
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map(|()| {
        Some(format!(
            "installed Gitmoot {} at {}",
            wanted.version,
            target.display()
        ))
    })
}

fn activate(
    temp: &Path,
    target: &Path,
    wanted: &Gitmoot,
    replaced: Option<&str>,
    marker: &Path,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(temp, std::fs::Permissions::from_mode(0o755))?;
    // Both checksums count until the file is in place, so that a stop in
    // between never turns our own file into one that looks like the user's.
    let both = match replaced {
        Some(old) => format!("{}\n{old}\n", wanted.sha256),
        None => format!("{}\n", wanted.sha256),
    };
    write_marker(marker, &both)?;
    if let Err(err) = std::fs::rename(temp, target) {
        if replaced.is_none() {
            let _ = std::fs::remove_file(marker);
        }
        return Err(err);
    }
    if replaced.is_some() {
        // The new checksum is already in the marker; the old line is harmless.
        let _ = write_marker(marker, &format!("{}\n", wanted.sha256));
    }
    Ok(())
}

fn write_marker(marker: &Path, content: &str) -> io::Result<()> {
    if let Some(dir) = marker.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temp = marker.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&temp, content)
        .and_then(|()| std::fs::rename(&temp, marker))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest as _;
    use std::os::unix::fs::PermissionsExt as _;

    const NEW: &[u8] = b"gitmoot new";
    const OLD: &[u8] = b"gitmoot old";

    fn sha256(content: &[u8]) -> String {
        sha2::Sha256::digest(content)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn wanted() -> Gitmoot {
        Gitmoot {
            version: "v1.2.3".into(),
            url: format!("{GITMOOT_RELEASE_ROOT}v1.2.3/gitmoot"),
            sha256: sha256(NEW),
            size: NEW.len() as u64,
        }
    }

    struct Home {
        root: PathBuf,
        places: Places,
    }

    impl Home {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "herdr-update-companion-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let places = Places {
                bin_dir: root.join("bin"),
                marker: root.join("state/herdr").join(MARKER_FILE),
                search: vec![root.join("bin"), root.join("elsewhere")],
            };
            for dir in &places.search {
                std::fs::create_dir_all(dir).unwrap();
            }
            Self { root, places }
        }

        fn gitmoot(&self) -> PathBuf {
            self.places.bin_dir.join(GITMOOT)
        }

        /// An earlier `content` that we installed.
        fn with_ours(self, content: &[u8]) -> Self {
            std::fs::write(self.gitmoot(), content).unwrap();
            write_marker(&self.places.marker, &format!("{}\n", sha256(content))).unwrap();
            self
        }

        fn install(&self, served: &[u8]) -> Result<Option<String>, String> {
            install_gitmoot(&wanted(), &self.places, |path| {
                std::fs::write(path, served).map_err(|err| err.to_string())
            })
        }

        /// Everything in the bin folder, to prove no temp file stays behind.
        fn files(&self) -> Vec<String> {
            std::fs::read_dir(&self.places.bin_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn a_missing_gitmoot_is_installed_and_later_replaced_as_ours() {
        let home = Home::new("fresh");
        assert!(home.install(NEW).unwrap().is_some());
        assert_eq!(std::fs::read(home.gitmoot()).unwrap(), NEW);
        assert!(is_executable(&home.gitmoot()));
        assert_eq!(home.files(), [GITMOOT]);
        // The same version again: nothing to do, nothing fetched.
        assert_eq!(home.install(b"not fetched"), Ok(None));

        let home = Home::new("ours").with_ours(OLD);
        assert!(home.install(NEW).unwrap().is_some());
        assert_eq!(std::fs::read(home.gitmoot()).unwrap(), NEW);
        assert_eq!(
            std::fs::read_to_string(&home.places.marker).unwrap(),
            format!("{}\n", sha256(NEW))
        );
    }

    #[test]
    fn the_users_own_gitmoot_is_never_touched() {
        // In herdr's folder, without our marker.
        let home = Home::new("own-beside");
        std::fs::write(home.gitmoot(), OLD).unwrap();
        assert_eq!(home.install(NEW), Ok(None));
        assert_eq!(std::fs::read(home.gitmoot()).unwrap(), OLD);

        // Ours once, then built again by the user.
        let home = Home::new("changed").with_ours(OLD);
        std::fs::write(home.gitmoot(), b"my own build").unwrap();
        assert_eq!(home.install(NEW), Ok(None));
        assert_eq!(std::fs::read(home.gitmoot()).unwrap(), b"my own build");

        // A link to his build, even when its content is one we installed.
        let home = Home::new("linked").with_ours(OLD);
        let build = home.root.join("build");
        std::fs::rename(home.gitmoot(), &build).unwrap();
        std::os::unix::fs::symlink(&build, home.gitmoot()).unwrap();
        assert_eq!(home.install(NEW), Ok(None));
        assert!(home.gitmoot().is_symlink());

        // Somewhere else: no second one appears in herdr's folder.
        let home = Home::new("own-elsewhere");
        let own = home.root.join("elsewhere").join(GITMOOT);
        std::fs::write(&own, OLD).unwrap();
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(home.install(NEW), Ok(None));
        assert!(home.files().is_empty());

        // Ours, removed by the user.
        let home = Home::new("removed").with_ours(OLD);
        std::fs::remove_file(home.gitmoot()).unwrap();
        assert_eq!(home.install(NEW), Ok(None));
        assert!(home.files().is_empty());
    }

    #[test]
    fn a_download_that_does_not_match_leaves_the_old_one_working() {
        let home = Home::new("tampered").with_ours(OLD);
        // Same length, so only the checksum can tell.
        assert!(home.install(b"gitmoot bad").is_err());
        assert_eq!(std::fs::read(home.gitmoot()).unwrap(), OLD);
        assert_eq!(home.files(), [GITMOOT]);
        // Still ours: the next update can replace it.
        assert!(home.install(NEW).unwrap().is_some());
    }

    #[test]
    fn herdrup_is_linked_but_never_over_something_else() {
        let home = Home::new("link");
        let herdr = home.places.bin_dir.join("herdr");
        let herdrup = home.places.bin_dir.join("herdrup");
        std::fs::write(&herdr, b"herdr").unwrap();
        link_herdrup(&herdr).unwrap();
        assert_eq!(std::fs::read_link(&herdrup).unwrap(), Path::new("herdr"));
        link_herdrup(&herdr).unwrap();

        std::fs::remove_file(&herdrup).unwrap();
        std::fs::write(&herdrup, b"foreign").unwrap();
        link_herdrup(&herdr).unwrap();
        assert_eq!(std::fs::read(&herdrup).unwrap(), b"foreign");
    }

    #[test]
    fn with_messages_off_an_update_brings_the_name_but_no_gitmoot() {
        let home = Home::new("messages");
        let herdr = home.places.bin_dir.join("herdr");
        std::fs::write(&herdr, b"herdr").unwrap();
        // The smallest sign that it goes for Gitmoot: it reads its part.
        let unreadable = serde_json::json!({"gitmoot": 1});
        let said = |messages| {
            let mut said = Vec::new();
            complete_for(messages, &unreadable, &herdr, |line| said.push(line));
            said
        };
        assert!(said(false).is_empty());
        assert!(herdr.with_file_name("herdrup").exists());
        assert_eq!(said(true).len(), 1);
    }

    #[test]
    fn only_a_checksummed_gitmoot_release_is_taken_from_the_manifest() {
        let part = |url: &str, sha256: &str| {
            let mut part = serde_json::json!({"gitmoot": {"version": "v1.2.3", "assets": {}}});
            part["gitmoot"]["assets"][verify::platform_asset_key()] =
                serde_json::json!({"url": url, "sha256": sha256, "size": 7});
            part
        };
        let url = format!("{GITMOOT_RELEASE_ROOT}v1.2.3/gitmoot");
        let sha = "a".repeat(64);
        assert!(Gitmoot::from_manifest(&part(&url, &sha)).is_ok_and(|found| found.is_some()));
        assert!(Gitmoot::from_manifest(&part("https://example.com/gitmoot", &sha)).is_err());
        assert!(Gitmoot::from_manifest(&part(&url, "")).is_err());
        // Manifests from before this part existed.
        assert!(Gitmoot::from_manifest(&serde_json::Value::Null).is_ok_and(|none| none.is_none()));
    }
}
