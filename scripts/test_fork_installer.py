from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "install.sh"
BUILD_ID = "2026-08-29-32b2b45b14c7"
TAG = f"preview-{BUILD_ID}"
MANIFEST_URL = "https://example.test/preview.json"
RELEASE_ROOT = "https://github.com/jerryfane/herdr/releases/download"
GITMOOT_VERSION = "v1.2.3"
GITMOOT_URL = (
    f"https://github.com/gitmoot/gitmoot/releases/download/{GITMOOT_VERSION}/gitmoot_linux_amd64"
)
GITMOOT_CONTENT = "new-gitmoot\n"
OMP_VERSION = "v19.9.1"
OMP_INSTALLER_URL = "https://omp.sh/install"
REQUIRED_COMMANDS = (
    "awk",
    "chmod",
    "cp",
    "id",
    "ln",
    "mkdir",
    "mktemp",
    "mv",
    "rm",
    "sh",
    "sha256sum",
    "stat",
)


@unittest.skipUnless(os.name == "posix", "the fork installer is a POSIX shell script")
class ForkInstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory(prefix="herdr-fork-installer-test-")
        self.root = Path(self.temp_dir.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.fake_bin = self.root / "fake-bin"
        self.fake_bin.mkdir()
        self.install_dir = self.home / "custom" / "bin"
        self.log = self.root / "commands.log"
        self.manifest = self.root / "preview.json"
        self.binary_content = b"new-herdr\n"

        for command in REQUIRED_COMMANDS:
            path = shutil.which(command)
            if path is None:
                self.fail(f"test host is missing required command: {command}")
            (self.fake_bin / command).symlink_to(path)

        self._write_executable(
            "uname",
            """#!/bin/sh
case "$1" in
    -s) printf '%s\n' "${FAKE_UNAME_SYSTEM:-Linux}" ;;
    -m) printf '%s\n' "${FAKE_UNAME_ARCH:-x86_64}" ;;
    *) exit 2 ;;
esac
""",
        )
        self._write_executable(
            "curl",
            """#!/bin/sh
output=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o)
            shift
            [ "$#" -gt 0 ] || exit 2
            output=$1
            ;;
        http://*|https://*) url=$1 ;;
    esac
    shift
done
[ -n "$output" ] && [ -n "$url" ] || exit 3
printf 'curl:%s\n' "$url" >> "$FAKE_LOG"
if [ "$url" = "$FAKE_MANIFEST_URL" ]; then
    [ "${FAKE_MANIFEST_FAIL:-0}" != 1 ] || exit 22
    cp "$FAKE_MANIFEST_PATH" "$output"
elif [ "$url" = "$FAKE_ASSET_URL" ]; then
    [ "${FAKE_DOWNLOAD_FAIL:-0}" != 1 ] || exit 22
    printf '%s' "$FAKE_BINARY_CONTENT" > "$output"
elif [ "$url" = "$FAKE_GITMOOT_URL" ]; then
    [ -n "${FAKE_GITMOOT_CONTENT:-}" ] || exit 22
    printf '%s' "$FAKE_GITMOOT_CONTENT" > "$output"
elif [ "$url" = "https://omp.sh/install" ]; then
    printf '%s' "$FAKE_OMP_INSTALLER" > "$output"
else
    exit 23
fi
""",
        )
        self._write_manifest()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _asset_url(self, target: str = "linux-x86_64") -> str:
        return f"{RELEASE_ROOT}/{TAG}/herdr-{target}"

    def _write_manifest(
        self,
        *,
        target: str = "linux-x86_64",
        url: str | None = None,
        sha256: str | None = None,
        build_id: str = BUILD_ID,
        tag: str = TAG,
        companions: dict | None = None,
    ) -> None:
        asset_url = url or self._asset_url(target)
        digest = sha256 or hashlib.sha256(self.binary_content).hexdigest()
        data = {
            "schema_version": 2,
            "channel": "preview",
            "base_version": "0.8.2",
            "build_id": build_id,
            "commit": "3" * 40,
            "commit_time": 1785542400,
            "assets": [target],
            "builds": {
                "2026-08-01-archived": {
                    "tag": "preview-2026-08-01-archived",
                    "assets": {
                        target: {
                            "url": (
                                f"{RELEASE_ROOT}/preview-2026-08-01-archived/"
                                f"herdr-{target}"
                            ),
                            "sha256": "0" * 64,
                        }
                    },
                },
                build_id: {
                    "tag": tag,
                    "commit": "3" * 40,
                    "commit_time": 1785542400,
                    "assets": {
                        target: {
                            "url": asset_url,
                            "sha256": digest,
                            "size": len(self.binary_content),
                        }
                    },
                },
            },
        }
        if companions is not None:
            data["companions"] = companions
        self.manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def _write_executable(self, name: str, content: str) -> None:
        path = self.fake_bin / name
        path.unlink(missing_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _run(
        self,
        *args: str,
        include_install_dir_on_path: bool = False,
        **overrides: str,
    ) -> subprocess.CompletedProcess[str]:
        path_parts = [str(self.fake_bin)]
        if include_install_dir_on_path:
            path_parts.insert(0, str(self.install_dir))
        env = {
            "HOME": str(self.home),
            "PATH": os.pathsep.join(path_parts),
            "FAKE_ASSET_URL": self._asset_url(),
            "FAKE_BINARY_CONTENT": self.binary_content.decode("utf-8"),
            "FAKE_GITMOOT_CONTENT": GITMOOT_CONTENT,
            "FAKE_GITMOOT_URL": GITMOOT_URL,
            "FAKE_LOG": str(self.log),
            # Like omp's own installer: it takes the version and the folder.
            "FAKE_OMP_INSTALLER": (
                'printf "omp-installer:%s\\n" "$*" >> "$FAKE_LOG"\n'
                'printf "new-omp\\n" > "$PI_INSTALL_DIR/omp"\n'
            ),
            "FAKE_MANIFEST_PATH": str(self.manifest),
            "FAKE_MANIFEST_URL": MANIFEST_URL,
            "HERDR_BIN_DIR": str(self.install_dir),
            "HERDR_MANIFEST_URL": MANIFEST_URL,
            "TMPDIR": str(self.root),
            **overrides,
        }
        return subprocess.run(
            ["/bin/sh", str(INSTALLER), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _installed_binary(self) -> Path:
        return self.install_dir / "herdr"

    def _command_log(self) -> str:
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def test_installs_current_verified_asset_without_a_source_toolchain(self) -> None:
        result = self._run(include_install_dir_on_path=True)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._installed_binary().read_bytes(), self.binary_content)
        self.assertIn(f"curl:{MANIFEST_URL}", self._command_log())
        self.assertIn(f"curl:{self._asset_url()}", self._command_log())
        self.assertNotIn("archived", self._command_log())
        self.assertIn(f"Installed {self._installed_binary()} from {TAG}", result.stdout)
        self.assertFalse(list(self.root.glob("herdr-fork-installer.*")))
        for source_tool in ("cargo", "git", "rustc", "rustup", "zig"):
            self.assertIsNone(shutil.which(source_tool, path=str(self.fake_bin)))

    def test_default_manifest_url_installs_from_fork_preview(self) -> None:
        # Exercise the default, not HERDR_MANIFEST_URL: an upstream sync once
        # replaced the committed preview manifest and broke real installs.
        fork_manifest = (
            "https://raw.githubusercontent.com/jerryfane/herdr/master/"
            "distribution/preview.json"
        )
        result = self._run(HERDR_MANIFEST_URL="", FAKE_MANIFEST_URL=fork_manifest)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._installed_binary().read_bytes(), self.binary_content)
        self.assertIn(f"curl:{fork_manifest}", self._command_log())

    def test_committed_manifest_serves_assets_the_installer_accepts(self) -> None:
        # An upstream sync overwrote distribution/preview.json with herdrdev's
        # copy on 2026-09-16: the file stayed valid JSON and its URLs stayed
        # reachable, so every existing check passed while install.sh refused
        # each asset and nobody could install. Pin the committed manifest to
        # the same contract the installer enforces at runtime.
        installer = INSTALLER.read_text(encoding="utf-8")
        match = re.search(r'^EXPECTED_RELEASE_ROOT="(.*)"$', installer, re.MULTILINE)
        self.assertIsNotNone(match, "install.sh no longer declares EXPECTED_RELEASE_ROOT")
        release_root = match.group(1)

        manifest = json.loads(
            (REPO_ROOT / "distribution" / "preview.json").read_text(encoding="utf-8")
        )
        build_id = manifest.get("build_id")
        build = manifest.get("builds", {}).get(build_id, {})
        self.assertTrue(
            build.get("tag"),
            f"build {build_id!r} has no release tag; install.sh cannot build an asset URL",
        )
        # install.sh reads builds[<build_id>].assets; the top-level assets map
        # is what the updater consumes. Both described herdrdev during the
        # outage, so pin both. Archived builds are excluded: they keep the URLs
        # they shipped with and the installer never selects them.
        checked = {
            f"builds[{build_id}].{name}": asset.get("url")
            for name, asset in build.get("assets", {}).items()
        }
        checked.update(
            {f"assets.{name}": asset.get("url") for name, asset in manifest["assets"].items()}
        )
        self.assertTrue(checked, "manifest exposes no asset urls to check")
        offenders = {
            where: url
            for where, url in checked.items()
            if not str(url).startswith(release_root)
        }
        self.assertEqual(
            offenders,
            {},
            f"committed manifest points at assets outside {release_root}",
        )

    def test_help_prints_usage_and_installs_nothing(self) -> None:
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                result = self._run(flag)

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Usage:", result.stdout)
                self.assertEqual(self._command_log(), "")
                self.assertFalse(self._installed_binary().exists())

    def test_unknown_argument_is_refused_before_download(self) -> None:
        result = self._run("--version")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown argument '--version'", result.stderr)
        self.assertEqual(self._command_log(), "")
        self.assertFalse(self._installed_binary().exists())

    def test_archived_asset_is_not_selected_for_current_build(self) -> None:
        result = self._run()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("preview-2026-08-01-archived", self._command_log())
        self.assertEqual(self._installed_binary().read_bytes(), self.binary_content)

    def test_checksum_mismatch_preserves_existing_binary(self) -> None:
        self.install_dir.mkdir(parents=True)
        self._installed_binary().write_text("working-herdr\n", encoding="utf-8")
        self._write_manifest(sha256="f" * 64)

        result = self._run()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum did not match", result.stderr)
        self.assertEqual(self._installed_binary().read_text(encoding="utf-8"), "working-herdr\n")

    def test_wrong_repository_url_fails_before_asset_download(self) -> None:
        wrong_url = f"https://github.com/herdrdev/herdr/releases/download/{TAG}/herdr-linux-x86_64"
        self._write_manifest(url=wrong_url)

        result = self._run()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not resolve to jerryfane/herdr", result.stderr)
        self.assertEqual(self._command_log(), f"curl:{MANIFEST_URL}\n")
        self.assertFalse(self._installed_binary().exists())

    def test_release_tag_path_injection_is_rejected_before_download(self) -> None:
        self._write_manifest(tag="preview-safe/../../other")

        result = self._run()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid release tag", result.stderr)
        self.assertEqual(self._command_log(), f"curl:{MANIFEST_URL}\n")

    def test_missing_target_fails_before_asset_download(self) -> None:
        self._write_manifest(target="linux-aarch64")

        result = self._run()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no binary for linux-x86_64", result.stderr)
        self.assertEqual(self._command_log(), f"curl:{MANIFEST_URL}\n")

    def test_malformed_checksum_is_rejected_before_download(self) -> None:
        self._write_manifest(sha256="g" * 64)

        result = self._run()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum is not hexadecimal", result.stderr)
        self.assertEqual(self._command_log(), f"curl:{MANIFEST_URL}\n")

    def test_manifest_download_failure_preserves_existing_binary(self) -> None:
        self.install_dir.mkdir(parents=True)
        self._installed_binary().write_text("working-herdr\n", encoding="utf-8")

        result = self._run(FAKE_MANIFEST_FAIL="1")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not download the fork preview manifest", result.stderr)
        self.assertEqual(self._installed_binary().read_text(encoding="utf-8"), "working-herdr\n")

    def test_asset_download_failure_preserves_existing_binary(self) -> None:
        self.install_dir.mkdir(parents=True)
        self._installed_binary().write_text("working-herdr\n", encoding="utf-8")

        result = self._run(FAKE_DOWNLOAD_FAIL="1")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("installed binary was not changed", result.stderr)
        self.assertEqual(self._installed_binary().read_text(encoding="utf-8"), "working-herdr\n")

    def test_failed_atomic_promotion_preserves_existing_binary(self) -> None:
        self.install_dir.mkdir(parents=True)
        self._installed_binary().write_text("working-herdr\n", encoding="utf-8")
        self._write_executable("mv", "#!/bin/sh\nexit 19\n")

        result = self._run()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not activate", result.stderr)
        self.assertEqual(self._installed_binary().read_text(encoding="utf-8"), "working-herdr\n")
        self.assertFalse(list(self.install_dir.glob(".herdr-install.*")))

    def test_install_directory_must_stay_below_home(self) -> None:
        outside_bin = self.root / "outside-home" / "bin"

        result = self._run(HERDR_BIN_DIR=str(outside_bin))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be an absolute path below HOME", result.stderr)
        self.assertFalse(outside_bin.exists())
        self.assertEqual(self._command_log(), "")

    def test_symlinked_install_directory_is_refused_before_download(self) -> None:
        outside_dir = self.root / "outside-home"
        outside_dir.mkdir()
        (self.home / "linked").symlink_to(outside_dir, target_is_directory=True)

        result = self._run(HERDR_BIN_DIR=str(self.home / "linked" / "bin"))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is a symlink; refusing to follow it", result.stderr)
        self.assertFalse((outside_dir / "bin").exists())
        self.assertEqual(self._command_log(), "")

    def test_repeat_run_is_idempotent_and_wrong_path_binary_is_reported(self) -> None:
        self._write_executable("herdr", "#!/bin/sh\nexit 0\n")
        first = self._run()
        second = self._run()

        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self._installed_binary().read_bytes(), self.binary_content)
        self.assertIn(f"currently resolves to {self.fake_bin / 'herdr'}", second.stdout)
        self.assertIn("installation directory to PATH", second.stdout)
        self.assertIn(str(self.install_dir), second.stdout)

    def test_darwin_arm64_selects_the_macos_aarch64_asset(self) -> None:
        target = "macos-aarch64"
        self._write_manifest(target=target)

        result = self._run(
            FAKE_ASSET_URL=self._asset_url(target),
            FAKE_UNAME_SYSTEM="Darwin",
            FAKE_UNAME_ARCH="arm64",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"curl:{self._asset_url(target)}", self._command_log())
        self.assertEqual(self._installed_binary().read_bytes(), self.binary_content)

    def test_darwin_uses_the_portable_stat_path(self) -> None:
        # The shim REFUSES `-c` - that is the point, it stands in for BSD stat and
        # proves the installer falls back to `-f`. Its delegation to the host's real
        # stat must not assume GNU syntax: on a macOS runner the real stat is itself
        # BSD, so `-c` fails there too and this test passed on Linux while failing on
        # macOS with "illegal option -- c".
        real_stat = shutil.which("stat")
        if real_stat is None:
            self.fail("test host is missing stat")
        self._write_executable(
            "stat",
            f"""#!/bin/sh
if [ "$1" = "-c" ]; then
    exit 1
fi
[ "$1" = "-f" ] || exit 2
case "$2" in
    %u) {real_stat} -c %u "$3" 2>/dev/null || {real_stat} -f %u "$3" ;;
    %Lp) {real_stat} -c %a "$3" 2>/dev/null || {real_stat} -f %Lp "$3" ;;
    *) exit 3 ;;
esac
""",
        )

        result = self._run()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self._installed_binary().is_file())

    def _publish_gitmoot(self) -> None:
        self._write_manifest(
            companions={
                "gitmoot": {
                    "version": GITMOOT_VERSION,
                    "assets": {
                        "linux-x86_64": {
                            "url": GITMOOT_URL,
                            "sha256": hashlib.sha256(GITMOOT_CONTENT.encode()).hexdigest(),
                            "size": len(GITMOOT_CONTENT),
                        }
                    },
                }
            }
        )

    def _gitmoot(self) -> Path:
        return self.install_dir / "gitmoot"

    def _marker(self) -> Path:
        return self.home / ".local" / "state" / "herdr" / "gitmoot.sha256"

    def _install_old_gitmoot_of_ours(self) -> None:
        self.install_dir.mkdir(parents=True)
        self._gitmoot().write_text("old-gitmoot\n", encoding="utf-8")
        self._marker().parent.mkdir(parents=True)
        digest = hashlib.sha256(b"old-gitmoot\n").hexdigest()
        self._marker().write_text(f"{digest}\n", encoding="utf-8")

    def _assert_herdr_installed(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._installed_binary().read_bytes(), self.binary_content)
        self.assertEqual(
            sorted(path.name for path in self.install_dir.glob(".*")), [], "left a temporary file"
        )

    def test_manifest_without_companions_installs_herdr_alone(self) -> None:
        result = self._run()

        self._assert_herdr_installed(result)
        self.assertFalse(self._gitmoot().exists())
        self.assertFalse(self._marker().exists())
        self.assertEqual(result.stderr, "")
        self.assertNotIn("itmoot", result.stdout)

    def test_gitmoot_is_installed_beside_herdr(self) -> None:
        self._publish_gitmoot()

        result = self._run()

        self._assert_herdr_installed(result)
        self.assertEqual(self._gitmoot().read_text(encoding="utf-8"), GITMOOT_CONTENT)
        self.assertEqual(self._gitmoot().stat().st_mode & 0o777, 0o755)
        self.assertEqual(
            self._marker().read_text(encoding="utf-8").split(),
            [hashlib.sha256(GITMOOT_CONTENT.encode()).hexdigest()],
        )

        # Again: the same version is not downloaded twice.
        self.log.unlink()
        self._assert_herdr_installed(self._run(include_install_dir_on_path=True))
        self.assertNotIn(GITMOOT_URL, self._command_log())

    def test_own_gitmoot_on_path_is_used_and_not_shadowed(self) -> None:
        self._publish_gitmoot()
        self._write_executable("gitmoot", "#!/bin/sh\n")

        result = self._run()

        self._assert_herdr_installed(result)
        self.assertFalse(self._gitmoot().exists())
        self.assertIn(f"Using your own Gitmoot at {self.fake_bin / 'gitmoot'}", result.stdout)
        self.assertNotIn(GITMOOT_URL, self._command_log())

    def test_own_gitmoot_in_the_install_folder_is_untouched(self) -> None:
        self._publish_gitmoot()
        self.install_dir.mkdir(parents=True)
        self._gitmoot().write_text("my-gitmoot\n", encoding="utf-8")

        self._assert_herdr_installed(self._run())
        self.assertEqual(self._gitmoot().read_text(encoding="utf-8"), "my-gitmoot\n")

    def test_our_old_gitmoot_is_replaced(self) -> None:
        self._publish_gitmoot()
        self._install_old_gitmoot_of_ours()

        self._assert_herdr_installed(self._run(include_install_dir_on_path=True))
        self.assertEqual(self._gitmoot().read_text(encoding="utf-8"), GITMOOT_CONTENT)
        self.assertEqual(
            self._marker().read_text(encoding="utf-8").split(),
            [hashlib.sha256(GITMOOT_CONTENT.encode()).hexdigest()],
        )

    def test_our_gitmoot_changed_by_the_user_is_untouched(self) -> None:
        self._publish_gitmoot()
        self._install_old_gitmoot_of_ours()
        self._gitmoot().write_text("my-build\n", encoding="utf-8")

        self._assert_herdr_installed(self._run())
        self.assertEqual(self._gitmoot().read_text(encoding="utf-8"), "my-build\n")

    def test_failed_gitmoot_download_leaves_herdr_installed(self) -> None:
        self._publish_gitmoot()
        for served, reason in (("tampered\n", "checksum did not match"), ("", "could not download")):
            with self.subTest(served=served):
                result = self._run(FAKE_GITMOOT_CONTENT=served)

                self._assert_herdr_installed(result)
                self.assertFalse(self._gitmoot().exists())
                self.assertFalse(self._marker().exists())
                self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                self.assertIn("Gitmoot was not installed", result.stderr)
                self.assertIn(reason, result.stderr)

    def test_herdrup_is_a_second_name_for_herdr(self) -> None:
        self._assert_herdr_installed(self._run())
        link = self.install_dir / "herdrup"
        self.assertEqual(os.readlink(link), "herdr")

        link.unlink()
        link.write_text("something else\n", encoding="utf-8")
        self._assert_herdr_installed(self._run())
        self.assertFalse(link.is_symlink())
        self.assertEqual(link.read_text(encoding="utf-8"), "something else\n")

    def _publish_omp(self) -> None:
        # The installed herdr and Gitmoot are scripts that log how they are run.
        self.binary_content = b'#!/bin/sh\nprintf "herdr:%s:%s\\n" "$PI_CODING_AGENT_DIR" "$*" >> "$FAKE_LOG"\n'
        self._write_executable(
            "gitmoot",
            '#!/bin/sh\nprintf "gitmoot:%s:%s\\n" "$PI_CODING_AGENT_DIR" "$*" >> "$FAKE_LOG"\n',
        )
        self._write_manifest(companions={"omp": {"version": OMP_VERSION}})

    def _assert_omp_connected(self) -> None:
        agent_dir = self.home / ".omp" / "agent"
        self.assertTrue(agent_dir.is_dir(), "herdr refuses to connect omp without its folder")
        # The variable would name Pi's folder too, which herdr refuses.
        self.assertIn("herdr::integration install omp", self._command_log())
        self.assertIn(f"gitmoot:{agent_dir}:plugin install omp", self._command_log())

    def test_omp_is_installed_in_the_pinned_version_and_connected(self) -> None:
        self._publish_omp()

        result = self._run()

        self._assert_herdr_installed(result)
        self.assertEqual((self.install_dir / "omp").read_text(encoding="utf-8"), "new-omp\n")
        self.assertIn(f"omp-installer:--binary --ref {OMP_VERSION}\n", self._command_log())
        self.assertIn("about 390 MB", result.stdout)
        self._assert_omp_connected()

    def test_existing_omp_is_connected_but_never_replaced(self) -> None:
        self._publish_omp()
        for place in (self.fake_bin, self.install_dir, self.home / ".bun" / "bin"):
            with self.subTest(place=place):
                self.log.unlink(missing_ok=True)
                place.mkdir(parents=True, exist_ok=True)
                own = place / "omp"
                own.write_text("my-omp\n", encoding="utf-8")
                own.chmod(0o755)

                self._assert_herdr_installed(self._run())

                self.assertEqual(own.read_text(encoding="utf-8"), "my-omp\n")
                self.assertNotIn(OMP_INSTALLER_URL, self._command_log())
                self._assert_omp_connected()
                own.unlink()
                self.assertFalse((self.install_dir / "omp").exists())

    def test_failed_omp_installer_leaves_herdr_installed(self) -> None:
        self._publish_omp()

        # It fails after the move, as on a system that lacks a library.
        result = self._run(
            FAKE_OMP_INSTALLER='echo broken > "$PI_INSTALL_DIR/omp"\necho "cannot start"\nexit 1\n'
        )

        self._assert_herdr_installed(result)
        self.assertEqual(result.stderr, "NOTE: omp was not installed: cannot start\n")
        self.assertFalse((self.install_dir / "omp").exists())
        self.assertNotIn("integration install", self._command_log())

    def test_omp_can_be_left_out(self) -> None:
        self._publish_omp()

        self._assert_herdr_installed(self._run(HERDRUP_NO_OMP="1"))
        self.assertFalse((self.install_dir / "omp").exists())
        self.assertNotIn(OMP_INSTALLER_URL, self._command_log())
        self.assertFalse((self.home / ".omp").exists())

    def test_own_omp_extensions_are_kept(self) -> None:
        self._publish_omp()
        extensions = self.home / ".omp" / "agent" / "extensions"
        extensions.mkdir(parents=True)
        (extensions / "herdr-omp-agent-state.ts").write_text("// mine\n", encoding="utf-8")
        (extensions / "00-gitmoot-inbox.ts").symlink_to(self.root / "elsewhere.ts")

        self._assert_herdr_installed(self._run())
        self.assertNotIn("integration install", self._command_log())
        self.assertNotIn("plugin install", self._command_log())

        # An earlier add-on of ours is brought up to date.
        (extensions / "herdr-omp-agent-state.ts").write_text(
            "// HERDR_INTEGRATION_ID=omp\n", encoding="utf-8"
        )
        self._assert_herdr_installed(self._run())
        self.assertIn("integration install omp", self._command_log())

    def _write_config(self, content: str, path: Path | None = None) -> Path:
        config_path = path or (self.home / ".config" / "herdr" / "config.toml")
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(content, encoding="utf-8")
        return config_path

    def test_gitmoot_is_skipped_when_agent_messages_are_disabled(self) -> None:
        self._publish_gitmoot()
        self._write_config("[agent_messages]\nenabled = false # off\n")

        result = self._run()

        self._assert_herdr_installed(result)
        self.assertFalse(self._gitmoot().exists())
        self.assertFalse(self._marker().exists())
        self.assertNotIn(GITMOOT_URL, self._command_log())

    def test_our_old_gitmoot_is_not_updated_when_agent_messages_are_disabled(self) -> None:
        self._publish_gitmoot()
        self._install_old_gitmoot_of_ours()
        self._write_config("[agent_messages]\nenabled = false\n")

        result = self._run(include_install_dir_on_path=True)

        self._assert_herdr_installed(result)
        self.assertEqual(self._gitmoot().read_text(encoding="utf-8"), "old-gitmoot\n")
        self.assertNotIn(GITMOOT_URL, self._command_log())

    def test_agent_messages_disabled_respects_config_paths_and_tolerates_odd_configs(self) -> None:
        self._publish_gitmoot()
        custom_config = self.home / "custom-config.toml"
        self._write_config("agent_messages.enabled = false\n", path=custom_config)

        result = self._run(HERDR_CONFIG_PATH=str(custom_config))
        self._assert_herdr_installed(result)
        self.assertFalse(self._gitmoot().exists())
        self.assertNotIn(GITMOOT_URL, self._command_log())

        # Unrelated sections or malformed config never fail and keep default (on).
        self._write_config("[other]\nenabled = false\nnot valid = [[\n", path=custom_config)
        result = self._run(HERDR_CONFIG_PATH=str(custom_config))
        self._assert_herdr_installed(result)
        self.assertEqual(self._gitmoot().read_text(encoding="utf-8"), GITMOOT_CONTENT)

    def test_agent_messages_are_off_in_every_common_spelling(self) -> None:
        self._publish_gitmoot()
        off = (
            "['agent_messages']\n'enabled' = false\n",
            '["agent_messages"]\r\n"enabled" = false # off\r\n',
            "\"agent_messages\" . 'enabled' = false\n",
            "agent_messages = { enabled = false }\n",
            'agent_messages = { manage_gitmoot = true, "enabled" = false }\n',
            "keys = [\n  ['a', 'b'],\n  ['c'],\n]\nagent_messages.enabled = false\n",
        )
        on = (
            "agent_messages = { enabled = true }\n",
            "agent_messages = { manage_gitmoot = false }\n",
            "[agent_messages.extra]\nenabled = false\n",
            "[other]\nagent_messages = { enabled = false }\n",
            "# agent_messages = { enabled = false }\n",
        )
        for config, installed in [(c, False) for c in off] + [(c, True) for c in on]:
            with self.subTest(config=config):
                self._gitmoot().unlink(missing_ok=True)
                self._write_config(config)
                self._assert_herdr_installed(self._run())
                self.assertEqual(self._gitmoot().exists(), installed)


if __name__ == "__main__":
    unittest.main()
