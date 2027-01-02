#!/usr/bin/env python3
"""Install the published fork like a new user does, then let two agents write to each other.

Runs the public install line in an empty home, or puts an older release there and
updates it (--update-from TAG). A pretend AI answers the agents, so no account or
key is needed. Nothing outside the temporary home is touched.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

INSTALL_URL = "https://herdrup.app/install.sh"
INSTALL_LINE = f"curl -fsSL {INSTALL_URL} | sh"
MANIFEST_URL = "https://raw.githubusercontent.com/jerryfane/herdr/master/distribution/preview.json"
RELEASES_URL = "https://github.com/jerryfane/herdr/releases/download"
OMP_INSTALLER_URL = "https://omp.sh/install"


class Failed(Exception):
    pass


class PretendAI(http.server.ThreadingHTTPServer):
    """Answers every question with one word and keeps what it was asked."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), PretendAIHandler)
        self.asked: list[str] = []


class PretendAIHandler(http.server.BaseHTTPRequestHandler):
    server: PretendAI

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_POST(self) -> None:
        request = json.loads(self.rfile.read(int(self.headers["content-length"])))
        self.server.asked.append(json.dumps(request["messages"][-1].get("content")))
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for delta, reason in (({"role": "assistant", "content": "Fine."}, None), ({}, "stop")):
            chunk = {
                "id": "x",
                "object": "chat.completion.chunk",
                "model": request["model"],
                "choices": [{"index": 0, "delta": delta, "finish_reason": reason}],
            }
            self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


class Home:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.bin = path / ".local" / "bin"
        self.runtime = path / "r"
        self.runtime.mkdir(mode=0o700)

    def env(self, **extra: str) -> dict[str, str]:
        user = os.environ.get("USER", "root")
        return {
            "HOME": str(self.path),
            "USER": user,
            "LOGNAME": user,
            "SHELL": "/bin/bash",
            "TERM": "xterm-256color",
            "LANG": "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
            "XDG_RUNTIME_DIR": str(self.runtime),
            "PATH": f"{self.bin}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            **extra,
        }

    def run(self, *command: str, seconds: float = 60, **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            command,
            cwd=self.path,
            env=self.env(**extra),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=seconds,
            check=False,
        )

    def must(self, what: str, *command: str, seconds: float = 60, **extra: str) -> str:
        done = self.run(*command, seconds=seconds, **extra)
        if done.returncode != 0:
            raise Failed(f"{what} (exit {done.returncode}):\n{done.stdout[-3000:]}")
        return done.stdout

    def message(self, pane: str, *command: str) -> subprocess.CompletedProcess[str]:
        """`gitmoot message` as an agent in this pane runs it."""
        socket = str(self.path / ".config" / "herdr" / "herdr.sock")
        return self.run("gitmoot", "message", *command, HERDR_PANE_ID=pane, HERDR_SOCKET_PATH=socket)

    def agent(self, name: str) -> dict:
        try:
            return json.loads(self.run("herdr", "agent", "get", name).stdout)["result"]["agent"]
        except (json.JSONDecodeError, KeyError):
            return {}


def until(what: str, seconds: float, true, pause: float = 0.5) -> None:
    start = time.monotonic()
    while not true():
        if time.monotonic() - start > seconds:
            raise Failed(f"{what}: not within {seconds:.0f} s")
        time.sleep(pause)
    print(f"ok: {what} ({time.monotonic() - start:.1f} s)", flush=True)


def wait_for_release() -> dict:
    """Waits until the public files are those of this checkout, or of a later release.

    Each one is cached by itself for some minutes. Returns the public manifest.
    """
    ours = {
        INSTALL_URL: Path("install.sh").read_bytes(),
        MANIFEST_URL: Path("distribution/preview.json").read_bytes(),
        f"{MANIFEST_URL}.minisig": Path("distribution/preview.json.minisig").read_bytes(),
    }
    if os.environ.get("GITHUB_BASE_REF"):
        # A pull request may change the install script; the public one stays
        # as it is until the merge.
        del ours[INSTALL_URL]
    released = json.loads(ours[MANIFEST_URL])["commit_time"]
    manifest = {}

    def is_offered() -> bool:
        public = {}
        try:
            for url in ours:
                # The website refuses Python's own name.
                asked = urllib.request.Request(url, headers={"User-Agent": "herdrup-install-try"})
                with urllib.request.urlopen(asked, timeout=30) as answer:
                    public[url] = answer.read()
        except OSError as error:
            print(f"not yet: {error}", flush=True)
            return False
        manifest.update(json.loads(public[MANIFEST_URL]))
        return public == ours or manifest["commit_time"] > released

    until("the public files are there", 900, is_offered, pause=20)
    return manifest


def install(home: Home) -> None:
    for what in ("first install", "second install"):
        start = time.monotonic()
        home.must(what, "/bin/sh", "-c", INSTALL_LINE, seconds=900)
        print(f"ok: {what} ({time.monotonic() - start:.0f} s)", flush=True)


def own_omp(home: Home, version: str) -> None:
    line = f"curl -fsSL {OMP_INSTALLER_URL} | sh -s -- --binary --ref {version}"
    home.must("installing omp", "/bin/sh", "-c", line, seconds=900, PI_INSTALL_DIR=str(home.bin))
    (home.path / ".omp" / "agent" / "extensions").mkdir(parents=True)


def update(home: Home, tag: str) -> None:
    system = "macos" if sys.platform == "darwin" else "linux"
    machine = {"arm64": "aarch64"}.get(platform.machine(), platform.machine())
    home.bin.mkdir(parents=True, exist_ok=True)
    old = home.bin / "herdr"
    urllib.request.urlretrieve(f"{RELEASES_URL}/{tag}/herdr-{system}-{machine}", old)
    old.chmod(0o755)
    print("before:", home.must("the old version", "herdr", "--version").strip(), flush=True)
    print(home.must("the update", "herdr", "update", seconds=900), flush=True)
    home.must("the add-on for omp", "herdr", "integration", "install", "omp")


def set_up_pretend_ai(home: Home, port: int) -> None:
    config = home.path / ".omp" / "agent"
    config.mkdir(parents=True, exist_ok=True)
    (config / "config.yml").write_text("setupVersion: 3\nmodelRoles:\n  default: pretend/small-1\n")
    (config / "models.yml").write_text(
        "providers:\n"
        "  pretend:\n"
        f"    baseUrl: http://127.0.0.1:{port}/v1\n"
        "    apiKey: none\n"
        "    api: openai-completions\n"
        "    models:\n"
        "      - {id: small-1, name: Small, contextWindow: 100000, maxTokens: 4000}\n"
    )


def two_agents_write(home: Home, ai: PretendAI) -> None:
    panes = {}
    for name in ("anna", "bert"):
        folder = home.path / name
        folder.mkdir()
        created = home.must("a workspace", "herdr", "workspace", "create", "--cwd", str(folder))
        found = re.search(r'"pane_id":\s*"([^"]+)"', created)
        if found is None:
            raise Failed(f"no pane in: {created}")
        panes[name] = found.group(1)
        home.must(
            f"starting {name}",
            *("herdr", "agent", "start", name, "--kind", "omp"),
            *("--pane", panes[name], "--timeout", "120000"),
            seconds=150,
        )

    def ready() -> bool:
        reachable = home.message(panes["anna"], "peers").stdout
        return bool(re.search(r"^bert\s+omp\s+live", reachable, re.M)) and all(
            home.agent(name).get("agent_status") in ("idle", "done") for name in panes
        )

    until("both agents can get messages", 90, ready)

    for sender, receiver, text in (("anna", "bert", "ONE: hello"), ("bert", "anna", "TWO: hello back")):
        sent = home.message(panes[sender], "send", receiver, text)
        if sent.returncode != 0:
            raise Failed(f"{sender} could not write: {sent.stdout}")
        arrived = re.compile(rf"Message \d+ from {sender}: {text}")
        until(f"{sender} to {receiver}", 90, lambda: any(arrived.search(asked) for asked in ai.asked))
    time.sleep(5)
    for text in ("ONE: hello", "TWO: hello back"):
        times = sum(bool(re.search(rf"Message \d+ from \w+: {text}", asked)) for asked in ai.asked)
        if times != 1:
            raise Failed(f"{text!r} arrived {times} times")


def tell_why(home: Home) -> None:
    for what in ("status", "agent list"):
        print(f"--- herdr {what}\n{home.run('herdr', *what.split()).stdout[-3000:]}")
    for log in (home.path / "server.out", home.path / ".config" / "herdr" / "herdr-server.log"):
        if log.exists():
            print(f"--- {log.name}\n{log.read_text(errors='replace')[-5000:]}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update-from", metavar="TAG", help="put this release there first and update it")
    options = parser.parse_args()

    # Short, because a socket path may have about 100 characters on a Mac.
    home = Home(Path(tempfile.mkdtemp(prefix="herdrup-", dir="/tmp")).resolve())
    ai = PretendAI()
    threading.Thread(target=ai.serve_forever, daemon=True).start()
    server = None
    try:
        manifest = wait_for_release()
        build = manifest["build_id"]
        print(f"offered: {build}", flush=True)
        if options.update_from:
            # An update brings gitmoot; omp comes only with a new install, so
            # this user has one of their own already.
            own_omp(home, manifest["companions"]["omp"]["version"])
            update(home, options.update_from)
        else:
            install(home)
        set_up_pretend_ai(home, ai.server_address[1])
        with open(home.path / "server.out", "wb") as out:
            server = subprocess.Popen(
                [str(home.bin / "herdr"), "server"],
                cwd=home.path,
                env=home.env(),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=out,
                start_new_session=True,
            )
        until("the server answers", 30, lambda: home.run("herdr", "agent", "list").returncode == 0)
        until("gitmoot is there", 120, (home.bin / "gitmoot").exists)
        version = home.must("the version", "herdr", "--version").strip()
        if build not in version:
            raise Failed(f"installed {version}, but {build} is offered")
        two_agents_write(home, ai)
        print(f"PASSED on {sys.platform} {platform.machine()}: {version}")
        return 0
    except (Failed, OSError, subprocess.TimeoutExpired) as error:
        print(f"FAILED: {error}")
        if server is not None:
            tell_why(home)
        return 1
    finally:
        if (home.bin / "gitmoot").exists():
            home.run("gitmoot", "daemon", "stop")
        if server is not None:
            home.run("herdr", "server", "stop")
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
        ai.shutdown()
        # omp leaves a helper process of its own behind.
        subprocess.run(["pkill", "-KILL", "-f", f"{home.path}/"], check=False)
        shutil.rmtree(home.path, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
