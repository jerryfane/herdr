#!/bin/sh
# installed by herdr
# managed by herdr; reinstalling or updating the integration overwrites this file.
# add custom hooks beside this file instead of editing it.
# HERDR_INTEGRATION_ID=antigravity_cli
# HERDR_INTEGRATION_VERSION=5

# Session-only: this hook reports the Antigravity conversation, and the command
# that resumes it, so Herdr can resume the pane. Lifecycle state comes from
# Herdr's screen detection.

set -eu

# Antigravity CLI expects a JSON object on stdout and this hook never injects
# anything, so every exit path emits an empty object.
emit_and_exit() {
  printf '{}\n'
  exit 0
}

[ "${1:-}" = "session" ] || emit_and_exit
[ "${HERDR_ENV:-}" = "1" ] || emit_and_exit
[ -n "${HERDR_SOCKET_PATH:-}" ] || emit_and_exit
[ -n "${HERDR_PANE_ID:-}" ] || emit_and_exit
command -v python3 >/dev/null 2>&1 || emit_and_exit

python3 -c '
import json
import os
import re
import socket
import subprocess
import sys
import time
import unicodedata

# Launch flags that set how the session runs, so a resumed pane runs the same
# way, for example still without permission prompts. Flags that pick a
# conversation, a prompt, or print mode are left out.
KEEP_SWITCHES = {"dangerously-skip-permissions", "sandbox"}
KEEP_VALUES = {"agent", "effort", "mode", "model"}
SKIP_VALUES = {
    "add-dir", "conversation", "input-format", "json-schema", "log-file",
    "output-format", "print-timeout", "project", "r", "resume", "settings",
}
SAFE_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+=-]*\Z")
AGY_NAMES = {"agy", "agy.exe"}
INTERPRETERS = re.compile(r"(node|bun|deno|python3?|sh|bash|zsh)(\.exe)?\Z")

try:
    payload = json.load(sys.stdin)
except Exception:
    raise SystemExit(0)

if not isinstance(payload, dict):
    raise SystemExit(0)

def text(name):
    value = payload.get(name)
    return value if isinstance(value, str) and value else None

def process_argv(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            raw = handle.read()
        with open(f"/proc/{pid}/stat", "rb") as handle:
            stat = handle.read()
        argv = [arg.decode("utf-8", "replace") for arg in raw.rstrip(b"\0").split(b"\0")]
        return argv, int(stat[stat.rindex(b")") + 1:].split()[1])
    except (OSError, ValueError, IndexError):
        pass
    # Without procfs only the joined command line is available.
    try:
        out = subprocess.run(
            ["ps", "-ww", "-o", "ppid=", "-o", "args=", "-p", str(pid)],
            capture_output=True, text=True, timeout=2,
        ).stdout.split(None, 1)
        return out[1].split(), int(out[0])
    except Exception:
        return None, None

def agy_args(argv):
    if not argv:
        return None
    if os.path.basename(argv[0]) in AGY_NAMES:
        return argv[1:]
    # agy run as a script, for example `node /path/to/agy`.
    if len(argv) > 1 and INTERPRETERS.match(os.path.basename(argv[0])) \
            and os.path.basename(argv[1]) in AGY_NAMES:
        return argv[2:]
    return None

def launch_flags():
    pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            return []
        argv, parent = process_argv(pid)
        args = agy_args(argv)
        if args is not None:
            return session_flags(args)
        if parent is None:
            return []
        pid = parent
    return []

def session_flags(args):
    # Go flag syntax: one or two dashes, `--name=value` or `--name value`,
    # and parsing stops at the first argument that is not a flag.
    kept = []
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg in ("-", "--") or not arg.startswith("-"):
            break
        name, has_value, value = arg.lstrip("-").partition("=")
        if name in KEEP_SWITCHES:
            if not has_value:
                kept.append("--" + name)
            elif SAFE_VALUE.match(value):
                kept.append(f"--{name}={value}")
        elif name in KEEP_VALUES or name in SKIP_VALUES:
            if not has_value:
                if index >= len(args):
                    break
                value = args[index]
                index += 1
            if name in KEEP_VALUES and SAFE_VALUE.match(value):
                kept += ["--" + name, value]
    return kept

session_id = text("conversationId")
if session_id is None:
    raise SystemExit(0)

seq = time.time_ns()
params = {
    "pane_id": os.environ["HERDR_PANE_ID"],
    "source": "herdr:antigravity_cli",
    "agent": "agy",
    "seq": seq,
    "agent_session_id": session_id,
}

transcript_path = text("transcriptPath")
if transcript_path is not None:
    params["agent_session_path"] = transcript_path

# Herdr rejects the whole report when the command breaks its rules, so a
# conversation id it cannot carry leaves Herdr to its built-in command.
resume_argv = ["agy", *launch_flags(), "--conversation", session_id]
if (
    len(resume_argv) <= 64
    and sum(len(arg.encode()) for arg in resume_argv) <= 8192
    and not any(
        chr(39) in arg or any(unicodedata.category(ch) == "Cc" for ch in arg)
        for arg in resume_argv
    )
):
    params["resume_argv"] = resume_argv

request = json.dumps({
    "id": f"herdr:antigravity_cli:{seq}",
    "method": "pane.report_agent_session",
    "params": params,
})
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(0.5)
        client.connect(os.environ["HERDR_SOCKET_PATH"])
        client.sendall((request + "\n").encode())
        client.recv(4096)
except Exception:
    pass
' 2>/dev/null || true

emit_and_exit
