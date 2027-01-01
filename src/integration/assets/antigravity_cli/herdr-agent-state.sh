#!/bin/sh
# installed by herdr
# managed by herdr; reinstalling or updating the integration overwrites this file.
# add custom hooks beside this file instead of editing it.
# HERDR_INTEGRATION_ID=antigravity_cli
# HERDR_INTEGRATION_VERSION=8

# Session-only: `PreInvocation` reports the Antigravity conversation and the
# command that resumes it so Herdr can resume the pane; `SessionStart` injects
# the short reply-formatting hint once at the start of a new hosted session.
# Lifecycle state comes from Herdr's screen detection.

set -eu

# Antigravity CLI expects a JSON object on stdout, so every no-op exit path
# emits an empty object.
emit_and_exit() {
  printf '{}\n'
  exit 0
}

action="${1:-}"
case "$action" in
  session|session_start) ;;
  *) emit_and_exit ;;
esac
[ "${HERDR_ENV:-}" = "1" ] || emit_and_exit
[ -n "${HERDR_SOCKET_PATH:-}" ] || emit_and_exit
[ -n "${HERDR_PANE_ID:-}" ] || emit_and_exit
command -v python3 >/dev/null 2>&1 || emit_and_exit

HERDR_ACTION="$action" python3 -c '
import ctypes
import json
import os
import re
import socket
import struct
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
    "add-dir", "conversation", "i", "input-format", "json-schema", "log-file",
    "output-format", "p", "print", "print-timeout", "project", "prompt",
    "prompt-interactive", "r", "resume", "settings",
}
HEADLESS_FLAGS = {"p", "print", "prompt"}
SAFE_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+=-]*\Z")
AGY_NAMES = {"agy", "agy.exe"}
INTERPRETERS = re.compile(r"(node|bun|deno|python3?|sh|bash|zsh)(\.exe)?\Z")

def noop():
    print("{}")
    raise SystemExit(0)

try:
    payload = json.load(sys.stdin)
except Exception:
    noop()

if not isinstance(payload, dict):
    noop()

def text(name):
    value = payload.get(name)
    return value if isinstance(value, str) and value else None

def darwin_argv(pid):
    # sysctl KERN_PROCARGS2: argc, the executable path, padding, then argv.
    libc = ctypes.CDLL(None, use_errno=True)
    mib = (ctypes.c_int * 3)(1, 49, pid)
    size = ctypes.c_size_t(0)
    if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
        return None
    buf = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
        return None
    raw = buf.raw[:size.value]
    argc = struct.unpack_from("i", raw)[0]
    rest = raw[4:]
    start = rest.index(b"\0")
    while start < len(rest) and rest[start] == 0:
        start += 1
    parts = rest[start:].split(b"\0", argc)
    if argc < 1 or len(parts) <= argc:
        return None
    return [arg.decode("utf-8", "replace") for arg in parts[:argc]]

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
    # A joined command line loses argument boundaries, so only an exact argv
    # counts; without one no flags are carried over.
    if sys.platform != "darwin":
        return None, None
    try:
        argv = darwin_argv(pid)
        parent = int(subprocess.run(
            ["ps", "-o", "ppid=", "-p", str(pid)],
            capture_output=True, text=True, timeout=2,
        ).stdout)
        return argv, parent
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

# The raw args of the running agy, plus whether ancestor processes could be read.
def find_agy_args():
    pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            return None, True
        argv, parent = process_argv(pid)
        if argv is None:
            return None, False
        args = agy_args(argv)
        if args is not None:
            return args, True
        if parent is None:
            return None, False
        pid = parent
    return None, True

# The session flags of the running agy, or None when its argv cannot be found.
def launch_flags():
    args, _ = find_agy_args()
    return None if args is None else parse_agy_flags(args)[0]

def is_headless_agy():
    args, readable = find_agy_args()
    if not readable:
        return True
    if not args:
        return False
    return parse_agy_flags(args)[1]

def parse_agy_flags(args):
    # Go flag syntax: one or two dashes, `--name=value` or `--name value`,
    # and parsing stops at the first argument that is not a flag.
    kept = []
    headless = False
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg in ("-", "--") or not arg.startswith("-"):
            break
        name, has_value, value = arg.lstrip("-").partition("=")
        if name in HEADLESS_FLAGS:
            headless = True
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
    return kept, headless

session_id = text("conversationId")
if session_id is None:
    noop()

# A subagent runs inside the same agy process, so its invocations run this hook
# too, with its own conversationId and the pane'"'"'s conversation as
# rootConversationId. The pane keeps showing the root conversation, which is
# the one to resume.
root_id = text("rootConversationId")
if root_id is not None and root_id != session_id:
    noop()

if os.environ.get("HERDR_ACTION") == "session_start":
    reply_hint = "__HERDR_REPLY_HINT_JSON__"
    agent_messages_hint = "__HERDR_AGENT_MESSAGES_HINT_JSON__"
    want_reply_hint = (
        os.environ.get("HERDR_REPLY_HINT") != "0"
        and bool(reply_hint)
        and reply_hint != "__HERDR_REPLY_HINT_" + "JSON__"
    )
    want_messages_hint = (
        os.environ.get("HERDR_AGENT_MESSAGES") == "1"
        and not os.environ.get("GITMOOT_ORG_ROLE")
        and bool(agent_messages_hint)
        and agent_messages_hint != "__HERDR_AGENT_MESSAGES_HINT_" + "JSON__"
    )
    if (want_reply_hint or want_messages_hint) and not is_headless_agy():
        hints = []
        if want_reply_hint:
            hints.append(reply_hint)
        if want_messages_hint:
            hints.append(agent_messages_hint)
        print(json.dumps({
            "injectSteps": [
                {"systemMessage": {"systemMessage": "\n\n".join(hints)}},
            ],
        }))
        raise SystemExit(0)
    noop()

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

# Without the argv of agy the command is unknown, so it is left out rather than
# replacing one reported earlier. Herdr rejects the whole report when the
# command breaks its rules, so a conversation id it cannot carry is left out
# too; Herdr then uses its built-in command.
flags = launch_flags()
resume_argv = None if flags is None else ["agy", *flags, "--conversation", session_id]
if resume_argv is not None and (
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
print("{}")
' 2>/dev/null || emit_and_exit
