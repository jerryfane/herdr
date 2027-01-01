#!/bin/sh
# installed by herdr
# managed by herdr; reinstalling or updating the integration overwrites this file.
# add custom hooks beside this file instead of editing it.
# HERDR_INTEGRATION_ID=claude
# HERDR_INTEGRATION_VERSION=13

set -eu

action="${1:-}"
hook_input_file="$(mktemp "${TMPDIR:-/tmp}/herdr-claude-hook.XXXXXX")" || exit 0
trap 'rm -f "$hook_input_file"' EXIT HUP INT TERM
cat >"$hook_input_file" 2>/dev/null || true

case "$action" in
  session) ;;
  *) exit 0 ;;
esac

[ "${HERDR_ENV:-}" = "1" ] || exit 0
[ -n "${HERDR_SOCKET_PATH:-}" ] || exit 0
[ -n "${HERDR_PANE_ID:-}" ] || exit 0
command -v python3 >/dev/null 2>&1 || exit 0

HERDR_ACTION="$action" HERDR_HOOK_INPUT_FILE="$hook_input_file" python3 - <<'PY'
import ctypes
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time

source = "herdr:claude"
action = os.environ.get("HERDR_ACTION", "")
pane_id = os.environ.get("HERDR_PANE_ID")
socket_path = os.environ.get("HERDR_SOCKET_PATH")
hook_input_file = os.environ.get("HERDR_HOOK_INPUT_FILE")

if not pane_id or not socket_path:
    raise SystemExit(0)

hook_input = {}
if hook_input_file:
    try:
        with open(hook_input_file, encoding="utf-8") as handle:
            content = handle.read()
        if content.strip():
            hook_input = json.loads(content)
    except Exception:
        hook_input = {}

if "CURSOR_VERSION" in os.environ or "cursor_version" in hook_input:
    raise SystemExit(0)
hook_event_name = str(hook_input.get("hook_event_name") or "")
if hook_event_name != "SessionStart":
    raise SystemExit(0)
is_subagent = bool(hook_input.get("agent_id"))
if is_subagent:
    raise SystemExit(0)
request_id = f"{source}:{int(time.time() * 1000)}:{random.randrange(1_000_000):06d}"
report_seq = time.time_ns()
session_id = hook_input.get("session_id")
agent_session_id = session_id if isinstance(session_id, str) and session_id else None
transcript_path = hook_input.get("transcript_path")
agent_session_path = transcript_path if isinstance(transcript_path, str) and transcript_path else None
session_start_source = hook_input.get("source") if hook_event_name == "SessionStart" else None
if not isinstance(session_start_source, str) or not session_start_source:
    session_start_source = None
if agent_session_id:
    params = {
        "pane_id": pane_id,
        "source": source,
        "agent": "claude",
        "seq": report_seq,
        "agent_session_id": agent_session_id,
    }
    if agent_session_path:
        params["agent_session_path"] = agent_session_path
    if session_start_source:
        params["session_start_source"] = session_start_source
    request = {
        "id": request_id,
        "method": "pane.report_agent_session",
        "params": params,
    }
else:
    raise SystemExit(0)

try:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(0.5)
    client.connect(socket_path)
    client.sendall((json.dumps(request) + "\n").encode())
    try:
        client.recv(4096)
    except Exception:
        pass
    client.close()
except Exception:
    pass

CLAUDE_NAMES = {"claude", "claude.exe"}
INTERPRETERS = re.compile(r"(node|bun|deno|python3?|sh|bash|zsh)(\.exe)?\Z")
CLAUDE_VALUE_FLAGS = {
    "--agent",
    "--agents",
    "--append-system-prompt",
    "--append-system-prompt-file",
    "--autocompact",
    "--debug-file",
    "--effort",
    "--environment",
    "--fallback-model",
    "--input-format",
    "--json-schema",
    "--max-budget-usd",
    "--max-turns",
    "--model",
    "-n",
    "--name",
    "--output-format",
    "--permission-mode",
    "--permission-prompt-tool",
    "--plugin-dir",
    "-r",
    "--resume",
    "--session-id",
    "--setting-sources",
    "--settings",
    "--system-prompt",
    "--system-prompt-file",
    "--tools",
}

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

def claude_args(argv):
    if not argv:
        return None
    if os.path.basename(argv[0]) in CLAUDE_NAMES:
        return argv[1:]
    if len(argv) > 1 and INTERPRETERS.match(os.path.basename(argv[0])) \
            and os.path.basename(argv[1]) in CLAUDE_NAMES:
        return argv[2:]
    return None

def is_headless_helper():
    entrypoint = (os.environ.get("CLAUDE_CODE_ENTRYPOINT") or "").lower()
    if entrypoint.startswith("sdk"):
        return True
    pid = os.getppid()
    for _ in range(8):
        if pid <= 1:
            break
        argv, parent = process_argv(pid)
        if argv is None:
            return True
        args = claude_args(argv)
        if args is not None:
            index = 0
            while index < len(args):
                arg = args[index]
                index += 1
                if arg == "--":
                    break
                if arg in ("-p", "--print", "--bare") or arg.startswith("--print="):
                    return True
                if arg in CLAUDE_VALUE_FLAGS:
                    index += 1
            return False
        if parent is None:
            return True
        pid = parent
    return False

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
if (want_reply_hint or want_messages_hint) and not is_headless_helper():
    hints = []
    if want_reply_hint:
        hints.append(reply_hint)
    if want_messages_hint:
        hints.append(agent_messages_hint)
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": "\n\n".join(hints),
        }
    }))
PY
