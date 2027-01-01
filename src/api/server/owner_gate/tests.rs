use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::api::server::guest_gate::tests::{agent_sends, copy_ids, relay_remote, ConfigHome};
use crate::api::server::remote_gate::test_app::{
    ask, hang_up_after_reply, read_reply, start, Harness,
};
use crate::guest::owner::{remove_in, renew_in, test_principal, RemoveTarget};

const BROWSER: [u8; 32] = [0x42; 32];

/// Every API method and who may call it: `chat` (both scopes), `terminal`
/// (terminal scope only) or `-` (refused). A method missing here fails the
/// test, so each new method gets a decision.
const TABLE: &[(&str, &str)] = &[
    ("ping", "chat"),
    ("server.stop", "-"),
    ("server.live_handoff", "-"),
    ("server.reload_config", "-"),
    ("machine.status", "-"),
    ("server.staged_update", "-"),
    ("server.apply_staged_update", "-"),
    ("server.update_check", "terminal"),
    ("server.update_apply", "terminal"),
    ("server.update_status", "terminal"),
    ("server.ssh_agent.register", "-"),
    ("server.agent_manifests", "-"),
    ("server.reload_agent_manifests", "-"),
    ("notification.show", "-"),
    ("product_announcement.dismiss", "-"),
    ("release_notes.dismiss", "-"),
    ("command.invoke", "-"),
    ("notifications.register_device", "-"),
    ("notifications.unregister_device", "-"),
    ("notifications.register_activity", "-"),
    ("notifications.unregister_activity", "-"),
    ("notifications.status", "-"),
    ("gram.send", "-"),
    ("gram.post", "chat"),
    ("gram.list", "chat"),
    ("gram.grab", "-"),
    ("gram.mark_read", "chat"),
    ("gram.delete", "chat"),
    ("gram.upload_chunk", "chat"),
    ("gram.upload.discard", "chat"),
    ("gram.get_file", "chat"),
    ("gram.get_file_chunk", "chat"),
    ("gram.relay", "-"),
    ("gram.relay_status", "-"),
    ("guest.invite.create", "terminal"),
    ("guest.list", "terminal"),
    ("guest.revoke", "terminal"),
    ("guest.update", "terminal"),
    ("guest.remove_device", "terminal"),
    ("guest.audit", "terminal"),
    ("owner_access.info", "-"),
    ("owner_access.list", "-"),
    ("owner_access.add", "-"),
    ("owner_access.renew", "-"),
    ("owner_access.remove", "-"),
    // AI-app grants mint keys with agent access; like owner_access.*, no browser scope.
    ("mcp.grant.create", "-"),
    ("mcp.grant.update", "-"),
    ("mcp.grant.list", "-"),
    ("mcp.grant.revoke", "-"),
    // Owner browser is the owner reading gitmoot notes in chat.
    ("gitmoot.message.show", "chat"),
    ("pair.add_key", "-"),
    ("pair.keys.list", "-"),
    ("pair.keys.remove", "-"),
    ("guest.agent_groups.get", "-"),
    ("guest.agent_probe", "-"),
    ("guest.folder_agents", "-"),
    ("guest.folder_scoped", "-"),
    ("guest.folder_scope_check", "-"),
    ("client.window_title.set", "-"),
    ("client.window_title.clear", "-"),
    ("client_shell.surface.set", "-"),
    ("session.snapshot", "-"),
    ("workspace.create", "-"),
    ("workspace.list", "terminal"),
    ("workspace.get", "-"),
    ("workspace.focus", "-"),
    ("workspace.rename", "-"),
    ("workspace.move", "-"),
    ("workspace.move_block", "-"),
    ("workspace.report_metadata", "-"),
    ("workspace.close", "-"),
    ("worktree.list", "-"),
    ("worktree.create", "-"),
    ("worktree.open", "-"),
    ("worktree.remove", "-"),
    ("tab.create", "-"),
    ("tab.list", "terminal"),
    ("tab.get", "-"),
    ("tab.focus", "-"),
    ("tab.rename", "-"),
    ("tab.move", "-"),
    ("tab.close", "-"),
    ("agent.list", "chat"),
    ("agent.get", "chat"),
    ("agent.read", "chat"),
    ("agent.transcript", "chat"),
    ("agent.transcript.image", "chat"),
    ("agent.files", "chat"),
    ("agent.explain", "-"),
    ("fence.explain", "-"),
    ("agent.send_keys", "terminal"),
    ("agent.rename", "terminal"),
    ("agent.avatar.set", "terminal"),
    ("agent.avatar.get", "chat"),
    ("agent.groups.get", "chat"),
    ("agent.groups.set", "terminal"),
    ("agent.archive", "terminal"),
    ("agent.unarchive", "terminal"),
    ("agent.forget", "-"),
    ("agent.view.set", "-"),
    ("agent.view.clear", "-"),
    ("agent.focus", "-"),
    ("agent.start", "terminal"),
    ("agent.prompt", "chat"),
    ("agent.prompt_pinned", "-"),
    ("agent.wait", "-"),
    ("agent.answer", "chat"),
    ("agent.answer_form", "chat"),
    ("agent.dismiss_ask", "chat"),
    ("agent.commands.list", "chat"),
    ("agent.commands.run", "chat"),
    ("agent.restart", "terminal"),
    ("agent.transfer_session", "terminal"),
    ("agent.signin.options", "terminal"),
    ("agent.signin.start", "terminal"),
    ("agent.signin.submit", "terminal"),
    ("agent.signin.status", "terminal"),
    ("agent.signin.cancel", "terminal"),
    ("accounts.list", "terminal"),
    ("accounts.create", "terminal"),
    ("accounts.remove", "terminal"),
    ("agent.kinds", "terminal"),
    ("fs.list_dir", "terminal"),
    ("fs.read_file", "terminal"),
    ("fs.stat_file", "terminal"),
    ("fs.read_range", "terminal"),
    ("pane.split", "terminal"),
    ("pane.swap", "-"),
    ("pane.move", "-"),
    ("pane.zoom", "-"),
    ("pane.layout", "-"),
    ("pane.process_info", "terminal"),
    ("layout.export", "-"),
    ("layout.apply", "-"),
    ("layout.set_split_ratio", "-"),
    ("pane.neighbor", "-"),
    ("pane.edges", "-"),
    ("pane.focus_direction", "-"),
    ("pane.resize", "-"),
    ("pane.scroll", "-"),
    ("pane.clear", "-"),
    ("pane.edit_scrollback", "-"),
    ("pane.selection.read", "-"),
    ("pane.copy_motion", "-"),
    ("pane.copy_search", "-"),
    ("pane.set_pty_size", "chat"),
    ("pane.list", "terminal"),
    ("pane.current", "-"),
    ("pane.get", "terminal"),
    ("pane.turns", "-"),
    ("pane.focus", "-"),
    ("pane.input.set", "-"),
    ("pane.link.activate", "-"),
    ("pane.link.resolve", "-"),
    ("pane.rename", "terminal"),
    ("pane.send_text", "terminal"),
    ("pane.send_bracketed_text", "terminal"),
    ("pane.send_keys", "chat"),
    ("pane.send_input", "terminal"),
    ("pane.hibernate", "terminal"),
    ("pane.wake", "terminal"),
    ("pane.set_hibernate_pin", "terminal"),
    ("pane.show_tool", "-"),
    ("pane.read", "terminal"),
    ("pane.history", "chat"),
    ("pane.stream", "chat"),
    ("pane.stream.open", "-"),
    ("pane.stream.close", "-"),
    ("pane.pty_lease.release", "-"),
    ("pane.ask_lease.acquire", "-"),
    ("pane.ask_lease.release", "-"),
    ("pane.input.stream", "terminal"),
    ("pane.input.stream.open", "-"),
    ("gram.upload.stream", "-"),
    ("gram.upload.stream.open", "-"),
    ("fence.scoped", "-"),
    ("pane.report_agent", "-"),
    ("pane.report_agent_session", "-"),
    ("pane.report_metadata", "-"),
    ("pane.clear_agent_authority", "-"),
    ("pane.release_agent", "-"),
    ("pane.close", "terminal"),
    ("popup.close", "-"),
    ("events.subscribe", "chat"),
    ("events.wait", "-"),
    ("pane.wait_for_output", "-"),
    ("integration.list", "-"),
    ("integration.install", "-"),
    ("integration.uninstall", "-"),
    ("plugin.link", "-"),
    ("plugin.list", "-"),
    ("plugin.unlink", "-"),
    ("plugin.enable", "-"),
    ("plugin.disable", "-"),
    ("plugin.action.list", "-"),
    ("plugin.action.invoke", "-"),
    ("plugin.log.list", "-"),
    ("plugin.pane.open", "-"),
    ("plugin.pane.focus", "-"),
    ("plugin.pane.close", "-"),
    ("pane.report_agent_control", "-"),
    ("pane.report_agent_prompt", "-"),
    ("pane.report_agent_heartbeat", "-"),
    ("agent.topics.list", "chat"),
    ("agent.topics.new", "chat"),
    ("agent.topics.send", "chat"),
    ("agent.topics.close", "chat"),
    ("agent.topics.reopen", "chat"),
    ("agent.topics.rename", "chat"),
    ("agent.topics.set_enabled", "chat"),
    ("agent.topics.accept_suggestion", "chat"),
    ("agent.topics.dismiss_suggestion", "chat"),
    ("agent.topics.organise", "chat"),
    ("prompt_log.list", "chat"),
    ("prompt_log.mark_read", "chat"),
    ("site.list", "chat"),
    ("site.http", "chat"),
    ("site.http.stream", "chat"),
    ("site.ws.open", "chat"),
    ("site.close", "chat"),
    ("site.open_port", "terminal"),
    ("site.pane_query", "-"),
];

#[test]
fn every_method_is_allowed_or_refused_per_scope_as_the_table_says() {
    let operations: std::collections::BTreeSet<&str> = Method::OPERATIONS
        .iter()
        .map(|operation| operation.name)
        .collect();
    let listed: std::collections::BTreeSet<&str> = TABLE.iter().map(|(name, _)| *name).collect();
    assert_eq!(TABLE.len(), listed.len(), "a method is listed twice");
    let missing: Vec<_> = operations.difference(&listed).collect();
    assert!(missing.is_empty(), "decide for these methods: {missing:?}");
    let unknown: Vec<_> = listed.difference(&operations).collect();
    assert!(unknown.is_empty(), "not API methods: {unknown:?}");
    for (name, who) in TABLE {
        let (chat, terminal) = match *who {
            "chat" => (true, true),
            "terminal" => (false, true),
            "-" => (false, false),
            other => panic!("{name}: {other}"),
        };
        assert_eq!(allowed(name, OwnerScope::Chat), chat, "{name} for chat");
        assert_eq!(
            allowed(name, OwnerScope::Terminal),
            terminal,
            "{name} for terminal"
        );
    }
}

#[test]
fn targets_naming_a_federation_peer_are_spotted_anywhere_in_the_params() {
    let method = |json: Value| serde_json::from_value::<Request>(json).unwrap().method;
    for request in [
        json!({"id": "1", "method": "agent.get", "params": {"target": "studio/builder"}}),
        json!({"id": "1", "method": "pane.send_text", "params": {"pane_id": "studio/w1:p1", "text": "x"}}),
        json!({"id": "1", "method": "tab.list", "params": {"workspace_id": "studio/w1"}}),
        json!({"id": "1", "method": "gram.post", "params": {"text": "x", "to": "studio/builder"}}),
        json!({"id": "1", "method": "events.subscribe", "params": {"subscriptions": [{"type": "pane.agent_status_changed", "pane_id": "studio/w1:p1"}]}}),
    ] {
        assert!(names_remote(&method(request.clone())), "{request}");
    }
    for request in [
        json!({"id": "1", "method": "agent.get", "params": {"target": "builder"}}),
        json!({"id": "1", "method": "agent.prompt", "params": {"target": "w1:p1", "text": "a/b and c/d"}}),
    ] {
        assert!(!names_remote(&method(request.clone())), "{request}");
    }
}

/// One owner browser connection: the first request, then each reply.
fn open(
    harness: &Harness,
    owner: OwnerPrincipal,
    request: Value,
) -> (BufReader<UnixStream>, JoinHandle<()>) {
    let (mut client, server) = UnixStream::pair().unwrap();
    let context = remote_gate::ServerContext {
        api_tx: harness.api_tx.clone(),
        event_hub: harness.event_hub.clone(),
        running: Arc::clone(&harness.running),
        direct_input: crate::api::input_registry::DirectInputRegistry::new(),
    };
    let handle = std::thread::spawn(move || {
        let _ = serve_owner_with(&context, owner, server);
    });
    writeln!(client, "{request}").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (BufReader::new(client), handle)
}

fn code(reply: &Value) -> &str {
    reply["error"]["code"].as_str().unwrap_or("<success>")
}

fn owner(harness: &Harness, scope: OwnerScope) -> OwnerPrincipal {
    test_principal(&harness.dir.0, BROWSER, scope)
}

/// Sends each request on one connection and returns each reply's code.
fn codes(harness: &Harness, scope: OwnerScope, requests: &[Value]) -> Vec<String> {
    let (first, rest) = requests.split_first().unwrap();
    let (mut reader, handle) = open(harness, owner(harness, scope), first.clone());
    let mut codes = vec![code(&read_reply(&mut reader).unwrap()).to_owned()];
    for request in rest {
        codes.push(code(&ask(&mut reader, request.clone())).to_owned());
    }
    hang_up_after_reply(reader.get_ref());
    handle.join().unwrap();
    codes
}

#[test]
fn chat_scope_never_types_into_a_terminal_and_reaches_agents_only() {
    let harness = start("owner-chat");
    let pane = harness.pane_ids[0].clone();
    let requests = [
        json!({"id": "1", "method": "pane.send_text", "params": {"pane_id": pane, "text": "rm -rf ~\n"}}),
        json!({"id": "2", "method": "pane.send_keys", "params": {"pane_id": pane, "keys": ["a"]}}),
        // The agent is idle, not waiting on a menu.
        json!({"id": "3", "method": "pane.send_keys", "params": {"pane_id": pane, "keys": ["Enter"]}}),
        json!({"id": "4", "method": "pane.list", "params": {}}),
        json!({"id": "5", "method": "pane.input.stream", "params": {"pane_id": pane}}),
        json!({"id": "6", "method": "agent.send_keys", "params": {"target": "llm-opt", "keys": ["a"]}}),
        json!({"id": "7", "method": "events.subscribe", "params": {"subscriptions": [{"type": "pane.created"}]}}),
        // A focused pane may be a shell.
        json!({"id": "8", "method": "pane.set_pty_size", "params": {"cols": 80, "rows": 24}}),
        json!({"id": "8b", "method": "pane.send_bracketed_text", "params": {"pane_id": pane, "text": "rm -rf ~\n"}}),
        json!({"id": "9", "method": "agent.get", "params": {"target": "llm-opt"}}),
    ];
    let codes = codes(&harness, OwnerScope::Chat, &requests);
    let refused = vec!["owner_forbidden".to_owned(); 9];
    assert_eq!(codes[..9], refused[..], "{codes:?}");
    assert_eq!(codes[9], "<success>", "a local agent is reachable");
    assert!(harness.pty_text(0, Duration::from_millis(200)).is_empty());

    // Prompts arrive as the owner's own, unlabeled, and start the owner's
    // turn even though the browser sent no `input_source`.
    let (mut reader, handle) = open(
        &harness,
        owner(&harness, OwnerScope::Chat),
        json!({"id": "p", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "hello"}}),
    );
    let reply = read_reply(&mut reader).unwrap();
    assert_eq!(code(&reply), "<success>", "{reply}");
    hang_up_after_reply(reader.get_ref());
    handle.join().unwrap();
    let typed = harness.pty_text(0, Duration::from_millis(500));
    assert!(typed.contains("hello"), "{typed:?}");
    assert!(!typed.contains("via HerdrUp"), "{typed:?}");
    assert_eq!(
        harness.granted_turn_origin(),
        (
            Some(crate::terminal::TurnOrigin::Mine),
            vec![crate::terminal::TurnOrigin::Mine]
        ),
        "an owner-browser prompt is the owner's, and its transcript turn is marked `mine`"
    );
}

#[test]
fn terminal_scope_types_into_any_local_pane() {
    let harness = start("owner-terminal");
    let codes = codes(
        &harness,
        OwnerScope::Terminal,
        &[
            json!({"id": "1", "method": "pane.send_text", "params": {"pane_id": harness.pane_ids[1], "text": "ls"}}),
            json!({"id": "2", "method": "pane.list", "params": {}}),
            json!({"id": "3", "method": "workspace.list", "params": {}}),
        ],
    );
    assert_eq!(codes, ["<success>"; 3], "{codes:?}");
    assert!(harness
        .pty_text(1, Duration::from_millis(500))
        .contains("ls"));
}

#[test]
fn both_scopes_refuse_peers_grants_server_and_forged_gram_and_stay_open() {
    let harness = start("owner-forbidden");
    for scope in [OwnerScope::Chat, OwnerScope::Terminal] {
        let requests = [
            json!({"id": "1", "method": "agent.get", "params": {"target": "studio/builder"}}),
            json!({"id": "2", "method": "pane.stream", "params": {"pane_id": "studio/w1:p1"}}),
            json!({"id": "3", "method": "guest.list", "params": {"machine": "studio"}}),
            json!({"id": "4", "method": "owner_access.list", "params": {}}),
            json!({"id": "5", "method": "owner_access.add", "params": {"device_pub": "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI", "device_name": "x", "ttl_secs": 3600, "account_statement": "a.b.c", "approved_by": "x"}}),
            json!({"id": "6", "method": "gram.send", "params": {"text": "x", "from": "llm-opt"}}),
            json!({"id": "7", "method": "server.stop", "params": {}}),
            json!({"id": "8", "method": "plugin.list", "params": {}}),
            json!({"id": "9", "method": "ping", "params": {}}),
        ];
        let codes = codes(&harness, scope, &requests);
        let refused = vec!["owner_forbidden".to_owned(); 8];
        assert_eq!(codes[..8], refused[..], "{scope:?}: {codes:?}");
        assert_eq!(codes[8], "<success>", "{scope:?}: the session stayed open");
    }
    let denied = crate::guest::audit::read(&harness.dir.0, None, None, 500)
        .unwrap()
        .iter()
        .filter(|entry| entry.event == GuestAuditEvent::OwnerDenied)
        .count();
    assert!(denied > 0, "refusals are audited");
}

#[test]
fn ping_reports_the_owner_protocol_and_scope_but_not_the_owners_capabilities() {
    let harness = start("owner-ping");
    for (scope, input_stream) in [(OwnerScope::Chat, false), (OwnerScope::Terminal, true)] {
        let (mut reader, handle) = open(
            &harness,
            owner(&harness, scope),
            json!({"id": "1", "method": "ping", "params": {}}),
        );
        let pong = read_reply(&mut reader).unwrap();
        hang_up_after_reply(reader.get_ref());
        handle.join().unwrap();
        let capabilities = &pong["result"]["capabilities"];
        assert_eq!(capabilities["owner"], 2, "{pong}");
        assert_eq!(capabilities["owner_scope"], json!(scope), "{pong}");
        assert_eq!(capabilities["agent_transcript"], true, "{pong}");
        assert_eq!(capabilities["agent_topic_suggestions"], true, "{pong}");
        assert_eq!(capabilities["owner_browser_origin"], true, "{pong}");
        assert_eq!(capabilities["transcript_owner_origin"], true, "{pong}");
        assert_eq!(capabilities["transcript_origin_updates"], true, "{pong}");
        assert_eq!(capabilities["agent_read_recent_unwrapped"], true, "{pong}");
        assert_eq!(
            capabilities.get("server_update").is_some(),
            input_stream,
            "{pong}"
        );
        assert!(
            capabilities.get("ssh_agent_registration").is_none(),
            "{pong}"
        );
        assert_eq!(
            capabilities.get("pane_input_stream").is_some(),
            input_stream,
            "{pong}"
        );
        assert_eq!(
            capabilities.get("pane_send_text_bracketed").is_some(),
            input_stream,
            "{pong}"
        );
        assert_eq!(
            capabilities.get("pane_send_bracketed_text").is_some(),
            input_stream,
            "{pong}"
        );
    }
}

/// The web owner page's "Copy recent" (`recent_unwrapped`) and its topic
/// suggestion and Organise actions reach a local agent in chat scope; they
/// may fail in the app (no topics control here), never at the gate.
#[test]
fn chat_scope_copies_recent_and_acts_on_topic_suggestions() {
    let harness = start("owner-chat-web");
    let target = harness.pane_ids[0].clone();
    let requests = [
        json!({"id": "1", "method": "agent.read", "params": {"target": target, "source": "recent_unwrapped"}}),
        json!({"id": "2", "method": "agent.topics.accept_suggestion", "params": {"target": target, "suggestion_id": "s1"}}),
        json!({"id": "3", "method": "agent.topics.dismiss_suggestion", "params": {"target": target, "suggestion_id": "s1"}}),
        json!({"id": "4", "method": "agent.topics.organise", "params": {"target": target}}),
    ];
    let replies = codes(&harness, OwnerScope::Chat, &requests);
    assert_eq!(replies[0], "<success>", "{replies:?}");
    for (request, code) in requests.iter().zip(&replies) {
        assert_ne!(code, "owner_forbidden", "{request}");
    }
    // Still local only, and reads are still capped rather than refused.
    let more = codes(
        &harness,
        OwnerScope::Chat,
        &[
            json!({"id": "5", "method": "agent.topics.organise", "params": {"target": "studio/builder"}}),
            json!({"id": "6", "method": "agent.read", "params": {"target": target, "source": "recent_unwrapped", "lines": 5000}}),
        ],
    );
    assert_eq!(more, ["owner_forbidden", "<success>"], "{more:?}");
}

/// Terminal scope may ask `pane.send_text` for a bracketed paste: the param
/// reaches the app, which refuses and writes nothing while the program has
/// bracketed paste off, and wraps the text once it turned it on.
#[test]
fn terminal_scope_sends_bracketed_text() {
    let harness = start("owner-bracketed");
    let pane = harness.pane_ids[0].clone();
    let send = json!({"id": "1", "method": "pane.send_text", "params": {"pane_id": pane, "text": "echo one\necho two\n", "bracketed": true}});

    let replies = codes(&harness, OwnerScope::Terminal, std::slice::from_ref(&send));
    assert_eq!(replies, ["bracketed_paste_unavailable"], "{replies:?}");
    assert_eq!(harness.pty_text(0, Duration::from_millis(200)), "");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut crate::app::App| {
            let workspace = &app.state.workspaces[0];
            workspace.test_runtimes[&workspace.tabs[0].root_pane]
                .test_process_pty_bytes(b"\x1b[?2004h");
            let _ = done_tx.send(());
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let replies = codes(&harness, OwnerScope::Terminal, &[send]);
    assert_eq!(replies, ["<success>"], "{replies:?}");
    assert_eq!(
        harness.pty_text(0, Duration::from_millis(500)),
        "\x1b[200~echo one\necho two\n\x1b[201~"
    );
}

/// Terminal scope may call `pane.send_bracketed_text`, exactly like a
/// bracketed `pane.send_text`: refused, writing nothing, while the program
/// has bracketed paste off, and wrapped once it turned it on.
#[test]
fn terminal_scope_sends_bracketed_text_method() {
    let harness = start("owner-bracketed-method");
    let pane = harness.pane_ids[0].clone();
    let send = json!({"id": "1", "method": "pane.send_bracketed_text", "params": {"pane_id": pane, "text": "echo one\necho two\n"}});

    let replies = codes(&harness, OwnerScope::Terminal, std::slice::from_ref(&send));
    assert_eq!(replies, ["bracketed_paste_unavailable"], "{replies:?}");
    assert_eq!(harness.pty_text(0, Duration::from_millis(200)), "");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut crate::app::App| {
            let workspace = &app.state.workspaces[0];
            workspace.test_runtimes[&workspace.tabs[0].root_pane]
                .test_process_pty_bytes(b"\x1b[?2004h");
            let _ = done_tx.send(());
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let replies = codes(&harness, OwnerScope::Terminal, &[send]);
    assert_eq!(replies, ["<success>"], "{replies:?}");
    assert_eq!(
        harness.pty_text(0, Duration::from_millis(500)),
        "\x1b[200~echo one\necho two\n\x1b[201~"
    );
}

#[test]
fn a_removed_grant_ends_its_stream_and_refuses_the_next_request() {
    let harness = start("owner-removed");
    let principal = owner(&harness, OwnerScope::Terminal);
    let grant_id = principal.grant_id.clone();
    let (mut reader, handle) = open(
        &harness,
        principal,
        json!({"id": "s", "method": "pane.stream", "params": {"pane_id": harness.pane_ids[0]}}),
    );
    let started = read_reply(&mut reader).unwrap();
    assert_eq!(code(&started), "<success>", "{started}");
    remove_in(&harness.dir.0, RemoveTarget::Grant(&grant_id), now_ms()).unwrap();
    let ended = reader
        .by_ref()
        .lines()
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
        .find(|line| line.get("error").is_some())
        .expect("the stream ends with an error line");
    assert_eq!(code(&ended), "owner_not_granted", "{ended}");
    handle.join().unwrap();

    // A connection the grant's removal did not reach (another process wrote
    // the store) is refused at its next request.
    let principal = owner(&harness, OwnerScope::Chat);
    let grant_id = principal.grant_id.clone();
    let (mut reader, handle) = open(
        &harness,
        principal,
        json!({"id": "1", "method": "ping", "params": {}}),
    );
    assert_eq!(code(&read_reply(&mut reader).unwrap()), "<success>");
    crate::guest::store::update_store(&harness.dir.0, |store| {
        for grant in &mut store.owners {
            if grant.grant_id == grant_id {
                grant.revoked = true;
            }
        }
        ((), true)
    })
    .unwrap();
    let refused = ask(
        &mut reader,
        json!({"id": "2", "method": "ping", "params": {}}),
    );
    assert_eq!(code(&refused), "owner_not_granted", "{refused}");
    assert_eq!(read_reply(&mut reader), None, "the session ended");
    handle.join().unwrap();
}

#[test]
fn an_expired_grant_is_refused_and_chat_events_are_limited_to_agent_kinds() {
    let harness = start("owner-expired");
    let principal = owner(&harness, OwnerScope::Chat);
    let grant_id = principal.grant_id.clone();
    let (mut reader, handle) = open(
        &harness,
        principal,
        json!({"id": "1", "method": "events.subscribe", "params": {"subscriptions": [{"type": "pane.agent_status_changed"}]}}),
    );
    let started = read_reply(&mut reader).unwrap();
    assert_eq!(
        started["result"]["type"], "subscription_started",
        "{started}"
    );
    crate::guest::store::update_store(&harness.dir.0, |store| {
        for grant in &mut store.owners {
            if grant.grant_id == grant_id {
                grant.expires_ms = now_ms() - 1;
            }
        }
        ((), true)
    })
    .unwrap();
    let ended = reader
        .by_ref()
        .lines()
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
        .find(|line| line.get("error").is_some())
        .expect("the subscription ends with an error line");
    assert_eq!(code(&ended), "owner_expired", "{ended}");
    handle.join().unwrap();
}

#[test]
fn chat_scope_sends_menu_keys_only_while_an_agent_waits_on_a_menu() {
    let harness = start("owner-menu");
    harness.with_granted_terminal(|terminal| {
        terminal.set_detected_state(
            Some(crate::detect::Agent::Pi),
            crate::detect::AgentState::Blocked,
        );
    });
    let pane = harness.pane_ids[0].clone();
    let keys = |keys: Value| json!({"id": "k", "method": "pane.send_keys", "params": {"pane_id": pane, "keys": keys}});
    let codes = codes(
        &harness,
        OwnerScope::Chat,
        &[
            keys(json!(["a"])),
            keys(json!(["ctrl+c"])),
            keys(json!(["enter", "down"])),
            keys(json!(["down", "enter"])),
        ],
    );
    assert_eq!(
        codes,
        [
            "owner_forbidden",
            "owner_forbidden",
            "owner_forbidden",
            "<success>"
        ],
        "{codes:?}"
    );
    let typed = harness.pty_text(0, Duration::from_millis(500));
    assert!(
        !typed.contains('a') && !typed.contains('\u{3}'),
        "{typed:?}"
    );
    assert!(typed.contains('\r'), "{typed:?}");
    // The menu path keeps the gate's owner stamp: the choice is the owner's
    // own input (an unstamped write would leave no owner turn here).
    assert_eq!(
        harness.granted_turn_origin().0,
        Some(crate::terminal::TurnOrigin::Mine)
    );
}

/// The first error line the server sends, skipping stream frames.
fn ending_error(reader: &mut BufReader<UnixStream>) -> Value {
    reader
        .by_ref()
        .lines()
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
        .find(|line| line.get("error").is_some())
        .expect("the stream ends with an error line")
}

/// P2: after a committing menu key the agent's menu may be gone, so chat
/// refuses further keys until detection sees the agent's state change;
/// otherwise a second `y` or Enter lands in the pane's shell.
#[test]
fn chat_menu_keys_stop_after_a_commit_until_the_agent_changes_state() {
    let harness = start("owner-menu-commit");
    harness.with_granted_terminal(|terminal| {
        terminal.set_detected_state(
            Some(crate::detect::Agent::Pi),
            crate::detect::AgentState::Blocked,
        );
    });
    let pane = harness.pane_ids[0].clone();
    let keys = |keys: Value| json!({"id": "k", "method": "pane.send_keys", "params": {"pane_id": pane, "keys": keys}});
    let first = codes(
        &harness,
        OwnerScope::Chat,
        &[
            keys(json!(["enter"])),
            keys(json!(["y"])),
            keys(json!(["enter"])),
        ],
    );
    assert_eq!(
        first,
        ["<success>", "owner_forbidden", "owner_forbidden"],
        "{first:?}"
    );
    let typed = harness.pty_text(0, Duration::from_millis(500));
    assert_eq!(typed.matches('\r').count(), 1, "{typed:?}");
    assert!(!typed.contains('y'), "{typed:?}");
    // A new menu (detection saw the agent change state) takes keys again.
    harness.with_granted_terminal(|terminal| {
        let next = terminal.last_agent_state_change_seq.unwrap_or(0) + 1;
        terminal.last_agent_state_change_seq = Some(next);
    });
    let again = codes(&harness, OwnerScope::Chat, &[keys(json!(["enter"]))]);
    assert_eq!(again, ["<success>"], "{again:?}");
}

/// P2: renewing a grant with a narrower scope ends the streams it opened
/// under the wider one: a terminal input stream must not keep typing, and a
/// subscription must not keep every event kind.
#[test]
fn a_scope_change_ends_open_input_streams_and_subscriptions() {
    let harness = start("owner-scope-change");
    let principal = owner(&harness, OwnerScope::Terminal);
    let grant_id = principal.grant_id.clone();
    let (mut input, input_handle) = open(
        &harness,
        principal,
        json!({"id": "i", "method": "pane.input.stream", "params": {"pane_id": harness.pane_ids[1]}}),
    );
    let opened = read_reply(&mut input).unwrap();
    assert_eq!(code(&opened), "<success>", "{opened}");
    let (mut events, events_handle) = open(
        &harness,
        owner(&harness, OwnerScope::Terminal),
        json!({"id": "e", "method": "events.subscribe", "params": {"subscriptions": [{"type": "pane.created"}]}}),
    );
    assert_eq!(
        read_reply(&mut events).unwrap()["result"]["type"],
        "subscription_started"
    );
    let events_grant = crate::guest::store::load_store(&harness.dir.0)
        .unwrap()
        .owners
        .iter()
        .map(|grant| grant.grant_id.clone())
        .find(|id| *id != grant_id)
        .unwrap();
    for grant in [&grant_id, &events_grant] {
        renew_in(
            &harness.dir.0,
            grant,
            3600,
            Some(OwnerScope::Chat),
            now_ms(),
        )
        .unwrap();
    }
    let ended = ending_error(&mut input);
    assert_eq!(code(&ended), "owner_scope_changed", "{ended}");
    // Nothing typed after the change reaches the shell.
    let _ = writeln!(input.get_mut(), r#"{{"seq":1,"text":"rm -rf ~"}}"#);
    assert!(!harness
        .pty_text(1, Duration::from_millis(500))
        .contains("rm -rf"));
    input_handle.join().unwrap();
    let ended = ending_error(&mut events);
    assert_eq!(code(&ended), "owner_scope_changed", "{ended}");
    events_handle.join().unwrap();
}

/// P2: a chat stream watches an agent; when the agent leaves the pane (on
/// unix the pane is then its shell), the stream ends.
#[test]
fn a_chat_stream_ends_when_the_pane_stops_being_an_agent() {
    let harness = start("owner-agent-gone");
    let (mut reader, handle) = open(
        &harness,
        owner(&harness, OwnerScope::Chat),
        json!({"id": "s", "method": "pane.stream", "params": {"pane_id": harness.pane_ids[0]}}),
    );
    let started = read_reply(&mut reader).unwrap();
    assert_eq!(code(&started), "<success>", "{started}");
    harness.with_granted_terminal(|terminal| {
        terminal.set_detected_state(None, crate::detect::AgentState::Idle);
    });
    let ended = ending_error(&mut reader);
    assert_eq!(code(&ended), "owner_paused", "{ended}");
    handle.join().unwrap();
}

/// An idle input stream closes within the watch interval of a removal, not
/// at its next frame.
#[test]
fn an_idle_input_stream_closes_soon_after_removal() {
    let harness = start("owner-idle-input");
    let principal = owner(&harness, OwnerScope::Terminal);
    let grant_id = principal.grant_id.clone();
    let (mut reader, handle) = open(
        &harness,
        principal,
        json!({"id": "i", "method": "pane.input.stream", "params": {"pane_id": harness.pane_ids[1]}}),
    );
    assert_eq!(code(&read_reply(&mut reader).unwrap()), "<success>");
    reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    // Written by another process: no live flag, only the store.
    crate::guest::store::update_store(&harness.dir.0, |store| {
        for grant in &mut store.owners {
            if grant.grant_id == grant_id {
                grant.revoked = true;
            }
        }
        ((), true)
    })
    .unwrap();
    let ended = read_reply(&mut reader).expect("closed within 2 s of the removal");
    assert_eq!(code(&ended), "owner_not_granted", "{ended}");
    handle.join().unwrap();
}

/// A frame read right after the grant was removed (by another process: no
/// live flag, only the store) is never typed, however recently the grant
/// was last checked.
#[test]
fn a_frame_arriving_right_after_removal_is_never_dispatched() {
    let harness = start("owner-frame-after-removal");
    let principal = owner(&harness, OwnerScope::Terminal);
    let grant_id = principal.grant_id.clone();
    let (mut reader, handle) = open(
        &harness,
        principal,
        json!({"id": "i", "method": "pane.input.stream", "params": {"pane_id": harness.pane_ids[1]}}),
    );
    assert_eq!(code(&read_reply(&mut reader).unwrap()), "<success>");
    // The grant is checked for this frame, so the next check may be within
    // the watch interval.
    let acked = ask(&mut reader, json!({"seq": 1, "text": "ok", "ack": true}));
    assert_eq!(acked["ok"], true, "{acked}");
    crate::guest::store::update_store(&harness.dir.0, |store| {
        for grant in &mut store.owners {
            if grant.grant_id == grant_id {
                grant.revoked = true;
            }
        }
        ((), true)
    })
    .unwrap();
    let refused = ask(
        &mut reader,
        json!({"seq": 2, "text": "after-removal", "ack": true}),
    );
    assert_eq!(code(&refused), "owner_not_granted", "{refused}");
    assert!(!harness
        .pty_text(1, Duration::from_millis(500))
        .contains("after-removal"));
    handle.join().unwrap();
}

/// Terminal scope administers and creates agents and terminals, manages
/// guests and Claude accounts and updates herdr, as the desktop does: a
/// terminal is already a shell on this machine. Chat scope reaches none of
/// it, and neither scope reaches `owner_access.*`, so no browser can mint,
/// renew or widen its own grant. Calls are still local: a `guest.*` naming
/// a saved machine and a split of another machine's pane are refused.
#[test]
fn terminal_scope_runs_the_owner_shell_chat_scope_never_does() {
    let harness = start("owner-shell");
    // Arguments that fail in the app (no such agent, pane, kind or account),
    // so nothing here changes this machine or reaches the network.
    let terminal_ok = [
        json!({"id": "1", "method": "agent.groups.set", "params": {"revision": 999_999, "folders": [], "stars": []}}),
        json!({"id": "2", "method": "agent.rename", "params": {"target": "nobody", "name": "x"}}),
        json!({"id": "3", "method": "agent.avatar.set", "params": {"target": "nobody"}}),
        json!({"id": "4", "method": "agent.archive", "params": {"target": "nobody"}}),
        json!({"id": "5", "method": "agent.restart", "params": {"target": "nobody"}}),
        json!({"id": "6", "method": "agent.kinds", "params": {}}),
        json!({"id": "7", "method": "agent.start", "params": {"name": "x", "kind": "nope", "pane_id": "w9:p9"}}),
        json!({"id": "8", "method": "fs.list_dir", "params": {"path": "/nonexistent-herdr-owner-test"}}),
        json!({"id": "9", "method": "pane.split", "params": {"target_pane_id": "w9:p9", "direction": "right"}}),
        json!({"id": "10", "method": "pane.rename", "params": {"pane_id": "w9:p9", "label": "x"}}),
        json!({"id": "11", "method": "pane.close", "params": {"pane_id": "w9:p9"}}),
        json!({"id": "12", "method": "accounts.list", "params": {}}),
        json!({"id": "13", "method": "accounts.create", "params": {"kind": "nope", "label": "x"}}),
        json!({"id": "14", "method": "accounts.remove", "params": {"id": "nope"}}),
        json!({"id": "15", "method": "guest.revoke", "params": {}}),
        json!({"id": "16", "method": "server.update_status", "params": {}}),
        json!({"id": "17", "method": "agent.unarchive", "params": {"target": "nobody"}}),
        json!({"id": "18", "method": "agent.transfer_session", "params": {"target": "nobody", "to": "claude"}}),
        json!({"id": "19", "method": "pane.process_info", "params": {"pane_id": "w9:p9"}}),
        // An empty label is refused by the handler, so it reached guest.update.
        json!({"id": "1a", "method": "guest.update", "params": {"machine_label": ""}}),
        // Relabel and share_gram in one call are refused: one write per call.
        json!({"id": "1b", "method": "guest.update", "params": {"guest_id": "g", "share_gram": true, "machine_label": "Mac"}}),
        json!({"id": "1e", "method": "agent.signin.options", "params": {"target": "nobody"}}),
    ];
    let replies = codes(&harness, OwnerScope::Terminal, &terminal_ok);
    for (request, code) in terminal_ok.iter().zip(&replies) {
        assert_ne!(code, "owner_forbidden", "terminal: {request}");
    }
    assert_eq!(replies[5], "<success>", "agent.kinds: {replies:?}");
    assert_eq!(replies[11], "<success>", "accounts.list: {replies:?}");
    // It reached the guest RPCs, which want exactly one id.
    assert_eq!(replies[14], "invalid_params", "guest.revoke: {replies:?}");
    assert_eq!(replies[19], "invalid_params", "guest.update: {replies:?}");
    assert_eq!(replies[20], "invalid_params", "guest.update: {replies:?}");

    let terminal_refused = [
        json!({"id": "20", "method": "guest.list", "params": {"machine": "studio"}}),
        json!({"id": "21", "method": "guest.revoke", "params": {"guest_id": "g", "machine": "studio"}}),
        json!({"id": "21", "method": "guest.update", "params": {"machine_label": "Mac", "machine": "studio"}}),
        json!({"id": "22", "method": "pane.split", "params": {"target_pane_id": "studio/w1:p1", "direction": "right"}}),
        json!({"id": "23", "method": "agent.restart", "params": {"target": "studio/builder"}}),
        json!({"id": "24", "method": "pane.process_info", "params": {"pane_id": "studio/w1:p1"}}),
    ];
    let replies = codes(&harness, OwnerScope::Terminal, &terminal_refused);
    assert_eq!(replies, ["owner_forbidden"; 6], "{replies:?}");

    let mut chat_refused: Vec<Value> = terminal_ok.to_vec();
    chat_refused.extend([
        json!({"id": "30", "method": "guest.invite.create", "params": {"target": "llm-opt", "name": "friend", "owner_name": "Jerry", "machine_label": "Mac"}}),
        json!({"id": "31", "method": "guest.list", "params": {}}),
        json!({"id": "32", "method": "guest.update", "params": {"guest_id": "g", "share_gram": true}}),
        json!({"id": "32", "method": "guest.update", "params": {"machine_label": "Mac"}}),
        json!({"id": "33", "method": "guest.remove_device", "params": {"guest_id": "g", "fingerprint": "f"}}),
        json!({"id": "34", "method": "guest.audit", "params": {}}),
        json!({"id": "35", "method": "server.update_check", "params": {}}),
        json!({"id": "36", "method": "server.update_apply", "params": {"build_id": "2026-11-23-0123456789ab"}}),
    ]);
    let replies = codes(&harness, OwnerScope::Chat, &chat_refused);
    for (request, code) in chat_refused.iter().zip(&replies) {
        assert_eq!(code, "owner_forbidden", "chat: {request}");
    }

    let owner_access = [
        json!({"id": "40", "method": "owner_access.info", "params": {}}),
        json!({"id": "41", "method": "owner_access.list", "params": {}}),
        json!({"id": "42", "method": "owner_access.add", "params": {"device_pub": "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI", "device_name": "x", "ttl_secs": 3600, "account_statement": "a.b.c", "approved_by": "x"}}),
        json!({"id": "43", "method": "owner_access.renew", "params": {"grant_id": "g", "ttl_secs": 2_592_000}}),
        json!({"id": "44", "method": "owner_access.remove", "params": {"grant_id": "g"}}),
        json!({"id": "45", "method": "pair.add_key", "params": {"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYBEgq6QqJ3tTOxBY+efdRE3BnChf8Bpq2SozDhVhUF", "label": "browser"}}),
        json!({"id": "46", "method": "pair.keys.list", "params": {}}),
        json!({"id": "47", "method": "pair.keys.remove", "params": {"fingerprint": "SHA256:vL7GMFHkifrUqP8D1g/8YJGKWxWjkvRaHfKjeLXytuc"}}),
    ];
    for scope in [OwnerScope::Chat, OwnerScope::Terminal] {
        let replies = codes(&harness, scope, &owner_access);
        assert_eq!(replies, ["owner_forbidden"; 8], "{scope:?}: {replies:?}");
    }
}

/// Topics on/off is part of chatting with an agent: both scopes may switch
/// it, on a local agent pane only. Switching relaunches the agent in its
/// pane, so chat scope also needs the agent running: once it exits the pane
/// is a shell, and a switch there would be an `agent.restart`.
#[test]
fn both_scopes_switch_topics_on_a_local_agent_only() {
    let harness = start("owner-topics-switch");
    let target = harness.pane_ids[0].clone();
    for scope in [OwnerScope::Chat, OwnerScope::Terminal] {
        let replies = codes(
            &harness,
            scope,
            &[
                // The test agent is not omp, so the app refuses the switch.
                json!({"id": "1", "method": "agent.topics.set_enabled", "params": {"target": target, "enabled": true}}),
                json!({"id": "2", "method": "agent.topics.set_enabled", "params": {"target": "studio/builder", "enabled": true}}),
            ],
        );
        assert_ne!(replies[0], "owner_forbidden", "{scope:?}: {replies:?}");
        assert_eq!(replies[1], "owner_forbidden", "{scope:?}: {replies:?}");
    }
    // Chat scope still names a local agent pane: not a missing one.
    let replies = codes(
        &harness,
        OwnerScope::Chat,
        &[
            json!({"id": "3", "method": "agent.topics.set_enabled", "params": {"target": "nobody", "enabled": false}}),
        ],
    );
    assert_eq!(replies, ["owner_forbidden"], "{replies:?}");

    let set_enabled = json!({"id": "4", "method": "agent.topics.set_enabled", "params": {"target": target, "enabled": true}});
    // The agent's process ended: its named pane is left with the shell.
    harness.with_granted_terminal(|terminal| {
        terminal.set_detected_state(None, crate::detect::AgentState::Idle);
    });
    let replies = codes(
        &harness,
        OwnerScope::Chat,
        std::slice::from_ref(&set_enabled),
    );
    assert_eq!(replies, ["owner_forbidden"], "exited agent: {replies:?}");
    // A plain shell pane, with no agent claim left.
    harness.with_granted_terminal(|terminal| {
        terminal.clear_agent_name();
        terminal.persisted_agent_session = None;
    });
    let replies = codes(&harness, OwnerScope::Chat, &[set_enabled]);
    assert_eq!(replies, ["owner_forbidden"], "shell pane: {replies:?}");
}

/// Gram is the owner's own: both scopes may delete a Gram, as the desktop
/// does, like they list, post and mark it read: with the owner's authority,
/// no caller pane.
#[test]
fn both_scopes_delete_the_owners_gram() {
    let _config = ConfigHome::new("owner-gram-delete");
    let harness = start("owner-gram-delete");
    for scope in [OwnerScope::Chat, OwnerScope::Terminal] {
        let id = agent_sends(&harness, 0, "to delete");
        let delete = json!({"id": "1", "method": "gram.delete", "params": {"id": id}});
        // The second delete finds nothing: the first removed the stored Gram.
        let replies = codes(&harness, scope, &[delete.clone(), delete]);
        assert_eq!(
            replies,
            ["<success>", "not_found"],
            "{scope:?}: {replies:?}"
        );
    }
}

/// On a Gram-relay remote an owner browser's delete goes to the coordinator
/// as the owner's own clients' does, and drops this machine's guest copy too.
#[test]
fn an_owner_browsers_relayed_delete_drops_the_guest_copy() {
    let (_config, harness, _coordinator) = relay_remote("owner-relay-delete");
    let guest = harness.admit_with(0, true);
    let kept = agent_sends(&harness, 0, "kept");
    let deleted = agent_sends(&harness, 0, "deleted");
    assert_eq!(copy_ids(&guest), [kept.clone(), deleted.clone()]);

    // The test coordinator deletes a Gram only for a pane involved in it.
    let replies = codes(
        &harness,
        OwnerScope::Chat,
        &[
            json!({"id": "1", "method": "gram.delete", "params": {"id": deleted, "caller_pane_id": harness.pane_ids[0]}}),
        ],
    );
    assert_eq!(replies, ["<success>"], "{replies:?}");
    assert_eq!(copy_ids(&guest), [kept]);
}

/// An owner browser's pong carries the flags the desktop and web gate their
/// menus on, with the host's own value, in the scopes that allow the method:
/// the Topics switch in both (`agent.topics.set_enabled`), session transfer
/// in terminal only (`agent.transfer_session`).
#[test]
fn ping_advertises_the_menu_flags_the_scope_allows_and_the_host_has() {
    let harness = start("owner-ping-menu-flags");
    let pong = |scope: OwnerScope| {
        let (mut reader, handle) = open(
            &harness,
            owner(&harness, scope),
            json!({"id": "1", "method": "ping", "params": {}}),
        );
        let pong = read_reply(&mut reader).unwrap();
        hang_up_after_reply(reader.get_ref());
        handle.join().unwrap();
        pong["result"]["capabilities"].clone()
    };

    // A host without `[topics] omp_binary` has no switch to offer.
    crate::api::set_topics_switch_configured(false);
    for scope in [OwnerScope::Chat, OwnerScope::Terminal] {
        let capabilities = pong(scope);
        assert_ne!(
            capabilities["agent_topics_switch"], true,
            "{scope:?}: {capabilities}"
        );
        assert_ne!(
            capabilities["agent_topics_switch_when_idle"], true,
            "{scope:?}: {capabilities}"
        );
    }

    crate::api::set_topics_switch_configured(true);
    let chat = pong(OwnerScope::Chat);
    assert_eq!(chat["gram_reply"], true, "{chat}");
    assert_eq!(chat["agent_topics_switch"], true, "{chat}");
    assert_eq!(chat["agent_topics_switch_when_idle"], true, "{chat}");
    assert!(chat.get("agent_session_transfer").is_none(), "{chat}");
    assert!(
        chat.get("agent_session_transfer_harnesses").is_none(),
        "{chat}"
    );
    assert!(chat.get("guest_relabel").is_none(), "{chat}");
    assert!(chat.get("guest_relabel_rev").is_none(), "{chat}");
    assert!(chat.get("guest_folder_share").is_none(), "{chat}");
    assert!(chat.get("pane_hibernation").is_none(), "{chat}");

    let terminal = pong(OwnerScope::Terminal);
    assert_eq!(terminal["agent_topics_switch"], true, "{terminal}");
    assert_eq!(
        terminal["agent_topics_switch_when_idle"], true,
        "{terminal}"
    );
    let host = crate::api::default_capabilities().unwrap();
    assert_eq!(
        terminal["agent_session_transfer"], host.agent_session_transfer,
        "{terminal}"
    );
    assert_eq!(terminal["agent_session_transfer"], true, "{terminal}");
    assert_eq!(terminal["guest_relabel"], true, "{terminal}");
    assert_eq!(terminal["guest_relabel_rev"], true, "{terminal}");
    assert_eq!(terminal["guest_folder_share"], true, "{terminal}");
    assert_eq!(terminal["pane_hibernation"], true, "{terminal}");
    assert!(terminal.get("pair_add_key").is_none(), "{terminal}");
    assert_eq!(
        terminal["agent_session_transfer_harnesses"],
        serde_json::to_value(&host.agent_session_transfer_harnesses).unwrap(),
        "{terminal}"
    );
    crate::api::set_topics_switch_configured(false);
}

#[test]
fn owner_send_text_rejects_backpressured_write_when_grant_revoked_or_narrowed() {
    for narrow_only in [false, true] {
        let harness = start(if narrow_only {
            "owner-send-text-bp-narrow"
        } else {
            "owner-send-text-bp-revoke"
        });
        let pane_id = harness.pane_ids[0].clone();
        let (pty_tx, mut pty_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(1);
        pty_tx
            .try_send(bytes::Bytes::from_static(b"prefill"))
            .unwrap();
        let alive = Arc::new(AtomicBool::new(true));
        let (event_tx, _event_rx) = crate::events::app_event_channel(4);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        let direct_input = crate::api::input_registry::DirectInputRegistry::new();
        let direct_target = crate::api::input_registry::DirectInputTarget::new(
            crate::terminal::TerminalId::from_persisted("t_owner_bp".into()),
            crate::pane::DirectInputHandle::test_from_channel(pty_tx, Arc::clone(&alive)),
            event_tx,
            meta_queue,
        );
        direct_input.register_pane(pane_id.clone(), Arc::clone(&direct_target));

        let principal = owner(&harness, OwnerScope::Terminal);
        let grant_id = principal.grant_id.clone();
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (api_tx, event_hub, running) = (
            harness.api_tx.clone(),
            harness.event_hub.clone(),
            Arc::clone(&harness.running),
        );
        let server_direct = Arc::clone(&direct_input);
        let handle = std::thread::spawn(move || {
            let stream = ApiStream::Local(crate::ipc::LocalStream::from(
                interprocess::os::unix::uds_local_socket::Stream::from(server),
            ));
            let _ = crate::api::server::handle_principal_connection_with_input(
                stream,
                &api_tx,
                &event_hub,
                &running,
                None,
                None,
                ConnectionPrincipal::OwnerBrowser(principal),
                &HashMap::new(),
                None,
                Some(&server_direct),
            );
        });

        let req = json!({
            "id": "st_bp",
            "method": "pane.send_text",
            "params": {"pane_id": pane_id, "text": "secret"}
        });
        writeln!(client, "{req}").unwrap();
        client.flush().unwrap();

        // Synchronize deterministically on the first backpressure retry attempt
        // (proving initial admission passed, the guard ran, and try_send_bytes hit Full).
        assert!(
            direct_target.wait_for_backpressure_attempt(1, Duration::from_secs(5)),
            "narrow_only={narrow_only}: pane.send_text never entered backpressure retry"
        );

        if narrow_only {
            renew_in(
                &harness.dir.0,
                &grant_id,
                3600,
                Some(OwnerScope::Chat),
                now_ms(),
            )
            .unwrap();
        } else {
            remove_in(&harness.dir.0, RemoveTarget::Grant(&grant_id), now_ms()).unwrap();
        }

        // Wait for the server to reject on the next guard recheck while the PTY
        // slot is still held, then confirm only the prefilled item was ever queued.
        let mut reader = BufReader::new(client);
        let reply = read_reply(&mut reader).unwrap();
        let expected_code = if narrow_only {
            "owner_forbidden"
        } else {
            "owner_not_granted"
        };
        assert_eq!(
            code(&reply),
            expected_code,
            "narrow_only={narrow_only}: {reply}"
        );
        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"prefill")
        );
        assert!(
            pty_rx.try_recv().is_err(),
            "narrow_only={narrow_only}: revoked/narrowed pane.send_text must never enqueue"
        );

        hang_up_after_reply(reader.get_ref());
        handle.join().unwrap();
    }
}

/// Owner browsers are confined to this machine: replying via `gram.post` to a
/// relayed remote Gram is rejected with `owner_forbidden` (without persisting
/// or dispatching), while replying to a local live agent succeeds and dispatches
/// a local-only prompt (`allow_gitmoot == false`).
#[test]
fn owner_browser_gram_post_blocks_relayed_reply_and_disables_gitmoot_for_local_reply() {
    struct CaptureRunner(Mutex<Vec<crate::app::GramNotifyJob>>);
    impl crate::app::GramNotifyRunner for CaptureRunner {
        fn submit(&self, job: crate::app::GramNotifyJob) {
            self.0.lock().unwrap().push(job);
        }
    }

    let _config = ConfigHome::new("owner-gram-reply-gate");
    let harness = start("owner-gram-reply-gate");
    let runner = Arc::new(CaptureRunner(Mutex::new(Vec::new())));
    let runner_for_app = Arc::clone(&runner);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    harness
        .control
        .send(Box::new(move |app| {
            app.set_gram_notify_runner(runner_for_app as Arc<dyn crate::app::GramNotifyRunner>);
            let remote_agent: crate::api::schema::AgentInfo = serde_json::from_value(json!({
                "pane_id": "studio/ws1:p1",
                "terminal_id": "studio/t_1",
                "workspace_id": "studio/ws1",
                "tab_id": "studio/tab1",
                "name": "studio/remote-worker",
                "agent": "claude",
                "agent_incarnation": "boot-studio:1",
                "agent_status": "idle",
                "focused": false,
                "revision": 1,
                "machine_id": "studio",
                "machine_label": "Mac Studio",
                "reachability": "reachable",
            }))
            .unwrap();
            app.federation.lock().unwrap().set_peer(
                "studio",
                crate::api::federation_store::PeerCacheEntry::reachable(
                    vec![remote_agent],
                    Instant::now(),
                ),
            );
            let _ = done_tx.send(());
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Seed one local Gram from agent 0 (`llm-opt`) and one relayed remote Gram
    // whose remote agent IS currently reachable in the federation roster.
    let local_id = agent_sends(&harness, 0, "local message");
    crate::persist::gram::append(crate::persist::gram::GramItem {
        id: "relay-remote-owner-gate".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "studio/remote-worker".into(),
        to: None,
        text: "remote message".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: 100,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: None,
        relayed_from: Some("studio".into()),
        relayed_pane_id: Some("studio/ws1:p1".into()),
        relayed_sender: Some(crate::persist::gram::GramSender {
            terminal_id: "studio/t_1".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot-studio:1".into()),
        }),
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: None,
        sender_agent_name: None,
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: None,
        recipient_bound_on_coordinator: false,
        bound_to: None,
    })
    .unwrap();
    let count_before_remote = crate::persist::gram::load().len();

    // Direct local `gram.list` advertises `reply_target` on BOTH local and
    // reachable relayed rows.
    let (direct_tx, direct_rx) = std::sync::mpsc::channel();
    harness
        .control
        .send(Box::new(move |app| {
            let raw = app.handle_api_request(crate::api::schema::Request {
                id: "direct-list".into(),
                method: crate::api::schema::Method::GramList(
                    crate::api::schema::GramListParams::default(),
                ),
            });
            let _ = direct_tx.send(serde_json::from_str::<serde_json::Value>(&raw).unwrap());
        }))
        .unwrap();
    let direct_list = direct_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let direct_msgs = direct_list["result"]["messages"].as_array().unwrap();
    let direct_remote = direct_msgs
        .iter()
        .find(|m| m["id"] == "relay-remote-owner-gate")
        .unwrap();
    assert_eq!(
        direct_remote["reply_target"], "studio/remote-worker",
        "direct local list should advertise reachable remote reply_target: {direct_remote}"
    );
    assert!(
        direct_remote.get("reply_allowed").is_none(),
        "the owner's own clients may reply to a relayed Gram: {direct_remote}"
    );

    for scope in [OwnerScope::Chat, OwnerScope::Terminal] {
        // (0) Owner-browser `gram.list` returns BOTH rows, keeps `reply_target`
        // on the local row, omits it on the relayed remote row and marks only
        // that row `reply_allowed: false`.
        let (mut reader, handle) = open(
            &harness,
            owner(&harness, scope),
            json!({"id": "l-1", "method": "gram.list", "params": {}}),
        );
        let listed = read_reply(&mut reader).unwrap();
        hang_up_after_reply(reader.get_ref());
        handle.join().unwrap();
        let msgs = listed["result"]["messages"].as_array().unwrap();
        let local_row = msgs.iter().find(|m| m["id"] == local_id).unwrap();
        let remote_row = msgs
            .iter()
            .find(|m| m["id"] == "relay-remote-owner-gate")
            .unwrap();
        assert!(
            local_row
                .get("reply_target")
                .and_then(|v| v.as_str())
                .is_some(),
            "{scope:?}: local row should keep reply_target: {local_row}"
        );
        assert!(
            remote_row.get("reply_target").is_none(),
            "{scope:?}: owner browser gram.list must omit reply_target on relayed row: {remote_row}"
        );
        assert_eq!(
            remote_row["reply_allowed"], false,
            "{scope:?}: a relayed row must say that replies are refused: {remote_row}"
        );
        assert!(
            local_row.get("reply_allowed").is_none(),
            "{scope:?}: a local row stays replyable: {local_row}"
        );

        // (a) Replying to the relayed remote Gram is rejected with `owner_forbidden`
        // and does not persist or dispatch.
        let remote_reply = json!({
            "id": "r-remote",
            "method": "gram.post",
            "params": {"text": "try remote", "reply_to": "relay-remote-owner-gate"}
        });
        let replies = codes(&harness, scope, &[remote_reply]);
        assert_eq!(
            replies,
            ["owner_forbidden"],
            "{scope:?}: relayed remote reply must be forbidden: {replies:?}"
        );
        assert_eq!(
            crate::persist::gram::load().len(),
            count_before_remote,
            "{scope:?}: forbidden remote reply must not persist"
        );
        assert!(
            runner.0.lock().unwrap().is_empty(),
            "{scope:?}: forbidden remote reply must not dispatch"
        );
    }

    // (b) Replying to the local live agent succeeds and dispatches a local-only
    // prompt (`allow_gitmoot == false`, `is_remote == false`).
    let local_reply = json!({
        "id": "r-local",
        "method": "gram.post",
        "params": {"text": "local reply", "reply_to": local_id}
    });
    let replies = codes(&harness, OwnerScope::Chat, &[local_reply]);
    assert_eq!(replies, ["<success>"], "{replies:?}");
    let jobs = runner.0.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert!(
        !jobs[0].allow_gitmoot,
        "owner browser reply must never invoke gitmoot"
    );
    match &jobs[0].target.route {
        crate::app::NotifyRoute::Local { pane_id, .. } => {
            assert_eq!(pane_id.as_deref(), Some(harness.pane_ids[0].as_str()));
        }
        other => panic!("expected Local route, got {other:?}"),
    }
}

#[test]
fn attack_chat_owner_site_methods_denied_when_agent_exited() {
    let harness = start("owner-site-exited");
    // Agent exits -> pane is now a plain shell.
    harness.with_granted_terminal(|terminal| {
        terminal.set_detected_state(None, crate::detect::AgentState::Idle);
    });
    let pane_id = harness.pane_ids[0].clone();
    let requests = [
        json!({"id": "sl", "method": "site.list", "params": {"target": pane_id}}),
        json!({"id": "sh", "method": "site.http", "params": {"pane_id": pane_id, "site_id": "site_x", "method": "GET", "path": "/"}}),
        json!({"id": "sc", "method": "site.close", "params": {"pane_id": pane_id, "site_id": "site_x"}}),
        json!({"id": "ss", "method": "site.http.stream", "params": {"pane_id": pane_id, "site_id": "site_x", "method": "GET", "path": "/"}}),
        json!({"id": "sw", "method": "site.ws.open", "params": {"pane_id": pane_id, "site_id": "site_x", "path": "/ws"}}),
    ];
    let replies = codes(&harness, OwnerScope::Chat, &requests);
    assert_eq!(
        replies,
        vec![
            "owner_forbidden",
            "owner_forbidden",
            "owner_forbidden",
            "owner_forbidden",
            "owner_forbidden"
        ],
        "CHAT scope must refuse all site.* methods after agent exit: {replies:?}"
    );
}

#[test]
fn attack_chat_owner_site_http_stream_closes_when_agent_exits() {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, Ordering};

    let harness = start("owner-site-stream-exit");
    let pane_id = harness.pane_ids[0].clone();

    // Real local HTTP streaming server on 127.0.0.1.
    let listener = crate::api::server::site_proxy::test_site_listener();
    let port = listener.local_addr().unwrap().port();
    let stop_site = Arc::new(AtomicBool::new(false));
    let stop_site_bg = Arc::clone(&stop_site);
    let site_thread = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = std::io::Read::read(&mut conn, &mut req_buf);
            let _ = conn.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\ndata: hello\n\n",
            );
            let _ = conn.flush();
            while !stop_site_bg.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(80));
                if conn.write_all(b"data: tick\n\n").is_err() || conn.flush().is_err() {
                    break;
                }
            }
        }
    });

    let open_resp: Value =
        serde_json::from_str(&crate::api::server::site_proxy::handle_site_open_port(
            "open-port".into(),
            crate::api::schema::SiteOpenPortParams {
                pane_id: pane_id.clone(),
                port,
            },
            &harness.api_tx,
            &harness.event_hub,
        ))
        .unwrap();
    let site_id = open_resp["result"]["site"]["id"]
        .as_str()
        .expect("site_id")
        .to_string();

    let (mut reader, handle) = open(
        &harness,
        owner(&harness, OwnerScope::Chat),
        json!({
            "id": "ss1",
            "method": "site.http.stream",
            "params": {
                "pane_id": pane_id,
                "site_id": site_id,
                "method": "GET",
                "path": "/events"
            }
        }),
    );
    reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let ack = read_reply(&mut reader).unwrap();
    assert_eq!(ack["result"]["type"], "site_http_stream_opened", "{ack}");

    // Agent exits while the SSE stream is open.
    harness.with_granted_terminal(|terminal| {
        terminal.set_detected_state(None, crate::detect::AgentState::Idle);
    });

    // Stream must terminate promptly with `owner_paused`.
    let mut terminal_error = None;
    for _ in 0..30 {
        let Some(frame) = read_reply(&mut reader) else {
            break;
        };
        if frame.get("type").and_then(Value::as_str) == Some("error") {
            terminal_error = Some(frame);
            break;
        }
    }
    let err = terminal_error.expect("site.http.stream must emit terminal error after agent exit");
    assert_eq!(err["error"]["code"], "owner_paused", "{err}");

    stop_site.store(true, Ordering::Release);
    let _ = crate::api::server::site_proxy::handle_site_close(
        "close-port".into(),
        crate::api::schema::SiteCloseParams { pane_id, site_id },
        &harness.event_hub,
    );
    drop(reader);
    handle.join().unwrap();
    let _ = site_thread.join();
}
