//! Integration tests for scoped MCP grants (`GrantScope::AgentSet`) in
//! `guest_gate.rs`:
//! - Unticked agents omitted from `agent.list` and rejected with `guest_forbidden`
//! - Ticked agents allow `agent.list`, `agent.get`, `agent.read`, `agent.transcript`,
//!   `agent.prompt` (prefixed `<label> (via MCP): `), `agent.answer`,
//!   `agent.answer_form`, `agent.dismiss_ask`, and audit like guests
//! - `mcp.grant.update` removes agents live on an already-open MCP session
//! - `mcp.grant.revoke` closes active sessions with `guest_revoked`
//! - Forbidden RPC classes (shell/PTY/files/admin/`guest.*`/`pane.*`/`mcp.*`)
//!   return `guest_forbidden` and audit `Denied`

use super::*;
use crate::api::schema::{McpAgentTarget, McpGrantCreateParams, McpGrantUpdateParams};
use crate::guest::mcp::{self, McpPrincipal};

fn terminal_id_of(harness: &Harness, idx: usize) -> String {
    let (done_tx, done_rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let pane = app.state.workspaces[idx].tabs[0].root_pane;
            let tid = app.state.workspaces[idx].tabs[0].panes[&pane]
                .attached_terminal_id
                .to_string();
            let _ = done_tx.send(tid);
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap()
}

fn create_and_admit_mcp(
    harness: &Harness,
    label: &str,
    key_byte: u8,
    terminals: &[String],
) -> (String, [u8; 32], McpPrincipal) {
    let pub_bytes = [key_byte; 32];
    let now = crate::guest::store::now_ms();
    let created = mcp::create_in(
        &harness.dir.0,
        &McpGrantCreateParams {
            label: label.to_string(),
            device_pub: crate::guest::store::b64url(&pub_bytes),
            agents: terminals
                .iter()
                .map(|tid| McpAgentTarget {
                    terminal_id: tid.clone(),
                    agent_session: None,
                })
                .collect(),
            machine_label: "Studio".to_string(),
            ttl_secs: None,
            machine: None,
        },
        "https://relay.example".to_string(),
        now,
    )
    .expect("create mcp grant");
    let admitted = mcp::admit_in(&harness.dir.0, pub_bytes, now + 1).expect("admit mcp");
    (created.grant_id, pub_bytes, admitted.principal)
}

fn open_mcp(
    harness: &Harness,
    mcp: McpPrincipal,
    first_request: Value,
) -> (BufReader<UnixStream>, JoinHandle<()>) {
    let (mut client, server) = UnixStream::pair().unwrap();
    let (api_tx, event_hub, running) = (
        harness.api_tx.clone(),
        harness.event_hub.clone(),
        Arc::clone(&harness.running),
    );
    let handle = std::thread::spawn(move || {
        let _ = serve_mcp_with(&api_tx, &event_hub, &running, mcp, server);
    });
    writeln!(client, "{first_request}").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (BufReader::new(client), handle)
}

fn send_mcp(reader: &mut BufReader<UnixStream>, request: Value) -> Value {
    let mut writer = reader.get_ref().try_clone().unwrap();
    writeln!(writer, "{request}").unwrap();
    read_reply(reader).expect("reply on open MCP session")
}

#[test]
fn mcp_unticked_agent_omitted_from_list_and_forbidden_on_all_ops() {
    let harness = start("mcp-unticked");
    let tid0 = terminal_id_of(&harness, 0);
    let tid1 = terminal_id_of(&harness, 1);

    // Grant ONLY agent 0; agent 1 is unticked.
    let (_grant_id, _key, principal) =
        create_and_admit_mcp(&harness, "Claude", 0x41, std::slice::from_ref(&tid0));

    let (mut stream, handle) = open_mcp(
        &harness,
        principal,
        json!({"id": "1", "method": "agent.list", "params": {}}),
    );
    let list_reply = read_reply(&mut stream).unwrap();
    let agents = list_reply["result"]["agents"].as_array().unwrap();
    assert_eq!(
        agents.len(),
        1,
        "only ticked agent must appear: {list_reply}"
    );
    assert_eq!(agents[0]["terminal_id"], tid0);

    // Every allowed RPC targeting unticked agent 1 (by pane_id, terminal_id, or name)
    // must be rejected with `guest_forbidden`.
    for (i, req) in [
        json!({"id": "g1", "method": "agent.get", "params": {"target": harness.pane_ids[1]}}),
        json!({"id": "g2", "method": "agent.get", "params": {"target": tid1}}),
        json!({"id": "g3", "method": "agent.get", "params": {"target": "other-agent"}}),
        json!({"id": "r1", "method": "agent.read", "params": {"target": harness.pane_ids[1], "source": "recent"}}),
        json!({"id": "t1", "method": "agent.transcript", "params": {"target": harness.pane_ids[1]}}),
        json!({"id": "p1", "method": "agent.prompt", "params": {"target": harness.pane_ids[1], "text": "hi"}}),
        json!({"id": "a1", "method": "agent.answer", "params": {"target": harness.pane_ids[1], "ask_id": "k1", "option": "yes"}}),
        json!({"id": "f1", "method": "agent.answer_form", "params": {"target": harness.pane_ids[1], "ask_id": "k1", "values": {}}}),
        json!({"id": "d1", "method": "agent.dismiss_ask", "params": {"target": harness.pane_ids[1], "ask_id": "k1"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let reply = send_mcp(&mut stream, req);
        assert_eq!(
            reply["error"]["code"], "guest_forbidden",
            "unticked request #{i} must return guest_forbidden: {reply}"
        );
    }

    hang_up_after_reply(stream.get_ref());
    handle.join().unwrap();
}

#[test]
fn mcp_ticked_agent_read_transcript_prompt_and_audit_succeed() {
    let harness = start("mcp-ticked");
    let tid0 = terminal_id_of(&harness, 0);
    let (grant_id, _key, principal) =
        create_and_admit_mcp(&harness, "Claude", 0x42, std::slice::from_ref(&tid0));

    let (mut stream, handle) = open_mcp(
        &harness,
        principal,
        json!({"id": "1", "method": "ping", "params": {}}),
    );
    let pong = read_reply(&mut stream).unwrap();
    assert_eq!(pong["result"]["type"], "pong");
    assert!(pong["result"]["capabilities"].get("fs_read_file").is_none());
    assert!(pong["result"]["capabilities"]
        .get("fs_read_range")
        .is_none());
    assert!(pong["result"]["capabilities"].get("guest_tools").is_none());
    assert!(pong["result"]["capabilities"]
        .get("gitmoot_message_show")
        .is_none());

    // agent.get & agent.read on ticked agent 0 succeed.
    let got = send_mcp(
        &mut stream,
        json!({"id": "2", "method": "agent.get", "params": {"target": tid0}}),
    );
    assert_eq!(got["result"]["type"], "agent_info", "{got}");
    assert_eq!(got["result"]["agent"]["terminal_id"], tid0);

    let read = send_mcp(
        &mut stream,
        json!({"id": "3", "method": "agent.read", "params": {"target": harness.pane_ids[0], "source": "recent"}}),
    );
    assert_eq!(read["result"]["type"], "pane_read", "{read}");

    // agent.transcript on ticked agent 0 is allowed by the gate (reaches app).
    let transcript = send_mcp(
        &mut stream,
        json!({"id": "4", "method": "agent.transcript", "params": {"target": harness.pane_ids[0]}}),
    );
    assert_ne!(
        transcript["error"]["code"], "guest_forbidden",
        "transcript on ticked agent must not be guest_forbidden: {transcript}"
    );

    // agent.prompt delivers with "<label> (via MCP): " prefix and writes audit entry.
    let prompted = send_mcp(
        &mut stream,
        json!({"id": "5", "method": "agent.prompt", "params": {"target": harness.pane_ids[0], "text": "hello from mcp"}}),
    );
    assert_eq!(prompted["result"]["type"], "agent_prompted", "{prompted}");
    let written = harness.pty_text(0, Duration::from_millis(500));
    assert!(
        written.contains("Claude (via MCP): hello from mcp"),
        "expected MCP prompt prefix in PTY output, got: {written:?}"
    );

    // agent.answer, agent.answer_form, agent.dismiss_ask on ticked agent 0 pass the gate
    // (they are not rejected as guest_forbidden).
    for (id, method, params) in [
        (
            "6",
            "agent.answer",
            json!({"target": harness.pane_ids[0], "ask_id": "a1", "option": "ok"}),
        ),
        (
            "7",
            "agent.answer_form",
            json!({"target": harness.pane_ids[0], "ask_id": "a1", "values": {}}),
        ),
        (
            "8",
            "agent.dismiss_ask",
            json!({"target": harness.pane_ids[0], "ask_id": "a1"}),
        ),
    ] {
        let reply = send_mcp(
            &mut stream,
            json!({"id": id, "method": method, "params": params}),
        );
        assert_ne!(
            reply["error"]["code"], "guest_forbidden",
            "{method} on ticked agent must pass gate: {reply}"
        );
    }

    hang_up_after_reply(stream.get_ref());
    handle.join().unwrap();

    // Verify audit log recorded the prompt with grant_id, label, and terminal_id.
    let entries = crate::guest::audit::read(&harness.dir.0, Some(&grant_id), None, 50).unwrap();
    assert!(
        entries.iter().any(|e| {
            e.event == GuestAuditEvent::Prompt
                && e.guest_id == grant_id
                && e.name == "Claude"
                && e.pane == tid0
                && e.text.as_deref() == Some("hello from mcp")
        }),
        "expected Prompt audit entry for MCP grant: {entries:?}"
    );
}

#[test]
fn mcp_grant_update_removes_agent_live_on_open_session() {
    let harness = start("mcp-update-live");
    let tid0 = terminal_id_of(&harness, 0);
    let tid1 = terminal_id_of(&harness, 1);

    // Grant both agents initially.
    let (grant_id, _key, principal) =
        create_and_admit_mcp(&harness, "omp", 0x43, &[tid0.clone(), tid1.clone()]);

    let (mut stream, handle) = open_mcp(
        &harness,
        principal,
        json!({"id": "1", "method": "agent.list", "params": {}}),
    );
    let list_before = read_reply(&mut stream).unwrap();
    assert_eq!(list_before["result"]["agents"].as_array().unwrap().len(), 2);

    // Agent 1 is readable before update.
    let read_before = send_mcp(
        &mut stream,
        json!({"id": "2", "method": "agent.read", "params": {"target": tid1, "source": "recent"}}),
    );
    assert_eq!(read_before["result"]["type"], "pane_read", "{read_before}");

    // Remove agent 1 via mcp.grant.update while session stays open.
    mcp::update_in(
        &harness.dir.0,
        &McpGrantUpdateParams {
            grant_id,
            label: None,
            agents: Some(vec![McpAgentTarget {
                terminal_id: tid0.clone(),
                agent_session: None,
            }]),
            machine: None,
        },
        crate::guest::store::now_ms(),
    )
    .expect("update grant");

    // Same open session immediately drops agent 1 from agent.list and rejects it.
    let list_after = send_mcp(
        &mut stream,
        json!({"id": "3", "method": "agent.list", "params": {}}),
    );
    let agents_after = list_after["result"]["agents"].as_array().unwrap();
    assert_eq!(agents_after.len(), 1, "{list_after}");
    assert_eq!(agents_after[0]["terminal_id"], tid0);

    let read_removed = send_mcp(
        &mut stream,
        json!({"id": "4", "method": "agent.read", "params": {"target": tid1, "source": "recent"}}),
    );
    assert_eq!(
        read_removed["error"]["code"], "guest_forbidden",
        "{read_removed}"
    );

    let prompt_removed = send_mcp(
        &mut stream,
        json!({"id": "5", "method": "agent.prompt", "params": {"target": tid1, "text": "nope"}}),
    );
    assert_eq!(
        prompt_removed["error"]["code"], "guest_forbidden",
        "{prompt_removed}"
    );

    // Agent 0 still works on the same session.
    let read_kept = send_mcp(
        &mut stream,
        json!({"id": "6", "method": "agent.read", "params": {"target": tid0, "source": "recent"}}),
    );
    assert_eq!(read_kept["result"]["type"], "pane_read", "{read_kept}");

    hang_up_after_reply(stream.get_ref());
    handle.join().unwrap();
}

#[test]
fn mcp_grant_revoke_closes_active_session_with_guest_revoked() {
    let harness = start("mcp-revoke-live");
    let tid0 = terminal_id_of(&harness, 0);
    let (grant_id, pub_bytes, principal) =
        create_and_admit_mcp(&harness, "Claude", 0x44, std::slice::from_ref(&tid0));

    let (mut stream, handle) = open_mcp(
        &harness,
        principal,
        json!({"id": "1", "method": "agent.list", "params": {}}),
    );
    let list_reply = read_reply(&mut stream).unwrap();
    assert_eq!(list_reply["result"]["agents"].as_array().unwrap().len(), 1);

    // Revoke while session is open.
    let (_id, closed) =
        mcp::revoke_in(&harness.dir.0, &grant_id, crate::guest::store::now_ms()).expect("revoke");
    assert_eq!(closed, 1);

    // If a request races in right as revoke happens, the session either
    // answers `guest_revoked` or has already closed on the live-revoke flag.
    let mut writer = stream.get_ref().try_clone().unwrap();
    let _ = writeln!(
        writer,
        "{}",
        json!({"id": "2", "method": "agent.list", "params": {}})
    );
    if let Some(reply) = read_reply(&mut stream) {
        assert_eq!(reply["error"]["code"], "guest_revoked", "{reply}");
    }
    // Session thread exits cleanly without needing client hangup.
    handle.join().unwrap();

    // New handshake with the revoked key is refused with `guest_revoked`.
    let re_admit = mcp::admit_in(&harness.dir.0, pub_bytes, crate::guest::store::now_ms());
    assert!(matches!(re_admit, Err("guest_revoked")));
}

#[test]
fn mcp_forbidden_rpc_classes_are_denied_and_audited() {
    let harness = start("mcp-forbidden-rpcs");
    let tid0 = terminal_id_of(&harness, 0);
    let (grant_id, _key, principal) =
        create_and_admit_mcp(&harness, "Codex", 0x45, std::slice::from_ref(&tid0));

    let (mut stream, handle) = open_mcp(
        &harness,
        principal,
        json!({"id": "0", "method": "ping", "params": {}}),
    );
    assert_eq!(read_reply(&mut stream).unwrap()["result"]["type"], "pong");

    let forbidden_requests = [
        // Shell / PTY / Pane RPCs
        json!({"id": "f1", "method": "pane.list", "params": {}}),
        json!({"id": "f2", "method": "pane.read", "params": {"pane_id": harness.pane_ids[0], "source": "recent"}}),
        json!({"id": "f3", "method": "pane.send_text", "params": {"pane_id": harness.pane_ids[0], "text": "ls\n"}}),
        json!({"id": "f4", "method": "pane.send_keys", "params": {"pane_id": harness.pane_ids[0], "keys": ["Enter"]}}),
        json!({"id": "f5", "method": "pane.stream", "params": {"pane_id": harness.pane_ids[0]}}),
        json!({"id": "f6", "method": "pane.history", "params": {"pane_id": harness.pane_ids[0], "cursor": "0"}}),
        json!({"id": "f7", "method": "pane.set_pty_size", "params": {"pane_id": harness.pane_ids[0], "cols": 80, "rows": 24}}),
        json!({"id": "f8", "method": "pane.hibernate", "params": {"pane_id": harness.pane_ids[0]}}),
        json!({"id": "f9", "method": "agent.send_keys", "params": {"target": harness.pane_ids[0], "keys": ["Enter"]}}),
        json!({"id": "f10", "method": "agent.start", "params": {"name": "x", "kind": "claude", "pane_id": harness.pane_ids[0]}}),
        // Filesystem RPCs
        json!({"id": "f11", "method": "fs.list_dir", "params": {"target": harness.pane_ids[0]}}),
        json!({"id": "f12", "method": "fs.read_file", "params": {"target": harness.pane_ids[0], "path": "README.md"}}),
        json!({"id": "f12b", "method": "fs.stat_file", "params": {"target": harness.pane_ids[0], "path": "README.md"}}),
        json!({"id": "f12c", "method": "fs.read_range", "params": {"target": harness.pane_ids[0], "path": "README.md", "offset": 0, "length": 16}}),
        // Guest / Owner / MCP admin RPCs
        json!({"id": "f13", "method": "guest.list", "params": {}}),
        json!({"id": "f14", "method": "guest.revoke", "params": {"guest_id": "x"}}),
        json!({"id": "f15", "method": "owner_access.list", "params": {}}),
        json!({"id": "f16", "method": "mcp.grant.list", "params": {}}),
        json!({"id": "f17", "method": "mcp.grant.revoke", "params": {"grant_id": grant_id}}),
        json!({"id": "f18", "method": "mcp.grant.update", "params": {"grant_id": grant_id, "label": "hacked"}}),
        json!({"id": "f19", "method": "mcp.grant.create", "params": {"label": "x", "device_pub": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "agents": [], "machine_label": "m"}}),
        // Events / Gram / Prompt log
        json!({"id": "f20", "method": "events.subscribe", "params": {"subscriptions": [{"type": "pane.tool_requested"}]}}),
        json!({"id": "f21", "method": "gram.list", "params": {}}),
        json!({"id": "f22", "method": "prompt_log.list", "params": {}}),
        json!({"id": "f23", "method": "gitmoot.message.show", "params": {"id": "42"}}),
    ];

    for req in forbidden_requests {
        let method = req["method"].as_str().unwrap().to_string();
        let reply = send_mcp(&mut stream, req);
        assert_eq!(
            reply["error"]["code"], "guest_forbidden",
            "{method} must be denied to MCP principal: {reply}"
        );
    }

    hang_up_after_reply(stream.get_ref());
    handle.join().unwrap();

    let entries = crate::guest::audit::read(&harness.dir.0, Some(&grant_id), None, 100).unwrap();
    let denied_methods: Vec<_> = entries
        .iter()
        .filter(|e| e.event == GuestAuditEvent::Denied)
        .filter_map(|e| e.method.as_deref())
        .collect();
    assert!(denied_methods.contains(&"pane.send_text"));
    assert!(denied_methods.contains(&"fs.read_file"));
    assert!(denied_methods.contains(&"fs.stat_file"));
    assert!(denied_methods.contains(&"fs.read_range"));
    assert!(denied_methods.contains(&"mcp.grant.create"));
    assert!(denied_methods.contains(&"guest.list"));
    assert!(denied_methods.contains(&"gitmoot.message.show"));
}
