//! Dynamic folder sharing for guests: live folder membership enforcement,
//! strict field stripping, dynamic add/remove/delete stream revocation + lease
//! release, share_gram scoping, owner RPC validation, and a 250-step seeded
//! property test asserting fail-closed access control.

use super::*;
use crate::api::schema::{AgentGroupFolder, AgentGroups};

/// Helper to create and admit a folder guest in `harness.dir`.
fn admit_folder_guest(
    harness: &Harness,
    folder_id: &str,
    folder_name: &str,
    share_gram: bool,
    device: u8,
) -> GuestPrincipal {
    let grant = GuestGrantInfo::folder(folder_id.into(), folder_name.into());
    let invite = crate::guest::store::create_invite(
        &harness.dir.0,
        "folderdev",
        grant,
        "Jerry",
        "Jerry's Mac Studio",
        0,
        3600,
        share_gram,
        now_ms(),
    )
    .unwrap();
    let hello = json!({
        "v": 1,
        "invite_id": invite.record.invite_id,
        "secret": invite.secret,
        "device": "iPhone"
    });
    match admit_in(harness.dir.0.clone(), [device; 32], &hello) {
        Admission::Admitted { principal, .. } => principal,
        Admission::Refused(error) => panic!("refused: {error}"),
    }
}

/// Set owner `agent_groups` via `agent.groups.set` and return the new revision.
fn set_groups(harness: &Harness, revision: u64, folders: Value, stars: Value) -> u64 {
    let reply = owner(
        harness,
        json!({
            "id": "set-groups",
            "method": "agent.groups.set",
            "params": {
                "revision": revision,
                "folders": folders,
                "stars": stars,
            }
        }),
    );
    reply["result"]["revision"]
        .as_u64()
        .unwrap_or_else(|| panic!("agent.groups.set failed: {reply}"))
}

/// Call `guest_owner::handle_local` directly against the harness's `api_tx`.
fn owner_guest_rpc(harness: &Harness, request: Value) -> Value {
    let req: Request = serde_json::from_value(request).expect("valid guest owner request");
    let raw = crate::api::server::guest_owner::handle_local(&req, &harness.api_tx);
    serde_json::from_str(&raw).expect("valid JSON response")
}

/// Add an extra live agent workspace to `harness` and return `(ws_idx, pane_id, terminal_id)`.
fn add_extra_agent(
    harness: &Harness,
    ws_name: &str,
    agent_name: Option<&str>,
) -> (usize, String, String) {
    let ws_name = ws_name.to_string();
    let agent_name = agent_name.map(str::to_string);
    let (tx, rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let ws_idx = app.state.workspaces.len();
            app.state
                .workspaces
                .push(crate::workspace::Workspace::test_new(&ws_name));
            app.state.ensure_test_terminals();
            let pane = app.state.workspaces[ws_idx].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[ws_idx].tabs[0].panes[&pane]
                .attached_terminal_id
                .clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            if let Some(name) = agent_name {
                terminal.set_agent_name(name);
            }
            terminal.set_detected_state(
                Some(crate::detect::Agent::Pi),
                crate::detect::AgentState::Idle,
            );
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr".into(),
                agent: "pi".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id(format!("session-{ws_idx}"))
                    .unwrap(),
            });
            let (runtime, _pty_rx) =
                crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                    80,
                    24,
                    1024 * 1024,
                    &[],
                    4,
                );
            app.state.insert_test_runtime(pane, runtime);
            let pane_id = app.public_pane_id(ws_idx, pane).unwrap();
            tx.send((ws_idx, pane_id, terminal_id.to_string())).unwrap();
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap()
}

/// Wait until a pane's PTY leases match `predicate` (with bounded timeout).
fn wait_for_lease(
    harness: &Harness,
    index: usize,
    timeout: Duration,
    predicate: impl Fn(&[(String, u16, u16, Duration)]) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let (_, leases) = harness.pty(index);
        if predicate(&leases) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Owner `guest.invite.create` validation (both / neither / unknown folder /
/// valid folder) + `guest.list` live folder_name, folder_members, and deleted
/// fallback + `guest.update` (`share_gram`, `machine_label`) + `guest.revoke`.
#[test]
fn folder_invite_owner_rpc_validation_and_live_guest_list() {
    let _config = ConfigHome::new("folder-owner-rpc");
    let harness = start("folder-owner-rpc");

    // Passing both `target` and `folder_id` -> invalid_params.
    let both = owner_guest_rpc(
        &harness,
        json!({
            "id": "1",
            "method": "guest.invite.create",
            "params": {
                "target": "llm-opt",
                "folder_id": "f1",
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }),
    );
    assert_eq!(both["error"]["code"], "invalid_params", "{both}");

    // Passing neither `target` nor `folder_id` -> invalid_params.
    let neither = owner_guest_rpc(
        &harness,
        json!({
            "id": "2",
            "method": "guest.invite.create",
            "params": {
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }),
    );
    assert_eq!(neither["error"]["code"], "invalid_params", "{neither}");

    // Unknown `folder_id` -> folder_not_found.
    let missing = owner_guest_rpc(
        &harness,
        json!({
            "id": "3",
            "method": "guest.invite.create",
            "params": {
                "folder_id": "does-not-exist",
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }),
    );
    assert_eq!(missing["error"]["code"], "folder_not_found", "{missing}");

    // Create folder `f1` and invite `alice` to it (note: use a local stub relay
    // config or accept fallback to long web_url if relay is unreachable).
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // Point relay_url at a fast local stub so `create_folder_invite` never hits network.
    let stub = crate::guest::link::invite::tests::StubInviteRelay::start(201);
    let groups_val = owner(
        &harness,
        json!({"id": "g", "method": "agent.groups.get", "params": {}}),
    );
    let groups = AgentGroups {
        revision: groups_val["result"]["revision"].as_u64().unwrap(),
        folders: serde_json::from_value(groups_val["result"]["folders"].clone()).unwrap(),
        stars: serde_json::from_value(groups_val["result"]["stars"].clone()).unwrap(),
    };
    let relay = crate::guest::InviteRelay {
        url: stub.url.clone(),
        link_wait: Duration::ZERO,
        accounts: true,
    };
    let (invite, url, _web_url) = crate::guest::create_folder_invite(
        &groups,
        "f1",
        "alice",
        "Jerry",
        "Mac Studio",
        0,
        None,
        false,
        &relay,
    )
    .expect("folder invite created");
    assert_eq!(invite.grant.folder_id.as_deref(), Some("f1"));
    assert_eq!(invite.grant.folder_name.as_deref(), Some("Reviews"));
    assert_eq!(
        invite.grant.folder_members.as_deref(),
        Some(&["llm-opt".to_string()][..])
    );

    // Accept the invite into the config home's guest store.
    let encoded = url.rsplit('#').next().unwrap();
    let payload: Value =
        serde_json::from_slice(&crate::guest::store::b64url_decode(encoded).unwrap()).unwrap();
    assert_eq!(payload["folder_id"], "f1");
    assert_eq!(payload["folder_name"], "Reviews");
    let admitted = crate::guest::admit(
        [15; 32],
        &json!({
            "v": 1,
            "invite_id": invite.invite_id,
            "secret": payload["secret"],
            "device": "iPhone"
        }),
    );
    let guest_id = match admitted {
        LinkAdmission::Admitted { reply, .. } => {
            assert_eq!(reply["features"]["folder"], true);
            assert_eq!(reply["folder"]["id"], "f1");
            reply["guest_id"].as_str().unwrap().to_string()
        }
        LinkAdmission::Refused(err) => panic!("refused: {err}"),
    };

    // Rename folder and add a member -> `guest.list` shows live name & members!
    let rev = set_groups(
        &harness,
        rev,
        json!([{"id": "f1", "name": "Renamed Reviews", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let list = owner_guest_rpc(
        &harness,
        json!({"id": "l1", "method": "guest.list", "params": {}}),
    );
    let g = &list["result"]["guests"][0];
    assert_eq!(g["guest_id"], guest_id);
    assert_eq!(g["grant"]["folder_id"], "f1");
    assert_eq!(g["grant"]["folder_name"], "Renamed Reviews");
    assert_eq!(
        g["grant"]["folder_members"],
        json!(["llm-opt", "other-agent"])
    );
    assert!(g["grant"].get("folder_deleted").is_none());

    // `guest.update` (`share_gram` and `machine_label`) work identically on folder shares.
    let upd_gram = owner_guest_rpc(
        &harness,
        json!({"id": "u1", "method": "guest.update", "params": {"guest_id": guest_id, "share_gram": true}}),
    );
    assert_eq!(upd_gram["result"]["guest"]["share_gram"], true);
    assert_eq!(
        upd_gram["result"]["guest"]["grant"]["folder_name"],
        "Renamed Reviews"
    );
    let upd_label = owner_guest_rpc(
        &harness,
        json!({"id": "u2", "method": "guest.update", "params": {"guest_id": guest_id, "machine_label": "Studio 2"}}),
    );
    assert_eq!(upd_label["result"]["guest"]["machine_label"], "Studio 2");

    // Deleting the folder falls back to stored folder_name and marks `folder_deleted: true`.
    let _rev = set_groups(&harness, rev, json!([]), json!([]));
    let list_deleted = owner_guest_rpc(
        &harness,
        json!({"id": "l2", "method": "guest.list", "params": {}}),
    );
    let g_del = &list_deleted["result"]["guests"][0];
    assert_eq!(g_del["grant"]["folder_id"], "f1");
    assert_eq!(g_del["grant"]["folder_name"], "Reviews");
    assert_eq!(g_del["grant"]["folder_members"], json!([]));
    assert_eq!(g_del["grant"]["folder_deleted"], true);

    // `guest.revoke` revokes the folder share cleanly.
    let revoked = owner_guest_rpc(
        &harness,
        json!({"id": "rv", "method": "guest.revoke", "params": {"guest_id": guest_id}}),
    );
    assert_eq!(revoked["result"]["guest_id"], guest_id);
}

/// `agent.list` strict filtering & field stripping: never leaks outside,
/// other-folder, archived, or unnamed agents, nor `background_work`/owner-only fields.
#[test]
fn folder_agent_list_strictly_filters_and_strips_owner_only_fields() {
    let harness = start("folder-list-strip");
    let (_ws2, _pane2, _term2) = add_extra_agent(&harness, "third", Some("third-agent"));
    let (_ws3, _pane3, _term3) = add_extra_agent(&harness, "unnamed", None);

    // Push an archived agent whose name is listed in `f1`, and attach background_work + cwd to `llm-opt`.
    let (done_tx, done_rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let pane0 = app.state.workspaces[0].tabs[0].root_pane;
            let term0 = app.state.workspaces[0].tabs[0].panes[&pane0]
                .attached_terminal_id
                .clone();
            app.state
                .archived_agents
                .push(crate::persist::ArchivedAgentSnapshot {
                    name: Some("archived-in-f1".into()),
                    kind: "codex".into(),
                    terminal_id: "term-archived".into(),
                    agent_session: crate::persist::PaneAgentSessionSnapshot {
                        source: "herdr:codex".into(),
                        agent: "codex".into(),
                        kind: crate::agent_resume::AgentSessionRefKind::Id,
                        value: "sess-arch".into(),
                    },
                    cwd: std::path::PathBuf::from("/secret/archived"),
                    occupant_generation: 1,
                    archived: crate::persist::ArchivedAgentMeta {
                        at: "2026-12-10T00:00:00Z".into(),
                        by: "owner".into(),
                        reason: None,
                    },
                    parked_work: vec![json!({"secret": "parked"})],
                    origin_workspace_id: None,
                    origin_tab_id: None,
                    pane_label: None,
                    fence: None,
                    topics_enabled: false,
                    topics_switch_pending: None,
                });
            app.state
                .terminals
                .get_mut(&term0)
                .unwrap()
                .set_terminal_title(Some("Secret Title".into()));
            done_tx.send(()).unwrap();
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // f1 has `llm-opt` and `archived-in-f1`; f2 has `third-agent`; `other-agent` is unfiled.
    set_groups(
        &harness,
        0,
        json!([
            {"id": "f1", "name": "Shared", "order": 0, "members": ["llm-opt", "archived-in-f1"]},
            {"id": "f2", "name": "Private", "order": 1, "members": ["third-agent"]}
        ]),
        json!(["other-agent"]),
    );

    let guest = admit_folder_guest(&harness, "f1", "Shared", false, 20);
    let reply = harness.call(
        &guest,
        json!({"id": "l", "method": "agent.list", "params": {}}),
    );
    assert_eq!(code(&reply), "<success>", "{reply:?}");
    let agents = reply[0]["result"]["agents"].as_array().unwrap();
    assert_eq!(
        agents.len(),
        1,
        "only live non-archived f1 member: {agents:?}"
    );
    assert_eq!(agents[0]["name"], "llm-opt");
    assert_eq!(agents[0]["guest_running"], true);
    assert_eq!(keys(&agents[0]), set(&AGENT_VIEW_KEYS));
    assert_eq!(
        reply[0]["result"]["folder"],
        json!({"id": "f1", "name": "Shared", "deleted": false})
    );

    let serialized = serde_json::to_string(&reply).unwrap();
    for secret in [
        "other-agent",
        "third-agent",
        "archived-in-f1",
        "Private",
        "background_work",
        "topic_sessions",
        "Secret Title",
        "agent_session",
        "workspace_id",
        "tab_id",
        "parked_work",
    ] {
        assert!(
            !serialized.contains(secret),
            "leaked {secret} in {serialized}"
        );
    }

    // Folder guests still cannot read or mutate `agent.groups.*` or reach outside/archived agents.
    for req in [
        json!({"id": "g1", "method": "agent.groups.get", "params": {}}),
        json!({"id": "g2", "method": "agent.groups.set", "params": {"revision": 1, "folders": [], "stars": []}}),
        json!({"id": "o1", "method": "agent.get", "params": {"target": "other-agent"}}),
        json!({"id": "o2", "method": "agent.get", "params": {"target": "third-agent"}}),
        json!({"id": "o3", "method": "agent.get", "params": {"target": "archived-in-f1"}}),
        json!({"id": "o4", "method": "agent.prompt", "params": {"target": "other-agent", "text": "nope"}}),
        json!({"id": "o5", "method": "agent.prompt", "params": {"target": "studio/llm-opt", "text": "nope"}}),
    ] {
        let res = harness.call(&guest, req.clone());
        assert_eq!(code(&res), "guest_forbidden", "{req} -> {res:?}");
    }
}

/// Dynamic add: adding a new agent via `agent.groups.set` immediately grants
/// access via `agent.list`, `agent.get`, `agent.read`, `agent.prompt`, and
/// `pane.stream` on the SAME connection without any new invite, and audits
/// `guest_id`, `folder_id`, resolved `terminal_id`, and `agent_name`.
#[test]
fn dynamic_folder_add_grants_immediate_access_without_new_invite() {
    let harness = start("folder-dynamic-add");
    harness.print_lines(1, "other-line", 5);
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Team", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Team", false, 21);

    // Keep ONE persistent multi-request connection open across the folder add!
    let (mut client, server) = UnixStream::pair().unwrap();
    let (api_tx, event_hub, running, guest_clone) = (
        harness.api_tx.clone(),
        harness.event_hub.clone(),
        Arc::clone(&harness.running),
        guest.clone(),
    );
    let handle = std::thread::spawn(move || {
        let _ = serve_guest_with(&api_tx, &event_hub, &running, guest_clone, server);
    });
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());

    let mut ask_same_conn = |req: Value| -> Value {
        writeln!(client, "{req}").unwrap();
        read_reply(&mut reader).expect("reply on persistent session")
    };

    // Before add: `other-agent` is forbidden.
    let denied = ask_same_conn(
        json!({"id": "1", "method": "agent.get", "params": {"target": "other-agent"}}),
    );
    assert_eq!(denied["error"]["code"], "guest_forbidden", "{denied}");

    // Owner adds `other-agent` to `f1`.
    set_groups(
        &harness,
        rev,
        json!([{"id": "f1", "name": "Team", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );

    // Immediately accessible on the SAME connection!
    let list = ask_same_conn(json!({"id": "2", "method": "agent.list", "params": {}}));
    let names: std::collections::BTreeSet<&str> = list["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["name"].as_str())
        .collect();
    assert_eq!(names, set(&["llm-opt", "other-agent"]));

    let got = ask_same_conn(
        json!({"id": "3", "method": "agent.get", "params": {"target": "other-agent"}}),
    );
    assert_eq!(got["result"]["agent"]["name"], "other-agent", "{got}");
    let other_terminal_id = got["result"]["agent"]["terminal_id"]
        .as_str()
        .unwrap()
        .to_string();

    let read = ask_same_conn(
        json!({"id": "4", "method": "agent.read", "params": {"target": "other-agent", "source": "recent", "lines": 5}}),
    );
    assert!(
        read["result"]["read"]["text"]
            .as_str()
            .unwrap()
            .contains("other-line-4"),
        "{read}"
    );

    let prompted = ask_same_conn(
        json!({"id": "5", "method": "agent.prompt", "params": {"target": "other-agent", "text": "hello folder"}}),
    );
    assert_eq!(prompted["result"]["type"], "agent_prompted", "{prompted}");
    let pty_written = harness.pty_text(1, Duration::from_millis(500));
    assert!(
        pty_written.contains("folderdev (via HerdrUp): hello folder"),
        "{pty_written:?}"
    );

    // Audit log recorded guest_id, folder_id, resolved terminal_id, and agent_name.
    let audit = crate::guest::audit::read(&harness.dir.0, Some(&guest.guest_id), None, 20).unwrap();
    let prompt_entry = audit
        .iter()
        .find(|e| e.event == GuestAuditEvent::Prompt && e.method.as_deref() == Some("agent.prompt"))
        .expect("prompt audit entry");
    assert_eq!(prompt_entry.guest_id, guest.guest_id);
    assert_eq!(prompt_entry.folder_id.as_deref(), Some("f1"));
    assert_eq!(prompt_entry.pane, other_terminal_id);
    assert_eq!(prompt_entry.agent_name.as_deref(), Some("other-agent"));
    assert_eq!(prompt_entry.text.as_deref(), Some("hello folder"));

    // Cleanly close persistent connection, then open `pane.stream` on `other-agent`.
    drop(client);
    drop(reader);
    handle.join().unwrap();

    let (mut stream_reader, stream_handle) = harness.open(
        &guest,
        json!({"id": "s1", "method": "pane.stream", "params": {"pane_id": "other-agent", "viewer_id": "v"}}),
    );
    let started = read_reply(&mut stream_reader).expect("stream_started");
    assert_eq!(started["result"]["type"], "stream_started", "{started}");
    let reset = read_reply(&mut stream_reader).expect("reset frame");
    assert_eq!(reset["frame"], "reset", "{reset}");
    hang_up_after_reply(stream_reader.get_ref());
    drop(stream_reader);
    stream_handle.join().unwrap();
}

/// Dynamic remove & folder delete: removing an agent or deleting the folder
/// immediately closes an active `pane.stream` with `guest_forbidden`, releases
/// the `guest:<guest_id>` PTY width lease, and rejects subsequent RPCs.
#[test]
fn dynamic_remove_and_folder_delete_close_streams_release_leases_and_forbid() {
    let harness = start("folder-remove-del");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Ops", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Ops", false, 22);
    let expected_viewer = format!("guest:{}", guest.guest_id);

    // Open active `pane.stream` on `other-agent` (index 1) and take a PTY width lease.
    let (mut reader1, handle1) = harness.open(
        &guest,
        json!({"id": "s1", "method": "pane.stream", "params": {"pane_id": "other-agent", "viewer_id": "ignored"}}),
    );
    assert_eq!(
        read_reply(&mut reader1).unwrap()["result"]["type"],
        "stream_started"
    );
    assert_eq!(read_reply(&mut reader1).unwrap()["frame"], "reset");

    let resized = harness.call(
        &guest,
        json!({"id": "r1", "method": "pane.set_pty_size", "params": {"pane_id": "other-agent", "cols": 60, "rows": 20, "lock": true, "ttl_ms": 30000}}),
    );
    assert_eq!(resized[0]["result"]["type"], "pane_pty_size", "{resized:?}");
    assert!(
        wait_for_lease(&harness, 1, Duration::from_secs(2), |leases| {
            leases.iter().any(|(v, _, _, _)| v == &expected_viewer)
        }),
        "guest PTY lease should be active on other-agent"
    );

    // Owner removes `other-agent` from `f1`.
    let rev = set_groups(
        &harness,
        rev,
        json!([{"id": "f1", "name": "Ops", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // Stream on `other-agent` must close promptly with `guest_forbidden` and release its lease!
    let mut final_code = None;
    while let Some(line) = read_reply(&mut reader1) {
        if let Some(err_code) = line.pointer("/error/code").and_then(Value::as_str) {
            final_code = Some(err_code.to_string());
            break;
        }
    }
    assert_eq!(final_code.as_deref(), Some("guest_forbidden"));
    handle1.join().unwrap();
    assert!(
        wait_for_lease(&harness, 1, Duration::from_secs(2), |leases| {
            leases.iter().all(|(v, _, _, _)| v != &expected_viewer)
        }),
        "guest PTY lease must be released when removed from folder"
    );

    // Subsequent calls on `other-agent` are rejected; `llm-opt` still works!
    for req in [
        json!({"id": "g", "method": "agent.get", "params": {"target": "other-agent"}}),
        json!({"id": "p", "method": "agent.prompt", "params": {"target": "other-agent", "text": "x"}}),
        json!({"id": "r", "method": "agent.read", "params": {"target": "other-agent", "source": "recent"}}),
        json!({"id": "s", "method": "pane.stream", "params": {"pane_id": "other-agent"}}),
    ] {
        let res = harness.call(&guest, req.clone());
        assert_eq!(code(&res), "guest_forbidden", "{req} -> {res:?}");
    }
    let still_ok = harness.call(
        &guest,
        json!({"id": "ok", "method": "agent.get", "params": {"target": "llm-opt"}}),
    );
    assert_eq!(still_ok[0]["result"]["agent"]["name"], "llm-opt");

    // Now stream `llm-opt` (index 0) + take a lease, then DELETE folder `f1`!
    let (mut reader0, handle0) = harness.open(
        &guest,
        json!({"id": "s0", "method": "pane.stream", "params": {"pane_id": "llm-opt"}}),
    );
    assert_eq!(
        read_reply(&mut reader0).unwrap()["result"]["type"],
        "stream_started"
    );
    assert_eq!(read_reply(&mut reader0).unwrap()["frame"], "reset");
    let resized0 = harness.call(
        &guest,
        json!({"id": "r0", "method": "pane.set_pty_size", "params": {"pane_id": "llm-opt", "cols": 60, "rows": 20, "lock": true, "ttl_ms": 30000}}),
    );
    assert_eq!(
        resized0[0]["result"]["type"], "pane_pty_size",
        "{resized0:?}"
    );
    assert!(wait_for_lease(
        &harness,
        0,
        Duration::from_secs(2),
        |leases| { leases.iter().any(|(v, _, _, _)| v == &expected_viewer) }
    ));

    // Delete `f1`.
    let _rev = set_groups(&harness, rev, json!([]), json!([]));

    let mut final_code0 = None;
    while let Some(line) = read_reply(&mut reader0) {
        if let Some(err_code) = line.pointer("/error/code").and_then(Value::as_str) {
            final_code0 = Some(err_code.to_string());
            break;
        }
    }
    assert_eq!(final_code0.as_deref(), Some("guest_forbidden"));
    handle0.join().unwrap();
    assert!(
        wait_for_lease(&harness, 0, Duration::from_secs(2), |leases| {
            leases.iter().all(|(v, _, _, _)| v != &expected_viewer)
        }),
        "guest PTY lease must be released when folder is deleted"
    );

    // `agent.list` is empty with `folder.deleted: true`, and targeted calls return `guest_forbidden`.
    let list_after = harness.call(
        &guest,
        json!({"id": "l", "method": "agent.list", "params": {}}),
    );
    assert_eq!(list_after[0]["result"]["agents"], json!([]));
    assert_eq!(list_after[0]["result"]["folder"]["deleted"], true);
    let get_after = harness.call(
        &guest,
        json!({"id": "g0", "method": "agent.get", "params": {"target": "llm-opt"}}),
    );
    assert_eq!(code(&get_after), "guest_forbidden");
}

/// `share_gram`: exposes Grams from `created_ms` onward for current folder
/// members only (including newly added agents from `created_ms`; excludes
/// pre-grant Grams, non-members, removed agents, and owner posts), plus
/// `gram.post` scoping and attachment downloads.
#[test]
fn folder_share_gram_tracks_live_membership_from_created_ms() {
    use base64::Engine as _;

    let _config = ConfigHome::new("folder-gram");
    let harness = start("folder-gram");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Team", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // Pre-grant Grams: must NEVER be visible even if the agent is in the folder.
    send_gram(&harness, "llm-opt", "llm before share");
    send_gram(&harness, "other-agent", "other before share");
    std::thread::sleep(Duration::from_millis(5));

    let guest = admit_folder_guest(&harness, "f1", "Team", true, 23);

    // Post-grant Grams from both `llm-opt` (in folder) and `other-agent` (not yet in folder, with file).
    let llm_after = send_gram(&harness, "llm-opt", "llm after share");

    // Stage and attach a file to `other-agent`'s post-grant Gram.
    let upload_id = "owner-other-file";
    let up = owner(
        &harness,
        json!({
            "id": "up",
            "method": "gram.upload_chunk",
            "params": {
                "upload_id": upload_id,
                "offset": 0,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(b"secret-log")
            }
        }),
    );
    assert!(up.get("result").is_some(), "{up}");
    let other_after_reply = owner(
        &harness,
        json!({
            "id": "send-other",
            "method": "gram.send",
            "params": {
                "text": "other after share",
                "from": "other-agent",
                "caller_pane_id": harness.pane_ids[1],
                "file": {"upload_id": upload_id, "name": "log.txt", "mime": "text/plain"}
            }
        }),
    );
    let other_after_id = other_after_reply["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Owner's own post to `llm-opt` must stay private from the guest.
    owner(
        &harness,
        json!({"id": "op", "method": "gram.post", "params": {"text": "owner secret", "to": "llm-opt"}}),
    );

    // Guest `gram.post`: requires `to`, forbids outside agent, succeeds for member.
    let no_to = harness.call(
        &guest,
        json!({"id": "gp0", "method": "gram.post", "params": {"text": "missing to"}}),
    );
    assert_eq!(code(&no_to), "invalid_params", "{no_to:?}");
    let outside_to = harness.call(
        &guest,
        json!({"id": "gp1", "method": "gram.post", "params": {"text": "to outsider", "to": "other-agent"}}),
    );
    assert_eq!(code(&outside_to), "guest_forbidden", "{outside_to:?}");
    let member_post = harness.call(
        &guest,
        json!({"id": "gp2", "method": "gram.post", "params": {"text": "guest to llm", "to": "llm-opt"}}),
    );
    assert_eq!(
        member_post[0]["result"]["type"], "gram_sent",
        "{member_post:?}"
    );

    // Right now: guest sees `guest to llm` and `llm after share`, NOT `other after share` or pre-grant Grams!
    let list1 = guest_list(&harness, &guest, json!({}));
    assert_eq!(texts(&list1), ["guest to llm", "llm after share"]);
    assert_eq!(list1["messages"][0]["to"], "llm-opt");
    assert_eq!(
        code(&harness.call(
            &guest,
            json!({"id": "mr-bad", "method": "gram.mark_read", "params": {"id": other_after_id}})
        )),
        "guest_forbidden"
    );
    assert_eq!(
        code(&harness.call(
            &guest,
            json!({"id": "gf-bad", "method": "gram.get_file", "params": {"id": other_after_id}})
        )),
        "guest_forbidden"
    );

    // Add `other-agent` to `f1` -> its post-grant Gram (and NOT its pre-grant Gram!) is immediately visible + downloadable!
    let rev = set_groups(
        &harness,
        rev,
        json!([{"id": "f1", "name": "Team", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let list2 = guest_list(&harness, &guest, json!({}));
    assert_eq!(
        texts(&list2),
        ["guest to llm", "other after share", "llm after share"]
    );
    let file_ok = harness.call(
        &guest,
        json!({"id": "gf-ok", "method": "gram.get_file", "params": {"id": other_after_id}}),
    );
    assert_eq!(
        file_ok[0]["result"]["type"], "gram_file_content",
        "{file_ok:?}"
    );
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(file_ok[0]["result"]["data_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, b"secret-log");

    // Mark both visible Grams read.
    let mark_ok = harness.call(
        &guest,
        json!({"id": "mr-ok", "method": "gram.mark_read", "params": {"ids": [llm_after, other_after_id]}}),
    );
    assert_eq!(mark_ok[0]["result"]["type"], "ok", "{mark_ok:?}");

    // Remove `other-agent` from `f1` -> its Gram immediately disappears and file/mark_read fail closed!
    let rev = set_groups(
        &harness,
        rev,
        json!([{"id": "f1", "name": "Team", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let list3 = guest_list(&harness, &guest, json!({}));
    assert_eq!(texts(&list3), ["guest to llm", "llm after share"]);
    assert_eq!(
        code(&harness.call(
            &guest,
            json!({"id": "gf-rev", "method": "gram.get_file", "params": {"id": other_after_id}})
        )),
        "guest_forbidden"
    );

    // Delete `f1` -> zero Grams visible!
    let _rev = set_groups(&harness, rev, json!([]), json!([]));
    let list4 = guest_list(&harness, &guest, json!({}));
    assert!(texts(&list4).is_empty(), "{list4}");
}

/// `guest.revoke` closes ALL concurrent active `pane.stream` connections for
/// a folder guest across multiple agents and releases all PTY leases.
#[test]
fn folder_guest_revoke_closes_all_active_streams_across_agents() {
    let harness = start("folder-revoke-all");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "All", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "All", false, 24);
    let expected_viewer = format!("guest:{}", guest.guest_id);

    let (mut r0, h0) = harness.open(
        &guest,
        json!({"id": "s0", "method": "pane.stream", "params": {"pane_id": "llm-opt"}}),
    );
    let (mut r1, h1) = harness.open(
        &guest,
        json!({"id": "s1", "method": "pane.stream", "params": {"pane_id": "other-agent"}}),
    );
    assert_eq!(
        read_reply(&mut r0).unwrap()["result"]["type"],
        "stream_started"
    );
    assert_eq!(read_reply(&mut r0).unwrap()["frame"], "reset");
    assert_eq!(
        read_reply(&mut r1).unwrap()["result"]["type"],
        "stream_started"
    );
    assert_eq!(read_reply(&mut r1).unwrap()["frame"], "reset");

    for target in ["llm-opt", "other-agent"] {
        let res = harness.call(
            &guest,
            json!({"id": "rz", "method": "pane.set_pty_size", "params": {"pane_id": target, "cols": 60, "rows": 20, "lock": true, "ttl_ms": 30000}}),
        );
        assert_eq!(res[0]["result"]["type"], "pane_pty_size", "{res:?}");
    }
    for idx in [0, 1] {
        assert!(
            wait_for_lease(&harness, idx, Duration::from_secs(2), |leases| {
                leases.iter().any(|(v, _, _, _)| v == &expected_viewer)
            }),
            "lease on pane {idx} should be active before revoke"
        );
    }

    let closed =
        crate::guest::revoke_at(harness.dir.0.clone(), RevokeTarget::Guest(&guest.guest_id))
            .unwrap()
            .unwrap();
    assert_eq!(closed, 2, "both live streams should be flagged closed");

    for (mut reader, handle) in [(r0, h0), (r1, h1)] {
        let mut err_code = None;
        while let Some(line) = read_reply(&mut reader) {
            if let Some(c) = line.pointer("/error/code").and_then(Value::as_str) {
                err_code = Some(c.to_string());
                break;
            }
        }
        assert_eq!(err_code.as_deref(), Some("guest_revoked"));
        handle.join().unwrap();
    }

    for idx in [0, 1] {
        assert!(
            wait_for_lease(&harness, idx, Duration::from_secs(2), |leases| {
                leases.iter().all(|(v, _, _, _)| v != &expected_viewer)
            }),
            "lease on pane {idx} must be released after revoke"
        );
    }
}

/// Seeded deterministic property/fuzz test (250 randomized sequences of
/// folder membership edits, folder renames, folder deletes/recreates, agent
/// renames & name clears, multi-agent requests, and revokes) asserting the
/// fail-closed access control invariant at every step.
#[test]
fn folder_share_seeded_property_test_250_steps_fail_closed() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next() as usize) % n
        }
    }

    let harness = start("folder-fuzz-250");
    let (_ws2, pane2, _term2) = add_extra_agent(&harness, "agent2", Some("agent-2"));
    let (_ws3, pane3, _term3) = add_extra_agent(&harness, "agent3", Some("agent-3"));

    let panes = [
        harness.pane_ids[0].clone(),
        harness.pane_ids[1].clone(),
        pane2,
        pane3,
    ];
    let mut agent_names: Vec<Option<String>> = vec![
        Some("llm-opt".into()),
        Some("other-agent".into()),
        Some("agent-2".into()),
        Some("agent-3".into()),
    ];
    let mut f1_exists = true;
    let mut f1_name = "Shared".to_string();
    let mut f1_members: Vec<String> = vec!["llm-opt".into()];
    let mut f2_members: Vec<String> = vec!["other-agent".into()];
    let mut rev = set_groups(
        &harness,
        0,
        json!([
            {"id": "f1", "name": f1_name, "order": 0, "members": f1_members},
            {"id": "f2", "name": "Private", "order": 1, "members": f2_members},
        ]),
        json!([]),
    );

    let mut guest = admit_folder_guest(&harness, "f1", "Shared", false, 30);
    let mut revoked = false;
    let mut rng = Rng(0x5EED_F01D_E226_1210);
    let mut name_counter: u64 = 0;

    let sync_groups = |harness: &Harness,
                       rev: &mut u64,
                       f1_exists: bool,
                       f1_name: &str,
                       f1_members: &[String],
                       f2_members: &[String]| {
        let mut folders = Vec::new();
        if f1_exists {
            folders.push(json!({
                "id": "f1",
                "name": f1_name,
                "order": 0,
                "members": f1_members,
            }));
        }
        folders.push(json!({
            "id": "f2",
            "name": "Private",
            "order": 1,
            "members": f2_members,
        }));
        *rev = set_groups(harness, *rev, Value::Array(folders), json!([]));
    };

    for step in 0..250 {
        let op = rng.pick(7);
        match op {
            // Move a random named agent into f1 (removing from f2 if needed).
            0 => {
                let idx = rng.pick(panes.len());
                if let Some(name) = agent_names[idx].clone() {
                    if f1_exists && !f1_members.contains(&name) {
                        f2_members.retain(|m| m != &name);
                        f1_members.push(name);
                        sync_groups(
                            &harness,
                            &mut rev,
                            f1_exists,
                            &f1_name,
                            &f1_members,
                            &f2_members,
                        );
                    }
                }
            }
            // Move a random named agent out of f1 (either to f2 or unfiled).
            1 => {
                let idx = rng.pick(panes.len());
                if let Some(name) = agent_names[idx].clone() {
                    let was_in_f1 = f1_members.contains(&name);
                    let to_f2 = rng.pick(2) == 0;
                    if was_in_f1 || (to_f2 && !f2_members.contains(&name)) {
                        f1_members.retain(|m| m != &name);
                        if to_f2 && !f2_members.contains(&name) {
                            f2_members.push(name);
                        }
                        sync_groups(
                            &harness,
                            &mut rev,
                            f1_exists,
                            &f1_name,
                            &f1_members,
                            &f2_members,
                        );
                    }
                }
            }
            // Rename folder f1.
            2 => {
                if f1_exists {
                    f1_name = format!("Shared-{step}");
                    sync_groups(
                        &harness,
                        &mut rev,
                        f1_exists,
                        &f1_name,
                        &f1_members,
                        &f2_members,
                    );
                }
            }
            // Toggle f1 existence (delete or recreate empty/with 1 member).
            3 => {
                f1_exists = !f1_exists;
                if !f1_exists {
                    f1_members.clear();
                } else {
                    f1_name = format!("Recreated-{step}");
                }
                sync_groups(
                    &harness,
                    &mut rev,
                    f1_exists,
                    &f1_name,
                    &f1_members,
                    &f2_members,
                );
            }
            // Rename an agent (or give a cleared agent a fresh name), updating ground-truth groups via `agent.rename`.
            4 => {
                let idx = rng.pick(panes.len());
                name_counter += 1;
                let new_name = format!("a{idx}-r{name_counter}");
                let renamed = owner(
                    &harness,
                    json!({"id": "rn", "method": "agent.rename", "params": {"target": panes[idx], "name": new_name}}),
                );
                assert_eq!(renamed["result"]["agent"]["name"], new_name, "{renamed}");
                agent_names[idx] = Some(new_name);
                // Read back authoritative groups (since `agent.rename` runs `follow_rename`).
                let g = owner(
                    &harness,
                    json!({"id": "gg", "method": "agent.groups.get", "params": {}}),
                );
                rev = g["result"]["revision"].as_u64().unwrap();
                let folders: Vec<AgentGroupFolder> =
                    serde_json::from_value(g["result"]["folders"].clone()).unwrap();
                f1_members = folders
                    .iter()
                    .find(|f| f.id == "f1")
                    .map(|f| f.members.clone())
                    .unwrap_or_default();
                f2_members = folders
                    .iter()
                    .find(|f| f.id == "f2")
                    .map(|f| f.members.clone())
                    .unwrap_or_default();
            }
            // Clear an agent's name (making it unnamed -> must fail closed!).
            5 => {
                let idx = rng.pick(panes.len());
                if agent_names[idx].is_some() {
                    let cleared = owner(
                        &harness,
                        json!({"id": "cl", "method": "agent.rename", "params": {"target": panes[idx]}}),
                    );
                    assert!(cleared["result"]["agent"]["name"].is_null(), "{cleared}");
                    agent_names[idx] = None;
                }
            }
            // Occasionally revoke and re-admit to exercise revoke boundary.
            6 => {
                if !revoked && step % 25 == 0 {
                    crate::guest::revoke_at(
                        harness.dir.0.clone(),
                        RevokeTarget::Guest(&guest.guest_id),
                    )
                    .unwrap();
                    revoked = true;
                } else if revoked {
                    guest = admit_folder_guest(&harness, "f1", "Shared", false, 30);
                    revoked = false;
                }
            }
            _ => unreachable!(),
        }

        // Compute exact ground-truth allowed set for this step.
        let expected_allowed: HashSet<String> = if revoked || !f1_exists {
            HashSet::new()
        } else {
            agent_names
                .iter()
                .filter_map(|opt| opt.as_ref())
                .filter(|name| f1_members.contains(*name))
                .cloned()
                .collect()
        };

        // 1. Check `agent.list` invariant.
        let list_reply = harness.call(
            &guest,
            json!({"id": "l", "method": "agent.list", "params": {}}),
        );
        if revoked {
            assert_eq!(
                code(&list_reply),
                "guest_revoked",
                "step {step}: revoked guest must get guest_revoked"
            );
        } else {
            assert_eq!(
                code(&list_reply),
                "<success>",
                "step {step}: {list_reply:?}"
            );
            let returned: HashSet<String> = list_reply[0]["result"]["agents"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["name"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                returned, expected_allowed,
                "step {step}: agent.list mismatch (f1_exists={f1_exists}, f1_members={f1_members:?}, agent_names={agent_names:?})"
            );
        }

        // 2. Check a targeted RPC (`agent.get` + `agent.read`) against a randomly chosen pane.
        let probe_idx = rng.pick(panes.len());
        let pane_target = &panes[probe_idx];
        let is_allowed = !revoked
            && f1_exists
            && agent_names[probe_idx]
                .as_deref()
                .is_some_and(|n| f1_members.iter().any(|m| m == n));

        let get_reply = harness.call(
            &guest,
            json!({"id": "g", "method": "agent.get", "params": {"target": pane_target}}),
        );
        if revoked {
            assert_eq!(code(&get_reply), "guest_revoked", "step {step}");
        } else if is_allowed {
            assert_eq!(code(&get_reply), "<success>", "step {step}: {get_reply:?}");
            assert_eq!(
                get_reply[0]["result"]["agent"]["name"].as_str(),
                agent_names[probe_idx].as_deref()
            );
        } else {
            assert_eq!(
                code(&get_reply),
                "guest_forbidden",
                "step {step}: FAIL-CLOSED VIOLATION on pane {pane_target} (name={:?}, f1_exists={f1_exists}, f1_members={f1_members:?})",
                agent_names[probe_idx]
            );
        }
    }
}
