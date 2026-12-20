//! Dynamic folder sharing for guests: live folder membership enforcement,
//! strict field stripping, dynamic add/remove/delete stream revocation + lease
//! release, share_gram scoping, owner RPC validation, and a 250-step seeded
//! property test asserting fail-closed access control.

use super::*;
use crate::api::schema::AgentGroupFolder;

/// Helper to create and admit a folder guest in `harness.dir`, binding it to
/// the folder's live server-maintained incarnation.
fn admit_folder_guest_named(
    harness: &Harness,
    folder_id: &str,
    folder_name: &str,
    guest_name: &str,
    share_gram: bool,
    device: u8,
) -> GuestPrincipal {
    let snapshot = crate::api::server::remote_gate::load_agent_groups_snapshot(&harness.api_tx)
        .expect("agent groups snapshot");
    let incarnation = snapshot
        .incarnation(folder_id)
        .map(str::to_string)
        .unwrap_or_else(|| "missing-incarnation".into());
    let grant = GuestGrantInfo::folder(folder_id.into(), folder_name.into());
    let invite = crate::guest::store::create_invite_with_incarnation(
        &harness.dir.0,
        guest_name,
        grant,
        Some(incarnation),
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
    match crate::guest::admit_with_groups(
        harness.dir.0.clone(),
        &crate::guest::account::Env::PRODUCTION,
        [device; 32],
        &hello,
        Some(&snapshot),
    ) {
        Admission::Admitted { principal, .. } => principal,
        Admission::Refused(error) => panic!("refused: {error}"),
    }
}

/// Helper to create and admit a folder guest in `harness.dir`.
fn admit_folder_guest(
    harness: &Harness,
    folder_id: &str,
    folder_name: &str,
    share_gram: bool,
    device: u8,
) -> GuestPrincipal {
    admit_folder_guest_named(
        harness,
        folder_id,
        folder_name,
        "folderdev",
        share_gram,
        device,
    )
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
    let (_, groups) = crate::api::server::remote_gate::ensure_folder_groups_snapshot(
        &harness.api_tx,
        "f1",
        false,
    )
    .expect("folder snapshot");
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
    let admitted = crate::guest::admit_with_groups(
        crate::guest::store::guest_dir(),
        &crate::guest::account::Env::PRODUCTION,
        [15; 32],
        &json!({
            "v": 1,
            "invite_id": invite.invite_id,
            "secret": payload["secret"],
            "device": "iPhone"
        }),
        Some(&groups),
    );
    let guest_id = match admitted {
        Admission::Admitted { reply, .. } => {
            assert_eq!(reply["features"]["folder"], true);
            assert_eq!(reply["folder"]["id"], "f1");
            reply["guest_id"].as_str().unwrap().to_string()
        }
        Admission::Refused(err) => panic!("refused: {err}"),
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
        json!({"id": "l1", "method": "guest.list", "params": {"include_folders": true}}),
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
        json!({"id": "l2", "method": "guest.list", "params": {"include_folders": true}}),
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
    let mut f1_incarnation_alive = true;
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
            // Deleting f1 permanently invalidates the current grant's
            // incarnation even if a new folder is later recreated with id "f1"!
            3 => {
                f1_exists = !f1_exists;
                if !f1_exists {
                    f1_members.clear();
                    f1_incarnation_alive = false;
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
                } else if revoked && f1_exists {
                    guest = admit_folder_guest(&harness, "f1", "Shared", false, 30);
                    f1_incarnation_alive = true;
                    revoked = false;
                }
            }
            _ => unreachable!(),
        }

        // Compute exact ground-truth allowed set for this step.
        let expected_allowed: HashSet<String> = if revoked || !f1_exists || !f1_incarnation_alive {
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
            && f1_incarnation_alive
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

/// [1] P0: A private named session's agent with the same display name sharing
/// `gram.json` MUST NOT have its Grams or attachments exposed to a
/// default-session folder guest.
#[test]
fn named_session_gram_and_attachment_are_hidden_from_default_session_folder_guest() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let _config = ConfigHome::new("folder-p0-session-isolation");
    let harness = start("folder-p0-session-isolation");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 51);

    // Default-session agent `llm-opt` sends a Gram with an attachment.
    let ok_bytes = b"default-session-secret-ok";
    let ok_b64 = base64::engine::general_purpose::STANDARD.encode(ok_bytes);
    owner(
        &harness,
        json!({"id": "u1", "method": "gram.upload_chunk", "params": {"upload_id": "up-def", "offset": 0, "data_base64": ok_b64}}),
    );
    let default_sent = owner(
        &harness,
        json!({
            "id": "s1",
            "method": "gram.send",
            "params": {
                "text": "from default session",
                "caller_pane_id": harness.pane_ids[0],
                "file": {"upload_id": "up-def", "name": "ok.txt", "mime": "text/plain"}
            }
        }),
    );
    let default_id = default_sent["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Named-session agent ALSO named `llm-opt` writes to the shared `gram.json`
    // + `gram-files/` (with `sender_default_session: Some(false)`), plus an
    // older named daemon record with `sender_default_session: None`.
    for (id, text, default_flag) in [
        (
            "gram-named-session-1",
            "PRIVATE named session secret",
            Some(false),
        ),
        (
            "gram-legacy-unmarked-1",
            "PRIVATE unmarked daemon secret",
            None,
        ),
    ] {
        let secret_bytes = b"TOP_SECRET_NAMED_SESSION_FILE";
        let sha: String = sha2::Sha256::digest(secret_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let file_dir = crate::config::config_dir().join("gram-files").join(id);
        std::fs::create_dir_all(&file_dir).unwrap();
        std::fs::write(file_dir.join("secret.txt"), secret_bytes).unwrap();
        crate::persist::gram::append(crate::persist::gram::GramItem {
            id: id.into(),
            direction: crate::persist::gram::GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: text.into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: now_ms() + 100,
            read_by_owner: false,
            file: Some(crate::persist::gram::GramFile {
                name: "secret.txt".into(),
                size: secret_bytes.len() as u64,
                mime: "text/plain".into(),
                sha256: sha,
            }),
            expired_file: None,
            origin_id: String::new(),
            sender: Some(crate::persist::gram::GramSender {
                terminal_id: "term_named_private".into(),
                agent: Some("pi".into()),
                session: None,
                agent_incarnation: None,
            }),
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session: default_flag,
            sender_agent_name: Some("llm-opt".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: None,
            recipient_bound_on_coordinator: false,
            bound_to: None,
        })
        .unwrap();
    }

    // Folder guest sees ONLY the default-session Gram.
    let listed = guest_list(&harness, &guest, json!({}));
    assert_eq!(texts(&listed), ["from default session"], "{listed}");

    // Folder guest CAN fetch default-session attachment, CANNOT fetch or mark
    // read either named-session or unmarked Grams/attachments!
    let ok_file = harness.call(
        &guest,
        json!({"id": "f-ok", "method": "gram.get_file", "params": {"id": default_id}}),
    );
    assert_eq!(code(&ok_file), "<success>", "{ok_file:?}");

    for forbidden_id in ["gram-named-session-1", "gram-legacy-unmarked-1"] {
        for req in [
            json!({"id": "gf", "method": "gram.get_file", "params": {"id": forbidden_id}}),
            json!({"id": "gc", "method": "gram.get_file_chunk", "params": {"id": forbidden_id, "offset": 0}}),
            json!({"id": "mr", "method": "gram.mark_read", "params": {"id": forbidden_id}}),
        ] {
            let reply = harness.call(&guest, req.clone());
            assert_eq!(
                code(&reply),
                "guest_forbidden",
                "named/unmarked gram {forbidden_id} must fail closed for {req}: {reply:?}"
            );
        }
    }
}

/// [2] P1 (part A): Removing an agent from the shared folder right BEFORE the
/// app loop executes `agent.prompt`, `agent.read`, or `pane.stream` MUST reject
/// atomically with `guest_forbidden` (zero TOCTOU).
#[test]
fn folder_removal_before_app_loop_commit_rejects_operation_atomically() {
    let harness = start("folder-toctou-app-loop");
    harness.print_lines(0, "sensitive-line", 4);
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", false, 52);

    // 1. `agent.prompt`: remove `llm-opt` from `f1` right before the app loop commits.
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                rev,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let prompt_reply = harness.call(
        &guest,
        json!({"id": "p1", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "must not land"}}),
    );
    assert_eq!(code(&prompt_reply), "guest_forbidden", "{prompt_reply:?}");
    let pty_out = harness.pty_text(0, Duration::from_millis(80));
    assert!(
        !pty_out.contains("must not land"),
        "prompt must never reach PTY after concurrent removal: {pty_out:?}"
    );

    // Re-add `llm-opt` to `f1` (same folder incarnation stays alive!) and test `agent.read`.
    let rev = set_groups(
        &harness,
        rev + 1,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                rev,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let read_reply = harness.call(
        &guest,
        json!({"id": "r1", "method": "agent.read", "params": {"target": "llm-opt", "source": "recent"}}),
    );
    assert_eq!(code(&read_reply), "guest_forbidden", "{read_reply:?}");

    // Re-add `llm-opt` and test `pane.stream` open.
    let rev = set_groups(
        &harness,
        rev + 1,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                rev,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let stream_reply = harness.call(
        &guest,
        json!({"id": "st1", "method": "pane.stream", "params": {"pane_id": "llm-opt"}}),
    );
    assert_eq!(code(&stream_reply), "guest_forbidden", "{stream_reply:?}");
}

/// [2] P1 (part B): Removing an agent from the shared folder DURING the
/// blocking coordinator relay call inside `gram.list` MUST withhold the removed
/// member's Grams before returning to the guest.
#[test]
fn folder_removal_during_relayed_gram_list_withholds_removed_members_grams() {
    let (_config, harness, coordinator) = relay_remote("folder-toctou-gram-list");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 53);

    // Relay a Gram from `llm-opt` so it is mirrored locally and reconciled on `gram.list`.
    let sent = local_call(
        &harness,
        json!({"id": "s1", "method": "gram.send", "params": {"text": "secret before removal", "caller_pane_id": harness.pane_ids[0]}}),
    );
    assert!(
        sent["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .starts_with("relay-"),
        "{sent}"
    );

    // While `reconcile_copies` is blocked inside coordinator `gram.list`, remove `llm-opt` from `f1`!
    let control = harness.control.clone();
    coordinator.on_next_list(move || {
        let (tx, rx) = std_mpsc::channel();
        control
            .send(Box::new(move |app: &mut App| {
                app.agent_groups
                    .set(
                        rev,
                        vec![AgentGroupFolder {
                            id: "f1".into(),
                            name: "Reviews".into(),
                            order: 0,
                            members: vec![],
                        }],
                        vec![],
                        |_| true,
                    )
                    .unwrap();
                let _ = tx.send(());
            }))
            .unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });

    let listed = guest_list(&harness, &guest, json!({}));
    assert!(
        texts(&listed).is_empty(),
        "removed member's Gram must be withheld after reconcile: {listed}"
    );
}

/// [3] P1 & [15] P3: Two distinct guests both named `Alex` cannot read each
/// other's posted Grams or attachments; downloading one's own posted attachment
/// logs the resolved target `terminal_id` (non-empty `pane`) in `audit.jsonl`.
#[test]
fn distinct_guests_with_same_display_name_cannot_read_each_others_posts_and_audit_target() {
    use base64::Engine as _;

    let _config = ConfigHome::new("folder-same-guest-name");
    let harness = start("folder-same-guest-name");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let alex1 = admit_folder_guest_named(&harness, "f1", "Reviews", "Alex", true, 54);
    let alex2 = admit_folder_guest_named(&harness, "f1", "Reviews", "Alex", true, 55);
    assert_ne!(alex1.guest_id, alex2.guest_id);

    let probe0 = probe_target(&harness.api_tx, None, Some("llm-opt")).unwrap();
    let expected_terminal_id = probe0.agent.unwrap().terminal_id;

    let post_with_file = |guest: &GuestPrincipal, upload_id: &str, text: &str, content: &[u8]| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(content);
        let up = harness.call(
            guest,
            json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": upload_id, "offset": 0, "data_base64": b64}}),
        );
        assert_eq!(code(&up), "<success>", "{up:?}");
        let post = harness.call(
            guest,
            json!({
                "id": "p",
                "method": "gram.post",
                "params": {
                    "to": "llm-opt",
                    "text": text,
                    "file": {"upload_id": upload_id, "name": "note.txt", "mime": "text/plain"}
                }
            }),
        );
        assert_eq!(code(&post), "<success>", "{post:?}");
        post[0]["result"]["message"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let id1 = post_with_file(&alex1, "u-alex1", "Alex #1 private note", b"alex1-secret");
    let id2 = post_with_file(&alex2, "u-alex2", "Alex #2 private note", b"alex2-secret");

    // Alex #1 sees ONLY Alex #1's post; Alex #2 sees ONLY Alex #2's post.
    assert_eq!(
        texts(&guest_list(&harness, &alex1, json!({}))),
        ["Alex #1 private note"]
    );
    assert_eq!(
        texts(&guest_list(&harness, &alex2, json!({}))),
        ["Alex #2 private note"]
    );

    // Cross-guest attachment & mark_read fetches fail closed.
    for (guest, other_id) in [(&alex1, &id2), (&alex2, &id1)] {
        for req in [
            json!({"id": "gf", "method": "gram.get_file", "params": {"id": other_id}}),
            json!({"id": "gc", "method": "gram.get_file_chunk", "params": {"id": other_id, "offset": 0}}),
            json!({"id": "mr", "method": "gram.mark_read", "params": {"id": other_id}}),
        ] {
            let reply = harness.call(guest, req.clone());
            assert_eq!(code(&reply), "guest_forbidden", "{req} -> {reply:?}");
        }
    }

    // [15] P3: Alex #1 downloading their OWN posted attachment logs the
    // authorized target's non-empty `terminal_id` (`pane`) in `audit.jsonl`.
    let own_file = harness.call(
        &alex1,
        json!({"id": "own", "method": "gram.get_file", "params": {"id": id1}}),
    );
    assert_eq!(code(&own_file), "<success>", "{own_file:?}");
    let entries = crate::guest::audit::read(&alex1.dir, Some(&alex1.guest_id), None, 50).unwrap();
    let gram_file_entry = entries
        .iter()
        .find(|entry| entry.event == GuestAuditEvent::GramFile)
        .expect("GramFile audit entry must be recorded");
    assert_eq!(
        gram_file_entry.pane, expected_terminal_id,
        "own posted attachment audit must record resolved terminal_id, not empty pane"
    );
    assert_eq!(gram_file_entry.folder_id.as_deref(), Some("f1"));
    assert_eq!(gram_file_entry.agent_name.as_deref(), Some("llm-opt"));
}

/// [6] P1: A newly added folder member's post-acceptance relayed Gram (and
/// attachment) is witnessed independently of initial folder membership and
/// immediately backfilled when that member is added to the shared folder.
#[test]
fn relayed_gram_backfill_exposes_post_acceptance_grams_when_member_added_to_folder() {
    let (_config, harness, _coordinator) = relay_remote("folder-relay-backfill");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 56);

    // While `other-agent` is NOT YET in `f1`, it sends a post-acceptance relayed Gram with a file.
    let staged = local_call(
        &harness,
        json!({"id": "u", "method": "gram.upload_chunk", "params": {"upload_id": "up-other", "offset": 0, "data_base64": "aGVsbG8="}}),
    );
    assert_eq!(staged["result"]["type"], "ok", "{staged}");
    let sent = local_call(
        &harness,
        json!({
            "id": "s",
            "method": "gram.send",
            "params": {
                "text": "other-agent post-accept update",
                "caller_pane_id": harness.pane_ids[1],
                "file": {"upload_id": "up-other", "name": "out.txt", "mime": "text/plain"}
            }
        }),
    );
    let other_gram_id = sent["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Still hidden while `other-agent` is outside `f1`.
    assert!(texts(&guest_list(&harness, &guest, json!({}))).is_empty());

    // Owner adds `other-agent` to `f1` -> next `gram.list` immediately backfills it!
    set_groups(
        &harness,
        rev,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let listed = guest_list(&harness, &guest, json!({}));
    assert_eq!(
        texts(&listed),
        ["other-agent post-accept update"],
        "post-acceptance relayed Gram must backfill after adding member: {listed}"
    );
    let file = harness.call(
        &guest,
        json!({"id": "gf", "method": "gram.get_file_chunk", "params": {"id": other_gram_id, "offset": 0}}),
    );
    assert_eq!(file[0]["result"]["data_base64"], "aGVsbG8=", "{file:?}");
}

/// [7] P1: Refreshing a running folder member during relayed reconciliation
/// MUST NOT prune a paused/offline folder member's mirrored Grams or witnesses.
#[test]
fn relayed_reconcile_of_running_member_preserves_paused_members_mirror_and_witness() {
    let (_config, harness, _coordinator) = relay_remote("folder-relay-partial-reconcile");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 57);

    // Both `llm-opt` and `other-agent` send relayed Grams while both are running.
    let s1 = local_call(
        &harness,
        json!({"id": "s1", "method": "gram.send", "params": {"text": "from running llm-opt", "caller_pane_id": harness.pane_ids[0]}}),
    );
    let id1 = s1["result"]["message"]["id"].as_str().unwrap().to_string();
    let s2 = local_call(
        &harness,
        json!({"id": "s2", "method": "gram.send", "params": {"text": "from soon-paused other-agent", "caller_pane_id": harness.pane_ids[1]}}),
    );
    let id2 = s2["result"]["message"]["id"].as_str().unwrap().to_string();

    // Pause `other-agent` (stops foreground agent process in pane 1 while `llm-opt` stays running).
    let (tx, rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let pane1 = app.state.workspaces[1].tabs[0].root_pane;
            let term1 = app.state.workspaces[1].tabs[0].panes[&pane1]
                .attached_terminal_id
                .clone();
            app.state
                .terminals
                .get_mut(&term1)
                .unwrap()
                .set_detected_state(None, crate::detect::AgentState::Idle);
            let _ = tx.send(());
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Guest calls `gram.list` -> reconcile queries ONLY `llm-opt` (since `other-agent` is paused).
    let listed = guest_list(&harness, &guest, json!({}));
    let got = texts(&listed);
    assert!(
        got.iter().any(|text| text == "from running llm-opt")
            && got.iter().any(|text| text == "from soon-paused other-agent"),
        "paused member's mirrored Gram must NOT be pruned when only running member is reconciled: {listed}"
    );
    let mirrored_ids: HashSet<String> = crate::guest::mirror::load(&guest.dir)
        .unwrap()
        .into_iter()
        .map(|item| item.id)
        .collect();
    let witnessed_ids: HashSet<String> = crate::guest::mirror::witnessed(&guest.dir)
        .unwrap()
        .into_iter()
        .map(|item| item.id)
        .collect();
    assert!(mirrored_ids.contains(&id1) && mirrored_ids.contains(&id2));
    assert!(witnessed_ids.contains(&id1) && witnessed_ids.contains(&id2));
}

/// [9] P1: A resize racing with removal of agent A from a shared folder MUST
/// release ONLY agent A's PTY width lease, keeping the guest's width lease on
/// agent B intact.
#[test]
fn resize_racing_with_single_member_removal_releases_only_removed_terminals_lease() {
    let harness = start("folder-per-terminal-lease");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", false, 58);

    // Open streams on BOTH `llm-opt` (pane 0) and `other-agent` (pane 1).
    let (mut reader0, handle0) = harness.open(
        &guest,
        json!({"id": "st0", "method": "pane.stream", "params": {"pane_id": "llm-opt"}}),
    );
    let ack0 = read_reply(&mut reader0).unwrap();
    assert_eq!(ack0["result"]["type"], "stream_started", "{ack0}");
    let _reset0 = read_reply(&mut reader0).unwrap();

    let (mut reader1, handle1) = harness.open(
        &guest,
        json!({"id": "st1", "method": "pane.stream", "params": {"pane_id": "other-agent"}}),
    );
    let ack1 = read_reply(&mut reader1).unwrap();
    assert_eq!(ack1["result"]["type"], "stream_started", "{ack1}");
    let _reset1 = read_reply(&mut reader1).unwrap();

    // Acquire a width lease on pane 1 (`other-agent`).
    let r1 = harness.call(
        &guest,
        json!({"id": "sz1", "method": "pane.set_pty_size", "params": {"pane_id": "other-agent", "cols": 100, "rows": 30, "lock": true}}),
    );
    assert_eq!(code(&r1), "<success>", "{r1:?}");
    let viewer = format!("guest:{}", guest.guest_id);
    assert!(wait_for_lease(
        &harness,
        1,
        Duration::from_secs(2),
        |leases| {
            leases
                .iter()
                .any(|(v, cols, _, _)| v == &viewer && *cols == 100)
        }
    ));

    // Now resize pane 0 (`llm-opt`) while `after_resize` removes ONLY `llm-opt`
    // from `f1` right after the resize commits (triggering post-check cleanup).
    *harness.after_resize.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                rev,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["other-agent".into()],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let r0 = harness.call(
        &guest,
        json!({"id": "sz0", "method": "pane.set_pty_size", "params": {"pane_id": "llm-opt", "cols": 90, "rows": 28, "lock": true}}),
    );
    assert_eq!(code(&r0), "guest_forbidden", "{r0:?}");

    // Pane 0's lease MUST be released, while pane 1 (`other-agent`) MUST KEEP its lease!
    assert!(wait_for_lease(
        &harness,
        0,
        Duration::from_secs(2),
        |leases| { leases.iter().all(|(v, _, _, _)| v != &viewer) }
    ));
    let (_, leases1) = harness.pty(1);
    assert!(
        leases1
            .iter()
            .any(|(v, cols, _, _)| v == &viewer && *cols == 100),
        "other-agent's width lease must stay intact after llm-opt was removed: {leases1:?}"
    );

    drop(reader0);
    let _ = handle0.join();
    drop(reader1);
    let _ = handle1.join();
}

/// [10] P1: Folder `incarnation` survives edits/renames, but deleting a folder
/// and recreating a new folder with the exact same ID (`reviews`) mints a NEW
/// incarnation and NEVER re-grants access to old folder grants.
#[test]
fn deleting_and_recreating_folder_with_same_id_does_not_regrant_access() {
    let _config = ConfigHome::new("folder-incarnation-reuse");
    let harness = start("folder-incarnation-reuse");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "reviews", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // Create & admit via real `create_folder_invite` -> binds incarnation #1.
    let stub = crate::guest::link::invite::tests::StubInviteRelay::start(201);
    let (_, snap) = crate::api::server::remote_gate::ensure_folder_groups_snapshot(
        &harness.api_tx,
        "reviews",
        false,
    )
    .unwrap();
    let relay = crate::guest::InviteRelay {
        url: stub.url.clone(),
        link_wait: Duration::ZERO,
        accounts: false,
    };
    let (invite, url, _) = crate::guest::create_folder_invite(
        &snap, "reviews", "alice", "Jerry", "Mac", 0, None, true, &relay,
    )
    .unwrap();
    let encoded = url.rsplit('#').next().unwrap();
    let payload: Value =
        serde_json::from_slice(&crate::guest::store::b64url_decode(encoded).unwrap()).unwrap();
    let guest = match crate::guest::admit_with_groups(
        crate::guest::store::guest_dir(),
        &crate::guest::account::Env::PRODUCTION,
        [60; 32],
        &json!({"v": 1, "invite_id": invite.invite_id, "secret": payload["secret"], "device": "iPhone"}),
        Some(&snap),
    ) {
        crate::guest::Admission::Admitted { principal, .. } => principal,
        crate::guest::Admission::Refused(err) => {
            panic!("expected folder guest admission, got {err}")
        }
    };

    // Rename & edit members -> incarnation stays identical, access continues!
    let rev = set_groups(
        &harness,
        rev,
        json!([{"id": "reviews", "name": "Code Reviews", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let get_before = harness.call(
        &guest,
        json!({"id": "g1", "method": "agent.get", "params": {"target": "other-agent"}}),
    );
    assert_eq!(code(&get_before), "<success>", "{get_before:?}");

    // Delete `reviews`, then recreate a brand-new folder with the EXACT SAME ID `"reviews"`!
    let rev = set_groups(&harness, rev, json!([]), json!([]));
    let _rev = set_groups(
        &harness,
        rev,
        json!([{"id": "reviews", "name": "New Secret Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // Owner `guest.list` reports `folder_deleted: true` and `folder_members: []`.
    let list = owner_guest_rpc(
        &harness,
        json!({"id": "gl", "method": "guest.list", "params": {"include_folders": true}}),
    );
    let g = &list["result"]["guests"][0];
    assert_eq!(g["grant"]["folder_deleted"], true, "{list}");
    assert_eq!(g["grant"]["folder_members"], json!([]), "{list}");

    // Guest sees `folder.deleted = true`, empty `agents`, and `guest_forbidden` on all operations!
    let agent_list = harness.call(
        &guest,
        json!({"id": "al", "method": "agent.list", "params": {}}),
    );
    assert_eq!(
        agent_list[0]["result"]["folder"]["deleted"], true,
        "{agent_list:?}"
    );
    assert_eq!(
        agent_list[0]["result"]["agents"],
        json!([]),
        "{agent_list:?}"
    );

    for req in [
        json!({"id": "g2", "method": "agent.get", "params": {"target": "llm-opt"}}),
        json!({"id": "r2", "method": "agent.read", "params": {"target": "llm-opt", "source": "recent"}}),
        json!({"id": "p2", "method": "agent.prompt", "params": {"target": "llm-opt", "text": "nope"}}),
    ] {
        let reply = harness.call(&guest, req.clone());
        assert_eq!(
            code(&reply),
            "guest_forbidden",
            "recreated folder with reused ID must NOT re-grant access for {req}: {reply:?}"
        );
    }
}

/// [11] P1: Creating folder invites & grants persists them in
/// `folder_guests.json` (0600) and leaves `guests.json` 100% deserializable by
/// a strict legacy single-agent decoder requiring non-optional `agent_session`.
#[test]
fn folder_invite_and_grant_keep_guests_json_rollback_compatible() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyGrant {
        terminal_id: String,
        agent_name: Option<String>,
        #[serde(default)]
        #[allow(dead_code)]
        agent_kind: Option<String>,
        agent_session: crate::api::schema::AgentSessionInfo,
    }

    #[derive(serde::Deserialize)]
    struct LegacyGuestRecord {
        guest_id: String,
        grant: LegacyGrant,
    }

    #[derive(serde::Deserialize)]
    struct LegacyInviteRecord {
        invite_id: String,
        grant: LegacyGrant,
    }

    #[derive(serde::Deserialize)]
    struct LegacyGuestStore {
        #[serde(default)]
        guests: Vec<LegacyGuestRecord>,
        #[serde(default)]
        invites: Vec<LegacyInviteRecord>,
    }

    let harness = start("folder-rollback-store");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // Create a single-agent guest + a pending single-agent invite + a folder guest + a pending folder invite.
    let single_guest = harness.admit();
    let single_pending = harness.invite(1, "pending-single");
    let folder_guest = admit_folder_guest(&harness, "f1", "Reviews", true, 61);
    let folder_pending = crate::guest::store::create_invite_with_incarnation(
        &harness.dir.0,
        "pending-folder",
        GuestGrantInfo::folder("f1".into(), "Reviews".into()),
        Some("inc-1".into()),
        "Jerry",
        "Mac",
        0,
        3600,
        false,
        now_ms(),
    )
    .unwrap();

    // `folder_guests.json` holds the folder records with mode 0600.
    let folder_path = harness.dir.0.join("folder_guests.json");
    assert!(folder_path.exists());
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&folder_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // `guests.json` deserializes cleanly under the strict legacy decoder!
    let raw = std::fs::read(harness.dir.0.join("guests.json")).unwrap();
    let legacy: LegacyGuestStore = serde_json::from_slice(&raw)
        .expect("guests.json must remain 100% deserializable by strict legacy binary");
    assert_eq!(legacy.guests.len(), 1);
    assert_eq!(legacy.guests[0].guest_id, single_guest.guest_id);
    assert_eq!(
        legacy.guests[0].grant.agent_name.as_deref(),
        Some("llm-opt")
    );
    assert!(!legacy.guests[0].grant.terminal_id.is_empty());
    assert!(!legacy.guests[0].grant.agent_session.value.is_empty());
    assert!(legacy.invites.iter().any(|inv| {
        inv.invite_id == single_pending.record.invite_id
            && !inv.grant.agent_session.value.is_empty()
    }));
    assert!(!legacy
        .invites
        .iter()
        .any(|inv| inv.invite_id == folder_pending.record.invite_id));

    // And the current binary still sees BOTH single-agent AND folder shares seamlessly.
    let full = crate::guest::store::load_store(&harness.dir.0).unwrap();
    assert!(full
        .guests
        .iter()
        .any(|g| g.guest_id == single_guest.guest_id));
    assert!(full
        .guests
        .iter()
        .any(|g| g.guest_id == folder_guest.guest_id));
}

/// [13] P2: `guest.invite.create` selects single-agent vs folder on `Option`
/// presence (rejecting when both `target` and `folder_id` are `Some`, even if
/// one is whitespace) and matches `folder_id` verbatim without `.trim()`.
#[test]
fn folder_id_matches_verbatim_without_trimming_and_rejects_both_present() {
    let _config = ConfigHome::new("folder-verbatim-id");
    let harness = start("folder-verbatim-id");
    set_groups(
        &harness,
        0,
        json!([
            {"id": "reviews", "name": "Reviews", "order": 0, "members": ["llm-opt"]},
            {"id": "reviews ", "name": "Reviews Trailing Space", "order": 1, "members": ["other-agent"]}
        ]),
        json!([]),
    );

    // Passing BOTH `target: " "` (whitespace) and `folder_id: "reviews"` -> invalid_params.
    let both_ws = owner_guest_rpc(
        &harness,
        json!({
            "id": "b1",
            "method": "guest.invite.create",
            "params": {
                "target": "   ",
                "folder_id": "reviews",
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }),
    );
    assert_eq!(both_ws["error"]["code"], "invalid_params", "{both_ws}");

    // Blank `folder_id` -> invalid_params.
    let blank_folder = owner_guest_rpc(
        &harness,
        json!({
            "id": "b2",
            "method": "guest.invite.create",
            "params": {
                "folder_id": "   ",
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }),
    );
    assert_eq!(
        blank_folder["error"]["code"], "invalid_params",
        "{blank_folder}"
    );

    // Requesting `"reviews "` matches ONLY `"reviews "` (NOT trimmed to `"reviews"`)!
    let stub = crate::guest::link::invite::tests::StubInviteRelay::start(201);
    let (_, snap) = crate::api::server::remote_gate::ensure_folder_groups_snapshot(
        &harness.api_tx,
        "reviews ",
        false,
    )
    .unwrap();
    let relay = crate::guest::InviteRelay {
        url: stub.url.clone(),
        link_wait: Duration::ZERO,
        accounts: false,
    };
    let (invite, _, _) = crate::guest::create_folder_invite(
        &snap, "reviews ", "alice", "Jerry", "Mac", 0, None, false, &relay,
    )
    .unwrap();
    assert_eq!(invite.grant.folder_id.as_deref(), Some("reviews "));
    assert_eq!(
        invite.grant.folder_name.as_deref(),
        Some("Reviews Trailing Space")
    );
    assert_eq!(
        invite.grant.folder_members.as_deref(),
        Some(&["other-agent".to_string()][..])
    );

    // And a folder ID `"reviews  "` (two spaces) that does not exist returns `folder_not_found`,
    // never trimming down to `"reviews"`!
    let missing = owner_guest_rpc(
        &harness,
        json!({
            "id": "m1",
            "method": "guest.invite.create",
            "params": {
                "folder_id": "reviews  ",
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }),
    );
    assert_eq!(missing["error"]["code"], "folder_not_found", "{missing}");
}

/// [16] P3: `guest.update` validates and applies the update first, and fetches
/// `agent_groups` ONLY when the successful response contains folder grants.
#[test]
fn guest_update_fetches_agent_groups_only_after_success_and_only_for_folder_grants() {
    let _config = ConfigHome::new("folder-update-lazy-groups");
    let (api_tx, mut api_rx) = tokio::sync::mpsc::unbounded_channel::<ApiRequestMessage>();

    // 1. Invalid `guest.update` params must NEVER touch `api_tx` (zero app-loop calls).
    let invalid_req: Request = serde_json::from_value(json!({
        "id": "u-inv",
        "method": "guest.update",
        "params": {}
    }))
    .unwrap();
    let invalid_resp: Value = serde_json::from_str(&crate::api::server::guest_owner::handle_local(
        &invalid_req,
        &api_tx,
    ))
    .unwrap();
    assert_eq!(invalid_resp["error"]["code"], "invalid_params");
    assert!(
        api_rx.try_recv().is_err(),
        "invalid guest.update must not query agent_groups"
    );

    // 2. Successful `guest.update` on a single-agent guest must ALSO make ZERO
    // `agent_groups` calls!
    let dir = crate::guest::store::guest_dir();
    let inv = crate::guest::store::create_invite(
        &dir,
        "solo",
        GuestGrantInfo {
            terminal_id: "term_solo".into(),
            agent_name: Some("llm-opt".into()),
            agent_kind: Some("pi".into()),
            agent_session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "pi".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "s-solo".into(),
            }),
            folder_id: None,
            folder_name: None,
            folder_members: None,
            folder_deleted: None,
        },
        "Jerry",
        "Mac",
        0,
        3600,
        false,
        now_ms(),
    )
    .unwrap();
    let Admission::Admitted {
        principal: solo_guest,
        ..
    } = admit_in(
        dir,
        [62; 32],
        &json!({"v": 1, "invite_id": inv.record.invite_id, "secret": inv.secret, "device": "iPhone"}),
    )
    else {
        panic!("solo guest must be admitted");
    };

    let valid_req: Request = serde_json::from_value(json!({
        "id": "u-solo",
        "method": "guest.update",
        "params": {"guest_id": solo_guest.guest_id, "share_gram": true}
    }))
    .unwrap();
    let valid_resp: Value = serde_json::from_str(&crate::api::server::guest_owner::handle_local(
        &valid_req, &api_tx,
    ))
    .unwrap();
    assert_eq!(valid_resp["result"]["guest"]["share_gram"], true);
    assert!(
        api_rx.try_recv().is_err(),
        "single-agent guest.update must not query agent_groups"
    );
}

/// Reads the `terminal_id` string for workspace `ws_idx`'s root pane.
fn terminal_id(harness: &Harness, ws_idx: usize) -> String {
    let (tx, rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let pane = app.state.workspaces[ws_idx].tabs[0].root_pane;
            let tid = app.state.workspaces[ws_idx].tabs[0].panes[&pane]
                .attached_terminal_id
                .as_str()
                .to_string();
            let _ = tx.send(tid);
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap()
}

/// [2] P1: Relayed `gram.upload_chunk` and `gram.post` verify live folder scope
/// in the app loop BEFORE forwarding to the coordinator; mirrored full-file,
/// thumbnail, and chunk replies also enforce live folder scope before returning.
#[test]
fn relayed_post_upload_and_mirrored_file_replies_enforce_live_folder_scope() {
    use base64::Engine as _;

    let (_config, harness, _coordinator) = relay_remote("folder-relay-stale-auth");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 63);

    // 1. Seed a mirrored image attachment in the folder partition for `llm-opt`.
    let png_bytes: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8,
        0xcf, 0xc0, 0xf0, 0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    let sha: String = {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(png_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let mirrored_item = crate::persist::gram::GramItem {
        id: "relay-img-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "image".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now_ms() + 100,
        read_by_owner: false,
        file: Some(crate::persist::gram::GramFile {
            name: "dot.png".into(),
            size: png_bytes.len() as u64,
            mime: "image/png".into(),
            sha256: sha,
        }),
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: terminal_id(&harness, 0),
            agent: Some("pi".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "pi".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "session-0".into(),
            }),
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now_ms() + 100),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::add_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        mirrored_item,
        Some(png_bytes),
    )
    .unwrap();

    // 2. Remove `llm-opt` right before the scoped check for mirrored full file,
    //    thumbnail, and chunk replies: EVERY ONE MUST return `guest_forbidden`!
    let mut current_rev = rev;
    for (req_id, method, params) in [
        ("mf1", "gram.get_file", json!({"id": "relay-img-1"})),
        (
            "mf2",
            "gram.get_file",
            json!({"id": "relay-img-1", "thumbnail": {"max_px": 64}}),
        ),
        (
            "mf3",
            "gram.get_file_chunk",
            json!({"id": "relay-img-1", "offset": 0}),
        ),
    ] {
        // Restore membership before each call, then drop it atomically right
        // before the `GuestFolderScoped` verification in the app loop!
        current_rev = set_groups(
            &harness,
            current_rev,
            json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
            json!([]),
        );
        let r = current_rev;
        *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
            app.agent_groups
                .set(
                    r,
                    vec![AgentGroupFolder {
                        id: "f1".into(),
                        name: "Reviews".into(),
                        order: 0,
                        members: vec![],
                    }],
                    vec![],
                    |_| true,
                )
                .unwrap();
        }));
        let reply = harness.call(
            &guest,
            json!({"id": req_id, "method": method, "params": params}),
        );
        assert_eq!(
            code(&reply),
            "guest_forbidden",
            "{req_id} mirrored reply must fail closed on live scope loss: {reply:?}"
        );
        current_rev += 1;
    }

    // 3. Relayed `gram.upload_chunk`:
    //    (a) emptying the folder right before scoped check -> `guest_paused`
    //        (live folder, zero running members) BEFORE forwarding to coordinator!
    current_rev = set_groups(
        &harness,
        current_rev,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let r = current_rev;
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                r,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let up_paused = harness.call(
        &guest,
        json!({
            "id": "ru1",
            "method": "gram.upload_chunk",
            "params": {
                "upload_id": "u-stale",
                "offset": 0,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(b"hi")
            }
        }),
    );
    assert_eq!(code(&up_paused), "guest_paused", "{up_paused:?}");
    current_rev += 1;

    //    (b) deleting the folder right before scoped check -> `guest_forbidden`
    //        BEFORE forwarding to coordinator! (Tested below on a fresh guest so
    //        `f1`'s incarnation stays intact for step 4.)
    let guest_for_del = admit_folder_guest(&harness, "f1", "Reviews", true, 72);

    // 4. Relayed `gram.post`: remove member right before scoped check ->
    //    must reject `guest_forbidden` BEFORE forwarding to coordinator!
    current_rev = set_groups(
        &harness,
        current_rev,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let r = current_rev;
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                r,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let post_reply = harness.call(
        &guest,
        json!({
            "id": "rp1",
            "method": "gram.post",
            "params": {"text": "must not relay", "to": "llm-opt"}
        }),
    );
    assert_eq!(code(&post_reply), "guest_forbidden", "{post_reply:?}");
    current_rev += 1;

    // 5. Relayed `gram.upload_chunk` when folder is deleted right before scoped check -> `guest_forbidden`!
    current_rev = set_groups(
        &harness,
        current_rev,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let r = current_rev;
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups.set(r, vec![], vec![], |_| true).unwrap();
    }));
    let up_forb = harness.call(
        &guest_for_del,
        json!({
            "id": "ru2",
            "method": "gram.upload_chunk",
            "params": {
                "upload_id": "u-deleted",
                "offset": 0,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(b"hi")
            }
        }),
    );
    assert_eq!(code(&up_forb), "guest_forbidden", "{up_forb:?}");
}

/// [6] P1: If the sending pane/agent exits DURING the coordinator relay round
/// trip, `after_relayed_gram` still records backfill witness evidence using the
/// pre-send `RelaySender` identity and name captured before forwarding.
#[test]
fn relayed_send_records_witness_even_when_sender_exits_during_relay() {
    let (_config, harness, coordinator) = relay_remote("folder-relay-exit-witness");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 64);

    // Clear `other-agent` pane's terminal inside coordinator send handling so
    // the post-send `probe_target` finds NO agent after the relay returns!
    let control = harness.control.clone();
    let other_tid = terminal_id(&harness, 1);
    coordinator.on_next_send(move || {
        let (tx, rx) = std_mpsc::channel();
        control
            .send(Box::new(move |app: &mut App| {
                app.state.terminals.remove(other_tid.as_str());
                let _ = tx.send(());
            }))
            .unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });

    let sent = local_call(
        &harness,
        json!({
            "id": "s-exit",
            "method": "gram.send",
            "params": {"text": "last words before exit", "caller_pane_id": harness.pane_ids[1]}
        }),
    );
    let msg_id = sent["result"]["message"]["id"]
        .as_str()
        .expect("relayed send must succeed")
        .to_string();

    // Witness MUST have been recorded in `folder-gram-witnessed.json` despite exit!
    let witnessed = crate::guest::mirror::witnessed(&guest.dir).unwrap();
    let rec = witnessed
        .iter()
        .find(|item| item.id == msg_id)
        .expect("witness must be recorded from pre-send RelaySender evidence");
    assert_eq!(rec.sender_agent_name.as_deref(), Some("other-agent"));
    assert_eq!(rec.sender_default_session, Some(true));
}

/// [18] P1 & [15] P3: Local `gram.post` pins `target_terminal_id` so if the
/// scoped terminal renames between probe and commit (and an unshared agent
/// steals the old name), the post commits to the scoped terminal's live name
/// (never the unshared agent!) and preserves `recipient_terminal_id` for
/// attachment download audits even after the member exits.
#[test]
fn local_gram_post_follows_scoped_terminal_on_rename_and_audits_persisted_recipient() {
    use base64::Engine as _;

    let _config = ConfigHome::new("folder-post-rename-audit");
    let harness = start("folder-post-rename-audit");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 65);
    let shared_tid = terminal_id(&harness, 0);
    let unshared_tid = terminal_id(&harness, 1);

    // Stage an attachment first.
    let up = harness.call(
        &guest,
        json!({
            "id": "u1",
            "method": "gram.upload_chunk",
            "params": {
                "upload_id": "up-rename",
                "offset": 0,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(b"audit-payload")
            }
        }),
    );
    assert_eq!(code(&up), "<success>", "{up:?}");

    // Right before `GramPost` executes in the app loop: rename `shared_tid`
    // (`llm-opt` -> `llm-renamed`, folder follows!) and rename `unshared_tid`
    // (`other-agent` -> `llm-opt`, stealing the old name!).
    let s_tid = shared_tid.clone();
    let u_tid = unshared_tid.clone();
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        if let Some(t) = app.state.terminals.get_mut(s_tid.as_str()) {
            t.agent_name = Some("llm-renamed".into());
        }
        let _ =
            app.agent_groups
                .follow_rename(&s_tid, Some("llm-opt"), Some("llm-renamed"), |_| true);
        if let Some(t) = app.state.terminals.get_mut(u_tid.as_str()) {
            t.agent_name = Some("llm-opt".into());
        }
    }));

    let posted = harness.call(
        &guest,
        json!({
            "id": "p1",
            "method": "gram.post",
            "params": {
                "text": "for shared agent only",
                "to": "llm-opt",
                "file": {
                    "upload_id": "up-rename",
                    "name": "a.txt",
                    "mime": "text/plain"
                }
            }
        }),
    );
    assert_eq!(code(&posted), "<success>", "{posted:?}");
    let msg_id = posted[0]["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // Committed to `llm-renamed` (`shared_tid`), NEVER unshared `llm-opt`!
    assert_eq!(posted[0]["result"]["message"]["to"], "llm-renamed");
    let stored = crate::persist::gram::load()
        .into_iter()
        .find(|item| item.id == msg_id)
        .unwrap();
    assert_eq!(stored.to.as_deref(), Some("llm-renamed"));
    assert_eq!(
        stored.recipient_terminal_id.as_deref(),
        Some(shared_tid.as_str())
    );

    // [15] Remove `shared_tid` completely from terminals, then download our own
    // attachment: audit entry MUST still record `pane == shared_tid`!
    let (tx, rx) = std_mpsc::channel();
    let s_tid2 = shared_tid.clone();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            app.state.terminals.remove(s_tid2.as_str());
            let _ = tx.send(());
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let dl = harness.call(
        &guest,
        json!({"id": "dl1", "method": "gram.get_file", "params": {"id": msg_id}}),
    );
    assert_eq!(code(&dl), "<success>", "{dl:?}");
    let entries = crate::guest::audit::read(&guest.dir, Some(&guest.guest_id), None, 50).unwrap();
    let file_audit = entries
        .iter()
        .find(|e| e.event == GuestAuditEvent::GramFile)
        .expect("GramFile audit entry must be logged");
    assert_eq!(
        file_audit.pane, shared_tid,
        "audit must use persisted recipient_terminal_id even after member exits"
    );
}

/// [20] P1: Destructive reconciliation pruning MUST NOT delete a Gram that was
/// mirrored and witnessed AFTER the coordinator mailbox query began.
#[test]
fn reconciliation_preserves_gram_mirrored_while_mailbox_query_is_in_flight() {
    let (_config, harness, coordinator) = relay_remote("folder-reconcile-concurrent-mirror");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 66);

    // Seed an older relayed Gram so `reconcile_copies` actually queries coordinator.
    let first = local_call(
        &harness,
        json!({"id": "s1", "method": "gram.send", "params": {"text": "older msg", "caller_pane_id": harness.pane_ids[0]}}),
    );
    assert!(first["result"]["message"]["id"].as_str().is_some());

    // While coordinator `gram.list` is running, mirror & witness a brand-new
    // Gram locally that is NOT in the coordinator's response!
    let guest_dir = guest.dir.clone();
    let tid = terminal_id(&harness, 0);
    coordinator.on_next_list(move || {
        let new_item = crate::persist::gram::GramItem {
            id: "relay-inflight-new".into(),
            direction: crate::persist::gram::GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: "mirrored during mailbox read".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: now_ms() + 50,
            read_by_owner: false,
            file: None,
            expired_file: None,
            origin_id: String::new(),
            sender: Some(crate::persist::gram::GramSender {
                terminal_id: tid,
                agent: Some("pi".into()),
                session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "pi".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "session-0".into(),
                }),
                agent_incarnation: None,
            }),
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session: Some(true),
            sender_agent_name: Some("llm-opt".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: Some(now_ms() + 50),
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };
        crate::guest::mirror::witness_in(
            &guest_dir,
            crate::guest::mirror::MirrorPartition::Folder,
            new_item.clone(),
        )
        .unwrap();
        crate::guest::mirror::add_in(
            &guest_dir,
            crate::guest::mirror::MirrorPartition::Folder,
            new_item,
            None,
        )
        .unwrap();
    });

    let listed = guest_list(&harness, &guest, json!({}));
    assert!(
        texts(&listed).contains(&"mirrored during mailbox read".to_string()),
        "concurrently mirrored Gram must NOT be pruned by older mailbox query: {listed}"
    );
    assert!(
        crate::guest::mirror::witnessed(&guest.dir)
            .unwrap()
            .iter()
            .any(|item| item.id == "relay-inflight-new"),
        "concurrently witnessed Gram must NOT be forgotten"
    );
}

/// [21] P1: After a single-agent grant renames, reconciliation MUST prune
/// former-name Grams that were deleted on the coordinator (along with their
/// mirrored attachments and witnesses).
#[test]
fn reconciliation_prunes_coordinator_deleted_single_agent_gram_after_rename() {
    let (_config, harness, coordinator) = relay_remote("single-reconcile-rename-delete");
    let guest = harness.admit_with(0, true);

    // Send a relayed Gram under original name `llm-opt`.
    let sent = local_call(
        &harness,
        json!({"id": "s-pre-rename", "method": "gram.send", "params": {"text": "old name msg", "caller_pane_id": harness.pane_ids[0]}}),
    );
    let msg_id = sent["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        texts(&guest_list(&harness, &guest, json!({}))),
        ["old name msg"]
    );

    // Rename `llm-opt` -> `llm-renamed` (guest grant follows via `former_names`).
    let renamed = owner(
        &harness,
        json!({"id": "rn", "method": "agent.rename", "params": {"target": "llm-opt", "name": "llm-renamed"}}),
    );
    assert!(renamed.get("result").is_some(), "{renamed}");
    let updated_guest = guest.current().expect("grant still active after rename");

    // Delete `msg_id` on the coordinator and clear reconcile throttle.
    coordinator.names(&harness.pane_ids[0], "mac-studio/llm-renamed");
    coordinator.owner_deletes(&msg_id);
    RECONCILED.lock().unwrap().clear();

    // Next `gram.list` reconciles under `llm-renamed` and MUST prune the
    // coordinator-deleted former-name Gram and its witness!
    let after = guest_list(&harness, &updated_guest, json!({}));
    assert!(
        texts(&after).is_empty(),
        "coordinator-deleted former-name Gram must be pruned after rename: {after}"
    );
    assert!(
        crate::guest::mirror::witnessed(&updated_guest.dir)
            .unwrap()
            .iter()
            .all(|item| item.id != msg_id),
        "deleted former-name witness must also be forgotten"
    );
}

/// [22] P1: A stalled coordinator is bounded by a shared request-wide reconcile
/// budget (stopping before querying remaining members) while keeping partial
/// successful results from members queried before the budget expired.
#[test]
fn stalled_coordinator_respects_shared_reconcile_budget_and_keeps_partial_results() {
    let (_config, harness, coordinator) = relay_remote("folder-reconcile-shared-budget");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt", "other-agent"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 67);

    // Seed a mirrored Gram for `llm-opt` and drop it on coordinator so we can
    // observe member 1's partial result being applied!
    let s1 = local_call(
        &harness,
        json!({"id": "s1", "method": "gram.send", "params": {"text": "deleted on coord", "caller_pane_id": harness.pane_ids[0]}}),
    );
    let m1 = s1["result"]["message"]["id"].as_str().unwrap().to_string();
    let s2 = local_call(
        &harness,
        json!({"id": "s2", "method": "gram.send", "params": {"text": "stalled member", "caller_pane_id": harness.pane_ids[1]}}),
    );
    let m2 = s2["result"]["message"]["id"].as_str().unwrap().to_string();
    coordinator.owner_deletes(&m1);
    coordinator.owner_deletes(&m2);

    // Delay the SECOND coordinator `gram.list` call longer than the budget.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    coordinator.on_every_list(move || {
        if calls_ref.fetch_add(1, Ordering::SeqCst) >= 1 {
            std::thread::sleep(Duration::from_millis(600));
        }
    });

    let groups = load_agent_groups_snapshot(&harness.api_tx);
    RECONCILED.lock().unwrap().clear();
    let started = Instant::now();
    reconcile_copies_with_budget(
        &guest,
        &harness.api_tx,
        groups.as_ref(),
        Duration::from_millis(200),
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(550),
        "reconcile must stop at shared budget (took {elapsed:?})"
    );
    // Member 1 (`m1`) succeeded before budget expired -> pruned; stalled
    // member 2 (`m2`) did NOT complete -> safely retained!
    let remaining_ids: Vec<String> = crate::guest::mirror::load(&guest.dir)
        .unwrap()
        .into_iter()
        .map(|item| item.id)
        .collect();
    assert!(
        !remaining_ids.contains(&m1),
        "partial member 1 result applied"
    );
    assert!(
        remaining_ids.contains(&m2),
        "stalled member 2 record must not be pruned without authoritative completion"
    );
}

/// [30] P2: `guest.invite.create { folder_id, resolve_folder_name: true }`
/// atomically resolves unique display names and rejects ambiguous duplicate
/// names on the destination in one RPC without a separate pre-lookup.
#[test]
fn guest_invite_create_resolves_folder_display_name_atomically_on_destination() {
    let _config = ConfigHome::new("folder-atomic-name-resolve");
    let harness = start("folder-atomic-name-resolve");
    set_groups(
        &harness,
        0,
        json!([
            {"id": "f-unique", "name": "Unique Reviews", "order": 0, "members": ["llm-opt"]},
            {"id": "f-dup-1", "name": "Shared Name", "order": 1, "members": []},
            {"id": "f-dup-2", "name": "Shared Name", "order": 2, "members": []}
        ]),
        json!([]),
    );

    // 1. Unique display name resolves atomically to `f-unique` and binds its incarnation.
    let (resolved_id, snap) = crate::api::server::remote_gate::ensure_folder_groups_snapshot(
        &harness.api_tx,
        "Unique Reviews",
        true,
    )
    .expect("unique display name must resolve");
    assert_eq!(resolved_id, "f-unique");
    assert!(snap.incarnation("f-unique").is_some());

    // 2. Ambiguous display name fails closed with `folder_ambiguous`.
    let (code, _) = crate::api::server::remote_gate::ensure_folder_groups_snapshot(
        &harness.api_tx,
        "Shared Name",
        true,
    )
    .expect_err("ambiguous display name must fail");
    assert_eq!(code, "folder_ambiguous");

    // 3. Without `resolve_folder_name`, display name does NOT match (verbatim id only).
    let (code, _) = crate::api::server::remote_gate::ensure_folder_groups_snapshot(
        &harness.api_tx,
        "Unique Reviews",
        false,
    )
    .expect_err("verbatim folder_id mode must not match display name");
    assert_eq!(code, "folder_not_found");
}

/// [32] P2: A folder guest's `pane.send_keys` batch rejected by
/// `GuestFolderScoped` before writing any key MUST NOT advance `MENU_COMMITS`
/// and consume the menu choice.
#[test]
fn rejected_folder_guest_menu_keys_do_not_consume_menu_commit_marker() {
    let _config = ConfigHome::new("folder-menu-commit-reject");
    let harness = start("folder-menu-commit-reject");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", false, 68);

    // Put `llm-opt` into Blocked (awaiting menu input).
    let (tx, rx) = std_mpsc::channel();
    let tid = terminal_id(&harness, 0);
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            if let Some(t) = app.state.terminals.get_mut(tid.as_str()) {
                t.state = crate::detect::AgentState::Blocked;
                t.input_prompt_kind = Some(crate::detect::InputPromptKind::Select);
            }
            let _ = tx.send(());
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Remove `llm-opt` right before `PaneSendKeys` executes -> scope rejects!
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        app.agent_groups
            .set(
                rev,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
    }));
    let rejected = harness.call(
        &guest,
        json!({"id": "k1", "method": "pane.send_keys", "params": {"pane_id": "llm-opt", "keys": ["Enter"]}}),
    );
    assert_eq!(code(&rejected), "guest_forbidden", "{rejected:?}");

    // Re-add `llm-opt` at the EXACT SAME `state_change_seq`: a valid menu batch
    // MUST still be accepted because the rejected attempt did not advance the
    // commit marker!
    set_groups(
        &harness,
        rev + 1,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let accepted = harness.call(
        &guest,
        json!({"id": "k2", "method": "pane.send_keys", "params": {"pane_id": "llm-opt", "keys": ["Enter"]}}),
    );
    assert_eq!(
        code(&accepted),
        "<success>",
        "rejected folder guest key batch must not have consumed menu choice: {accepted:?}"
    );
}

/// [33] P2: Losing folder scope during a post-prompt `--wait` status probe
/// stops observing without disclosing further status and retains the
/// established prompt delivery receipt instead of returning `guest_forbidden`.
#[test]
fn losing_folder_scope_during_post_prompt_wait_retains_delivery_receipt() {
    let _config = ConfigHome::new("folder-prompt-wait-scope-loss");
    let harness = start("folder-prompt-wait-scope-loss");
    let rev = set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", false, 69);

    let tid = terminal_id(&harness, 0);
    // Use an agent manifest with composer/submission verification support
    // (`Claude`) so `agent.prompt --wait` actually enters post-prompt
    // observation and sends a post-prompt `AgentGet` status probe.
    let (ready_tx, ready_rx) = std_mpsc::channel();
    let tid_setup = tid.clone();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            if let Some(t) = app.state.terminals.get_mut(tid_setup.as_str()) {
                t.set_detected_state(
                    Some(crate::detect::Agent::Claude),
                    crate::detect::AgentState::Idle,
                );
                t.set_agent_name("llm-opt".into());
                t.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    session_ref: crate::agent_resume::AgentSessionRef::id("session-0").unwrap(),
                });
            }
            let _ = ready_tx.send(());
        }))
        .unwrap();
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();

    // Once `AgentPrompt` writes bytes to `llm-opt`'s PTY (strictly after the
    // pre-prompt `AgentGet` probe), arm `before_agent_get` so that the very
    // first post-prompt `--wait` `AgentGet` status probe deterministically
    // removes `llm-opt` from the folder and flips its state to `Blocked` right
    // after the delivery receipt is established (without withholding the
    // delayed Enter or racing PTY drain timing).
    let armed = Arc::new(AtomicBool::new(false));
    let armed_ref = Arc::clone(&armed);
    let removed = Arc::new(AtomicBool::new(false));
    let removed_ref = Arc::clone(&removed);
    let before_agent_get = Arc::clone(&harness.before_agent_get);
    *harness.pty_hook.lock().unwrap() = Some(Box::new(move |_app: &mut App, index: usize, _| {
        if index != 0 || armed_ref.swap(true, Ordering::SeqCst) {
            return;
        }
        let tid = tid.clone();
        let removed_probe = Arc::clone(&removed_ref);
        *before_agent_get.lock().unwrap() = Some(Box::new(move |app: &mut App| {
            if removed_probe.swap(true, Ordering::SeqCst) {
                return;
            }
            let _ = app.agent_groups.set(
                rev,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec![],
                }],
                vec![],
                |_| true,
            );
            if let Some(t) = app.state.terminals.get_mut(tid.as_str()) {
                t.state = crate::detect::AgentState::Blocked;
            }
        }));
    }));

    let reply = harness.call(
        &guest,
        json!({
            "id": "pw1",
            "method": "agent.prompt",
            "params": {
                "target": "llm-opt",
                "text": "hello during wait",
                "wait": {"until": ["idle"], "timeout_ms": 2000}
            }
        }),
    );
    assert!(
        removed.load(Ordering::SeqCst),
        "before_agent_get must have removed llm-opt during post-prompt wait (armed={}, reply={reply:?})",
        armed.load(Ordering::SeqCst)
    );
    assert_eq!(
        code(&reply),
        "<success>",
        "confirmed prompt receipt must NOT be replaced with guest_forbidden on later scope loss: {reply:?}"
    );
    assert_eq!(reply[0]["result"]["type"], "agent_prompted");
    assert_ne!(
        reply[0]["result"]["agent"]["agent_status"], "blocked",
        "post-loss status transition must NOT be disclosed: {reply:?}"
    );
    assert!(
        matches!(
            reply[0]["result"]["delivery"].as_str(),
            Some("written_to_pty" | "submitted")
        ),
        "{reply:?}"
    );
}

/// [34] P2: `pane.set_pty_size` handles definitive app refusals (`guest_paused`)
/// before post-check conversion, AND lease cleanup tied to `lease_token` never
/// releases a newer lease installed on the same `(terminal_id, viewer_id)`.
#[test]
fn resize_preserves_guest_paused_and_lease_token_protects_newer_lease() {
    let _config = ConfigHome::new("folder-resize-token");
    let harness = start("folder-resize-token");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", false, 70);
    let tid = terminal_id(&harness, 0);

    // 1. Agent pauses right before `PaneSetPtySize` executes -> app returns
    //    `guest_paused`, which MUST NOT be converted to `guest_forbidden`!
    let tid_pause = tid.clone();
    *harness.before_resize.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        if let Some(t) = app.state.terminals.get_mut(tid_pause.as_str()) {
            t.set_detected_state(None, crate::detect::AgentState::Idle);
        }
    }));
    let paused_reply = harness.call(
        &guest,
        json!({
            "id": "rs-paused",
            "method": "pane.set_pty_size",
            "params": {"pane_id": "llm-opt", "cols": 100, "rows": 30, "lock": true}
        }),
    );
    assert_eq!(
        code(&paused_reply),
        "guest_paused",
        "definitive guest_paused refusal must not be masked as guest_forbidden: {paused_reply:?}"
    );

    // 2. Lease token isolation: install a lease with token=2 on `(tid, viewer)`,
    //    then send `PanePtyLeaseRelease` with stale `lease_token: Some(1)` ->
    //    newer lease MUST remain intact; releasing with `Some(2)` drops it!
    let viewer = guest_viewer_id(&guest.guest_id);
    let (tx, rx) = std_mpsc::channel();
    let tid_ins = tid.clone();
    let viewer_ins = viewer.clone();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            app.state.upsert_pty_width_lease(
                &crate::terminal::TerminalId::from_persisted(tid_ins),
                viewer_ins,
                crate::app::state::WidthLease {
                    cols: 120,
                    rows: 40,
                    cell_width_px: 0,
                    cell_height_px: 0,
                    expires_at: Instant::now() + Duration::from_secs(60),
                    token: Some(2),
                },
            );
            let _ = tx.send(());
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Stale token=1 cleanup MUST NOT release token=2 lease!
    release_terminal_lease(&harness.api_tx, &guest.guest_id, &tid, Some(1));
    let (tx2, rx2) = std_mpsc::channel();
    let tid_chk = tid.clone();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let still_held = app
                .state
                .has_any_pty_lease(&crate::terminal::TerminalId::from_persisted(tid_chk));
            let _ = tx2.send(still_held);
        }))
        .unwrap();
    assert!(
        rx2.recv_timeout(Duration::from_secs(5)).unwrap(),
        "stale lease_token=1 cleanup must NOT clear newer lease_token=2"
    );

    // Matching token=2 cleanup DOES release it!
    release_terminal_lease(&harness.api_tx, &guest.guest_id, &tid, Some(2));
    let (tx3, rx3) = std_mpsc::channel();
    let tid_chk2 = tid.clone();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let still_held = app
                .state
                .has_any_pty_lease(&crate::terminal::TerminalId::from_persisted(tid_chk2));
            let _ = tx3.send(still_held);
        }))
        .unwrap();
    assert!(
        !rx3.recv_timeout(Duration::from_secs(5)).unwrap(),
        "matching lease_token=2 cleanup must release the lease"
    );
}

/// [19] P1: Relayed Gram visibility uses the guest-serving daemon's local clock
/// (`local_received_unix_ms`) rather than the coordinator's skewed clock: a
/// post-acceptance relayed Gram from a behind coordinator MUST still be visible,
/// and a pre-acceptance relayed Gram from an ahead coordinator MUST stay hidden.
#[test]
fn relayed_folder_gram_cutoff_uses_guest_host_clock_under_coordinator_skew() {
    let (_config, harness, coordinator) = relay_remote("folder-relay-clock-skew");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    // 1. Coordinator clock is 10 minutes AHEAD; send BEFORE guest is admitted.
    //    Its coordinator `created_unix_ms` is in the future (after guest's
    //    `accepted_ms`), but our local `local_received_unix_ms` is BEFORE
    //    acceptance -> MUST stay hidden from the guest!
    coordinator.skew(600_000);
    let pre = local_call(
        &harness,
        json!({"id": "s-pre", "method": "gram.send", "params": {"text": "pre-accept ahead skew", "caller_pane_id": harness.pane_ids[0]}}),
    );
    assert!(pre["result"]["message"]["id"].as_str().is_some(), "{pre}");

    // Ensure guest acceptance timestamp is strictly after `s-pre`'s local send.
    std::thread::sleep(Duration::from_millis(5));
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 71);
    std::thread::sleep(Duration::from_millis(5));

    // 2. Coordinator clock is 10 minutes BEHIND; send AFTER guest is admitted.
    //    Its coordinator `created_unix_ms` is in the past (before guest's
    //    `accepted_ms`), but our local `local_received_unix_ms` is AFTER
    //    acceptance -> MUST be visible to the guest!
    coordinator.skew(-600_000);
    let post = local_call(
        &harness,
        json!({"id": "s-post", "method": "gram.send", "params": {"text": "post-accept behind skew", "caller_pane_id": harness.pane_ids[0]}}),
    );
    assert!(post["result"]["message"]["id"].as_str().is_some(), "{post}");

    let listed = guest_list(&harness, &guest, json!({}));
    assert_eq!(
        texts(&listed),
        ["post-accept behind skew"],
        "relayed Gram cutoff must compare guest-host clock, not coordinator clock: {listed}"
    );
}

/// [4] P1: A deleted coordinator Gram must NOT remain visible to a folder guest
/// through the surviving Legacy mirror partition (nor satisfy Folder backfill
/// or attachment lookups).
#[test]
fn deleted_coordinator_gram_cannot_survive_through_other_mirror_partition() {
    let (_config, harness, coordinator) = relay_remote("folder-partition-isolation");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let single_guest = harness.admit_with(0, true);
    let folder_guest = admit_folder_guest(&harness, "f1", "Reviews", true, 73);

    // Agent sends a relayed Gram with an attachment -> copied into BOTH Legacy & Folder partitions!
    use base64::Engine as _;
    let file_bytes = b"shared-attachment-bytes";
    let file_sha: String = <sha2::Sha256 as sha2::Digest>::digest(file_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let up = local_call(
        &harness,
        json!({
            "id": "up-both",
            "method": "gram.upload_chunk",
            "params": {
                "upload_id": "u-both",
                "offset": 0,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(file_bytes),
            }
        }),
    );
    assert_eq!(up["result"]["type"], "ok", "{up}");
    let sent = local_call(
        &harness,
        json!({
            "id": "s-both",
            "method": "gram.send",
            "params": {
                "text": "shared attachment",
                "caller_pane_id": harness.pane_ids[0],
                "file": {
                    "upload_id": "u-both",
                    "name": "doc.txt",
                    "mime": "text/plain",
                    "sha256": file_sha,
                }
            }
        }),
    );
    let msg_id = sent["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Both partitions hold the copy before deletion.
    assert!(crate::guest::mirror::get_in(
        &folder_guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        &msg_id
    )
    .is_some());
    assert!(crate::guest::mirror::get_in(
        &folder_guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        &msg_id
    )
    .is_some());

    // Coordinator deletes the Gram; ONLY the folder guest refreshes!
    coordinator.owner_deletes(&msg_id);
    RECONCILED.lock().unwrap().clear();

    let listed = guest_list(&harness, &folder_guest, json!({}));
    assert!(
        texts(&listed).is_empty(),
        "folder guest must NOT see deleted Gram via surviving Legacy partition: {listed}"
    );
    let file_reply = harness.call(
        &folder_guest,
        json!({"id": "gf-del", "method": "gram.get_file", "params": {"id": msg_id}}),
    );
    assert_eq!(
        code(&file_reply),
        "guest_forbidden",
        "folder guest must NOT download deleted Gram via Legacy partition: {file_reply:?}"
    );
    // Legacy copy still exists because single_guest has not refreshed yet.
    assert!(crate::guest::mirror::get_in(
        &single_guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        &msg_id
    )
    .is_some());
}

/// [6] P1: An idempotent relay retry after a lost acknowledgement must keep
/// the original first-attempt source-host cutoff timestamp and NEVER promote a
/// pre-acceptance message into a folder guest's post-acceptance view.
#[test]
fn idempotent_relay_retry_preserves_original_pre_acceptance_cutoff() {
    let (_config, harness, coordinator) = relay_remote("folder-relay-retry-cutoff");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );

    let send_req = Request {
        id: "idem-send-1".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "pre-acceptance msg".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };

    // 1. First attempt BEFORE any guest store exists: records first cutoff
    //    timestamp durably and commits on coordinator, then simulate lost ack
    //    (do NOT call `after_relayed_gram_in`).
    let guest_dir = crate::guest::store::guest_dir();
    let (forwarded_1, _) = prepare_relayed_gram_request_in(&send_req, &harness.api_tx, &guest_dir);
    let resp_1 = crate::api::reverse::forward_local(&forwarded_1).expect("coordinator accepts");
    assert!(resp_1.contains("\"gram_sent\""), "{resp_1}");

    // 2. Folder guest accepts AFTER the first attempt.
    std::thread::sleep(Duration::from_millis(10));
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 74);
    std::thread::sleep(Duration::from_millis(10));

    // 3. Sender retries the EXACT same request id after acceptance: coordinator
    //    returns the original `GramSent`, and `prepare_relayed_gram_request_in`
    //    reuses the original pre-acceptance cutoff!
    let (forwarded_2, sent_from_2) =
        prepare_relayed_gram_request_in(&send_req, &harness.api_tx, &guest_dir);
    assert!(
        sent_from_2.as_ref().unwrap().sent_at_ms().unwrap() < guest.created_ms,
        "retry must preserve original pre-acceptance cutoff timestamp"
    );
    after_relayed_gram_in(
        &guest.dir,
        &forwarded_2,
        &resp_1,
        &harness.api_tx,
        sent_from_2,
    );

    let listed = guest_list(&harness, &guest, json!({}));
    assert!(
        texts(&listed).is_empty(),
        "pre-acceptance message retried after acceptance must stay hidden: {listed}"
    );
    let _ = coordinator;
}

/// [7] P1: Reconciliation must NOT falsely prune a still-present pre-rename
/// single-agent guest post whose original recipient name is not returned by
/// the coordinator's current-name mailbox query.
#[test]
fn reconciliation_does_not_prune_pre_rename_single_agent_guest_post() {
    let (_config, harness, _coordinator) = relay_remote("single-rename-reconcile");
    let mut guest = harness.admit_with(0, true);
    let now = now_ms();

    // Guest posted to `"old-agent"` before rename (legacy post without
    // `recipient_occupant`/`recipient_terminal_id`), then agent was renamed to `"llm-opt"`.
    guest.former_names.push(crate::guest::store::FormerName {
        name: "old-agent".into(),
        until_ms: now + 10_000,
    });
    let pre_rename_post = crate::persist::gram::GramItem {
        id: "post-pre-rename".into(),
        direction: crate::persist::gram::GramDirection::OwnerToAgent,
        from: guest.post_from(),
        to: Some("old-agent".into()),
        text: "posted before rename".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 50,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: None,
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: None,
        sender_agent_name: None,
        posted_by_guest_id: Some(guest.guest_id.clone()),
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 50),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::add_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        pre_rename_post.clone(),
        None,
    )
    .unwrap();
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        pre_rename_post,
    )
    .unwrap();

    // Coordinator's current-name (`"llm-opt"`) mailbox returns empty (it doesn't return
    // posts addressed to `"old-agent"`). Reconciliation MUST retain the post and witness!
    RECONCILED.lock().unwrap().clear();
    reconcile_copies(&guest, &harness.api_tx, None);
    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            "post-pre-rename"
        )
        .is_some(),
        "pre-rename guest post copy must NOT be falsely pruned"
    );
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == "post-pre-rename"),
        "pre-rename guest post witness must NOT be falsely pruned"
    );
}

/// [10] P1: Turning off `share_gram` for a folder guest while its `gram.list`
/// refresh is in flight MUST stop it from receiving the projected list even
/// when another guest keeps the mirrored copies alive.
#[test]
fn turning_off_share_gram_stops_in_flight_folder_refresh() {
    let (_config, harness, coordinator) = relay_remote("folder-share-gram-off-inflight");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest_a = admit_folder_guest(&harness, "f1", "Reviews", true, 76);
    let _guest_b = admit_folder_guest(&harness, "f1", "Reviews", true, 77);

    let sent = local_call(
        &harness,
        json!({"id": "s-inflight", "method": "gram.send", "params": {"text": "secret update", "caller_pane_id": harness.pane_ids[0]}}),
    );
    assert!(sent["result"]["message"]["id"].as_str().is_some(), "{sent}");

    // Pause the coordinator's `gram.list` reply long enough for the owner to
    // flip `guest_a`'s `share_gram` to `false` while `guest_a`'s refresh is in flight!
    let dir_for_hook = guest_a.dir.clone();
    let guest_a_id = guest_a.guest_id.clone();
    coordinator.on_next_list(move || {
        crate::guest::store::update_share_gram(&dir_for_hook, &guest_a_id, false).unwrap();
    });
    RECONCILED.lock().unwrap().clear();

    let reply = harness.call(
        &guest_a,
        json!({"id": "gl-off", "method": "gram.list", "params": {}}),
    );
    assert_eq!(
        code(&reply),
        "guest_forbidden",
        "turning off share_gram mid-refresh must deny gram.list: {reply:?}"
    );
}

/// [15] P2: Renaming an agent during a relayed `gram.send` round trip must NOT
/// overwrite the pre-send captured name and cause `mirror_relayed` to discard
/// the accepted send's witness.
#[test]
fn rename_during_relay_keeps_accepted_send_witness() {
    let (_config, harness, _coordinator) = relay_remote("folder-rename-during-relay");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 78);

    let send_req = Request {
        id: "rename-send-1".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "sent right before rename".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let (forwarded, sent_from) =
        prepare_relayed_gram_request_in(&send_req, &harness.api_tx, &guest.dir);
    let resp = crate::api::reverse::forward_local(&forwarded).expect("coordinator accepts");
    let msg_id = serde_json::from_str::<serde_json::Value>(&resp).unwrap()["result"]["message"]
        ["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Rename the sending agent BEFORE `after_relayed_gram_in` runs!
    let tid = terminal_id(&harness, 0);
    let (tx, rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            app.state
                .terminals
                .get_mut(tid.as_str())
                .unwrap()
                .agent_name = Some("renamed-agent".into());
            let _ = tx.send(());
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();

    after_relayed_gram_in(&guest.dir, &forwarded, &resp, &harness.api_tx, sent_from);
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == msg_id),
        "rename during relay must not discard the accepted send's witness"
    );
}

/// [20] P2: Reconciliation pruning matches `(id, generation)` rather than bare
/// IDs, so a replacement copy/witness written under the SAME ID while the
/// coordinator query was in flight is NEVER pruned.
#[test]
fn reconcile_does_not_prune_same_id_replacement_written_during_query() {
    let (_config, harness, coordinator) = relay_remote("folder-reconcile-same-id-gen");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 79);
    let tid = terminal_id(&harness, 0);
    let now = now_ms();

    let make_item = |text: &str| crate::persist::gram::GramItem {
        id: "relay-same-id".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: text.into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 50,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: tid.clone(),
            agent: Some("pi".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "pi".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "session-0".into(),
            }),
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 50),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };

    // Seed original copy & witness under `"relay-same-id"` (generation G1).
    let original = make_item("old copy");
    crate::guest::mirror::add_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        original.clone(),
        None,
    )
    .unwrap();
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        original,
    )
    .unwrap();

    // While coordinator `gram.list` returns empty, a concurrent mirror replaces
    // `"relay-same-id"` (minting generation G2 > G1)!
    let dir_for_hook = guest.dir.clone();
    let replacement = make_item("fresh replacement copy");
    coordinator.on_next_list(move || {
        crate::guest::mirror::add_in(
            &dir_for_hook,
            crate::guest::mirror::MirrorPartition::Folder,
            replacement.clone(),
            None,
        )
        .unwrap();
        crate::guest::mirror::witness_in(
            &dir_for_hook,
            crate::guest::mirror::MirrorPartition::Folder,
            replacement.clone(),
        )
        .unwrap();
    });
    RECONCILED.lock().unwrap().clear();

    let groups = load_agent_groups_snapshot(&harness.api_tx);
    reconcile_copies(&guest, &harness.api_tx, groups.as_ref());

    let copy = crate::guest::mirror::get_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        "relay-same-id",
    )
    .expect("replacement copy under same ID must survive reconciliation");
    assert_eq!(copy.text, "fresh replacement copy");
    let witnesses = crate::guest::mirror::witnessed_with_gen_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
    )
    .unwrap();
    assert!(
        witnesses
            .iter()
            .any(|(item, _)| item.id == "relay-same-id" && item.text == "fresh replacement copy"),
        "replacement witness under same ID must survive reconciliation"
    );
}

/// [1] P1: Folder guest relayed posts MUST use `GramRelayCall::BoundPost`
/// (`kind = "bound_post"`) so an older base-release coordinator (whose decoder
/// rejects unknown `GramRelayCall` variants) fails closed instead of silently
/// dropping `recipient_occupant` and accepting name-addressed mail. Meanwhile
/// legacy single-agent relayed posts keep using `kind = "post"` and still work.
#[test]
fn older_coordinator_rejects_bound_folder_post_and_fails_closed() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;

    let _config = ConfigHome::new("older-coord-bound-post");
    let harness = start("older-coord-bound-post");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let folder_guest = admit_folder_guest(&harness, "f1", "Reviews", true, 81);
    let single_guest = harness.admit_with(0, true);

    // Stand up a simulated base-release coordinator relay gateway that ONLY
    // understands legacy `kind = "post"` and closes the socket on any unknown
    // variant (exact behavior of base `reverse.rs:165` `serde_json::from_slice`).
    let socket = RelaySocket::new();
    let listener = UnixListener::bind(&socket.path).unwrap();
    let seen_kinds: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen_for_thread = Arc::clone(&seen_kinds);
    let _server = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let req: Value = serde_json::from_str(&line).unwrap();
            let kind = req["params"]["call"]["kind"]
                .as_str()
                .unwrap_or("")
                .to_string();
            seen_for_thread.lock().unwrap().push(kind.clone());
            if kind == "bound_post" {
                // Base decoder fails `serde_json::from_slice::<Request>` and
                // closes the connection without accepting the post!
                drop(stream);
                continue;
            }
            assert_eq!(kind, "post");
            let to = req["params"]["call"]["params"]["to"].as_str().unwrap();
            let guest_name = req["params"]["call"]["params"]["guest"].as_str().unwrap();
            let text = req["params"]["call"]["params"]["text"].as_str().unwrap();
            let reply = json!({
                "id": req["id"],
                "result": {
                    "type": "gram_sent",
                    "store_id": "base-coord",
                    "message": {
                        "id": "base-post-1",
                        "direction": "owner_to_agent",
                        "from": crate::guest::post_from(guest_name),
                        "to": format!("mac-studio/{to}"),
                        "text": text,
                        "created_unix_ms": now_ms(),
                        "read_by_owner": true,
                    }
                }
            });
            let mut writer = stream;
            let _ = writer.write_all(format!("{reply}\n").as_bytes());
        }
    });
    socket.enable();

    // 1. Folder guest post MUST send `bound_post` and fail closed against base coordinator!
    let folder_reply = harness.call(
        &folder_guest,
        json!({
            "id": "fp-1",
            "method": "gram.post",
            "params": {"text": "secret for folder member", "to": "llm-opt"}
        }),
    );
    assert_eq!(
        code(&folder_reply),
        "gram_relay_unavailable",
        "older coordinator must fail closed on bound folder post: {folder_reply:?}"
    );
    assert!(
        crate::guest::mirror::load_in(
            &folder_guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .is_empty(),
        "rejected bound post must NOT be mirrored"
    );

    // 2. Single-agent guest post still uses legacy `post` and succeeds.
    let single_reply = harness.call(
        &single_guest,
        json!({
            "id": "sp-1",
            "method": "gram.post",
            "params": {"text": "legacy single post", "to": "llm-opt"}
        }),
    );
    assert_eq!(code(&single_reply), "<success>", "{single_reply:?}");
    assert_eq!(
        *seen_kinds.lock().unwrap(),
        vec!["bound_post".to_string(), "post".to_string()]
    );
}

/// [3] P1: Both (a) pre-upgrade copies/witnesses lacking `local_received_unix_ms`
/// and (b) confirmed coordinator replays whose cutoff cache entry was evicted
/// or missing MUST NEVER advance the acceptance cutoff past a guest's acceptance.
#[test]
fn pre_upgrade_relayed_copy_and_evicted_replay_never_advance_acceptance_cutoff() {
    let (_config, harness, _coordinator) = relay_remote("cutoff-preupgrade-and-evicted-replay");
    let now = now_ms();
    let tid = terminal_id(&harness, 0);

    // Seed a pre-upgrade relayed copy + witness (lacking `local_received_unix_ms`)
    // created at `now - 60_000` (well BEFORE guest 2 accepts).
    let pre_upgrade_ts = now.saturating_sub(60_000);
    let pre_upgrade_item = crate::persist::gram::GramItem {
        id: "relay-preupgrade-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "pre-upgrade secret".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: pre_upgrade_ts,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: tid.clone(),
            agent: Some("pi".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "pi".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "session-0".into(),
            }),
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: None,
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    let guest2 = harness.admit_with(0, true);
    crate::guest::mirror::add_in(
        &guest2.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        pre_upgrade_item.clone(),
        None,
    )
    .unwrap();
    crate::guest::mirror::witness_in(
        &guest2.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        pre_upgrade_item,
    )
    .unwrap();

    // (a) `earliest_local_cutoff_for_message` MUST return `Some(pre_upgrade_ts)`
    // even though `local_received_unix_ms` was `None`.
    assert_eq!(
        crate::guest::mirror::earliest_local_cutoff_for_message(&guest2.dir, "relay-preupgrade-1"),
        Some(pre_upgrade_ts),
        "pre-upgrade copy without local_received_unix_ms must preserve created_unix_ms cutoff"
    );

    // Retry arrives after `guest2` accepted with fresh `now` timestamp: cutoff MUST stay `pre_upgrade_ts`!
    let retry_resp = json!({
        "id": "retry-preupgrade",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "replayed": true,
            "message": {
                "id": "relay-preupgrade-1",
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "pre-upgrade secret",
                "created_unix_ms": pre_upgrade_ts,
                "read_by_owner": false
            }
        }
    })
    .to_string();
    let retry_req = Request {
        id: "retry-preupgrade".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "pre-upgrade secret".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let (fwd, sent_from) =
        prepare_relayed_gram_request_in(&retry_req, &harness.api_tx, &guest2.dir);
    after_relayed_gram_in(&guest2.dir, &fwd, &retry_resp, &harness.api_tx, sent_from);
    let listed = guest_list(&harness, &guest2, json!({}));
    assert!(
        texts(&listed).is_empty(),
        "pre-upgrade relayed copy retried after guest2 acceptance must stay hidden: {listed}"
    );

    // (b) Confirmed replay (`replayed: true`) with NO local copy/witness AND NO
    // cache hit (simulating cutoff-cache eviction) MUST fail closed (not mirrored)!
    let evicted_replay_resp = json!({
        "id": "evicted-req-id",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "replayed": true,
            "message": {
                "id": "relay-evicted-1",
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "evicted pre-acceptance secret",
                "created_unix_ms": pre_upgrade_ts,
                "read_by_owner": false
            }
        }
    })
    .to_string();
    let evicted_req = Request {
        id: "evicted-req-id".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "evicted pre-acceptance secret".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let (fwd_ev, sent_ev) =
        prepare_relayed_gram_request_in(&evicted_req, &harness.api_tx, &guest2.dir);
    after_relayed_gram_in(
        &guest2.dir,
        &fwd_ev,
        &evicted_replay_resp,
        &harness.api_tx,
        sent_ev,
    );
    assert!(
        crate::guest::mirror::get_in(
            &guest2.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            "relay-evicted-1"
        )
        .is_none(),
        "confirmed replay with cache miss must suppress guest visibility"
    );
}

/// [4] P1: Reconciliation MUST NOT prune a pre-rename single-agent guest post
/// whose source mirror carried `recipient_terminal_id` ONLY for audit with a
/// name-addressing coordinator (`recipient_bound_on_coordinator == false`).
#[test]
fn reconciliation_retains_pre_rename_post_with_audit_only_recipient_terminal_id() {
    let (_config, harness, _coordinator) = relay_remote("single-rename-audit-tid-reconcile");
    let mut guest = harness.admit_with(0, true);
    let tid = terminal_id(&harness, 0);
    let now = now_ms();

    guest.former_names.push(crate::guest::store::FormerName {
        name: "old-agent".into(),
        until_ms: now + 10_000,
    });
    let pre_rename_audit_post = crate::persist::gram::GramItem {
        id: "post-pre-rename-audit-tid".into(),
        direction: crate::persist::gram::GramDirection::OwnerToAgent,
        from: guest.post_from(),
        to: Some("old-agent".into()),
        text: "posted before rename with audit terminal_id".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 50,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: None,
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: None,
        sender_agent_name: None,
        posted_by_guest_id: Some(guest.guest_id.clone()),
        recipient_terminal_id: Some(tid),
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 50),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::add_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        pre_rename_audit_post.clone(),
        None,
    )
    .unwrap();
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        pre_rename_audit_post,
    )
    .unwrap();

    RECONCILED.lock().unwrap().clear();
    reconcile_copies(&guest, &harness.api_tx, None);
    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            "post-pre-rename-audit-tid"
        )
        .is_some(),
        "pre-rename post with audit-only recipient_terminal_id must NOT be pruned"
    );
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == "post-pre-rename-audit-tid"),
        "pre-rename witness with audit-only recipient_terminal_id must NOT be pruned"
    );
}

/// [6] P1: Toggling `share_gram` off AND adding a new sender to the folder
/// right before the final app-loop `GuestAgentGroupsGet` snapshot is served
/// MUST deny `gram.list` rather than combining the earlier permission with the
/// newer membership.
#[test]
fn toggling_share_gram_off_and_adding_member_during_final_snapshot_denies_gram_list() {
    let _config = ConfigHome::new("final-snapshot-share-gram-race");
    let harness = start("final-snapshot-share-gram-race");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 82);

    // Unshared `other-agent` sends a post-acceptance Gram.
    send_gram(&harness, "other-agent", "newly added member secret");

    // In `gram.list` (non-relay), `load_agent_groups_snapshot` runs twice:
    // once before `reconcile_copies` (no-op) and once for the FINAL snapshot
    // right before `gram::list`. Wait — skip the first `GuestAgentGroupsGet`
    // and arm `before_groups_get` on the SECOND (final) snapshot by chaining!
    let dir_for_hook = guest.dir.clone();
    let guest_id = guest.guest_id.clone();
    let hook_slot = Arc::clone(&harness.before_groups_get);
    *harness.before_groups_get.lock().unwrap() = Some(Box::new(move |_app: &mut App| {
        // First call (pre-reconcile): arm the SECOND call (final snapshot)!
        *hook_slot.lock().unwrap() = Some(Box::new(move |app: &mut App| {
            // Owner disables `share_gram` AND adds `other-agent` to `f1` right
            // before the final snapshot returns!
            crate::guest::store::update_share_gram(&dir_for_hook, &guest_id, false).unwrap();
            let current = app.agent_groups.get();
            app.agent_groups
                .set(
                    current.revision,
                    vec![crate::api::schema::AgentGroupFolder {
                        id: "f1".into(),
                        name: "Reviews".into(),
                        order: 0,
                        members: vec!["llm-opt".into(), "other-agent".into()],
                    }],
                    Vec::new(),
                    |_| true,
                )
                .unwrap();
        }));
    }));

    let reply = harness.call(
        &guest,
        json!({"id": "gl-final-race", "method": "gram.list", "params": {}}),
    );
    assert_eq!(
        code(&reply),
        "guest_forbidden",
        "disabling share_gram during final snapshot dispatch must deny gram.list: {reply:?}"
    );
}

/// [8] P1: Local single-agent guest `gram.post` MUST carry the grant's expected
/// occupant identity and reject a replacement occupant (different kind or
/// conversation) at commit while still allowing an ordinary rename of the same
/// authorized agent.
#[test]
fn local_single_agent_guest_post_rejects_replacement_occupant_but_allows_rename() {
    let _config = ConfigHome::new("single-agent-post-occupant-check");
    let harness = start("single-agent-post-occupant-check");
    let guest = harness.admit_with(0, true);
    let tid = terminal_id(&harness, 0);

    // 1. Rename the SAME authorized occupant (`llm-opt` -> `llm-renamed`)
    //    between `grant_state` and `GramPost` commit -> MUST succeed!
    let tid_rename = tid.clone();
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        if let Some(t) = app.state.terminals.get_mut(tid_rename.as_str()) {
            t.agent_name = Some("llm-renamed".into());
        }
    }));
    let renamed_ok = harness.call(
        &guest,
        json!({
            "id": "p-renamed",
            "method": "gram.post",
            "params": {"text": "follows same authorized agent across rename", "to": "llm-opt"}
        }),
    );
    assert_eq!(
        code(&renamed_ok),
        "<success>",
        "renaming the same authorized agent must succeed: {renamed_ok:?}"
    );
    assert_eq!(renamed_ok[0]["result"]["message"]["to"], "llm-renamed");

    // 2. Replace `tid` with a DIFFERENT agent kind (`codex`, new name & session)
    //    between `grant_state` and `GramPost` commit -> MUST be rejected!
    let count_before = crate::persist::gram::load().len();
    let tid_replace = tid.clone();
    *harness.before_protected.lock().unwrap() = Some(Box::new(move |app: &mut App| {
        if let Some(t) = app.state.terminals.get_mut(tid_replace.as_str()) {
            t.set_detected_state(
                Some(crate::detect::Agent::Codex),
                crate::detect::AgentState::Idle,
            );
            t.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr".into(),
                agent: "codex".into(),
                session_ref: crate::agent_resume::AgentSessionRef::id("codex-replacement").unwrap(),
            });
            t.set_agent_name("replacement-codex".into());
        }
    }));
    let rejected = harness.call(
        &guest,
        json!({
            "id": "p-replaced",
            "method": "gram.post",
            "params": {"text": "must not reach replacement codex", "to": "llm-renamed"}
        }),
    );
    assert_eq!(
        code(&rejected),
        "guest_paused",
        "single-agent guest post must reject replacement occupant at commit: {rejected:?}"
    );
    assert_eq!(
        crate::persist::gram::load().len(),
        count_before,
        "rejected post must not be persisted"
    );
}

/// [11] P2: If the source captures the old sender name, the same occupant
/// renames in flight, and the coordinator sees the NEW name first,
/// `after_relayed_gram_in` MUST accept the post-send same-occupant name and
/// record the witness and copy.
#[test]
fn rename_during_relay_where_coordinator_sees_new_name_first_keeps_witness() {
    let (_config, harness, _coordinator) = relay_remote("rename-coord-sees-new-name-first");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 83);

    let send_req = Request {
        id: "rename-coord-new-1".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "sent while renaming".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let (forwarded, sent_from) =
        prepare_relayed_gram_request_in(&send_req, &harness.api_tx, &guest.dir);

    // Same occupant renames to `renamed-agent` (folder follows rename).
    let tid = terminal_id(&harness, 0);
    let (tx, rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            app.state
                .terminals
                .get_mut(tid.as_str())
                .unwrap()
                .agent_name = Some("renamed-agent".into());
            let _ = app.agent_groups.follow_rename(
                &tid,
                Some("llm-opt"),
                Some("renamed-agent"),
                |_| true,
            );
            let _ = tx.send(());
        }))
        .unwrap();
    rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Coordinator saw the NEW roster name first and answered with `mac-studio/renamed-agent`.
    let resp = json!({
        "id": "rename-coord-new-1",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "replayed": false,
            "message": {
                "id": "relay-renamed-new-1",
                "direction": "agent_to_owner",
                "from": "mac-studio/renamed-agent",
                "text": "sent while renaming",
                "created_unix_ms": now_ms(),
                "read_by_owner": false
            }
        }
    })
    .to_string();

    after_relayed_gram_in(&guest.dir, &forwarded, &resp, &harness.api_tx, sent_from);
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == "relay-renamed-new-1"),
        "witness must be kept when coordinator answers with same-occupant post-rename name"
    );
    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            "relay-renamed-new-1",
        )
        .is_some(),
        "copy must be kept when coordinator answers with same-occupant post-rename name"
    );
}

/// [12] P2: A stale backfill MUST NOT overwrite a newer same-ID replacement
/// mirrored locally while the coordinator query was in flight.
#[test]
fn stale_backfill_does_not_overwrite_newer_same_id_mirror_replacement() {
    let (_config, harness, coordinator) = relay_remote("folder-stale-backfill-race");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 84);
    let tid = terminal_id(&harness, 0);
    let now = now_ms();

    // Seed an old witnessed Gram (no copy yet!) that the coordinator still lists
    // in the stale pre-replacement response.
    let stale_item = crate::persist::gram::GramItem {
        id: "relay-backfill-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "old witnessed text".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 50,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: tid.clone(),
            agent: Some("pi".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "pi".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "session-0".into(),
            }),
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 50),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        stale_item.clone(),
    )
    .unwrap();
    coordinator.state.lock().unwrap().messages.push((
        json!({
            "id": "relay-backfill-1",
            "direction": "agent_to_owner",
            "from": "mac-studio/llm-opt",
            "text": "old witnessed text",
            "created_unix_ms": now + 50,
            "read_by_owner": false
        }),
        Vec::new(),
    ));

    // While coordinator `gram.list` runs, a newer replacement under the SAME ID
    // is mirrored & witnessed locally!
    let mut replacement = stale_item;
    replacement.text = "newer replacement text".into();
    let dir_for_hook = guest.dir.clone();
    coordinator.on_next_list(move || {
        crate::guest::mirror::add_in(
            &dir_for_hook,
            crate::guest::mirror::MirrorPartition::Folder,
            replacement.clone(),
            None,
        )
        .unwrap();
        crate::guest::mirror::witness_in(
            &dir_for_hook,
            crate::guest::mirror::MirrorPartition::Folder,
            replacement,
        )
        .unwrap();
    });
    RECONCILED.lock().unwrap().clear();

    let groups = load_agent_groups_snapshot(&harness.api_tx);
    reconcile_copies(&guest, &harness.api_tx, groups.as_ref());

    let copy = crate::guest::mirror::get_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        "relay-backfill-1",
    )
    .expect("newer replacement copy must remain present");
    assert_eq!(
        copy.text, "newer replacement text",
        "stale backfill must NOT overwrite a newer same-ID replacement"
    );
}

/// [13] P2: A failed Legacy mirror cleanup (`gram-mirror.json` corrupt) MUST
/// NOT skip deletion of the deleted message from the healthy Folder copy and
/// Folder witness logs.
#[test]
fn failed_legacy_mirror_cleanup_still_deletes_from_healthy_folder_mirror() {
    let (_config, harness, _coordinator) = relay_remote("delete-legacy-corrupt-folder-healthy");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 85);
    let tid = terminal_id(&harness, 0);
    let now = now_ms();

    let item = crate::persist::gram::GramItem {
        id: "relay-del-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "delete me".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 50,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: tid,
            agent: Some("pi".into()),
            session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "pi".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "session-0".into(),
            }),
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 50),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::add_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        item.clone(),
        None,
    )
    .unwrap();
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        item,
    )
    .unwrap();

    // Corrupt `gram-mirror.json` (Legacy partition) so Legacy prune fails!
    std::fs::write(guest.dir.join("gram-mirror.json"), b"{corrupt-legacy").unwrap();

    let del_req = Request {
        id: "del-1".into(),
        method: Method::GramDelete(crate::api::schema::GramDeleteParams {
            id: "relay-del-1".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            caller_occupant: None,
        }),
    };
    let ok_resp = json!({"id": "del-1", "result": {"type": "ok"}}).to_string();
    after_relayed_gram_in(&guest.dir, &del_req, &ok_resp, &harness.api_tx, None);

    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            "relay-del-1",
        )
        .is_none(),
        "Folder copy must be deleted even when Legacy mirror index is corrupt"
    );
    assert!(
        !crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == "relay-del-1"),
        "Folder witness must be deleted even when Legacy mirror index is corrupt"
    );
}

/// [1] P1: Both (a) two consecutive rejected replays (`replayed: true`) AND
/// (b) two consecutive retries against an older coordinator omitting `replayed`
/// (`replayed: None`) MUST remain untrusted and fail closed — the first retry
/// must NEVER leave its timestamp behind as a trusted cache hit.
#[test]
fn rejected_replay_and_legacy_coordinator_stay_untrusted_across_consecutive_retries() {
    let (_config, harness, _coordinator) = relay_remote("consecutive-retries-untrusted");
    let now = now_ms();
    let guest = harness.admit_with(0, true);
    let pre_acceptance_ts = now.saturating_sub(60_000);

    // (a) Upgraded coordinator returning `replayed: true` across TWO consecutive retries.
    let replay_req = Request {
        id: "evicted-replay-twice".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "old pre-acceptance secret".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let replay_resp = json!({
        "id": "evicted-replay-twice",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "replayed": true,
            "message": {
                "id": "relay-old-1",
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "old pre-acceptance secret",
                "created_unix_ms": pre_acceptance_ts,
                "read_by_owner": false
            }
        }
    })
    .to_string();
    for attempt in 1..=2 {
        let (fwd, sent_from) =
            prepare_relayed_gram_request_in(&replay_req, &harness.api_tx, &guest.dir);
        after_relayed_gram_in(&guest.dir, &fwd, &replay_resp, &harness.api_tx, sent_from);
        assert!(
            crate::guest::mirror::get_in(
                &guest.dir,
                crate::guest::mirror::MirrorPartition::Legacy,
                "relay-old-1"
            )
            .is_none(),
            "rejected replay must stay hidden on retry #{attempt}"
        );
    }

    // (b) Older coordinator omitting `replayed` (`None`) across TWO consecutive retries.
    let legacy_req = Request {
        id: "older-coord-retry-twice".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "older coord pre-acceptance secret".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let legacy_resp = json!({
        "id": "older-coord-retry-twice",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "message": {
                "id": "relay-old-2",
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "older coord pre-acceptance secret",
                "created_unix_ms": pre_acceptance_ts,
                "read_by_owner": false
            }
        }
    })
    .to_string();
    for attempt in 1..=2 {
        let (fwd, sent_from) =
            prepare_relayed_gram_request_in(&legacy_req, &harness.api_tx, &guest.dir);
        after_relayed_gram_in(&guest.dir, &fwd, &legacy_resp, &harness.api_tx, sent_from);
        assert!(
            crate::guest::mirror::get_in(
                &guest.dir,
                crate::guest::mirror::MirrorPartition::Legacy,
                "relay-old-2"
            )
            .is_none(),
            "older coordinator omitting replayed must stay fail-closed on retry #{attempt}"
        );
    }
}

/// [2] P1 (source side): When a replay response (`replayed: true` or `None`)
/// arrives for a message with no original sender provenance on disk, the source
/// MUST NEVER infer or mint sender provenance from the retrying occupant.
#[test]
fn source_relay_replay_never_infers_missing_sender_provenance_from_retrying_occupant() {
    let (_config, harness, _coordinator) = relay_remote("replay-no-infer-sender");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 90);
    let now = now_ms();

    // Seed an existing witness for `relay-unproven-1` that lacks `sender`
    // provenance (e.g. from an unshared pre-upgrade send).
    let existing = crate::persist::gram::GramItem {
        id: "relay-unproven-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "from other conversation".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 10,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: None,
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: None,
        sender_agent_name: None,
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 10),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        existing,
    )
    .unwrap();

    // Replacement occupant (now in folder `f1` as `llm-opt`) retries and gets `replayed: true`.
    let req = Request {
        id: "reattribute-retry".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "from other conversation".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let resp = json!({
        "id": "reattribute-retry",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "replayed": true,
            "message": {
                "id": "relay-unproven-1",
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "from other conversation",
                "created_unix_ms": now + 10,
                "read_by_owner": false
            }
        }
    })
    .to_string();
    let (fwd, sent_from) = prepare_relayed_gram_request_in(&req, &harness.api_tx, &guest.dir);
    after_relayed_gram_in(&guest.dir, &fwd, &resp, &harness.api_tx, sent_from);

    // Must NOT have been mirrored with the retrying occupant's sender!
    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            "relay-unproven-1",
        )
        .is_none(),
        "replay must never infer missing original sender provenance from retrying occupant"
    );
    let listed = guest_list(&harness, &guest, json!({}));
    assert!(texts(&listed).is_empty(), "{listed}");
}

/// [5] P1: Rolling back the coordinator so it omits `supports_bound_recipients`
/// and hides bound-recipient posts MUST NOT cause source reconciliation to
/// erase the folder guest's bound post copy or witness.
#[test]
fn rolled_back_coordinator_does_not_erase_source_bound_post_history() {
    let (_config, harness, coordinator) = relay_remote("coord-rollback-preserve-bound");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 91);

    // Commit a bound folder guest post through the upgraded coordinator.
    let post_resp = harness.call(
        &guest,
        json!({
            "id": "bp-rb-1",
            "method": "gram.post",
            "params": { "to": "llm-opt", "text": "bound history" }
        }),
    );
    assert_eq!(post_resp[0]["result"]["type"], "gram_sent", "{post_resp:?}");
    let post_id = post_resp[0]["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Simulate ONLY the coordinator rolling back: it omits
    // `supports_bound_recipients` and hides the masked bound post from its
    // agent mailbox view.
    {
        let mut state = coordinator.state.lock().unwrap();
        state.legacy_coordinator_without_bound_recipients = true;
        state.messages.clear();
    }
    RECONCILED.lock().unwrap().clear();

    // Guest refreshes (`gram.list`): reconciliation runs against the rolled-back
    // coordinator, sees `supports_bound_recipients == false`, and MUST retain
    // BOTH the copy and witness!
    let listed = guest_list(&harness, &guest, json!({}));
    assert_eq!(
        texts(&listed),
        vec!["bound history"],
        "rolled-back coordinator must not erase source's bound-post copy: {listed}"
    );
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == post_id),
        "rolled-back coordinator must not erase source's bound-post witness"
    );
}

/// [6] P1: Turning Gram sharing off and back on after renaming a relayed
/// folder member MUST retain the folder guest's pre-rename bound post witness
/// during disk-only cleanup so the post is brought back when sharing resumes.
#[test]
fn toggling_gram_sharing_off_and_on_keeps_folder_guest_pre_rename_post() {
    let (_config, harness, coordinator) = relay_remote("toggle-sharing-rename-post");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 92);

    // 1. Folder guest posts to `llm-opt`.
    let post_resp = harness.call(
        &guest,
        json!({
            "id": "pre-rename-post-1",
            "method": "gram.post",
            "params": { "to": "llm-opt", "text": "before rename" }
        }),
    );
    assert_eq!(post_resp[0]["result"]["type"], "gram_sent", "{post_resp:?}");
    let post_id = post_resp[0]["result"]["message"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Owner renames `llm-opt` -> `renamed-opt` in the same terminal and
    //    updates `agent_groups` + coordinator roster (coordinator still holds
    //    the bound post under the same occupant).
    let tid = terminal_id(&harness, 0);
    let (tx, rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            app.state
                .terminals
                .get_mut(tid.as_str())
                .unwrap()
                .agent_name = Some("renamed-opt".into());
            let _ =
                app.agent_groups
                    .follow_rename(&tid, Some("llm-opt"), Some("renamed-opt"), |_| true);
            let _ = tx.send(app.agent_groups.root().to_path_buf());
        }))
        .unwrap();
    let groups_root = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    coordinator
        .names
        .lock()
        .unwrap()
        .insert(harness.pane_ids[0].clone(), "mac-studio/renamed-opt");

    // 3. Turn Gram sharing OFF and run disk-only `prune_mirror_for_session`
    //    (which has NO live terminal roster!).
    crate::guest::store::update_share_gram(&guest.dir, &guest.guest_id, false).unwrap();
    let groups_store = crate::persist::agent_groups::AgentGroupsStore::open(groups_root);
    crate::guest::prune_mirror_for_session(&guest.dir, None, &groups_store);

    // Copy was dropped when sharing turned off, BUT witness MUST survive!
    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            &post_id,
        )
        .is_none(),
        "copy should be dropped while share_gram is false"
    );
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == post_id),
        "pre-rename bound post witness must survive disk-only cleanup when sharing is turned off"
    );

    // 4. Turn Gram sharing back ON and refresh: post is brought back!
    crate::guest::store::update_share_gram(&guest.dir, &guest.guest_id, true).unwrap();
    RECONCILED.lock().unwrap().clear();
    let listed = guest_list(&harness, &guest, json!({}));
    assert_eq!(
        texts(&listed),
        vec!["before rename"],
        "pre-rename bound post must be backfilled once Gram sharing is turned back on: {listed}"
    );
}

/// [12] P2: Turning Gram sharing off while a backfill attachment download is in
/// flight MUST NOT allow the stale backfill to write a copy into the mirror.
#[test]
fn disabling_gram_sharing_during_backfill_download_does_not_recreate_copy() {
    let (_config, harness, coordinator) = relay_remote("backfill-disable-sharing-race");
    let guest = harness.admit_with(0, true);
    let now = now_ms();
    let bytes = b"attachment-payload-bytes".to_vec();
    let sha: String = <sha2::Sha256 as sha2::Digest>::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let tid = terminal_id(&harness, 0);

    // Seed coordinator with the message + bytes, and seed ONLY a witness on the
    // source (no copy yet — simulating sharing just turned on before backfill).
    let msg_id = "backfill-race-1";
    {
        let mut state = coordinator.state.lock().unwrap();
        state.messages.push((
            json!({
                "id": msg_id,
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "file msg",
                "created_unix_ms": now + 20,
                "read_by_owner": false,
                "file": {
                    "name": "report.bin",
                    "size": bytes.len() as u64,
                    "mime": "application/octet-stream",
                    "sha256": sha,
                }
            }),
            bytes.clone(),
        ));
        // While the attachment download runs, turn Gram sharing OFF!
        let dir_clone = guest.dir.clone();
        let guest_id_clone = guest.guest_id.clone();
        state.on_get_file_chunk = Some(Box::new(move || {
            crate::guest::store::update_share_gram(&dir_clone, &guest_id_clone, false).unwrap();
        }));
    }
    let witnessed_item = crate::persist::gram::GramItem {
        id: msg_id.into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "file msg".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 20,
        read_by_owner: false,
        file: Some(crate::persist::gram::GramFile {
            name: "report.bin".into(),
            size: bytes.len() as u64,
            mime: "application/octet-stream".into(),
            sha256: sha,
        }),
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: tid,
            agent: Some("pi".into()),
            session: None,
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 20),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Legacy,
        witnessed_item,
    )
    .unwrap();

    // Run reconciliation: sharing starts `true`, then turns `false` inside
    // `GetFileChunk` while the attachment download is running.
    RECONCILED.lock().unwrap().clear();
    reconcile_copies(&guest, &harness.api_tx, None);

    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            msg_id,
        )
        .is_none(),
        "stale backfill MUST NOT recreate a copy after Gram sharing was disabled during download"
    );
}

/// [3] P1 (Round 6): When only the relay source is upgraded and the coordinator
/// is still on `master` (omitting `GramSent.replayed` -> `None`), a fresh
/// outbound Gram from an agent with an active single-agent guest MUST still be
/// witnessed and mirrored, while folder shares stay fail-closed and
/// pre-acceptance replays stay hidden across retries.
#[test]
fn legacy_coordinator_delivers_fresh_single_agent_outbound_gram_while_folder_stays_fail_closed() {
    let (_config, harness, coordinator) = relay_remote("legacy-coord-fresh-outbound");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let single_guest = harness.admit_with(0, true);
    let folder_guest = admit_folder_guest(&harness, "f1", "Reviews", true, 91);
    let now = now_ms();

    let fresh_msg = json!({
        "id": "relay-legacy-fresh-1",
        "direction": "agent_to_owner",
        "from": "mac-studio/llm-opt",
        "text": "fresh outbound from legacy coord",
        "created_unix_ms": now + 50,
        "read_by_owner": false
    });
    coordinator
        .state
        .lock()
        .unwrap()
        .messages
        .push((fresh_msg.clone(), Vec::new()));
    let fresh_req = Request {
        id: "legacy-coord-fresh-1".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "fresh outbound from legacy coord".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let fresh_resp = json!({
        "id": "legacy-coord-fresh-1",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "message": fresh_msg
        }
    })
    .to_string();

    let token = "fe".repeat(32);
    harness.call(
        &folder_guest,
        register(&token, json!({"notify_gram": true})),
    );
    // The folder guest's devices' sends for these guest alerts, judged against
    // the live folder snapshot.
    let folder_sends = |alerts: &[crate::push::PushNotification]| {
        let groups = crate::api::server::remote_gate::load_agent_groups_snapshot(&harness.api_tx);
        let guests: Vec<_> = crate::guest::store::load_store(&folder_guest.dir)
            .unwrap()
            .guests
            .into_iter()
            .filter(|guest| guest.guest_id == folder_guest.guest_id)
            .collect();
        let devices = crate::guest::push::devices(&folder_guest.dir).unwrap();
        crate::guest::push::plan_for_session(
            &relay_only(),
            alerts,
            &guests,
            &devices,
            "host-1",
            groups.as_ref(),
            None,
        )
        .payloads
    };

    let capture = crate::push::test_sink::Capture::install();
    let (fwd, sent_from) =
        prepare_relayed_gram_request_in(&fresh_req, &harness.api_tx, &single_guest.dir);
    after_relayed_gram_in(
        &single_guest.dir,
        &fwd,
        &fresh_resp,
        &harness.api_tx,
        sent_from,
    );
    let first_alerts = capture.take().guest_alerts;
    assert!(
        !first_alerts.is_empty(),
        "the single-agent guest's copy must be alerted"
    );
    let reached = folder_sends(&first_alerts);
    assert!(
        reached.is_empty(),
        "an unconfirmed legacy coordinator reply must not alert folder guests: {reached:?}"
    );

    // Single-agent Legacy partition MUST witness and mirror the fresh outbound Gram!
    assert!(
        crate::guest::mirror::get_in(
            &single_guest.dir,
            crate::guest::mirror::MirrorPartition::Legacy,
            "relay-legacy-fresh-1",
        )
        .is_some(),
        "upgraded source talking to legacy coordinator must mirror fresh single-agent outbound Gram"
    );
    let listed = guest_list(&harness, &single_guest, json!({}));
    assert_eq!(
        texts(&listed),
        vec!["fresh outbound from legacy coord"],
        "single-agent guest must see fresh outbound Gram from legacy coordinator: {listed}"
    );

    // Folder partition MUST remain fail-closed when coordinator omits `replayed`!
    assert!(
        crate::guest::mirror::get_in(
            &folder_guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            "relay-legacy-fresh-1",
        )
        .is_none(),
        "folder partition must stay fail-closed on unconfirmed legacy coordinator reply"
    );

    // A retry finds the Legacy witness of the unconfirmed first reply. It is
    // not folder provenance: neither the Folder partition nor the alert may
    // pick the message up.
    let (fwd, sent_from) =
        prepare_relayed_gram_request_in(&fresh_req, &harness.api_tx, &single_guest.dir);
    after_relayed_gram_in(
        &single_guest.dir,
        &fwd,
        &fresh_resp,
        &harness.api_tx,
        sent_from,
    );
    let retry_alerts = capture.take().guest_alerts;
    drop(capture);
    assert!(
        crate::guest::mirror::get_in(
            &folder_guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            "relay-legacy-fresh-1",
        )
        .is_none()
            && crate::guest::mirror::witnessed_with_gen_in(
                &folder_guest.dir,
                crate::guest::mirror::MirrorPartition::Folder,
            )
            .unwrap()
            .iter()
            .all(|(item, _)| item.id != "relay-legacy-fresh-1"),
        "a retry must not treat the Legacy-only witness as folder provenance"
    );
    let reached = folder_sends(&retry_alerts);
    assert!(
        reached.is_empty(),
        "a retry of an unconfirmed legacy coordinator reply must not alert folder guests: {reached:?}"
    );
}

/// [4] P1 (Round 6): When an upgraded coordinator explicitly confirms a fresh
/// commit (`replayed: false`), the source MUST attribute the mirrored copy and
/// witness to the current request's sender and attempt cutoff — NEVER reuse a
/// stale prior witness's sender or pre-acceptance cutoff if the coordinator
/// lost its previous row (e.g., backup restore) under the same deterministic id.
#[test]
fn fresh_commit_replayed_false_overrides_stale_witness_sender_and_cutoff() {
    let (_config, harness, coordinator) = relay_remote("replayed-false-overrides-stale-witness");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 92);
    let now = now_ms();
    let old_ts = now.saturating_sub(60_000);

    // Seed a stale witness for deterministic `relay-restore-1` from an earlier
    // occupant (`old-term`) and pre-acceptance timestamp (`old_ts`).
    let stale_witness = crate::persist::gram::GramItem {
        id: "relay-restore-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "stale pre-restore message".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: old_ts,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: "old-stale-terminal".into(),
            agent: Some("pi".into()),
            session: None,
            agent_incarnation: Some("stale-inc".into()),
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(old_ts),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        stale_witness,
    )
    .unwrap();

    // Fresh commit (`replayed: false`) from the CURRENT live occupant under the
    // same deterministic `message.id` after coordinator backup restore.
    let fresh_msg = json!({
        "id": "relay-restore-1",
        "direction": "agent_to_owner",
        "from": "mac-studio/llm-opt",
        "text": "fresh post-restore message",
        "created_unix_ms": now + 50,
        "read_by_owner": false
    });
    coordinator
        .state
        .lock()
        .unwrap()
        .messages
        .push((fresh_msg.clone(), Vec::new()));
    let req = Request {
        id: "restore-reused-req".into(),
        method: Method::GramSend(crate::api::schema::GramSendParams {
            text: "fresh post-restore message".into(),
            caller_pane_id: Some(harness.pane_ids[0].clone()),
            from: None,
            file: None,
            caller_occupant: None,
        }),
    };
    let resp = json!({
        "id": "restore-reused-req",
        "result": {
            "type": "gram_sent",
            "store_id": "coordinator",
            "replayed": false,
            "message": fresh_msg
        }
    })
    .to_string();

    let (fwd, sent_from) = prepare_relayed_gram_request_in(&req, &harness.api_tx, &guest.dir);
    after_relayed_gram_in(&guest.dir, &fwd, &resp, &harness.api_tx, sent_from);

    let live_tid = terminal_id(&harness, 0);
    let stored = crate::guest::mirror::get_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        "relay-restore-1",
    )
    .expect("fresh replayed=false commit must be mirrored for current occupant");
    assert_eq!(
        stored.sender.as_ref().map(|s| s.terminal_id.as_str()),
        Some(live_tid.as_str()),
        "replayed=false must attribute to current sender, not stale witness"
    );
    assert!(
        stored.guest_cutoff_unix_ms() > old_ts,
        "replayed=false must use current attempt cutoff, not stale witness cutoff"
    );
    let listed = guest_list(&harness, &guest, json!({}));
    assert_eq!(
        texts(&listed),
        vec!["fresh post-restore message"],
        "folder guest must see fresh post-restore message: {listed}"
    );
}

/// [6] P1 (Round 6): When a shared relayed agent sends an outbound Gram, is
/// renamed while keeping the same occupant, and ONLY the coordinator rolls back
/// to a base binary (omitting `supports_bound_recipients` and matching outbound
/// mail by display name only), folder reconciliation MUST NOT delete the
/// pre-rename outbound copy or witness.
#[test]
fn reconcile_retains_pre_rename_outbound_folder_history_on_rolled_back_coordinator() {
    let (_config, harness, coordinator) = relay_remote("reconcile-rollback-pre-rename-outbound");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Reviews", true, 93);
    let tid = terminal_id(&harness, 0);
    let now = now_ms();

    // Seed an outbound Gram sent by `llm-opt` (occupant `tid`) before rename.
    let pre_rename_item = crate::persist::gram::GramItem {
        id: "relay-pre-rename-out-1".into(),
        direction: crate::persist::gram::GramDirection::AgentToOwner,
        from: "llm-opt".into(),
        to: None,
        text: "pre-rename outbound history".into(),
        grabbed_by: None,
        grabbed_unix_ms: None,
        created_unix_ms: now + 10,
        read_by_owner: false,
        file: None,
        expired_file: None,
        origin_id: String::new(),
        sender: Some(crate::persist::gram::GramSender {
            terminal_id: tid.clone(),
            agent: Some("pi".into()),
            session: None,
            agent_incarnation: None,
        }),
        relayed_from: None,
        relayed_pane_id: None,
        relayed_sender: None,
        recipient_identity: None,
        reply_to: None,
        reply_preview: None,
        notification: None,
        sender_default_session: Some(true),
        sender_agent_name: Some("llm-opt".into()),
        posted_by_guest_id: None,
        recipient_terminal_id: None,
        recipient_occupant: None,
        local_received_unix_ms: Some(now + 10),
        recipient_bound_on_coordinator: false,
        bound_to: None,
    };
    crate::guest::mirror::witness_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        pre_rename_item.clone(),
    )
    .unwrap();
    crate::guest::mirror::add_in(
        &guest.dir,
        crate::guest::mirror::MirrorPartition::Folder,
        pre_rename_item,
        None,
    )
    .unwrap();

    // Owner renames the same occupant from `llm-opt` to `llm-renamed` and
    // updates folder `f1` accordingly.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let tid_rename = tid.clone();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            app.state
                .terminals
                .get_mut(tid_rename.as_str())
                .unwrap()
                .agent_name = Some("llm-renamed".into());
            let _ = done_tx.send(());
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    coordinator
        .names
        .lock()
        .unwrap()
        .insert(harness.pane_ids[0].clone(), "llm-renamed");
    set_groups(
        &harness,
        1,
        json!([{"id": "f1", "name": "Reviews", "order": 0, "members": ["llm-renamed"]}]),
        json!([]),
    );

    // Coordinator rolls back to a legacy base binary: omits
    // `supports_bound_recipients` and lists outbound mail by current display
    // name only (so querying as `mac-studio/llm-renamed` omits the pre-rename
    // `mac-studio/llm-opt` row even though it still exists on the coordinator).
    {
        let mut cstate = coordinator.state.lock().unwrap();
        cstate.legacy_coordinator_without_bound_recipients = true;
        cstate.messages.push((
            json!({
                "id": "relay-pre-rename-out-1",
                "direction": "agent_to_owner",
                "from": "mac-studio/llm-opt",
                "text": "pre-rename outbound history",
                "created_unix_ms": now + 10,
                "read_by_owner": false
            }),
            Vec::new(),
        ));
    }

    let groups = load_agent_groups_snapshot(&harness.api_tx).unwrap();
    RECONCILED.lock().unwrap().clear();
    reconcile_copies(&guest, &harness.api_tx, Some(&groups));

    assert!(
        crate::guest::mirror::get_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
            "relay-pre-rename-out-1",
        )
        .is_some(),
        "rolled-back coordinator omitting pre-rename outbound row MUST NOT delete folder copy"
    );
    assert!(
        crate::guest::mirror::witnessed_with_gen_in(
            &guest.dir,
            crate::guest::mirror::MirrorPartition::Folder,
        )
        .unwrap()
        .iter()
        .any(|(item, _)| item.id == "relay-pre-rename-out-1"),
        "rolled-back coordinator omitting pre-rename outbound row MUST NOT delete folder witness"
    );
}

/// A sleeping (hibernated) folder member is available to a folder guest, as
/// the same agent is through a single-agent share: listed as running, its
/// saved history readable, and wakeable. Before, the folder paths applied a
/// foreground-only check, so the member read "Agent unavailable" and every
/// request to it was refused as paused.
#[test]
fn hibernated_folder_member_is_available_to_folder_guest() {
    let harness = start("folder-hibernated");
    set_groups(
        &harness,
        0,
        json!([{"id": "f1", "name": "Ops", "order": 0, "members": ["llm-opt"]}]),
        json!([]),
    );
    let guest = admit_folder_guest(&harness, "f1", "Ops", false, 31);
    let (done_tx, done_rx) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let pane = app.state.workspaces[0].tabs[0].root_pane;
            let terminal_id = app.state.workspaces[0]
                .pane_state(pane)
                .unwrap()
                .attached_terminal_id
                .clone();
            let session_ref = crate::agent_resume::AgentSessionRef::id("session-0").unwrap();
            let plan = crate::agent_resume::plan("herdr:pi", "pi", &session_ref).unwrap();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.hibernation = Some(crate::terminal::Hibernation::new(
                1_797_660_686_821,
                Some("sleeping screen line\r\n".into()),
                plan,
                crate::terminal::HibernationPhase::Hibernated,
            ));
            app.state.workspaces[0].test_runtimes.remove(&pane);
            app.terminal_runtimes.remove(&terminal_id);
            done_tx.send(()).unwrap();
        }))
        .unwrap();
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let list = harness.call(
        &guest,
        json!({"id": "l", "method": "agent.list", "params": {}}),
    );
    let agents = list[0]["result"]["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 1, "{list:?}");
    assert_eq!(agents[0]["name"], "llm-opt");
    assert_eq!(agents[0]["hibernated"], true, "{list:?}");
    assert_eq!(agents[0]["guest_running"], true, "{list:?}");

    let read = harness.call(
        &guest,
        json!({"id": "r", "method": "agent.read", "params": {"target": "llm-opt", "source": "recent"}}),
    );
    assert_eq!(code(&read), "<success>", "{read:?}");
    assert_eq!(
        read[0]["result"]["read"]["text"], "sleeping screen line\n",
        "{read:?}"
    );
}
