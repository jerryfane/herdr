//! What a guest reads when a request fails on the host: the error's code and
//! a fixed text, never the host's paths or system errors.

use super::*;

#[test]
fn a_guest_never_reads_the_path_of_a_file_the_host_cannot_open() {
    // Not under `std::env::temp_dir()`: on macOS that is too long for a
    // socket path (`SUN_LEN`). `TempDir` removes the parent of its path, so
    // the path needs a folder of its own above it.
    let dir = TempDir(format!("/tmp/hge-{}/guest", std::process::id()).into());
    std::fs::create_dir_all(&dir.0).unwrap();
    // A socket in the shared project: no user, root included, can open it as
    // a file.
    let _socket = std::os::unix::net::UnixListener::bind(dir.0.join("dev.sock")).unwrap();
    let harness = start("file-error");
    let cwd = dir.0.clone();
    harness.with_granted_terminal(move |terminal| terminal.cwd = cwd);
    let guest = harness.admit();

    let read = |path: &str| {
        error(&harness.call(
            &guest,
            json!({"id": "r", "method": "fs.read_file", "params": {"path": path}}),
        ))
    };
    assert_eq!(
        read("dev.sock"),
        json!({"code": "read_failed", "message": "the file could not be read"})
    );
    assert_eq!(
        read("gone.txt"),
        json!({"code": "not_found", "message": "file not found"})
    );
}

#[test]
fn a_guest_never_reads_why_its_own_change_was_not_saved() {
    let _config = ConfigHome::new("gate-save-error");
    let harness = start("gate-save-error");
    let guest = harness.admit_with(0, true);
    let gram = send_gram(&harness, "llm-opt", "hello");
    let token = "a1".repeat(32);
    for file in ["devices.json", "gram-read.json"] {
        std::fs::write(guest.dir.join(file), "not json").unwrap();
    }

    for (request, code) in [
        (register(&token, json!({})), "device_registry_save_failed"),
        (
            json!({"id": "u", "method": "notifications.unregister_device", "params": {
                "device_token": token}}),
            "device_registry_save_failed",
        ),
        (
            json!({"id": "m", "method": "gram.mark_read", "params": {"ids": [gram]}}),
            "guest_store_failed",
        ),
    ] {
        assert_eq!(
            error(&harness.call(&guest, request)),
            json!({"code": code, "message": "the change could not be saved on the host"})
        );
    }
}

#[test]
fn a_guest_is_told_what_an_agent_without_topics_needs() {
    let harness = start("topics-not-offered");
    let session = crate::agent_transcript::tests::Fixture::new("gate-not-offered");
    granted_records_to(
        &harness,
        crate::detect::Agent::Omp,
        &session.path,
        |app, terminal_id| {
            app.agent_controls.inspected_pid_for_test = Some(Some(std::process::id()));
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.agent_topics_enabled = true;
        },
    );
    let guest = harness.admit();
    assert_eq!(
        error(&harness.call(
            &guest,
            json!({"id": "t", "method": "agent.topics.list", "params": {"target": "llm-opt"}}),
        )),
        json!({
            "code": "topics_unreachable",
            "message": "the agent has not offered its topics (omp needs `topics.enabled` and the current herdrup integration)",
        })
    );
}

#[test]
fn a_guest_never_reads_how_the_agents_omp_words_a_topics_refusal() {
    use crate::agent_topics::control::tests::FakeControl;

    const OMP_TEXT: &str = "cannot read /home/owner/.omp/config.yml: Permission denied";
    let fake = FakeControl::start(
        "g-refusals",
        |frame| json!({"success": false, "error": OMP_TEXT, "code": frame["suggestionId"]}),
    );
    let endpoint = fake.endpoint(std::process::id());
    let session = crate::agent_transcript::tests::Fixture::new("gate-refusals");
    let harness = start("topics-refusals");
    granted_records_to(
        &harness,
        crate::detect::Agent::Omp,
        &session.path,
        move |app, terminal_id| {
            app.agent_controls.inspected_pid_for_test = Some(Some(std::process::id()));
            app.agent_controls.register(terminal_id, endpoint);
        },
    );
    let guest = harness.admit();

    for (code, text) in [
        (
            "already_accepted",
            "the topic suggestion was already accepted",
        ),
        (
            "invalid_message_ids",
            "the conversation no longer has the suggestion's messages",
        ),
        (
            "organise_running",
            "the agent is already organising its topics",
        ),
        (
            "seed_too_large",
            "the suggestion's messages are too large for the topic's model; no topic was started",
        ),
        (
            "suggestion_not_found",
            "the agent has no such topic suggestion",
        ),
        ("topics_disabled", "topics are off for this agent"),
    ] {
        // The fake agent refuses with the code the suggestion is named after.
        let accept = json!({"id": "a", "method": "agent.topics.accept_suggestion", "params": {
            "target": "llm-opt", "suggestion_id": code}});
        assert_eq!(
            error(&harness.call(&guest, accept.clone())),
            json!({"code": code, "message": text})
        );
        assert_eq!(
            owner(&harness, accept)["error"],
            json!({"code": code, "message": OMP_TEXT})
        );
    }
}

#[test]
fn a_guest_is_told_that_a_hibernated_agent_is_still_waking() {
    let harness = start("still-waking");
    harness.with_granted_terminal(|terminal| {
        let session = crate::agent_resume::AgentSessionRef::id("session-0").unwrap();
        terminal.hibernation = Some(crate::terminal::Hibernation::new(
            1_797_660_686_821,
            None,
            crate::agent_resume::plan("herdr:pi", "pi", &session).unwrap(),
            crate::terminal::HibernationPhase::RetryWait {
                next_attempt: 2,
                at: std::time::Instant::now() + Duration::from_secs(600),
            },
        ));
    });
    // Asked of the app itself: the socket repeats a wake for 30 seconds
    // before it passes this answer on.
    let wake: Request = serde_json::from_value(json!({
        "id": "w", "method": "pane.wake", "params": {"pane_id": harness.pane_ids[0]}}))
    .unwrap();
    let (answer_tx, answer) = std_mpsc::channel();
    harness
        .control
        .send(Box::new(move |app: &mut App| {
            let _ = answer_tx.send(app.handle_api_request(wake));
        }))
        .unwrap();
    let answer = answer.recv_timeout(Duration::from_secs(10)).unwrap();
    let reply: Value = serde_json::from_str(&guest_reply("w", &answer, project_pane_wake)).unwrap();
    assert_eq!(
        reply["error"],
        json!({
            "code": "pane_waking",
            "message": "the pane's agent is waking from hibernation; retry",
        })
    );
}

#[test]
fn an_error_code_the_gate_does_not_know_reaches_a_guest_without_its_text() {
    let response = json!({"id": "x", "error": {
        "code": "added_later",
        "message": "failed to open /home/owner/secret: Permission denied (os error 13)"}});
    let reply: Value =
        serde_json::from_str(&guest_reply("x", &response.to_string(), project_ok)).unwrap();
    assert_eq!(
        reply["error"],
        json!({"code": "added_later", "message": "the request failed on the host"})
    );
}
