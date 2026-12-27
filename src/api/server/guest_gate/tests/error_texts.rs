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
            "message": "the agent has not offered its topics (omp needs `topics.enabled` and the current Herdr integration)",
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
