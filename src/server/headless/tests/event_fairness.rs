use super::*;

fn queue_requests(server: &mut HeadlessServer, count: usize) -> std::sync::mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::unbounded_channel();
    server.app.api_rx = receiver;
    let (respond_to, responses) = std::sync::mpsc::channel();
    for index in 0..count {
        sender
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: index.to_string(),
                    method: api::schema::Method::WorkspaceList(
                        api::schema::WorkspaceListParams::default(),
                    ),
                },
                respond_to: respond_to.clone(),
                response_write_complete: None,
            })
            .unwrap();
    }
    responses
}

#[test]
fn external_api_batches_preserve_fifo_and_leave_work_for_the_next_turn() {
    let mut server = test_headless_server();
    let count = EXTERNAL_EVENT_DRAIN_LIMIT * 2 + 1;
    let responses = queue_requests(&mut server, count);
    let mut processed = 0;
    while !server.app.api_rx.is_empty() {
        server.drain_api_requests_with_shutdown_check();
        let batch: Vec<_> = responses.try_iter().collect();
        assert_eq!(
            batch.len(),
            EXTERNAL_EVENT_DRAIN_LIMIT.min(count - processed)
        );
        for response in batch {
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(response["id"], processed.to_string());
            assert!(response.get("result").is_some());
            processed += 1;
        }
        assert_eq!(server.app.api_rx.len(), count - processed);
    }
    assert_eq!(processed, count);
}

#[test]
fn external_server_events_yield_with_backlog_and_preserve_fifo() {
    let mut server = test_headless_server();
    let count = EXTERNAL_EVENT_DRAIN_LIMIT * 2 + 1;
    let (sender, receiver) = mpsc::channel(count);
    server.server_event_rx = receiver;
    server.server_event_tx = sender.clone();
    for client_id in 0..count as u64 {
        sender
            .try_send(ServerEvent::ClientDisconnected { client_id })
            .unwrap();
    }
    server.drain_server_events();
    assert_eq!(
        server.server_event_rx.len(),
        count - EXTERNAL_EVENT_DRAIN_LIMIT
    );
    let ServerEvent::ClientDisconnected { client_id } = server.server_event_rx.try_recv().unwrap()
    else {
        panic!("expected the next disconnect");
    };
    assert_eq!(client_id, EXTERNAL_EVENT_DRAIN_LIMIT as u64);
    server.drain_server_events();
    assert!(server.server_event_rx.is_empty());
}

#[test]
fn external_api_batch_stops_immediately_when_shutdown_is_requested() {
    let mut server = test_headless_server();
    let responses = queue_requests(&mut server, EXTERNAL_EVENT_DRAIN_LIMIT + 1);
    server.should_quit.store(true, Ordering::Release);
    assert!(!server.drain_api_requests_with_shutdown_check());
    assert_eq!(server.app.api_rx.len(), EXTERNAL_EVENT_DRAIN_LIMIT + 1);
    assert_eq!(responses.try_iter().count(), 0);
}

#[test]
fn scheduled_work_runs_between_external_api_batches() {
    let mut server = test_headless_server();
    let responses = queue_requests(&mut server, EXTERNAL_EVENT_DRAIN_LIMIT + 1);
    let now = Instant::now();
    server.app.config_diagnostic_deadline = Some(now);
    server.app.state.config_diagnostic = Some("expired diagnostic".into());

    server.drain_api_requests_with_shutdown_check();
    assert_eq!(responses.try_iter().count(), EXTERNAL_EVENT_DRAIN_LIMIT);
    assert_eq!(server.app.api_rx.len(), 1);
    assert!(server.handle_scheduled_tasks_headless(now, false));
    assert!(server.app.state.config_diagnostic.is_none());
    assert!(server.app.config_diagnostic_deadline.is_none());
    assert_eq!(server.app.api_rx.len(), 1);
}

#[tokio::test]
async fn server_loop_drains_api_backlog_and_runs_scheduled_work() {
    let mut server = test_headless_server();
    let (sender, receiver) = mpsc::unbounded_channel();
    server.app.api_rx = receiver;
    let (respond_to, responses) = std::sync::mpsc::channel();
    let count = EXTERNAL_EVENT_DRAIN_LIMIT * 2 + 1;
    for index in 0..=count {
        // A queued stop terminates the real loop without a concurrent producer
        // or a timing assertion. Earlier requests must all receive responses.
        let method = if index == count {
            api::schema::Method::ServerStop(api::schema::EmptyParams::default())
        } else {
            api::schema::Method::WorkspaceList(api::schema::WorkspaceListParams::default())
        };
        sender
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: index.to_string(),
                    method,
                },
                respond_to: respond_to.clone(),
                response_write_complete: None,
            })
            .unwrap();
    }
    server.app.config_diagnostic_deadline = Some(Instant::now());
    server.app.state.config_diagnostic = Some("expired diagnostic".into());

    tokio::time::timeout(Duration::from_secs(5), server.run())
        .await
        .expect("queued API requests must wake the server loop")
        .expect("server loop shuts down cleanly");

    let responses: Vec<_> = responses.try_iter().collect();
    assert_eq!(responses.len(), count + 1);
    for (index, response) in responses.iter().enumerate() {
        let response: serde_json::Value = serde_json::from_str(response).unwrap();
        assert_eq!(response["id"], index.to_string());
        assert!(response.get("result").is_some());
    }
    assert!(server.app.api_rx.is_empty());
    assert!(server.app.state.config_diagnostic.is_none());
    assert!(server.app.config_diagnostic_deadline.is_none());
    assert_eq!(server.app.terminal_runtimes.len(), 0);
}

fn arm_due_topics_switch_server(
    tag: &str,
) -> (
    HeadlessServer,
    crate::terminal::TerminalId,
    String,
    tokio::sync::mpsc::Receiver<bytes::Bytes>,
) {
    let mut server = test_headless_server();
    let dir = std::env::temp_dir().join(format!(
        "herdr-fairness-topics-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let binary = dir.join("omp");
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    server.app.topics_config = crate::config::TopicsConfig {
        omp_binary: Some(binary),
        omp_config: Some(dir.join("topics.yml")),
    };
    let workspace = crate::workspace::Workspace::test_new("fairness-topics");
    server.app.state.workspaces = vec![workspace];
    server.app.state.active = Some(0);
    server.app.state.selected = 0;
    server.app.state.ensure_test_terminals();
    let pane_id = server.app.state.workspaces[0].tabs[0].root_pane;
    let public_pane_id = server.app.public_pane_id(0, pane_id).unwrap();
    let terminal_id = server.app.state.terminal_id_for_pane(0, pane_id).unwrap();
    {
        let terminal = server.app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("ordinals".into());
        terminal.set_detected_state(
            Some(crate::detect::Agent::Omp),
            crate::detect::AgentState::Idle,
        );
        terminal.topics_switch_pending = Some(true);
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(
                dir.join("omp-fairness-sess.jsonl").display().to_string(),
            )
            .unwrap(),
        });
    }
    let (runtime, rx) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
    let mark = runtime.user_input_mark();
    server
        .app
        .terminal_runtimes
        .insert(terminal_id.clone(), runtime);
    let armed_at = Instant::now() - Duration::from_secs(10);
    server
        .app
        .topics_switch_armed
        .insert(terminal_id.clone(), (armed_at, mark));
    (server, terminal_id, public_pane_id, rx)
}

#[tokio::test]
async fn server_loop_defers_due_topics_switch_behind_queued_api_input() {
    let (mut server, terminal_id, public_pane_id, mut pty_rx) =
        arm_due_topics_switch_server("loop-api-input");
    let (sender, receiver) = mpsc::unbounded_channel();
    server.app.api_rx = receiver;
    let (respond_to, responses) = std::sync::mpsc::channel();
    for index in 0..EXTERNAL_EVENT_DRAIN_LIMIT {
        sender
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: format!("list-{index}"),
                    method: api::schema::Method::WorkspaceList(
                        api::schema::WorkspaceListParams::default(),
                    ),
                },
                respond_to: respond_to.clone(),
                response_write_complete: None,
            })
            .unwrap();
    }
    sender
        .send(api::ApiRequestMessage {
            request: api::schema::Request {
                id: "input".into(),
                method: api::schema::Method::PaneSendInput(api::schema::PaneSendInputParams {
                    pane_id: public_pane_id,
                    text: "typed-before-switch".into(),
                    keys: Vec::new(),
                    input_source: None,
                }),
            },
            respond_to: respond_to.clone(),
            response_write_complete: None,
        })
        .unwrap();
    sender
        .send(api::ApiRequestMessage {
            request: api::schema::Request {
                id: "stop".into(),
                method: api::schema::Method::ServerStop(api::schema::EmptyParams::default()),
            },
            respond_to,
            response_write_complete: None,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), server.run())
        .await
        .expect("server loop must drain queued API input and stop")
        .expect("server loop exits cleanly");

    assert_eq!(responses.try_iter().count(), EXTERNAL_EVENT_DRAIN_LIMIT + 2);
    assert_eq!(
        pty_rx.try_recv().unwrap(),
        bytes::Bytes::from_static(b"typed-before-switch")
    );
    assert!(
        !server.app.state.terminals[&terminal_id].agent_topics_enabled,
        "queued API input beyond one batch must prevent the due switch from relaunching"
    );
    assert_eq!(
        server.app.state.terminals[&terminal_id].topics_switch_pending,
        Some(true)
    );
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn server_loop_defers_due_topics_switch_behind_queued_server_input() {
    let (mut server, terminal_id, _public_pane_id, mut pty_rx) =
        arm_due_topics_switch_server("loop-server-input");
    let mut client = ClientConnection::new(
        (80, 24),
        crate::kitty_graphics::HostCellSize::default(),
        1,
        RenderEncoding::SemanticFrame,
        None,
    );
    client.mode = ClientConnectionMode::TerminalAttach {
        terminal_id: terminal_id.to_string(),
    };
    server.clients.insert(1, client);
    server
        .terminal_attach_owners
        .insert(terminal_id.to_string(), 1);

    // Queue 64 unrelated server events ahead of ClientInput so ClientInput lands
    // in batch 2, while 2 full API batches precede ServerStop so tick 2 drains
    // server events before shutdown runs on tick 3.
    let (sev_tx, sev_rx) = mpsc::channel(EXTERNAL_EVENT_DRAIN_LIMIT + 2);
    server.server_event_rx = sev_rx;
    server.server_event_tx = sev_tx.clone();
    for client_id in 100..(100 + EXTERNAL_EVENT_DRAIN_LIMIT as u64) {
        sev_tx
            .try_send(ServerEvent::ClientDisconnected { client_id })
            .unwrap();
    }
    sev_tx
        .try_send(ServerEvent::ClientInput {
            client_id: 1,
            data: b"client-input-after-batch".to_vec(),
        })
        .unwrap();

    let (api_tx, api_rx) = mpsc::unbounded_channel();
    server.app.api_rx = api_rx;
    let (respond_to, responses) = std::sync::mpsc::channel();
    for index in 0..(EXTERNAL_EVENT_DRAIN_LIMIT * 2) {
        api_tx
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: format!("list-{index}"),
                    method: api::schema::Method::WorkspaceList(
                        api::schema::WorkspaceListParams::default(),
                    ),
                },
                respond_to: respond_to.clone(),
                response_write_complete: None,
            })
            .unwrap();
    }
    api_tx
        .send(api::ApiRequestMessage {
            request: api::schema::Request {
                id: "stop".into(),
                method: api::schema::Method::ServerStop(api::schema::EmptyParams::default()),
            },
            respond_to,
            response_write_complete: None,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), server.run())
        .await
        .expect("server loop must drain queued server input and stop")
        .expect("server loop exits cleanly");

    assert_eq!(
        responses.try_iter().count(),
        EXTERNAL_EVENT_DRAIN_LIMIT * 2 + 1
    );
    assert_eq!(
        pty_rx.try_recv().unwrap(),
        bytes::Bytes::from_static(b"client-input-after-batch")
    );
    assert!(
        !server.app.state.terminals[&terminal_id].agent_topics_enabled,
        "queued client input beyond one batch must prevent the due switch from relaunching"
    );
    assert_eq!(
        server.app.state.terminals[&terminal_id].topics_switch_pending,
        Some(true)
    );
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn server_loop_applies_due_topics_switch_after_harmless_backlog() {
    let (mut server, terminal_id, _public_pane_id, _pty_rx) =
        arm_due_topics_switch_server("loop-harmless");
    let (api_tx, api_rx) = mpsc::unbounded_channel();
    server.app.api_rx = api_rx;
    let (respond_to, responses) = std::sync::mpsc::channel();
    let pre_count = EXTERNAL_EVENT_DRAIN_LIMIT + 1;
    for index in 0..pre_count {
        api_tx
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: format!("pre-{index}"),
                    method: api::schema::Method::WorkspaceList(
                        api::schema::WorkspaceListParams::default(),
                    ),
                },
                respond_to: respond_to.clone(),
                response_write_complete: None,
            })
            .unwrap();
    }
    // Wait until the pre-deadline harmless backlog drains (2 bounded batches),
    // then enqueue a post-deadline WorkspaceList burst and ServerStop so the
    // switch gets its tick after the pre-deadline backlog clears.
    let stop_tx = api_tx.clone();
    let stop_respond = respond_to.clone();
    let stopper = std::thread::spawn(move || {
        for _ in 0..pre_count {
            responses.recv().unwrap();
        }
        // Give the tick that drained the last pre-deadline item a chance to
        // complete step 6.5 (or send one post-deadline request + ServerStop).
        for index in 0..EXTERNAL_EVENT_DRAIN_LIMIT {
            stop_tx
                .send(api::ApiRequestMessage {
                    request: api::schema::Request {
                        id: format!("post-{index}"),
                        method: api::schema::Method::WorkspaceList(
                            api::schema::WorkspaceListParams::default(),
                        ),
                    },
                    respond_to: stop_respond.clone(),
                    response_write_complete: None,
                })
                .unwrap();
        }
        for _ in 0..EXTERNAL_EVENT_DRAIN_LIMIT {
            responses.recv().unwrap();
        }
        stop_tx
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: "stop".into(),
                    method: api::schema::Method::ServerStop(api::schema::EmptyParams::default()),
                },
                respond_to: stop_respond,
                response_write_complete: None,
            })
            .unwrap();
        responses.recv().unwrap();
    });

    tokio::time::timeout(Duration::from_secs(5), server.run())
        .await
        .expect("server loop must drain harmless backlog, apply switch, and stop")
        .expect("server loop exits cleanly");

    stopper.join().unwrap();
    assert!(
        server.app.state.terminals[&terminal_id].agent_topics_enabled,
        "due switch must still apply once pre-deadline harmless backlog drains"
    );
    assert_eq!(
        server.app.state.terminals[&terminal_id].topics_switch_pending,
        None
    );
    shutdown_test_runtimes(&mut server);
}

/// A switch waits for a topic last seen running, and nobody follows the
/// agent's changes: only the loop's own check can learn that the topic ended.
#[cfg(unix)]
#[tokio::test]
async fn server_loop_asks_the_agent_again_when_a_waiting_topics_switch_is_due_a_check() {
    let (mut server, terminal_id, _public_pane_id, _pty_rx) =
        arm_due_topics_switch_server("loop-ask-again");
    server.app.topics_switch_armed.clear();
    let agent = crate::agent_topics::control::tests::FakeControl::start(
        "loop-ask-again",
        |_| serde_json::json!({"success": true, "data": {"topics": []}}),
    );
    server
        .app
        .agent_controls
        .register(terminal_id.clone(), agent.endpoint(std::process::id()));
    server
        .app
        .agent_controls
        .handle(terminal_id.as_str())
        .unwrap()
        .list
        .apply_change("Plan", api::schema::AgentTopicChangeReason::TurnStarted);
    let now = Instant::now();
    let due = now - Duration::from_secs(1);
    server.app.topics_ask_again.insert(terminal_id, due);
    assert_eq!(
        server
            .app
            .next_headless_loop_deadline_with_git_refresh(now, false, false),
        Some(due),
        "the check must be part of the loop's next deadline"
    );

    let (api_tx, api_rx) = mpsc::unbounded_channel();
    server.app.api_rx = api_rx;
    let (respond_to, _responses) = std::sync::mpsc::channel();
    let stopper = std::thread::spawn(move || {
        let asked = std::iter::from_fn(|| agent.frames.recv_timeout(Duration::from_secs(30)).ok())
            .any(|frame| frame["type"] == "topics_list");
        api_tx
            .send(api::ApiRequestMessage {
                request: api::schema::Request {
                    id: "stop".into(),
                    method: api::schema::Method::ServerStop(api::schema::EmptyParams::default()),
                },
                respond_to,
                response_write_complete: None,
            })
            .unwrap();
        asked
    });

    tokio::time::timeout(Duration::from_secs(60), server.run())
        .await
        .expect("server loop must stop")
        .expect("server loop exits cleanly");

    assert!(
        stopper.join().unwrap(),
        "the loop never asked the agent for its topics"
    );
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn api_handler_exhaustive_internal_drain_advances_topics_switch_fence() {
    let (mut server, terminal_id, _public_pane_id, _pty_rx) =
        arm_due_topics_switch_server("api-internal-drain-fence");
    let (api_tx, api_rx) = mpsc::unbounded_channel();
    server.app.api_rx = api_rx;

    // Queue harmless internal events ahead of the due Topics switch snapshot.
    for _ in 0..5 {
        server
            .app
            .event_tx
            .try_send(crate::events::AppEvent::CodexPromptObserved {
                pane_id: crate::layout::PaneId::from_raw(999_999),
                ready: false,
            })
            .unwrap();
    }
    // First step snapshots the fence at `internal_target = internal_read + 5`
    // and defers the switch while those 5 internal events remain queued.
    assert!(
        !server.step_due_topics_switches(Instant::now()),
        "due switch must defer while pre-fence internal events are queued"
    );
    assert!(!server.app.state.terminals[&terminal_id].agent_topics_enabled);

    // An API request runs `drain_all_internal_events_with_forwarding`, draining
    // all 5 pre-fence internal events through the shared dequeue path.
    let (respond_to, responses) = std::sync::mpsc::channel();
    api_tx
        .send(api::ApiRequestMessage {
            request: api::schema::Request {
                id: "list-drains-internal".into(),
                method: api::schema::Method::WorkspaceList(
                    api::schema::WorkspaceListParams::default(),
                ),
            },
            respond_to,
            response_write_complete: None,
        })
        .unwrap();
    server.drain_api_requests_with_shutdown_check();
    assert!(responses.try_recv().is_ok());
    assert!(server.app.event_rx.is_empty());

    // Immediately enqueue post-fence internal events so `event_rx` is non-empty
    // again. Because the API handler's exhaustive internal drain already
    // advanced the shared monotonic read position past the snapshotted target,
    // the fence must now be clear and the switch must apply without waiting.
    for _ in 0..8 {
        server
            .app
            .event_tx
            .try_send(crate::events::AppEvent::CodexPromptObserved {
                pane_id: crate::layout::PaneId::from_raw(999_999),
                ready: false,
            })
            .unwrap();
    }
    assert!(
        server.step_due_topics_switches(Instant::now()),
        "fence must clear after API handler drained all pre-fence internal events"
    );
    assert!(server.app.state.terminals[&terminal_id].agent_topics_enabled);
    assert_eq!(
        server.app.state.terminals[&terminal_id].topics_switch_pending,
        None
    );
    shutdown_test_runtimes(&mut server);
}

#[test]
#[ignore = "manual external API burst scheduling profile"]
fn external_api_burst_profile() {
    for pane_count in [1, 15] {
        let mut server = test_headless_server();
        let mut workspace = crate::workspace::Workspace::test_new("api-profile");
        for _ in 1..pane_count {
            workspace.test_split(ratatui::layout::Direction::Horizontal);
        }
        server.app.state.workspaces = vec![workspace];
        server.app.state.ensure_test_terminals();
        for count in [64, 512, 4096] {
            let mut first_samples = Vec::new();
            let mut total_samples = Vec::new();
            let mut first_count = 0;
            for sample in 0..10 {
                let responses = queue_requests(&mut server, count);
                let start = Instant::now();
                server.drain_api_requests_with_shutdown_check();
                let first = start.elapsed();
                first_count = count - server.app.api_rx.len();
                while !server.app.api_rx.is_empty() {
                    server.drain_api_requests_with_shutdown_check();
                }
                let total = start.elapsed();
                assert_eq!(responses.try_iter().count(), count);
                if sample >= 3 {
                    first_samples.push(first);
                    total_samples.push(total);
                }
            }
            first_samples.sort_unstable();
            total_samples.sort_unstable();
            println!("api-burst panes={pane_count} requests={count} first_count={first_count} first_us={:.3} total_us={:.3}",
                first_samples[3].as_secs_f64() * 1e6, total_samples[3].as_secs_f64() * 1e6);
        }
    }
}
