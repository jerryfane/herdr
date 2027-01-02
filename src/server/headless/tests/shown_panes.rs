//! The terminal sizes of panes that clients show, and of those nobody shows.

use super::*;
use crate::detect::{Agent, AgentState};
use crate::layout::PaneId;
use crate::server::headless::shown_panes::LEFT_PANE_HOLD;

/// A tab with three panes above each other, each only a few rows high, and a second tab.
struct Stack {
    tab_id: String,
    other_tab_id: String,
    /// Its agent's state is read from the screen.
    screen_read: PaneId,
    /// Its agent reports its whole state itself.
    reporting: PaneId,
    shell: PaneId,
}

fn install_stack(server: &mut HeadlessServer) -> Stack {
    let mut workspace = crate::workspace::Workspace::test_new("stack");
    let screen_read = workspace.focused_pane_id().expect("first pane");
    let reporting = workspace.test_split(ratatui::layout::Direction::Vertical);
    let shell = workspace.test_split(ratatui::layout::Direction::Vertical);
    let other_tab = workspace.test_add_tab(Some("other"));
    for tab in &workspace.tabs {
        for pane in tab.panes.values() {
            server.app.terminal_runtimes.insert(
                pane.attached_terminal_id.clone(),
                crate::terminal::TerminalRuntime::test_with_screen_bytes(40, 5, b"ready"),
            );
        }
    }
    server.app.state.workspaces = vec![workspace];
    server.app.state.ensure_test_terminals();
    server.app.state.active = Some(0);
    server.app.state.selected = 0;
    server.app.state.mode = crate::app::Mode::Terminal;
    let stack = Stack {
        tab_id: server.app.public_tab_id(0, 0).expect("first tab"),
        other_tab_id: server.app.public_tab_id(0, other_tab).expect("other tab"),
        screen_read,
        reporting,
        shell,
    };
    terminal_mut(server, screen_read).detected_agent = Some(Agent::Antigravity);
    let terminal = terminal_mut(server, reporting);
    terminal.detected_agent = Some(Agent::Pi);
    // Its report counts only for a session herdr knows.
    terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
        source: "herdr:pi".into(),
        agent: "pi".into(),
        session_ref: crate::agent_resume::AgentSessionRef::path(
            std::env::temp_dir()
                .join("shown-panes.jsonl")
                .display()
                .to_string(),
        )
        .expect("session path"),
    });
    terminal.set_hook_authority(
        "herdr:pi".into(),
        "pi".into(),
        AgentState::Working,
        None,
        None,
    );
    assert!(terminal.full_lifecycle_hook_authority_active());
    stack
}

fn terminal_mut(
    server: &mut HeadlessServer,
    pane_id: PaneId,
) -> &mut crate::terminal::TerminalState {
    let terminal_id = server.app.state.workspaces[0]
        .terminal_id(pane_id)
        .expect("pane's terminal")
        .clone();
    server
        .app
        .state
        .terminals
        .get_mut(&terminal_id)
        .expect("terminal state")
}

/// Rows and columns of the pane's terminal.
fn size(server: &HeadlessServer, pane_id: PaneId) -> (u16, u16) {
    server
        .app
        .state
        .runtime_for_pane_in_workspace(&server.app.terminal_runtimes, 0, pane_id)
        .expect("pane runtime")
        .current_size()
}

fn assert_normal(server: &HeadlessServer, pane_id: PaneId) {
    let (rows, cols) = size(server, pane_id);
    assert_eq!(rows, 24);
    assert!(cols >= 80, "{cols} columns");
}

fn open_tab(server: &mut HeadlessServer, client_id: u64, tab_id: &str) {
    assert!(server.focus_shell_client_on_tab(client_id, tab_id));
    server.claim_shell_tab_geometry(client_id, false);
    server.render_and_stream();
}

#[tokio::test]
async fn an_agent_in_the_active_tab_has_a_normal_terminal_while_no_client_is_connected() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);

    server.render_and_stream();

    assert_normal(&server, stack.screen_read);
    for untouched in [stack.reporting, stack.shell] {
        assert!(size(&server, untouched).0 < 24);
    }
    shutdown_test_runtimes(&mut server);
}

/// Claude reports that it works; the questions it asks are read from the screen.
#[tokio::test]
async fn an_agent_that_reports_only_part_of_its_state_has_a_normal_terminal() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    let terminal = terminal_mut(&mut server, stack.screen_read);
    terminal.detected_agent = Some(Agent::Claude);
    terminal.set_hook_authority(
        "herdr:claude".into(),
        "claude".into(),
        AgentState::Working,
        None,
        None,
    );

    server.render_and_stream();

    assert_normal(&server, stack.screen_read);
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn an_agent_in_a_tab_no_client_shows_has_a_normal_terminal() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    server.app.state.workspaces[0].active_tab = 1;

    let _client = connect_test_shell(&mut server, 7, 100, 30);
    server.render_and_stream();

    assert_normal(&server, stack.screen_read);
    for untouched in [stack.reporting, stack.shell] {
        assert!(size(&server, untouched).0 < 24);
    }
    shutdown_test_runtimes(&mut server);
}

/// The server loop's next pass once panes the clients left just now are held no longer.
fn let_hold_run_out(server: &mut HeadlessServer) {
    server.sync_sizes_of_panes_left_by_clients(Instant::now() + LEFT_PANE_HOLD);
}

/// The size the client's layout has for the pane, measured while no agent runs there.
fn size_of_its_place(server: &mut HeadlessServer, pane_id: PaneId) -> (u16, u16) {
    terminal_mut(server, pane_id).detected_agent = None;
    server.render_and_stream();
    let place = size(server, pane_id);
    assert!(place.0 < 24, "{} rows", place.0);
    terminal_mut(server, pane_id).detected_agent = Some(Agent::Antigravity);
    server.render_and_stream();
    assert_eq!(size(server, pane_id), place);
    place
}

fn request(server: &mut HeadlessServer, method: api::schema::Method) {
    let (respond_to, response) = std::sync::mpsc::channel();
    server.handle_api_request_with_shutdown_check(api::ApiRequestMessage {
        request: api::schema::Request {
            id: "lease".into(),
            method,
        },
        respond_to,
        response_write_complete: None,
    });
    let response = response.recv().expect("lease response");
    assert!(!response.contains("\"error\""), "{response}");
}

fn set_lease(server: &mut HeadlessServer, pane_id: PaneId, lock: bool) {
    set_lease_of(server, "phone", pane_id, lock);
}

fn set_lease_of(server: &mut HeadlessServer, viewer: &str, pane_id: PaneId, lock: bool) {
    let pane_id = server.app.public_pane_id(0, pane_id).expect("public pane");
    request(
        server,
        api::schema::Method::PaneSetPtySize(api::schema::PaneSetPtySizeParams {
            pane_id: Some(pane_id),
            cols: 50,
            rows: 8,
            cell_width_px: None,
            cell_height_px: None,
            lock,
            viewer_id: Some(viewer.into()),
            ttl_ms: Some(60_000),
            require_stream: false,
            lease_token: None,
        }),
    );
}

/// The server loop's next pass, while nothing asks for a render. Returns whether it
/// makes the loop send the clients a new frame.
fn idle_pass(server: &mut HeadlessServer) -> bool {
    server.sync_sizes_of_panes_left_by_clients(Instant::now())
}

/// A pane and the rows and columns of its place.
type Place = (PaneId, (u16, u16));

/// A server whose client shows an agent and a shell, with the size of each one's place.
fn server_with_shown_panes() -> (HeadlessServer, impl Sized, [Place; 2]) {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    let client = connect_test_shell(&mut server, 7, 100, 30);
    let agent_place = size_of_its_place(&mut server, stack.screen_read);
    let shell_place = size(&server, stack.shell);
    assert_ne!(agent_place, (8, 50));
    assert_ne!(shell_place, (8, 50));
    let shown = [(stack.screen_read, agent_place), (stack.shell, shell_place)];
    (server, client, shown)
}

#[tokio::test]
async fn a_shown_agent_has_the_size_of_its_place_and_a_normal_one_after_the_client_left() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    let _client = connect_test_shell(&mut server, 7, 100, 30);
    let place = size_of_its_place(&mut server, stack.screen_read);
    let normal = (24, place.1.max(80));

    // Switching tabs back and forth never resizes the terminal.
    for _ in 0..3 {
        open_tab(&mut server, 7, &stack.other_tab_id);
        assert_eq!(size(&server, stack.screen_read), place);
        open_tab(&mut server, 7, &stack.tab_id);
        assert_eq!(size(&server, stack.screen_read), place);
    }
    let_hold_run_out(&mut server);
    assert_eq!(size(&server, stack.screen_read), place);

    open_tab(&mut server, 7, &stack.other_tab_id);
    let_hold_run_out(&mut server);
    assert_eq!(size(&server, stack.screen_read), normal);
    server.render_and_stream();
    assert_eq!(size(&server, stack.screen_read), normal);

    open_tab(&mut server, 7, &stack.tab_id);
    assert_eq!(size(&server, stack.screen_read), place);

    server.handle_server_event(ServerEvent::ClientDisconnected { client_id: 7 });
    server.render_and_stream();
    let_hold_run_out(&mut server);
    assert_eq!(size(&server, stack.screen_read), normal);
    assert!(size(&server, stack.shell).0 < 24);
    assert!(size(&server, stack.reporting).0 < 24);
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn two_clients_of_different_sizes_do_not_flip_a_terminal_between_sizes() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    let _first = connect_test_shell(&mut server, 7, 100, 30);
    let _second = connect_test_shell(&mut server, 8, 120, 40);
    let place = size_of_its_place(&mut server, stack.screen_read);

    // The first client controls the tab's size; the second one still shows the tab.
    open_tab(&mut server, 7, &stack.other_tab_id);
    let_hold_run_out(&mut server);
    for _ in 0..3 {
        server.render_and_stream();
        assert_eq!(size(&server, stack.screen_read), place);
    }

    open_tab(&mut server, 8, &stack.other_tab_id);
    let_hold_run_out(&mut server);
    assert_eq!(
        size(&server, stack.screen_read),
        (24, place.1.max(80)),
        "nobody shows the tab"
    );

    // It controlled the tab all along, and still gets the size of its layout back.
    open_tab(&mut server, 7, &stack.tab_id);
    assert_eq!(size(&server, stack.screen_read), place);
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn a_size_lease_goes_before_the_normal_size_and_before_the_layout() {
    // The same client without any lease.
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    let client = connect_test_shell(&mut server, 7, 100, 30);
    let place = size_of_its_place(&mut server, stack.screen_read);
    shutdown_test_runtimes(&mut server);
    drop(client);

    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    set_lease(&mut server, stack.screen_read, true);
    server.render_and_stream();
    assert_eq!(size(&server, stack.screen_read), (8, 50));
    let _client = connect_test_shell(&mut server, 7, 100, 30);
    server.render_and_stream();
    assert_eq!(size(&server, stack.screen_read), (8, 50));

    // Released while the client shows the pane: it gets its place in the layout.
    set_lease(&mut server, stack.screen_read, false);
    server.render_and_stream();
    assert_eq!(size(&server, stack.screen_read), place);

    // Released while nobody shows it: it gets a normal size.
    open_tab(&mut server, 7, &stack.other_tab_id);
    set_lease(&mut server, stack.screen_read, true);
    let_hold_run_out(&mut server);
    let leased = size(&server, stack.screen_read);
    assert!(leased.0 < 24, "{} rows", leased.0);
    set_lease(&mut server, stack.screen_read, false);
    server.render_and_stream();
    assert_eq!(size(&server, stack.screen_read).0, 24);
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn a_shown_pane_gets_its_place_back_when_a_lease_on_it_is_released() {
    let (mut server, _client, shown) = server_with_shown_panes();
    for (pane_id, place) in shown {
        set_lease(&mut server, pane_id, true);
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), (8, 50));
        set_lease(&mut server, pane_id, false);
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), place);

        // Taken and released before the server renders.
        set_lease(&mut server, pane_id, true);
        set_lease(&mut server, pane_id, false);
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), place);

        // A release sets the size even from a viewer that holds no lease.
        set_lease(&mut server, pane_id, false);
        assert_eq!(size(&server, pane_id), (8, 50));
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), place);
    }
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn a_shown_pane_gets_its_place_back_when_a_lease_on_it_expires() {
    let (mut server, _client, shown) = server_with_shown_panes();
    for (pane_id, place) in shown {
        set_lease(&mut server, pane_id, true);
        server
            .app
            .expire_pty_leases_and_apply_shrinks(Instant::now());
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), (8, 50), "not expired yet");

        let expired = Instant::now() + Duration::from_secs(61);
        assert!(server.app.expire_pty_leases_and_apply_shrinks(expired));
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), place);
    }
    shutdown_test_runtimes(&mut server);
}

/// None of these requests makes the server render.
#[tokio::test]
async fn a_shown_pane_gets_its_place_back_when_the_client_with_the_lease_is_gone() {
    let (mut server, _client, shown) = server_with_shown_panes();
    for (pane_id, place) in shown {
        let public_id = server.app.public_pane_id(0, pane_id).expect("public pane");
        let stream = api::schema::PaneStreamParams {
            pane_id: public_id.clone(),
            include_history: false,
            resume_from: None,
            epoch: None,
            max_frame_bytes: None,
            scrollback_lines: None,
            viewer_id: Some("phone".into()),
            stream_attachment_id: None,
        };
        request(
            &mut server,
            api::schema::Method::PaneStreamOpen(stream.clone()),
        );
        set_lease(&mut server, pane_id, true);
        server.render_and_stream();
        request(
            &mut server,
            api::schema::Method::PaneStreamClose(stream.clone()),
        );
        assert!(idle_pass(&mut server), "the clients need a new frame");
        assert_eq!(size(&server, pane_id), place, "its stream closed");
        assert!(!idle_pass(&mut server), "one new frame is enough");

        #[cfg(unix)]
        {
            set_lease(&mut server, pane_id, true);
            server.render_and_stream();
            request(
                &mut server,
                api::schema::Method::PanePtyLeaseRelease(api::schema::PanePtyLeaseReleaseParams {
                    viewer_id: "phone".into(),
                    terminal_id: None,
                    lease_token: None,
                }),
            );
            assert!(idle_pass(&mut server), "the clients need a new frame");
            assert_eq!(size(&server, pane_id), place, "a gate dropped its lease");
        }

        // An answer to the agent's question took the terminal over from the phone and
        // gives it back with the phone's size.
        request(
            &mut server,
            api::schema::Method::PaneStreamOpen(stream.clone()),
        );
        set_lease(&mut server, pane_id, true);
        request(
            &mut server,
            api::schema::Method::PaneAskLeaseAcquire(api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_id.clone(),
                lease_id: 1,
            }),
        );
        request(&mut server, api::schema::Method::PaneStreamClose(stream));
        assert!(!idle_pass(&mut server), "no size changed");
        assert_ne!(size(&server, pane_id), place, "the answer still owns it");
        request(
            &mut server,
            api::schema::Method::PaneAskLeaseRelease(api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_id,
                lease_id: 1,
            }),
        );
        assert!(idle_pass(&mut server), "the clients need a new frame");
        assert_eq!(size(&server, pane_id), place, "the answer is done");
    }
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn a_shown_pane_keeps_the_size_of_an_owner_that_remains() {
    let (mut server, _client, shown) = server_with_shown_panes();
    for (pane_id, place) in shown {
        let terminal_id = server.app.state.workspaces[0]
            .terminal_id(pane_id)
            .expect("pane's terminal")
            .clone();
        set_lease_of(&mut server, "phone", pane_id, true);
        set_lease_of(&mut server, "tablet", pane_id, true);
        set_lease_of(&mut server, "phone", pane_id, false);
        assert!(!idle_pass(&mut server), "the tablet still owns the size");
        server.render_and_stream();
        assert_eq!(size(&server, pane_id), (8, 50), "the tablet's lease");

        server
            .app
            .state
            .direct_attach_resize_locks
            .insert(terminal_id.clone());
        set_lease_of(&mut server, "tablet", pane_id, false);
        assert!(!idle_pass(&mut server), "the attached client owns the size");
        server.render_and_stream();
        assert_eq!(
            size(&server, pane_id),
            (8, 50),
            "a directly attached client"
        );

        server
            .app
            .state
            .direct_attach_resize_locks
            .remove(&terminal_id);
        assert!(idle_pass(&mut server), "the clients need a new frame");
        assert_eq!(size(&server, pane_id), place);
    }
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn an_agent_hidden_behind_a_zoomed_pane_counts_as_not_shown() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    let _client = connect_test_shell(&mut server, 7, 100, 30);
    let place = size_of_its_place(&mut server, stack.screen_read);

    server.app.state.workspaces[0].tabs[0].zoomed = true;
    server.render_and_stream();
    let_hold_run_out(&mut server);
    assert_eq!(size(&server, stack.screen_read).0, 24);

    server.app.state.workspaces[0].tabs[0].zoomed = false;
    server.render_and_stream();
    assert_eq!(size(&server, stack.screen_read), place);
    shutdown_test_runtimes(&mut server);
}

/// What a full render spends on the sizes of all panes. A terminal that has its size
/// already is only looked up, so this stays far below the render itself.
#[tokio::test]
#[ignore = "manual pane size scaling profile"]
async fn render_scale_profile_pane_sizes() {
    const ROUNDS: u32 = 2_000;
    for count in [1, 15, 118] {
        let mut server = test_headless_server();
        let workspaces = (0..count)
            .map(|index| crate::workspace::Workspace::test_new(&format!("workspace {index}")))
            .collect::<Vec<_>>();
        for pane in workspaces
            .iter()
            .flat_map(|workspace| workspace.tabs[0].panes.values())
        {
            server.app.terminal_runtimes.insert(
                pane.attached_terminal_id.clone(),
                crate::terminal::TerminalRuntime::test_with_screen_bytes(40, 5, b"ready"),
            );
        }
        server.app.state.workspaces = workspaces;
        server.app.state.ensure_test_terminals();
        for terminal in server.app.state.terminals.values_mut() {
            terminal.detected_agent = Some(Agent::Antigravity);
        }
        server.app.state.active = Some(0);
        server.app.state.mode = crate::app::Mode::Terminal;
        let client = connect_test_shell(&mut server, 7, 100, 30);
        server.render_and_stream();

        let started = Instant::now();
        for _ in 0..ROUNDS {
            server.sync_pane_sizes(started);
        }
        let sizes = started.elapsed() / ROUNDS;
        let started = Instant::now();
        for _ in 0..ROUNDS {
            server.render_and_stream();
        }
        let render = started.elapsed() / ROUNDS;
        println!("{count:>4} panes: sizes {sizes:?} of a full render of {render:?}");
        drop(client);
        shutdown_test_runtimes(&mut server);
    }
}
