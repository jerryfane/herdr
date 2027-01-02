//! The terminal sizes of panes that clients show, and of those nobody shows.

use super::*;
use crate::detect::{Agent, AgentState};
use crate::layout::PaneId;

/// A tab with three panes above each other, each only a few rows high, and a second tab.
struct Stack {
    tab_id: String,
    other_tab_id: String,
    /// Its agent's state is read from the screen.
    screen_read: PaneId,
    /// Its agent reports its state itself.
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
    terminal_mut(server, reporting).set_hook_authority(
        "custom:reporter".into(),
        "reporter".into(),
        AgentState::Working,
        None,
        None,
    );
    for pane_id in [screen_read, reporting] {
        terminal_mut(server, pane_id).detected_agent = Some(Agent::Antigravity);
    }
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

    assert_eq!(size(&server, stack.screen_read), (24, 80));
    for untouched in [stack.reporting, stack.shell] {
        assert!(size(&server, untouched).0 < 24);
    }
    shutdown_test_runtimes(&mut server);
}

#[tokio::test]
async fn an_agent_in_a_tab_no_client_shows_has_a_normal_terminal() {
    let mut server = test_headless_server();
    let stack = install_stack(&mut server);
    server.app.state.workspaces[0].active_tab = 1;

    let _client = connect_test_shell(&mut server, 7, 100, 30);
    server.render_and_stream();

    let (rows, cols) = size(&server, stack.screen_read);
    assert_eq!(rows, 24);
    assert!(cols >= 80, "{cols} columns");
    for untouched in [stack.reporting, stack.shell] {
        assert!(size(&server, untouched).0 < 24);
    }
    shutdown_test_runtimes(&mut server);
}
