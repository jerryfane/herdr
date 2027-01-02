//! Which panes the connected clients show, and the terminal sizes that follow from it.
//!
//! `AppState::terminal_size_for_layout` decides a terminal's size from what is noted
//! here. This file keeps the note current and applies the decision when a pane comes
//! into view or nobody views it any more; it decides no size itself.

use super::*;
use crate::app::state::ShownPane;
use crate::ui::TabSurfaceTarget;

/// How long a pane still counts as shown after the last client left it, so that
/// switching back and forth between tabs does not resize its terminal each time.
pub(super) const LEFT_PANE_HOLD: Duration = Duration::from_secs(2);

fn hold_is_over(pane: &ShownPane, now: Instant) -> bool {
    pane.left_at
        .is_some_and(|left_at| now.saturating_duration_since(left_at) >= LEFT_PANE_HOLD)
}

impl HeadlessServer {
    /// Notes which panes the clients show now.
    pub(super) fn note_shown_panes(&mut self, now: Instant) {
        let mut shown = std::mem::take(&mut self.app.state.shown_panes);
        for pane in shown.values_mut() {
            pane.left_at.get_or_insert(now);
        }
        for (&client_id, client) in &self.clients {
            if !client.is_active_shell_client() || client.writer.is_none() {
                continue;
            }
            let Some(tab) = self
                .shell_target_for_client(client_id)
                .and_then(|target| self.tab_at(target))
            else {
                continue;
            };
            for &pane_id in tab.panes.keys() {
                if tab.zoomed && tab.layout.focused() != pane_id {
                    continue;
                }
                shown
                    .entry(pane_id)
                    .or_insert(ShownPane {
                        left_at: None,
                        layout_due: true,
                    })
                    .left_at = None;
            }
        }
        shown.retain(|_, pane| !hold_is_over(pane, now));
        self.app.state.shown_panes = shown;
    }

    /// Notes that the tab was just laid out for a client. A pane whose size an external
    /// client owns did not get its place, so its layout stays due.
    pub(super) fn note_tab_laid_out(&mut self, target: TabSurfaceTarget) {
        let mut shown = std::mem::take(&mut self.app.state.shown_panes);
        if let Some(tab) = self.tab_at(target) {
            for (&pane_id, pane) in &mut shown {
                if pane.layout_due && self.takes_layout_size(tab, pane_id) {
                    pane.layout_due = false;
                }
            }
        }
        self.app.state.shown_panes = shown;
    }

    /// Gives every pane the size it should have now: panes that came into view the size
    /// of their layout, agents nobody views at least the minimum. Changes nothing when
    /// the sizes already fit.
    pub(super) fn sync_pane_sizes(&mut self, now: Instant) {
        self.note_shown_panes(now);
        self.lay_out_panes_that_came_into_view();

        let state = &self.app.state;
        for (workspace_index, workspace) in state.workspaces.iter().enumerate() {
            for tab in &workspace.tabs {
                for (&pane_id, pane) in &tab.panes {
                    let Some(runtime) = state.runtime_for_pane_in_workspace(
                        &self.app.terminal_runtimes,
                        workspace_index,
                        pane_id,
                    ) else {
                        continue;
                    };
                    let (rows, cols, cell_width_px, cell_height_px) = runtime.current_geometry();
                    if let Some((rows, cols)) = state.terminal_size_for_layout(
                        &pane.attached_terminal_id,
                        pane_id,
                        rows,
                        cols,
                    ) {
                        runtime.resize(rows, cols, cell_width_px, cell_height_px);
                    }
                }
            }
        }
    }

    /// [`Self::sync_pane_sizes`] once a pane the clients left is no longer held. Nothing
    /// else may happen on the server at that moment.
    pub(super) fn sync_sizes_of_panes_left_by_clients(&mut self, now: Instant) {
        if self
            .app
            .state
            .shown_panes
            .values()
            .any(|pane| hold_is_over(pane, now))
        {
            self.sync_pane_sizes(now);
        }
    }

    /// Most ways into a tab already lay it out for its client. Some do not: coming back
    /// to a tab the client still controls, or following a pane that moved.
    fn lay_out_panes_that_came_into_view(&mut self) {
        if !self
            .app
            .state
            .shown_panes
            .values()
            .any(|pane| pane.layout_due)
        {
            return;
        }
        let mut viewers = self
            .clients
            .iter()
            .filter(|(_, client)| client.is_active_shell_client() && client.writer.is_some())
            .map(|(&client_id, _)| client_id)
            .collect::<Vec<_>>();
        viewers.sort_unstable();
        for client_id in viewers {
            let Some(target) = self.shell_target_for_client(client_id) else {
                continue;
            };
            let layout_due =
                self.tab_at(target).is_some_and(|tab| {
                    self.app.state.shown_panes.iter().any(|(&pane_id, pane)| {
                        pane.layout_due && self.takes_layout_size(tab, pane_id)
                    })
                });
            if !layout_due {
                continue;
            }
            if let Some(controller) = self.viewing_tab_controller(client_id, target) {
                self.resize_shell_tab_geometry_to_target(controller, target);
            }
        }
    }

    /// The client whose size the tab has: the one that controls it, or `viewer` if that
    /// one shows something else by now. The same rule as
    /// [`Self::reapply_controlled_shell_tab_geometry`], so that two clients on one tab
    /// never take turns.
    fn viewing_tab_controller(&mut self, viewer: u64, target: TabSurfaceTarget) -> Option<u64> {
        let tab_id = self.shell_tab_id_for_client(viewer)?;
        if let Some(&controller) = self.tab_geometry_controllers.get(&tab_id) {
            let still_views =
                self.clients.get(&controller).is_some_and(|client| {
                    client.is_active_shell_client() && client.writer.is_some()
                }) && self.shell_target_for_client(controller) == Some(target);
            if still_views {
                return Some(controller);
            }
        }
        self.tab_geometry_controllers.insert(tab_id, viewer);
        Some(viewer)
    }

    fn tab_at(&self, target: TabSurfaceTarget) -> Option<&crate::workspace::Tab> {
        self.app
            .state
            .workspaces
            .get(target.workspace_index)?
            .tabs
            .get(target.tab_index)
    }

    /// Whether the pane is in this tab and no external client owns its terminal's size.
    fn takes_layout_size(
        &self,
        tab: &crate::workspace::Tab,
        pane_id: crate::layout::PaneId,
    ) -> bool {
        tab.terminal_id(pane_id)
            .is_some_and(|terminal_id| !self.app.state.pty_geometry_externally_owned(terminal_id))
    }
}
