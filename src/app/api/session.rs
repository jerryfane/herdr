use crate::api::schema::{PaneInfo, ResponseResult, SessionSnapshot};
use crate::app::App;

use super::responses::encode_success;

impl App {
    pub(super) fn handle_session_snapshot(&mut self, id: String) -> String {
        encode_success(
            id,
            ResponseResult::SessionSnapshot {
                snapshot: Box::new(self.session_snapshot()),
            },
        )
    }

    pub(crate) fn session_snapshot(&self) -> SessionSnapshot {
        self.session_snapshot_with_pane_info(Self::listed_pane_info)
    }

    pub(crate) fn session_metadata_snapshot(&self) -> SessionSnapshot {
        self.session_snapshot_with_pane_info(Self::listed_pane_metadata)
    }

    fn session_snapshot_with_pane_info(
        &self,
        pane_info: fn(&Self, usize, crate::layout::PaneId) -> Option<PaneInfo>,
    ) -> SessionSnapshot {
        let focused_workspace_id = self
            .state
            .active
            .map(|ws_idx| self.public_workspace_id(ws_idx));
        let focused_tab_id = self.state.active.and_then(|ws_idx| {
            let ws = self.state.workspaces.get(ws_idx)?;
            self.public_tab_id(ws_idx, ws.active_tab)
        });
        let focused_pane_id = self.state.active.and_then(|ws_idx| {
            let ws = self.state.workspaces.get(ws_idx)?;
            self.public_pane_id(ws_idx, ws.focused_pane_id()?)
        });

        let mut workspaces = Vec::new();
        let mut tabs = Vec::new();
        let mut layouts = Vec::new();
        let mut panes = Vec::new();
        let mut agents = Vec::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            workspaces.push(self.workspace_info(ws_idx));
            for tab_idx in 0..ws.tabs.len() {
                if let Some(tab) = self.tab_info(ws_idx, tab_idx) {
                    tabs.push(tab);
                }
                if let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) {
                    layouts.push(layout);
                }
                for pane_id in ws.tabs[tab_idx].layout.pane_ids() {
                    let Some(pane) = pane_info(self, ws_idx, pane_id) else {
                        continue;
                    };
                    if let Some(agent) = self.agent_info_from_pane(ws_idx, pane_id, &pane) {
                        agents.push(agent);
                    }
                    panes.push(pane);
                }
            }
        }
        agents.extend(self.archived_agent_infos());

        SessionSnapshot {
            version: crate::build_info::version(),
            protocol: crate::protocol::PROTOCOL_VERSION,
            focused_workspace_id,
            focused_tab_id,
            focused_pane_id,
            workspaces,
            tabs,
            panes,
            layouts,
            agents,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::api::schema::{EmptyParams, Method, ResponseResult, SuccessResponse};
    use crate::{config::Config, workspace::Workspace};

    fn app_with_two_tabs() -> crate::app::App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = crate::app::App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let mut workspace = Workspace::test_new("snapshot");
        workspace.test_add_tab(None);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app
    }

    #[test]
    fn session_snapshot_bootstraps_runtime_resources() {
        let mut app = app_with_two_tabs();
        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req_snapshot".into(),
            method: Method::SessionSnapshot(EmptyParams::default()),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::SessionSnapshot { snapshot } = success.result else {
            panic!("expected session snapshot response");
        };
        assert_eq!(success.id, "req_snapshot");
        assert_eq!(snapshot.workspaces.len(), 1);
        assert_eq!(snapshot.tabs.len(), 2);
        assert_eq!(snapshot.panes.len(), 2);
        assert_eq!(snapshot.layouts.len(), 2);
        assert_eq!(
            snapshot.focused_workspace_id.as_deref(),
            Some(snapshot.workspaces[0].workspace_id.as_str())
        );
        assert_eq!(
            snapshot.focused_tab_id.as_deref(),
            Some(snapshot.tabs[0].tab_id.as_str())
        );
        assert_eq!(
            snapshot.focused_pane_id.as_deref(),
            Some(snapshot.panes[0].pane_id.as_str())
        );
    }

    #[tokio::test]
    async fn composer_cache_skips_cell_reads_for_idle_panes_and_reads_changed_pane_once() {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = crate::app::App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        let mut workspaces = Vec::new();
        for index in 0..8 {
            workspaces.push(Workspace::test_new(&format!("ws-{index}")));
        }
        app.state.workspaces = workspaces;
        app.state.ensure_test_terminals();
        app.state.active = Some(0);

        let agents = [
            crate::detect::Agent::Claude,
            crate::detect::Agent::Codex,
            crate::detect::Agent::Antigravity,
            crate::detect::Agent::Pi,
        ];
        let prompt_screen =
            "────────────────────────\r\n❯ \r\n────────────────────────\r\n".as_bytes();
        let mut ordered_ids = Vec::new();
        for (index, ws) in app.state.workspaces.iter().enumerate() {
            let pane_id = ws.tabs[0].root_pane;
            let terminal_id = ws.tabs[0].terminal_id(pane_id).unwrap().clone();
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(
                Some(agents[index % agents.len()]),
                crate::detect::AgentState::Idle,
            );
            terminal.agent_name = Some(format!("agent-{index}"));
            let runtime =
                crate::terminal::TerminalRuntime::test_with_screen_bytes(80, 24, prompt_screen);
            app.terminal_runtimes.insert(terminal_id.clone(), runtime);
            ordered_ids.push(terminal_id);
        }

        let total_reads = |app: &crate::app::App| -> usize {
            app.terminal_runtimes
                .values()
                .map(|rt| rt.test_composer_frame_reads())
                .sum()
        };

        // Cold session_snapshot computes pane metadata ONCE per pane (not twice
        // for panes + agents), so each agent pane does at most 1 cell read.
        let snapshot = app.session_snapshot();
        assert_eq!(snapshot.panes.len(), 8);
        assert_eq!(snapshot.agents.len(), 8);
        for id in &ordered_ids {
            assert_eq!(
                app.terminal_runtimes
                    .get(id)
                    .unwrap()
                    .test_composer_frame_reads(),
                1,
                "cold session_snapshot must read each agent pane at most once"
            );
        }

        // Listing or snapshotting idle panes again does 0 further cell reads.
        let before_idle = total_reads(&app);
        let listed_1 = app.collect_agent_infos();
        let listed_2 = app.collect_agent_infos();
        let meta_snap = app.session_metadata_snapshot();
        let full_snap = app.session_snapshot();
        assert_eq!(listed_1.len(), 8);
        assert_eq!(listed_2.len(), 8);
        assert_eq!(meta_snap.agents.len(), 8);
        assert_eq!(full_snap.agents.len(), 8);
        assert_eq!(
            total_reads(&app),
            before_idle,
            "listing and snapshotting idle panes must do 0 further cell reads"
        );

        // Mutating one pane costs exactly 1 further cell read, only on that pane.
        let changed_id = &ordered_ids[3];
        app.terminal_runtimes
            .get(changed_id)
            .unwrap()
            .test_process_pty_bytes(b"hello draft");
        let listed_after_change = app.collect_agent_infos();
        assert_eq!(listed_after_change.len(), 8);
        assert_eq!(
            total_reads(&app),
            before_idle + 1,
            "one changed pane must cost exactly one cell read"
        );
        assert_eq!(
            app.terminal_runtimes
                .get(changed_id)
                .unwrap()
                .test_composer_frame_reads(),
            2
        );
        for (index, id) in ordered_ids.iter().enumerate() {
            if index != 3 {
                assert_eq!(
                    app.terminal_runtimes
                        .get(id)
                        .unwrap()
                        .test_composer_frame_reads(),
                    1
                );
            }
        }

        // Subsequent idle listing does 0 further cell reads.
        let after_one_change = total_reads(&app);
        let _ = app.collect_agent_infos();
        assert_eq!(total_reads(&app), after_one_change);
    }
}
