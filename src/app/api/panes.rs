use bytes::Bytes;

use crate::api::schema::{
    EventData, EventEnvelope, EventKind, PaneClearAgentAuthorityParams, PaneCopyMotion,
    PaneCopyMotionParams, PaneCopySearchDirection, PaneCopySearchParams, PaneCurrentParams,
    PaneDirection, PaneEdgesParams, PaneEdgesResult, PaneFocusDirectionParams,
    PaneFocusDirectionReason, PaneFocusDirectionResult, PaneHistoryParams, PaneInfo,
    PaneInputSetParams, PaneInputStreamParams, PaneLayoutPane, PaneLayoutParams, PaneLayoutRect,
    PaneLayoutSnapshot, PaneLayoutSplit, PaneListParams, PaneMoveDestination, PaneMoveParams,
    PaneMoveReason, PaneMoveResult, PaneNeighborParams, PaneNeighborResult, PaneProcessInfo,
    PaneProcessInfoParams, PaneProcessInfoProcess, PaneReadParams, PaneReadResult,
    PaneReleaseAgentParams, PaneRenameParams, PaneReportAgentParams, PaneReportAgentPromptParams,
    PaneReportAgentSessionParams, PaneReportMetadataParams, PaneResizeParams, PaneResizeReason,
    PaneResizeResult, PaneScrollParams, PaneSelectionReadParams, PaneSendInputParams,
    PaneSendKeysParams, PaneSendTextParams, PaneSetPtySizeParams, PaneShowToolParams,
    PaneSplitParams, PaneStreamParams, PaneSwapParams, PaneSwapReason, PaneSwapResult, PaneTarget,
    PaneTextPoint, PaneTextRange, PaneToolKind, PaneTurnRecord, PaneTurnsParams, PaneTurnsResult,
    PaneZoomMode, PaneZoomParams, PaneZoomReason, PaneZoomResult, ResponseResult,
};
use crate::app::actions::{PaneZoomCommand, PaneZoomNoopReason};
use crate::app::App;
#[cfg(test)]
use crate::app::Mode;
use crate::layout::{find_in_direction, NavDirection, PaneId};

use super::super::api_helpers::{
    detect_state_from_api, encode_api_keys, normalize_metadata_source, normalize_metadata_tokens,
    normalize_metadata_ttl, normalize_reported_agent_label, MAX_METADATA_TOKEN_KEYS_PER_RESOURCE,
};
#[cfg(test)]
use super::super::api_helpers::{METADATA_SOURCE_MAX_CHARS, METADATA_TTL_MAX_MS};
use super::responses::{encode_error, encode_success};

impl App {
    pub(super) fn handle_pane_split(&mut self, id: String, params: PaneSplitParams) -> String {
        let target = if let Some(target_pane_id) = params.target_pane_id.as_deref() {
            self.parse_pane_id(target_pane_id)
        } else if let Some(workspace_id) = params.workspace_id.as_deref() {
            self.parse_workspace_id(workspace_id).and_then(|ws_idx| {
                let pane_id = self.state.workspaces.get(ws_idx)?.focused_pane_id()?;
                Some((ws_idx, pane_id))
            })
        } else {
            self.state.active.and_then(|ws_idx| {
                let pane_id = self.state.workspaces.get(ws_idx)?.focused_pane_id()?;
                Some((ws_idx, pane_id))
            })
        };
        let Some((ws_idx, target_pane_id)) = target else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let extra_env = match super::env::normalize_launch_env(params.env) {
            Ok(env) => env,
            Err((code, message)) => return encode_error(id, &code, message),
        };
        let direction = match params.direction {
            crate::api::schema::SplitDirection::Right => ratatui::layout::Direction::Horizontal,
            crate::api::schema::SplitDirection::Down => ratatui::layout::Direction::Vertical,
        };
        let (rows, cols) = self
            .state
            .new_pane_size(crate::ui::NewPanePlacement::Split {
                ws_idx,
                target: target_pane_id,
                direction,
                ratio: params.ratio.unwrap_or(0.5),
            });
        let split_cwd = params.cwd.map(std::path::PathBuf::from).or_else(|| {
            let follow_cwd = self.launch_cwd_for_pane_in_workspace(ws_idx, target_pane_id);
            Some(self.resolve_new_terminal_cwd(follow_cwd))
        });
        let default_shell = self.state.default_shell.clone();
        let scrollback_limit_bytes = self.state.pane_scrollback_limit_bytes;
        let host_terminal_theme = self.state.host_terminal_theme;
        let host_terminal_appearance = self.pane_host_terminal_appearance();
        let previous_focus = self.state.current_pane_focus_target();
        let Some(ws) = self.state.workspaces.get_mut(ws_idx) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let shell_config = crate::pane::PaneShellConfig::new(&default_shell, self.state.shell_mode);
        let split_result = match params.ratio {
            Some(ratio) => ws.split_pane_with_ratio(
                target_pane_id,
                direction,
                ratio,
                rows,
                cols,
                split_cwd,
                scrollback_limit_bytes,
                host_terminal_theme,
                host_terminal_appearance,
                shell_config,
                extra_env,
                params.focus,
            ),
            None => ws.split_pane(
                target_pane_id,
                direction,
                rows,
                cols,
                split_cwd,
                scrollback_limit_bytes,
                host_terminal_theme,
                host_terminal_appearance,
                shell_config,
                extra_env,
                params.focus,
            ),
        };
        let (target_tab_idx, new_pane) = match split_result {
            Some(Ok(result)) => result,
            Some(Err(err)) => return encode_error(id, "pane_split_failed", err.to_string()),
            None => return encode_error(id, "pane_not_found", "pane not found"),
        };
        if let Some(pane) = self.state.workspaces[ws_idx].pane_state_mut(new_pane.pane_id) {
            pane.right_click_passthrough = matches!(
                params.right_click,
                crate::api::schema::PaneRightClickTarget::Pane
            );
        }
        if params.focus {
            self.state.switch_workspace_tab(ws_idx, target_tab_idx);
            self.state
                .record_pane_focus_change(previous_focus, ws_idx, new_pane.pane_id);
            self.state.mode = crate::app::Mode::Terminal;
        }
        let new_terminal_id = new_pane.terminal.id.clone();
        self.state
            .remove_alias_shadowed_by_new_pane(new_pane.pane_id);
        self.state
            .terminals
            .insert(new_terminal_id.clone(), new_pane.terminal);
        self.insert_terminal_runtime(new_terminal_id, new_pane.runtime);
        self.schedule_session_save();
        let pane = self.pane_info(ws_idx, new_pane.pane_id).unwrap();
        self.emit_event(EventEnvelope {
            event: EventKind::PaneCreated,
            data: EventData::PaneCreated { pane: pane.clone() },
        });
        self.emit_layout_updated_event(ws_idx, target_tab_idx);

        encode_success(id, ResponseResult::PaneInfo { pane })
    }

    pub(super) fn handle_pane_list(&mut self, id: String, params: PaneListParams) -> String {
        match self.collect_panes_for_workspace(params.workspace_id.as_deref()) {
            Ok(panes) => encode_success(id, ResponseResult::PaneList { panes }),
            Err((code, message)) => encode_error(id, &code, message),
        }
    }

    pub(super) fn handle_pane_current(&mut self, id: String, params: PaneCurrentParams) -> String {
        let target = match params.caller_pane_id.as_deref() {
            Some(caller_pane_id) => self.parse_pane_id(caller_pane_id),
            None => self.resolve_optional_pane(None),
        };
        let Some((ws_idx, pane_id)) = target else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(pane) = self.pane_info(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };

        encode_success(id, ResponseResult::PaneCurrent { pane })
    }

    pub(super) fn handle_pane_get(&mut self, id: String, target: PaneTarget) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };
        let Some(pane) = self.pane_info(ws_idx, pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };

        encode_success(id, ResponseResult::PaneInfo { pane })
    }

    pub(super) fn handle_pane_turns(&mut self, id: String, params: PaneTurnsParams) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.terminal_id(pane_id))
        else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal) = self.state.terminals.get(terminal_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let replay = match terminal.replay_turns(params.since, params.expected_epoch) {
            Ok(replay) => replay,
            Err(crate::terminal::TurnReplayError::EpochMismatch { expected, actual }) => {
                return encode_error(
                    id,
                    "turn_epoch_mismatch",
                    format!("expected turn epoch {expected}, current epoch is {actual}"),
                );
            }
            Err(crate::terminal::TurnReplayError::SinceAhead { since, newest }) => {
                return encode_error(
                    id,
                    "invalid_params",
                    format!("since turn {since} is newer than current turn {newest}"),
                );
            }
        };
        let records = replay
            .records
            .into_iter()
            .map(|record| PaneTurnRecord {
                turn_origin: record.turn_origin,
                turn: record.turn,
                turn_epoch: record.turn_epoch,
                outcome: record.outcome,
                completed_unix_ms: record.completed_unix_ms,
                message: record.message,
                message_truncated: record.message_truncated,
                agent_session_path: record.agent_session_path,
            })
            .collect();
        encode_success(
            id,
            ResponseResult::PaneTurns {
                turns: PaneTurnsResult {
                    pane_id: public_pane_id,
                    turn_epoch: replay.turn_epoch,
                    records,
                    truncated: replay.truncated,
                    oldest_available: replay.oldest_available,
                },
            },
        )
    }

    pub(super) fn handle_pane_clear(&mut self, id: String, target: PaneTarget) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };
        let Some(runtime) =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
        else {
            return pane_not_found(id, &target.pane_id);
        };
        match runtime.clear_screen() {
            Ok(()) => encode_success(id, ResponseResult::Ok {}),
            Err(err) => encode_error(id, "pane_clear_failed", err.to_string()),
        }
    }

    pub(super) fn handle_pane_scroll(&mut self, id: String, params: PaneScrollParams) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(runtime) =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
        else {
            return pane_not_found(id, &params.pane_id);
        };
        runtime.set_scroll_offset_from_bottom(
            usize::try_from(params.offset_from_bottom).unwrap_or(usize::MAX),
        );
        let Some(pane) = self.pane_info(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        encode_success(id, ResponseResult::PaneInfo { pane })
    }

    pub(super) fn handle_pane_edit_scrollback(&mut self, id: String, target: PaneTarget) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };
        let is_focused = self.state.active == Some(ws_idx)
            && self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(crate::workspace::Workspace::focused_pane_id)
                == Some(pane_id);
        if !is_focused {
            return encode_error(id, "stale_pane_target", "pane is no longer focused");
        }
        match self.open_focused_scrollback_in_editor() {
            Ok(()) => encode_success(id, ResponseResult::Ok {}),
            Err(err) => encode_error(id, "scrollback_editor_failed", err.to_string()),
        }
    }

    pub(crate) fn pane_selection_text(
        &self,
        params: &PaneSelectionReadParams,
    ) -> Result<String, (&'static str, String)> {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return Err((
                "pane_not_found",
                format!("pane not found: {}", params.pane_id),
            ));
        };
        let Some(runtime) =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
        else {
            return Err((
                "pane_not_found",
                format!("pane not found: {}", params.pane_id),
            ));
        };
        let before = runtime.content_seq();
        if params
            .content_revision
            .is_some_and(|revision| revision != before || !before.is_multiple_of(2))
        {
            return Err(("stale_content", "pane content changed".to_owned()));
        }
        let selection = crate::selection::Selection::absolute_range(
            pane_id,
            (params.anchor.row, params.anchor.col),
            (params.cursor.row, params.cursor.col),
        );
        let Some(text) = runtime.extract_selection(&selection) else {
            return Err((
                "selection_unavailable",
                "selection text is unavailable".to_owned(),
            ));
        };
        if params.content_revision.is_some() && runtime.content_seq() != before {
            return Err(("stale_content", "pane content changed".to_owned()));
        }
        Ok(text)
    }

    pub(super) fn handle_pane_selection_read(
        &mut self,
        id: String,
        params: PaneSelectionReadParams,
    ) -> String {
        match self.pane_selection_text(&params) {
            Ok(text) => encode_success(
                id,
                ResponseResult::PaneSelection {
                    pane_id: params.pane_id,
                    text,
                },
            ),
            Err((code, message)) => encode_error(id, code, message),
        }
    }

    pub(super) fn handle_pane_copy_motion(
        &mut self,
        id: String,
        params: PaneCopyMotionParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(runtime) =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
        else {
            return pane_not_found(id, &params.pane_id);
        };
        let before = runtime.content_seq();
        if params
            .content_revision
            .is_some_and(|revision| revision != before || !before.is_multiple_of(2))
        {
            return encode_error(id, "stale_content", "pane content changed");
        }
        let target = match params.motion {
            PaneCopyMotion::LineEnd | PaneCopyMotion::FirstNonBlank => {
                let width = runtime
                    .terminal_dimensions()
                    .map_or(1, |(cols, _)| cols.max(1));
                let selection = crate::selection::Selection::absolute_range(
                    pane_id,
                    (params.cursor.row, 0),
                    (params.cursor.row, width.saturating_sub(1)),
                );
                let Some(text) = runtime.extract_selection(&selection) else {
                    return encode_error(
                        id,
                        "copy_motion_unavailable",
                        "terminal row is unavailable",
                    );
                };
                let col = match params.motion {
                    PaneCopyMotion::LineEnd => {
                        crate::copy_mode::last_character_col(&text).unwrap_or(0)
                    }
                    PaneCopyMotion::FirstNonBlank => {
                        crate::copy_mode::first_non_blank_col(&text).unwrap_or(0)
                    }
                    _ => unreachable!(),
                };
                crate::pane::TerminalTextPoint {
                    row: params.cursor.row,
                    col: col.min(width.saturating_sub(1)),
                }
            }
            PaneCopyMotion::NextWordStart
            | PaneCopyMotion::PreviousWordStart
            | PaneCopyMotion::NextWordEnd
            | PaneCopyMotion::NextBigWordStart
            | PaneCopyMotion::PreviousBigWordStart
            | PaneCopyMotion::NextBigWordEnd => {
                let motion = match params.motion {
                    PaneCopyMotion::NextWordStart => crate::pane::TerminalWordMotion::NextStart,
                    PaneCopyMotion::PreviousWordStart => {
                        crate::pane::TerminalWordMotion::PreviousStart
                    }
                    PaneCopyMotion::NextWordEnd => crate::pane::TerminalWordMotion::NextEnd,
                    PaneCopyMotion::NextBigWordStart => {
                        crate::pane::TerminalWordMotion::NextBigStart
                    }
                    PaneCopyMotion::PreviousBigWordStart => {
                        crate::pane::TerminalWordMotion::PreviousBigStart
                    }
                    PaneCopyMotion::NextBigWordEnd => crate::pane::TerminalWordMotion::NextBigEnd,
                    _ => unreachable!(),
                };
                runtime
                    .word_motion_target(params.cursor.row, params.cursor.col, motion)
                    .unwrap_or(crate::pane::TerminalTextPoint {
                        row: params.cursor.row,
                        col: params.cursor.col,
                    })
            }
            PaneCopyMotion::PreviousParagraph | PaneCopyMotion::NextParagraph => runtime
                .paragraph_motion_target(
                    params.cursor.row,
                    if params.motion == PaneCopyMotion::PreviousParagraph {
                        -1
                    } else {
                        1
                    },
                )
                .map(|target| crate::pane::TerminalTextPoint {
                    row: target.row,
                    col: params.cursor.col,
                })
                .unwrap_or(crate::pane::TerminalTextPoint {
                    row: params.cursor.row,
                    col: params.cursor.col,
                }),
        };
        let after = runtime.content_seq();
        if params.content_revision.is_some() && after != before {
            return encode_error(id, "stale_content", "pane content changed");
        }
        encode_success(
            id,
            ResponseResult::PaneCopyMotion {
                pane_id: params.pane_id,
                cursor: crate::api::schema::PaneTextPoint {
                    row: target.row,
                    col: target.col,
                },
                content_revision: after,
            },
        )
    }

    pub(super) fn handle_pane_copy_search(
        &mut self,
        id: String,
        params: PaneCopySearchParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(runtime) =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
        else {
            return pane_not_found(id, &params.pane_id);
        };
        const MAX_QUERY_BYTES: usize = 4096;
        const MAX_RETURNED_MATCHES: usize = 1024;
        if params.query.len() > MAX_QUERY_BYTES {
            return encode_error(id, "query_too_large", "copy search query is too large");
        }
        let before = runtime.content_seq();
        if before != params.content_revision || !before.is_multiple_of(2) {
            return encode_error(id, "stale_content", "pane content changed");
        }
        let cursor = crate::pane::TerminalTextPoint {
            row: params.cursor.row,
            col: params.cursor.col,
        };
        let previous = params.previous.map(|previous| {
            (
                crate::pane::TerminalTextPoint {
                    row: previous.start.row,
                    col: previous.start.col,
                },
                crate::pane::TerminalTextPoint {
                    row: previous.end.row,
                    col: previous.end.col,
                },
            )
        });
        let direction = match params.direction {
            PaneCopySearchDirection::Forward => crate::pane::TerminalSearchDirection::Forward,
            PaneCopySearchDirection::Backward => crate::pane::TerminalSearchDirection::Backward,
        };
        let result = runtime.search_text_window(
            &params.query,
            params.query.chars().any(char::is_uppercase),
            direction,
            cursor,
            previous,
            MAX_RETURNED_MATCHES,
        );
        let after = runtime.content_seq();
        if after != before || !after.is_multiple_of(2) {
            return encode_error(id, "stale_content", "pane content changed");
        }
        let matches = result
            .matches
            .into_iter()
            .map(|text_match| PaneTextRange {
                start: PaneTextPoint {
                    row: text_match.start.row,
                    col: text_match.start.col,
                },
                end: PaneTextPoint {
                    row: text_match.end.row,
                    col: text_match.end.col,
                },
            })
            .collect();
        encode_success(
            id,
            ResponseResult::PaneCopySearch {
                pane_id: params.pane_id,
                content_revision: after,
                matches,
                total: u64::try_from(result.total).unwrap_or(u64::MAX),
                current: result.current.and_then(|index| u32::try_from(index).ok()),
                current_global: result
                    .current_global
                    .and_then(|index| u64::try_from(index).ok()),
            },
        )
    }

    pub(super) fn handle_pane_focus(&mut self, id: String, target: PaneTarget) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };
        let Some(_tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };

        self.state.focus_pane_in_workspace(ws_idx, pane_id);
        self.state.mark_active_tab_seen();
        self.state.mode = crate::app::Mode::Terminal;

        let Some(pane) = self.pane_info(ws_idx, pane_id) else {
            return pane_not_found(id, &target.pane_id);
        };
        encode_success(id, ResponseResult::PaneInfo { pane })
    }

    pub(super) fn handle_pane_show_tool(
        &mut self,
        id: String,
        params: PaneShowToolParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };

        let mut url = None;
        let (path, terminal_id) = match params.tool {
            PaneToolKind::Preview => {
                let Some(raw_path) = params.path.filter(|p| !p.is_empty()) else {
                    return encode_error(
                        id,
                        "invalid_params",
                        "path is required for tool 'preview'",
                    );
                };
                let fs_path = std::path::Path::new(&raw_path);
                if !fs_path.is_absolute() {
                    return encode_error(
                        id,
                        "invalid_params",
                        format!("preview path must be absolute: {raw_path}"),
                    );
                }
                match std::fs::metadata(fs_path) {
                    Ok(meta) if meta.is_file() => (Some(raw_path), None),
                    Ok(_) => {
                        return encode_error(
                            id,
                            "invalid_params",
                            format!("preview path must be a regular file: {raw_path}"),
                        );
                    }
                    Err(_) => {
                        return encode_error(
                            id,
                            "invalid_params",
                            format!("preview path does not exist: {raw_path}"),
                        );
                    }
                }
            }
            PaneToolKind::Terminal => {
                let Some(raw_target) = params.terminal_id.filter(|t| !t.is_empty()) else {
                    return encode_error(
                        id,
                        "invalid_params",
                        "terminal_id is required for tool 'terminal'",
                    );
                };
                let target_loc = self.parse_pane_id(&raw_target).or_else(|| {
                    self.state
                        .terminals
                        .get_key_value(raw_target.as_str())
                        .and_then(|(tid, _)| self.state.pane_location_for_terminal(tid))
                });
                let Some((t_ws_idx, t_pane_id)) = target_loc else {
                    return pane_not_found(id, &raw_target);
                };
                let Some(target_public_id) = self.public_pane_id(t_ws_idx, t_pane_id) else {
                    return pane_not_found(id, &raw_target);
                };
                (None, Some(target_public_id))
            }
            PaneToolKind::Browser => {
                url = params.url;
                if let Some(problem) = url.as_deref().and_then(web_address_problem) {
                    return encode_error(id, "invalid_params", problem);
                }
                (None, None)
            }
            PaneToolKind::Files | PaneToolKind::Prompts => (None, None),
        };

        let requested_at_ms = crate::app::actions::current_unix_ms();
        if params.tool == PaneToolKind::Preview {
            if let Some(ref preview_path) = path {
                self.record_agent_shown_file(ws_idx, pane_id, preview_path, requested_at_ms);
            }
        }
        self.emit_event(EventEnvelope {
            event: EventKind::PaneToolRequested,
            data: EventData::PaneToolRequested {
                pane_id: public_pane_id,
                tool: params.tool,
                path,
                terminal_id,
                url,
                requested_at_ms,
            },
        });
        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_layout(&mut self, id: String, params: PaneLayoutParams) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id) else {
            return pane_not_found(
                id,
                &self.public_pane_id(ws_idx, pane_id).unwrap_or_default(),
            );
        };
        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };

        encode_success(id, ResponseResult::PaneLayout { layout })
    }

    pub(super) fn handle_site_pane_query(
        &self,
        id: String,
        params: crate::api::schema::SitePaneQueryParams,
    ) -> String {
        let mut panes = Vec::new();
        if let Some(target) = params.target.as_deref() {
            let resolved = self.parse_pane_id(target).or_else(|| {
                self.state
                    .workspaces
                    .iter()
                    .enumerate()
                    .find_map(|(ws_idx, ws)| {
                        ws.tabs.iter().find_map(|tab| {
                            tab.layout.pane_ids().into_iter().find_map(|pid| {
                                let pane = ws.panes.get(&pid)?;
                                let term_match = pane.attached_terminal_id.as_str() == target;
                                let id_match =
                                    self.public_pane_id(ws_idx, pid).as_deref() == Some(target);
                                (term_match || id_match).then_some((ws_idx, pid))
                            })
                        })
                    })
            });
            let Some((ws_idx, pane_id)) = resolved else {
                return encode_error(id, "pane_not_found", "pane not found");
            };
            let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
                return encode_error(id, "pane_not_found", "pane not found");
            };
            let runtime = self.lookup_runtime(ws_idx, pane_id).map(|(r, _)| r);
            panes.push(crate::api::schema::SitePaneTarget {
                pane_id: public_pane_id,
                shell_pid: runtime.and_then(|r| r.child_pid()),
                site_token: runtime.and_then(|r| r.site_token().map(str::to_string)),
            });
        } else {
            for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
                for tab in &ws.tabs {
                    for pane_id in tab.layout.pane_ids() {
                        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
                            continue;
                        };
                        let runtime = self.lookup_runtime(ws_idx, pane_id).map(|(r, _)| r);
                        panes.push(crate::api::schema::SitePaneTarget {
                            pane_id: public_pane_id,
                            shell_pid: runtime.and_then(|r| r.child_pid()),
                            site_token: runtime.and_then(|r| r.site_token().map(str::to_string)),
                        });
                    }
                }
            }
        }
        encode_success(id, ResponseResult::SitePaneTargets { panes })
    }

    pub(super) fn handle_pane_process_info(
        &mut self,
        id: String,
        params: PaneProcessInfoParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some((runtime, _workspace_id)) = self.lookup_runtime(ws_idx, pane_id) else {
            // The pane exists — `pane.get`, `pane.list` and `agent.list` all report it — but
            // no process runs in it, e.g. its restore failed. `pane_not_found` would
            // contradict those APIs and read as "retry later" to callers.
            return self.pane_unavailable_error(id, ws_idx, pane_id);
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let shell_pid = runtime.child_pid();
        let foreground_job = shell_pid.and_then(crate::detect::foreground_job);
        let foreground_process_group_id = foreground_job.as_ref().map(|job| job.process_group_id);
        let foreground_processes = foreground_job
            .map(|job| {
                job.processes
                    .into_iter()
                    .map(|process| PaneProcessInfoProcess {
                        pid: process.pid,
                        name: process.name,
                        argv0: process.argv0,
                        argv: process.argv,
                        cmdline: process.cmdline,
                        cwd: crate::platform::process_cwd(process.pid)
                            .map(|cwd| cwd.display().to_string()),
                    })
                    .collect()
            })
            .unwrap_or_default();

        encode_success(
            id,
            ResponseResult::PaneProcessInfo {
                process_info: PaneProcessInfo {
                    pane_id: public_pane_id,
                    shell_pid,
                    foreground_process_group_id,
                    tty: None,
                    foreground_processes,
                },
            },
        )
    }

    /// `pane_unavailable`: the pane exists but nothing runs in it. The message carries
    /// the restore failure when there is one, so a caller can tell a pane that will never
    /// answer from one whose agent is still waiting to resume.
    fn pane_unavailable_error(
        &self,
        id: String,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> String {
        let public_pane_id = self
            .public_pane_id(ws_idx, pane_id)
            .unwrap_or_else(|| pane_id.raw().to_string());
        let terminal = self.state.workspaces[ws_idx]
            .pane_state(pane_id)
            .and_then(|pane| self.state.terminals.get(&pane.attached_terminal_id));
        let message = match terminal {
            Some(terminal) if self.terminal_restore_failed(terminal) => format!(
                "pane {public_pane_id} has no running process: {}",
                terminal.restore_error.as_deref().unwrap_or_default()
            ),
            Some(terminal) if terminal.pending_agent_resume_plan.is_some() => format!(
                "pane {public_pane_id} has no running process yet: its agent is waiting to resume"
            ),
            _ => format!("pane {public_pane_id} has no running process"),
        };
        encode_error(id, "pane_unavailable", message)
    }

    pub(super) fn handle_pane_neighbor(
        &mut self,
        id: String,
        params: PaneNeighborParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id) else {
            return pane_not_found(
                id,
                &self.public_pane_id(ws_idx, pane_id).unwrap_or_default(),
            );
        };
        let Some(source_public_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let neighbor_pane_id = self
            .directional_pane_target(ws_idx, tab_idx, pane_id, params.direction)
            .and_then(|pane_id| self.public_pane_id(ws_idx, pane_id));
        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };

        encode_success(
            id,
            ResponseResult::PaneNeighbor {
                neighbor: PaneNeighborResult {
                    pane_id: source_public_id,
                    direction: params.direction,
                    neighbor_pane_id,
                    layout,
                },
            },
        )
    }

    pub(super) fn handle_pane_edges(&mut self, id: String, params: PaneEdgesParams) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id) else {
            return pane_not_found(
                id,
                &self.public_pane_id(ws_idx, pane_id).unwrap_or_default(),
            );
        };
        let Some(tab) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|ws| ws.tabs.get(tab_idx))
        else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };
        let area = self.state.view.terminal_area;
        let Some(info) = tab
            .layout
            .panes(area)
            .into_iter()
            .find(|info| info.id == pane_id)
        else {
            return pane_not_found(
                id,
                &self.public_pane_id(ws_idx, pane_id).unwrap_or_default(),
            );
        };
        let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };

        encode_success(
            id,
            ResponseResult::PaneEdges {
                edges: PaneEdgesResult {
                    pane_id: pane_public_id,
                    left: info.rect.x <= area.x,
                    right: info.rect.x + info.rect.width >= area.x + area.width,
                    up: info.rect.y <= area.y,
                    down: info.rect.y + info.rect.height >= area.y + area.height,
                    layout,
                },
            },
        )
    }

    pub(super) fn handle_pane_focus_direction(
        &mut self,
        id: String,
        params: PaneFocusDirectionParams,
    ) -> String {
        let Some((ws_idx, source_pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref())
        else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(source_pane_id)
        else {
            return pane_not_found(
                id,
                &self
                    .public_pane_id(ws_idx, source_pane_id)
                    .unwrap_or_default(),
            );
        };
        let Some(source_public_id) = self.public_pane_id(ws_idx, source_pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let target =
            self.directional_pane_target(ws_idx, tab_idx, source_pane_id, params.direction);
        let reason = target
            .is_none()
            .then_some(PaneFocusDirectionReason::NoNeighbor);

        if let Some(target_pane_id) = target {
            self.state.focus_pane_in_workspace(ws_idx, target_pane_id);
            self.state.switch_workspace_tab(ws_idx, tab_idx);
            self.state.mode = crate::app::Mode::Terminal;
        }
        let focused_pane_id = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|ws| ws.tabs.get(tab_idx))
            .map(|tab| tab.layout.focused())
            .and_then(|pane_id| self.public_pane_id(ws_idx, pane_id));
        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };

        encode_success(
            id,
            ResponseResult::PaneFocusDirection {
                focus: PaneFocusDirectionResult {
                    changed: target.is_some(),
                    reason,
                    source_pane_id: source_public_id,
                    focused_pane_id,
                    layout,
                },
            },
        )
    }

    pub(super) fn handle_pane_resize(&mut self, id: String, params: PaneResizeParams) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id) else {
            return pane_not_found(
                id,
                &self.public_pane_id(ws_idx, pane_id).unwrap_or_default(),
            );
        };
        let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };

        let amount = params
            .amount
            .filter(|amount| amount.is_finite())
            .unwrap_or(0.05)
            .abs()
            .min(0.5);
        let direction: NavDirection = params.direction.into();
        let area = self.state.view.terminal_area;
        let changed = self
            .state
            .workspaces
            .get_mut(ws_idx)
            .and_then(|ws| ws.tabs.get_mut(tab_idx))
            .is_some_and(|tab| tab.layout.resize_pane(pane_id, direction, amount, area));
        if changed {
            self.schedule_session_save();
        }

        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };
        let focused_pane_id = layout.focused_pane_id.clone();
        if changed {
            self.emit_layout_updated_snapshot(layout.clone());
        }

        encode_success(
            id,
            ResponseResult::PaneResize {
                resize: PaneResizeResult {
                    changed,
                    reason: (!changed).then_some(PaneResizeReason::Unchanged),
                    pane_id: pane_public_id,
                    focused_pane_id,
                    layout,
                },
            },
        )
    }

    pub(super) fn handle_pane_set_pty_size(
        &mut self,
        id: String,
        params: PaneSetPtySizeParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(terminal_id) = self.state.terminal_id_for_pane(ws_idx, pane_id) else {
            return pane_not_found(id, &pane_public_id);
        };

        // Validate the pane has a live runtime BEFORE touching any lease, so a
        // failed request leaves the lease map untouched (otherwise `lock=true`
        // would strand a lease and `lock=false` would drop an existing lease
        // despite the request failing).
        if self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .is_none()
        {
            return pane_not_found(id, &pane_public_id);
        }

        // Upsert/remove this viewer's width lease, then let the arbiter drive the
        // effective winsize (widest active viewer wins). A narrow request from
        // one viewer no longer shrinks a pane a wider viewer holds; grows apply
        // immediately, shrinks are debounced (see `reconcile_pty_lease_size`).
        // The lease set is API-owned and kept separate from
        // `direct_attach_resize_locks` so a direct attach client
        // connecting/disconnecting cannot clear an API lease and vice versa.
        let now = std::time::Instant::now();
        let viewer = crate::app::state::AppState::lease_viewer_key(params.viewer_id.as_deref());
        // Checked here, on the app loop, so a lease cannot land after the
        // viewer's last stream closed and outlive it.
        if params.lock
            && params.require_stream
            && !self.state.has_stream_viewer(&terminal_id, &viewer)
        {
            return encode_error(
                id,
                "guest_no_stream",
                "open the agent's stream before resizing it",
            );
        }
        if params.lock {
            let ttl = params
                .ttl_ms
                .map(|ms| {
                    std::time::Duration::from_millis(ms.clamp(
                        crate::app::state::PTY_LEASE_TTL_MIN_MS,
                        crate::app::state::PTY_LEASE_TTL_MAX_MS,
                    ))
                })
                .unwrap_or(crate::app::state::DEFAULT_PTY_LEASE_TTL);
            let expires_at = now.checked_add(ttl).unwrap_or(now);
            self.state.upsert_pty_width_lease(
                &terminal_id,
                viewer,
                crate::app::state::WidthLease {
                    cols: params.cols,
                    rows: params.rows,
                    cell_width_px: params.cell_width_px.unwrap_or(0),
                    cell_height_px: params.cell_height_px.unwrap_or(0),
                    expires_at,
                    token: params.lease_token,
                },
            );
            // An explicit `lock:true` set applies the arbiter's effective size
            // immediately (grow OR shrink) — a single/widest viewer resizing
            // itself expects the synchronous response to report the size it asked
            // for. The debounce is reserved for lease drops on the tick.
            self.reconcile_pty_lease_size(ws_idx, pane_id, &terminal_id, now, true);
        } else {
            // Release only this viewer's lease.
            let released_lease = self.state.remove_pty_width_lease(&terminal_id, &viewer);
            // A stream-gated viewer (such as a guest) with neither an open
            // stream nor a lease to release must not trigger a parting resize
            // or disrupt another viewer's debounced shrink.
            let skip_parting = params.require_stream
                && !released_lease
                && !self.state.has_stream_viewer(&terminal_id, &viewer);
            if !skip_parting {
                if self.state.has_any_pty_lease(&terminal_id) {
                    // If the last external viewer just released with an explicit
                    // parting handoff while an internal Ask lease is active,
                    // remember that complete parting geometry (including cell
                    // pixel metrics) so releasing or expiring the Ask lease
                    // restores it instead of an older pre-Ask size.
                    if !self.state.has_live_viewer_pty_lease(&terminal_id, now) {
                        if let Some(ask) = self.state.pty_ask_leases.get_mut(&terminal_id) {
                            ask.restore_geometry = (
                                params.rows.max(2),
                                params.cols.max(4),
                                params.cell_width_px.unwrap_or(0),
                                params.cell_height_px.unwrap_or(0),
                            );
                        }
                    }
                    // Other viewers (or an active Ask lease) remain: apply the
                    // arbiter's effective size immediately. A narrow viewer
                    // releasing must NOT shrink a pane a wider viewer or active
                    // Ask lease still holds.
                    self.reconcile_pty_lease_size(ws_idx, pane_id, &terminal_id, now, true);
                } else {
                    // No lease remains: apply the caller's requested size once as the
                    // parting handoff and report it. No lock persists, so the TUI
                    // reclaims the layout width via the render gate on the next frame
                    // (this is not an orphan pin). Clear any pending shrink first.
                    self.state.pty_pending_shrinks.remove(&terminal_id);
                    // The caller may never have held a lease.
                    self.state.mark_layout_due(&terminal_id);
                    if let Some(runtime) = self.state.runtime_for_pane_in_workspace(
                        &self.terminal_runtimes,
                        ws_idx,
                        pane_id,
                    ) {
                        runtime.resize(
                            params.rows,
                            params.cols,
                            params.cell_width_px.unwrap_or(0),
                            params.cell_height_px.unwrap_or(0),
                        );
                    }
                }
            }
        }

        // Report the winsize actually in effect — a superseded caller (a wider
        // lease exists) sees the real current size, not its own request. The
        // runtime was validated above, so the fallback (clamped request) is only
        // a defensive default.
        let (applied_rows, applied_cols) = self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .map(|runtime| runtime.current_size())
            .unwrap_or((params.rows.max(2), params.cols.max(4)));

        encode_success(
            id,
            ResponseResult::PanePtySize {
                pane_id: pane_public_id,
                cols: applied_cols,
                rows: applied_rows,
                locked: params.lock,
            },
        )
    }

    /// Internal open for `pane.stream` (dispatched by the stream server, not a
    /// public method). Lazily creates the pane's bounded output ring, registers
    /// one viewer, and publishes the ring so the connection thread can drain it
    /// off the app loop. The seed frame and ack are produced by the server from
    /// the ring, so this only needs to succeed the attach.
    pub(super) fn handle_pane_stream_open(
        &mut self,
        id: String,
        params: PaneStreamParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal_id) = self.state.terminal_id_for_pane(ws_idx, pane_id) else {
            return pane_not_found(id, &public_pane_id);
        };
        let Some(runtime) =
            self.state
                .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
        else {
            return pane_not_found(id, &public_pane_id);
        };
        let ring = runtime.attach_output_stream(crate::pane::OUTPUT_RING_CAPACITY_BYTES);
        crate::api::output_registry::register(&params.pane_id, &ring);
        if let Some(attachment_id) = params.stream_attachment_id {
            crate::api::output_registry::register_attachment(attachment_id, &ring);
            self.state.pty_stream_attachments.insert(
                attachment_id,
                crate::app::state::PtyStreamAttachment {
                    pane_id_key: params.pane_id.clone(),
                    terminal_id: terminal_id.clone(),
                    ring: std::sync::Arc::downgrade(&ring),
                    viewer_id: params.viewer_id.clone(),
                },
            );
        }
        // No width-lease state is created at open: a lease is only minted by
        // `pane.set_pty_size`. The viewer's identity (`params.viewer_id`) is
        // carried through to the matching close (see the stream server), which is
        // where the lease liveness tie is honoured by dropping that viewer's lease
        // once its last stream closes (#137).
        if let Some(viewer_id) = params.viewer_id.as_deref() {
            self.state.open_stream_viewer(terminal_id, viewer_id);
        }
        encode_success(id, ResponseResult::Ok {})
    }

    /// Internal close for `pane.stream`: detaches one viewer and, once the last
    /// leaves, unpublishes the ring (which also stops the read hot-path tap).
    /// When the close carries a `viewer_id` (threaded from the open, #137) and
    /// is that viewer's last open stream on the terminal, it also drops the
    /// viewer's width lease — the PRIMARY liveness signal — and re-runs the
    /// arbiter so the pane shrinks (debounced) to the next-widest viewer, or
    /// the TUI reclaims the layout width once the last lease is gone.
    pub(super) fn handle_pane_stream_close(
        &mut self,
        id: String,
        params: PaneStreamParams,
    ) -> String {
        if let Some(attachment_id) = params.stream_attachment_id {
            crate::api::output_registry::unregister_attachment(attachment_id);
            let Some(attachment) = self.state.pty_stream_attachments.remove(&attachment_id) else {
                // Open never attached (e.g. pane_not_found), so close is a no-op
                // and must never disturb another stream using the same spelling.
                return encode_success(id, ResponseResult::Ok {});
            };
            let location = self
                .state
                .pane_location_for_terminal(&attachment.terminal_id);
            let remaining = location
                .and_then(|(ws_idx, pane_id)| {
                    self.state.runtime_for_pane_in_workspace(
                        &self.terminal_runtimes,
                        ws_idx,
                        pane_id,
                    )
                })
                .or_else(|| self.terminal_runtimes.get(&attachment.terminal_id))
                .map(|runtime| runtime.detach_output_stream());
            if remaining.is_none_or(|count| count == 0) {
                crate::api::output_registry::unregister_if_same(
                    &attachment.pane_id_key,
                    &attachment.ring,
                );
            }
            if let Some(viewer_id) = attachment.viewer_id.as_deref() {
                if self
                    .state
                    .close_stream_viewer(&attachment.terminal_id, viewer_id)
                    && self
                        .state
                        .remove_pty_width_lease(&attachment.terminal_id, viewer_id)
                {
                    if let Some((ws_idx, pane_id)) = location {
                        // A viewer leaving is a lease DROP: the shrink to the
                        // next-widest viewer is debounced, not immediate.
                        self.reconcile_pty_lease_size(
                            ws_idx,
                            pane_id,
                            &attachment.terminal_id,
                            std::time::Instant::now(),
                            false,
                        );
                    }
                }
            }
            return encode_success(id, ResponseResult::Ok {});
        }

        match self.parse_pane_id(&params.pane_id) {
            Some((ws_idx, pane_id)) => {
                let remaining = self
                    .state
                    .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
                    .map(|runtime| runtime.detach_output_stream());
                // Unregister when the last viewer left, or when the runtime is
                // already gone (the pane was closed out from under the stream).
                if remaining.is_none_or(|count| count == 0) {
                    crate::api::output_registry::unregister(&params.pane_id);
                }
                if let Some(viewer_id) = params.viewer_id.as_deref() {
                    if let Some(terminal_id) = self.state.terminal_id_for_pane(ws_idx, pane_id) {
                        if self.state.close_stream_viewer(&terminal_id, viewer_id)
                            && self.state.remove_pty_width_lease(&terminal_id, viewer_id)
                        {
                            // A viewer leaving is a lease DROP: the shrink to the
                            // next-widest viewer is debounced, not immediate.
                            self.reconcile_pty_lease_size(
                                ws_idx,
                                pane_id,
                                &terminal_id,
                                std::time::Instant::now(),
                                false,
                            );
                        }
                    }
                }
            }
            None => crate::api::output_registry::unregister(&params.pane_id),
        }
        encode_success(id, ResponseResult::Ok {})
    }

    #[cfg(unix)]
    /// Internal: drop one viewer's width lease on `params.terminal_id` (or
    /// across all panes when `None`), with the same debounced shrink as that
    /// viewer's `pane.stream` closing.
    pub(super) fn handle_pane_pty_lease_release(
        &mut self,
        id: String,
        params: crate::api::schema::PanePtyLeaseReleaseParams,
    ) -> String {
        let targets: Vec<crate::terminal::TerminalId> = match params.terminal_id {
            Some(terminal_id) => vec![crate::terminal::TerminalId::from_persisted(terminal_id)],
            None => self.state.pty_width_leases.keys().cloned().collect(),
        };
        let released: std::collections::HashSet<_> = targets
            .into_iter()
            .filter(|terminal_id| {
                self.state.remove_pty_width_lease_matching(
                    terminal_id,
                    &params.viewer_id,
                    params.lease_token,
                )
            })
            .collect();
        let now = std::time::Instant::now();
        for (ws_idx, pane_id, terminal_id) in self.state.pane_locations_for_terminals(&released) {
            self.reconcile_pty_lease_size(ws_idx, pane_id, &terminal_id, now, false);
        }
        encode_success(id, ResponseResult::Ok {})
    }

    /// Internal: atomically acquire a temporary Ask viewport lease on a short
    /// pane (`rows < ASK_VIEWPORT_MIN_ROWS`) or when another Ask lease is
    /// already supplying the pane's height, computing the target width from the
    /// current effective size in one app-loop turn and capturing the exact
    /// pre-lease `(rows, cols, cell_width_px, cell_height_px)` for headless
    /// restore on release or expiry.
    pub(super) fn handle_pane_ask_lease_acquire(
        &mut self,
        id: String,
        params: crate::api::schema::PaneAskLeaseAcquireParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(Some(params.pane_id.as_str()))
        else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(terminal_id) = self.state.terminal_id_for_pane(ws_idx, pane_id) else {
            return pane_not_found(id, &pane_public_id);
        };
        let Some(cur_geometry @ (cur_rows, cur_cols, _, _)) = self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .map(|runtime| runtime.current_geometry())
        else {
            return pane_not_found(id, &pane_public_id);
        };

        let now = std::time::Instant::now();
        let min_rows = crate::app::state::ASK_VIEWPORT_MIN_ROWS;
        let effective = self.state.effective_pty_size_at(&terminal_id, now);
        let effective_rows = effective.map(|(rows, _, _, _)| rows).unwrap_or(cur_rows);
        let pending_shrink_rows = self
            .state
            .pty_pending_shrinks
            .get(&terminal_id)
            .map(|pending| pending.target.0)
            .unwrap_or(cur_rows);
        // If another Ask lease already holds this terminal (live or awaiting
        // expiry sweep), its release/expiry would restore the pre-Ask height
        // underneath this caller. Always issue this caller its own lease
        // against the same original restore geometry.
        let has_ask_lease = self
            .state
            .pty_ask_leases
            .get(&terminal_id)
            .is_some_and(|ask| !ask.leases.is_empty());

        if !has_ask_lease
            && cur_rows >= min_rows
            && effective_rows >= min_rows
            && pending_shrink_rows >= min_rows
        {
            return encode_success(
                id,
                ResponseResult::PanePtySize {
                    pane_id: pane_public_id,
                    cols: cur_cols,
                    rows: cur_rows,
                    locked: false,
                },
            );
        }

        let expires_at = now
            .checked_add(crate::app::state::ASK_VIEWPORT_LEASE_TTL)
            .unwrap_or(now);

        let effective_cols = effective.map(|(_, cols, _, _)| cols).unwrap_or(cur_cols);
        let target_cols = effective_cols
            .max(cur_cols)
            .max(crate::app::state::ASK_VIEWPORT_TARGET_COLS);
        let target_rows = cur_rows.max(crate::app::state::ASK_VIEWPORT_TARGET_ROWS);

        self.state.insert_pty_ask_lease(
            &terminal_id,
            params.lease_id,
            cur_geometry,
            crate::app::state::AskViewportLeaseEntry {
                cols: target_cols,
                rows: target_rows,
                expires_at,
            },
        );
        self.reconcile_pty_lease_size(ws_idx, pane_id, &terminal_id, now, true);

        let (applied_rows, applied_cols) = self
            .state
            .runtime_for_pane_in_workspace(&self.terminal_runtimes, ws_idx, pane_id)
            .map(|runtime| runtime.current_size())
            .unwrap_or((target_rows.max(2), target_cols.max(4)));

        encode_success(
            id,
            ResponseResult::PanePtySize {
                pane_id: pane_public_id,
                cols: applied_cols,
                rows: applied_rows,
                locked: true,
            },
        )
    }

    /// Internal: release one temporary Ask viewport lease by its server-owned
    /// `lease_id`. Restores the widest remaining external viewer immediately, or
    /// the exact pre-lease `(rows, cols, cell_width_px, cell_height_px)` when
    /// no external viewer remains.
    pub(super) fn handle_pane_ask_lease_release(
        &mut self,
        id: String,
        params: crate::api::schema::PaneAskLeaseReleaseParams,
    ) -> String {
        let terminal_id = self
            .resolve_optional_pane(Some(params.pane_id.as_str()))
            .and_then(|(ws_idx, pane_id)| self.state.terminal_id_for_pane(ws_idx, pane_id))
            .filter(|tid| {
                self.state
                    .pty_ask_leases
                    .get(tid)
                    .is_some_and(|ask| ask.leases.contains_key(&params.lease_id))
            })
            .or_else(|| self.state.terminal_id_for_ask_lease(params.lease_id));

        let Some(terminal_id) = terminal_id else {
            return encode_success(id, ResponseResult::Ok {});
        };

        let now = std::time::Instant::now();
        match self
            .state
            .remove_pty_ask_lease(&terminal_id, params.lease_id)
        {
            crate::app::state::AskLeaseRemoval::NotFound => {}
            crate::app::state::AskLeaseRemoval::RemovedStillActive => {
                if let Some((ws_idx, pane_id)) = self.state.pane_location_for_terminal(&terminal_id)
                {
                    self.reconcile_pty_lease_size(ws_idx, pane_id, &terminal_id, now, true);
                }
            }
            crate::app::state::AskLeaseRemoval::RemovedLast { restore_geometry } => {
                self.reconcile_after_last_ask_lease_removed(
                    &terminal_id,
                    restore_geometry,
                    now,
                    true,
                );
            }
        }
        encode_success(id, ResponseResult::Ok {})
    }

    /// Open handshake for the persistent `pane.input.stream` write channel
    /// (issue #62). Unlike the output stream there is no ring or registry to
    /// attach: each frame is dispatched through the normal `pane.send_input`
    /// path, so this only validates that the pane exists and is live before the
    /// server upgrades the connection into a held-open frame loop.
    pub(super) fn handle_pane_input_stream_open(
        &mut self,
        id: String,
        params: PaneInputStreamParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(_runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(canonical_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        if let Some(terminal_id) = self.state.terminal_id_for_pane(ws_idx, pane_id) {
            if let Some(target) = self.sync_direct_input_routes_for_terminal(&terminal_id) {
                if let (Some(registry), Some(attachment_id)) =
                    (self.direct_input.as_ref(), params.stream_attachment_id)
                {
                    registry.register_attachment(attachment_id, target);
                }
            }
        }
        encode_success(
            id,
            ResponseResult::PaneInputStreamOpened {
                pane_id: canonical_pane_id,
            },
        )
    }

    pub(super) fn handle_pane_swap(&mut self, id: String, params: PaneSwapParams) -> String {
        let directional = params.direction.is_some();
        let explicit = params.source_pane_id.is_some() || params.target_pane_id.is_some();
        if directional == explicit {
            return encode_error(
                id,
                "invalid_pane_swap",
                "provide either direction with optional pane_id, or source_pane_id and target_pane_id",
            );
        }

        let (ws_idx, tab_idx, source_pane_id, target_pane_id, reason) = if let Some(direction) =
            params.direction
        {
            let Some((ws_idx, source_pane_id)) =
                self.resolve_swap_source(params.pane_id.as_deref())
            else {
                return encode_error(id, "pane_not_found", "source pane not found");
            };
            let Some(tab_idx) =
                self.state.workspaces[ws_idx].find_tab_index_for_pane(source_pane_id)
            else {
                return pane_not_found(
                    id,
                    &self
                        .public_pane_id(ws_idx, source_pane_id)
                        .unwrap_or_default(),
                );
            };
            let target = self.directional_pane_target(ws_idx, tab_idx, source_pane_id, direction);
            match target {
                Some(target_pane_id) => {
                    (ws_idx, tab_idx, source_pane_id, Some(target_pane_id), None)
                }
                None => (
                    ws_idx,
                    tab_idx,
                    source_pane_id,
                    None,
                    Some(PaneSwapReason::NoNeighbor),
                ),
            }
        } else {
            let Some(source_raw) = params.source_pane_id.as_deref() else {
                return encode_error(id, "invalid_pane_swap", "missing source_pane_id");
            };
            let Some(target_raw) = params.target_pane_id.as_deref() else {
                return encode_error(id, "invalid_pane_swap", "missing target_pane_id");
            };
            let source = self
                .parse_pane_id(source_raw)
                .and_then(|(ws_idx, pane_id)| {
                    let tab_idx = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id)?;
                    Some((ws_idx, tab_idx, pane_id))
                });
            let target = self
                .parse_pane_id(target_raw)
                .and_then(|(ws_idx, pane_id)| {
                    let tab_idx = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id)?;
                    Some((ws_idx, tab_idx, pane_id))
                });
            let response_context = source
                .map(|(ws_idx, tab_idx, _)| (ws_idx, tab_idx))
                .or_else(|| target.map(|(ws_idx, tab_idx, _)| (ws_idx, tab_idx)))
                .or_else(|| {
                    let ws_idx = self.state.active?;
                    let tab_idx = self.state.workspaces.get(ws_idx)?.active_tab_index();
                    Some((ws_idx, tab_idx))
                });
            let Some((ws_idx, tab_idx)) = response_context else {
                return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
            };
            let source_pane_id = source
                .map(|(_, _, pane_id)| pane_id)
                .or_else(|| {
                    self.state
                        .workspaces
                        .get(ws_idx)?
                        .tabs
                        .get(tab_idx)
                        .map(|tab| tab.layout.focused())
                })
                .unwrap_or(PaneId::from_raw(0));
            let target_pane_id = target.map(|(_, _, pane_id)| pane_id);
            let reason = match (source, target) {
                (None, _) | (_, None) => Some(PaneSwapReason::NotFound),
                (Some((_, _, source)), Some((_, _, target))) if source == target => {
                    Some(PaneSwapReason::SamePane)
                }
                (Some((source_ws, source_tab, _)), Some((target_ws, target_tab, _)))
                    if source_ws != target_ws || source_tab != target_tab =>
                {
                    Some(PaneSwapReason::CrossTab)
                }
                _ => None,
            };
            (ws_idx, tab_idx, source_pane_id, target_pane_id, reason)
        };

        let mut changed = false;
        if reason.is_none() {
            if let Some(target_pane_id) = target_pane_id {
                let previous_focus = self.state.current_pane_focus_target();
                if let Some(tab) = self
                    .state
                    .workspaces
                    .get_mut(ws_idx)
                    .and_then(|ws| ws.tabs.get_mut(tab_idx))
                {
                    changed = tab.layout.swap_panes(source_pane_id, target_pane_id);
                    tab.layout.focus_pane(source_pane_id);
                    if changed {
                        self.state.switch_workspace_tab(ws_idx, tab_idx);
                        self.state
                            .record_pane_focus_change(previous_focus, ws_idx, source_pane_id);
                        self.state.mark_session_dirty();
                        self.schedule_session_save();
                    }
                }
            }
        }

        let source_public_id = match params.source_pane_id {
            Some(raw) => self
                .parse_pane_id(&raw)
                .and_then(|(idx, pane_id)| {
                    self.state
                        .workspaces
                        .get(idx)?
                        .find_tab_index_for_pane(pane_id)?;
                    self.public_pane_id(idx, pane_id)
                })
                .unwrap_or(raw),
            None => self
                .public_pane_id(ws_idx, source_pane_id)
                .unwrap_or_default(),
        };
        let target_public_id = match params.target_pane_id {
            Some(raw) => self
                .parse_pane_id(&raw)
                .and_then(|(idx, pane_id)| {
                    self.state
                        .workspaces
                        .get(idx)?
                        .find_tab_index_for_pane(pane_id)?;
                    self.public_pane_id(idx, pane_id)
                })
                .or(Some(raw)),
            None => target_pane_id.and_then(|pane_id| self.public_pane_id(ws_idx, pane_id)),
        };
        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };
        let focused_pane_id = layout.focused_pane_id.clone();
        if changed {
            self.emit_layout_updated_snapshot(layout.clone());
        }

        encode_success(
            id,
            ResponseResult::PaneSwap {
                swap: PaneSwapResult {
                    changed,
                    reason,
                    source_pane_id: source_public_id,
                    target_pane_id: target_public_id,
                    focused_pane_id,
                    layout,
                },
            },
        )
    }

    pub(super) fn handle_pane_move(&mut self, id: String, params: PaneMoveParams) -> String {
        let PaneMoveParams {
            pane_id,
            destination,
            focus,
        } = params;
        let Some((source_ws_idx, source_pane_id)) = self.parse_pane_id(&pane_id) else {
            return encode_error(id, "pane_not_found", "source pane not found");
        };
        let Some(source_tab_idx) =
            self.state.workspaces[source_ws_idx].find_tab_index_for_pane(source_pane_id)
        else {
            return encode_error(id, "pane_not_found", "source pane not found");
        };
        let previous_pane_id = self
            .public_pane_id(source_ws_idx, source_pane_id)
            .unwrap_or_else(|| pane_id.clone());
        let previous_workspace_id = self.public_workspace_id(source_ws_idx);
        let Some(previous_tab_id) = self.public_tab_id(source_ws_idx, source_tab_idx) else {
            return encode_error(id, "tab_not_found", "source tab not found");
        };
        let Some(source_terminal_id) = self
            .state
            .workspaces
            .get(source_ws_idx)
            .and_then(|ws| ws.tabs.get(source_tab_idx))
            .and_then(|tab| tab.terminal_id(source_pane_id))
            .cloned()
        else {
            return encode_error(id, "pane_not_found", "source pane not found");
        };
        let recovery_context = PaneMoveRecoveryContext {
            source_ws_idx,
            previous_workspace_id: previous_workspace_id.clone(),
            previous_workspace_label: self.state.workspaces[source_ws_idx].custom_name.clone(),
            previous_tab_label: self.state.workspaces[source_ws_idx].tabs[source_tab_idx]
                .custom_name
                .clone(),
            previous_worktree_space: self.state.workspaces[source_ws_idx].worktree_space.clone(),
            identity_cwd: self.state.workspaces[source_ws_idx].identity_cwd.clone(),
        };

        if self.state.workspaces[source_ws_idx].tabs[source_tab_idx].zoomed {
            let Some(layout) = self.pane_layout_snapshot(source_ws_idx, source_tab_idx) else {
                return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
            };
            let Some(pane) = self.pane_info(source_ws_idx, source_pane_id) else {
                return encode_error(id, "pane_not_found", "source pane not found");
            };
            return encode_unchanged_pane_move(
                id,
                PaneMoveReason::ZoomedTab,
                previous_pane_id,
                previous_workspace_id,
                previous_tab_id,
                pane,
                Some(layout.clone()),
                layout,
            );
        }

        let resolved = match destination {
            PaneMoveDestination::Tab {
                tab_id,
                target_pane_id,
                split,
                ratio,
            } => {
                let Some((target_ws_idx, target_tab_idx)) = self.parse_tab_id(&tab_id) else {
                    return encode_error(id, "tab_not_found", format!("tab {tab_id} not found"));
                };
                if source_ws_idx == target_ws_idx && source_tab_idx == target_tab_idx {
                    let Some(layout) = self.pane_layout_snapshot(source_ws_idx, source_tab_idx)
                    else {
                        return encode_error(
                            id,
                            "pane_layout_unavailable",
                            "pane layout unavailable",
                        );
                    };
                    let Some(pane) = self.pane_info(source_ws_idx, source_pane_id) else {
                        return encode_error(id, "pane_not_found", "source pane not found");
                    };
                    return encode_unchanged_pane_move(
                        id,
                        PaneMoveReason::SameTab,
                        previous_pane_id,
                        previous_workspace_id,
                        previous_tab_id,
                        pane,
                        Some(layout.clone()),
                        layout,
                    );
                }
                if self.state.workspaces[target_ws_idx].tabs[target_tab_idx].zoomed {
                    let Some(source_layout) =
                        self.pane_layout_snapshot(source_ws_idx, source_tab_idx)
                    else {
                        return encode_error(
                            id,
                            "pane_layout_unavailable",
                            "pane layout unavailable",
                        );
                    };
                    let Some(target_layout) =
                        self.pane_layout_snapshot(target_ws_idx, target_tab_idx)
                    else {
                        return encode_error(
                            id,
                            "pane_layout_unavailable",
                            "pane layout unavailable",
                        );
                    };
                    let Some(pane) = self.pane_info(source_ws_idx, source_pane_id) else {
                        return encode_error(id, "pane_not_found", "source pane not found");
                    };
                    return encode_unchanged_pane_move(
                        id,
                        PaneMoveReason::ZoomedTab,
                        previous_pane_id,
                        previous_workspace_id,
                        previous_tab_id,
                        pane,
                        Some(source_layout),
                        target_layout,
                    );
                }
                let target_pane_id = match target_pane_id {
                    Some(raw) => {
                        let Some((pane_ws_idx, pane_id)) = self.parse_pane_id(&raw) else {
                            return encode_error(
                                id,
                                "target_pane_not_found",
                                format!("target pane {raw} not found"),
                            );
                        };
                        let pane_tab_idx =
                            self.state.workspaces[pane_ws_idx].find_tab_index_for_pane(pane_id);
                        if pane_ws_idx != target_ws_idx || pane_tab_idx != Some(target_tab_idx) {
                            return encode_error(
                                id,
                                "target_pane_not_found",
                                format!("target pane {raw} is not in tab {tab_id}"),
                            );
                        }
                        pane_id
                    }
                    None => self.state.workspaces[target_ws_idx].tabs[target_tab_idx]
                        .layout
                        .focused(),
                };
                let Some(target_tab_id) = self.public_tab_id(target_ws_idx, target_tab_idx) else {
                    return encode_error(id, "tab_not_found", format!("tab {tab_id} not found"));
                };
                ResolvedPaneMoveDestination::ExistingTab {
                    tab_id: target_tab_id,
                    target_pane_id,
                    split,
                    ratio: ratio.unwrap_or(0.5),
                    cross_workspace: source_ws_idx != target_ws_idx,
                }
            }
            PaneMoveDestination::NewTab {
                workspace_id,
                label,
            } => {
                let target_workspace_id = if let Some(workspace_id) = workspace_id {
                    let Some(ws_idx) = self.parse_workspace_id(&workspace_id) else {
                        return encode_error(
                            id,
                            "workspace_not_found",
                            format!("workspace {workspace_id} not found"),
                        );
                    };
                    self.public_workspace_id(ws_idx)
                } else {
                    previous_workspace_id.clone()
                };
                ResolvedPaneMoveDestination::NewTab {
                    workspace_id: target_workspace_id,
                    label,
                }
            }
            PaneMoveDestination::NewWorkspace { label, tab_label } => {
                ResolvedPaneMoveDestination::NewWorkspace { label, tab_label }
            }
        };

        let previous_focus = self.state.current_pane_focus_target();
        let taken = match self
            .state
            .workspaces
            .get_mut(source_ws_idx)
            .and_then(|ws| ws.take_pane_for_move(source_pane_id))
        {
            Some(taken) => taken,
            None => return encode_error(id, "pane_move_failed", "source pane could not be moved"),
        };
        let source_removed_tab_id = taken.removed_tab_idx.map(|_| previous_tab_id.clone());
        let source_workspace_empty = taken.workspace_empty;
        let moved = taken.moved;
        let cross_workspace = match &resolved {
            ResolvedPaneMoveDestination::ExistingTab {
                cross_workspace, ..
            } => *cross_workspace,
            ResolvedPaneMoveDestination::NewTab { workspace_id, .. } => {
                workspace_id != &previous_workspace_id
            }
            ResolvedPaneMoveDestination::NewWorkspace { .. } => true,
        };
        if cross_workspace {
            if let Some(ws) = self.state.workspaces.get_mut(source_ws_idx) {
                ws.unregister_moved_pane(source_pane_id);
            }
            self.state
                .public_pane_id_aliases
                .insert(previous_pane_id.clone(), source_pane_id);
        }

        let mut closed_workspace_id = None;
        if source_workspace_empty && cross_workspace {
            self.state.workspaces.remove(source_ws_idx);
            closed_workspace_id = Some(previous_workspace_id.clone());
            if self.state.workspaces.is_empty() {
                self.state.active = None;
                self.state.selected = 0;
            } else {
                if let Some(active) = self.state.active {
                    if active == source_ws_idx {
                        self.state.active =
                            Some(source_ws_idx.min(self.state.workspaces.len() - 1));
                    } else if active > source_ws_idx {
                        self.state.active = Some(active - 1);
                    }
                }
                if self.state.selected == source_ws_idx {
                    self.state.selected = source_ws_idx.min(self.state.workspaces.len() - 1);
                } else if self.state.selected > source_ws_idx {
                    self.state.selected -= 1;
                }
            }
        }

        let mut created_workspace = false;
        let mut created_tab = false;
        let (target_ws_idx, target_tab_idx, moved_pane_id) = match resolved {
            ResolvedPaneMoveDestination::ExistingTab {
                tab_id,
                target_pane_id,
                split,
                ratio,
                cross_workspace: _,
            } => {
                let Some((target_ws_idx, target_tab_idx)) = self.parse_tab_id(&tab_id) else {
                    self.recover_failed_pane_move(recovery_context, moved);
                    return encode_error(id, "pane_move_failed", "target tab disappeared");
                };
                let direction = split_direction_to_layout(split);
                let moved_pane_id = match self.state.workspaces[target_ws_idx]
                    .insert_moved_pane_into_tab(
                        target_tab_idx,
                        target_pane_id,
                        moved,
                        direction,
                        ratio,
                        focus,
                    ) {
                    Ok(pane_id) => pane_id,
                    Err(moved) => {
                        self.recover_failed_pane_move(recovery_context, moved);
                        return encode_error(
                            id,
                            "pane_move_failed",
                            "target pane could not be split",
                        );
                    }
                };
                (target_ws_idx, target_tab_idx, moved_pane_id)
            }
            ResolvedPaneMoveDestination::NewTab {
                workspace_id,
                label,
            } => {
                let Some(target_ws_idx) = self.parse_workspace_id(&workspace_id) else {
                    self.recover_failed_pane_move(recovery_context, moved);
                    return encode_error(id, "pane_move_failed", "target workspace disappeared");
                };
                let moved_pane_id = moved.pane_id;
                let target_tab_idx = self.state.workspaces[target_ws_idx]
                    .create_tab_from_existing_pane(
                        moved,
                        label,
                        self.event_tx.clone(),
                        self.render_notify.clone(),
                        self.render_dirty.clone(),
                    );
                created_tab = true;
                (target_ws_idx, target_tab_idx, moved_pane_id)
            }
            ResolvedPaneMoveDestination::NewWorkspace { label, tab_label } => {
                let identity_cwd = self
                    .state
                    .terminals
                    .get(&source_terminal_id)
                    .map(|terminal| terminal.cwd.clone())
                    .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| "/".into()));
                let moved_pane_id = moved.pane_id;
                let workspace = crate::workspace::Workspace::from_existing_pane(
                    label,
                    tab_label,
                    identity_cwd,
                    moved,
                    self.event_tx.clone(),
                    self.render_notify.clone(),
                    self.render_dirty.clone(),
                );
                self.state.workspaces.push(workspace);
                let target_ws_idx = self.state.workspaces.len() - 1;
                created_workspace = true;
                created_tab = true;
                (target_ws_idx, 0, moved_pane_id)
            }
        };

        if focus || self.state.active.is_none() {
            self.state
                .switch_workspace_tab(target_ws_idx, target_tab_idx);
            self.state
                .record_pane_focus_change(previous_focus, target_ws_idx, moved_pane_id);
            self.state.mode = crate::app::Mode::Terminal;
        }
        let created_workspace = created_workspace.then(|| self.workspace_info(target_ws_idx));
        let created_tab = if created_tab {
            self.tab_info(target_ws_idx, target_tab_idx)
        } else {
            None
        };

        self.state.remove_alias_shadowed_by_new_pane(moved_pane_id);
        self.sync_direct_input_routes_for_terminal(&source_terminal_id);
        self.state.mark_session_dirty();
        self.schedule_session_save();
        let Some(pane) = self.pane_info(target_ws_idx, moved_pane_id) else {
            return encode_error(id, "pane_move_failed", "moved pane is unavailable");
        };
        let source_layout = if closed_workspace_id.is_none() {
            self.parse_tab_id(&previous_tab_id)
                .and_then(|(ws_idx, tab_idx)| self.pane_layout_snapshot(ws_idx, tab_idx))
        } else {
            None
        };
        let Some(target_layout) = self.pane_layout_snapshot(target_ws_idx, target_tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };
        let focused_pane_id = target_layout.focused_pane_id.clone();
        let move_result = PaneMoveResult {
            changed: true,
            reason: None,
            previous_pane_id: previous_pane_id.clone(),
            previous_workspace_id: previous_workspace_id.clone(),
            previous_tab_id: previous_tab_id.clone(),
            pane: Box::new(pane.clone()),
            source_layout: source_layout.clone().map(Box::new),
            target_layout: Box::new(target_layout),
            created_workspace: created_workspace.clone(),
            created_tab: created_tab.clone(),
            closed_workspace_id: closed_workspace_id.clone(),
            closed_tab_id: source_removed_tab_id.clone(),
            focused_pane_id,
        };
        if let Some(closed_tab_id) = &source_removed_tab_id {
            self.emit_event(EventEnvelope {
                event: EventKind::TabClosed,
                data: EventData::TabClosed {
                    tab_id: closed_tab_id.clone(),
                    workspace_id: previous_workspace_id.clone(),
                },
            });
        }
        if let Some(closed_workspace_id) = &closed_workspace_id {
            self.emit_event(EventEnvelope {
                event: EventKind::WorkspaceClosed,
                data: EventData::WorkspaceClosed {
                    workspace_id: closed_workspace_id.clone(),
                    workspace: None,
                },
            });
        }
        if let Some(workspace) = &created_workspace {
            self.emit_event(EventEnvelope {
                event: EventKind::WorkspaceCreated,
                data: EventData::WorkspaceCreated {
                    workspace: workspace.clone(),
                },
            });
        }
        if let Some(tab) = &created_tab {
            self.emit_event(EventEnvelope {
                event: EventKind::TabCreated,
                data: EventData::TabCreated { tab: tab.clone() },
            });
        }
        if previous_pane_id != pane.pane_id {
            crate::api::site_registry().close_pane(&previous_pane_id);
        }
        self.emit_event(EventEnvelope {
            event: EventKind::PaneMoved,
            data: EventData::PaneMoved {
                previous_pane_id,
                previous_workspace_id,
                previous_tab_id,
                pane: Box::new(pane),
                created_workspace,
                created_tab,
                closed_workspace_id,
                closed_tab_id: source_removed_tab_id,
            },
        });
        if let Some(source_layout) = source_layout {
            self.emit_layout_updated_snapshot(source_layout);
        }
        self.emit_layout_updated_snapshot((*move_result.target_layout).clone());

        encode_success(id, ResponseResult::PaneMove { move_result })
    }

    fn recover_failed_pane_move(
        &mut self,
        context: PaneMoveRecoveryContext,
        moved: crate::workspace::MovedPane,
    ) {
        let terminal_id = moved.pane_state.attached_terminal_id.clone();
        if let Some(ws_idx) = self.parse_workspace_id(&context.previous_workspace_id) {
            self.state.workspaces[ws_idx].create_tab_from_existing_pane(
                moved,
                context.previous_tab_label,
                self.event_tx.clone(),
                self.render_notify.clone(),
                self.render_dirty.clone(),
            );
        } else {
            let mut workspace = crate::workspace::Workspace::from_existing_pane(
                context.previous_workspace_label,
                context.previous_tab_label,
                context.identity_cwd,
                moved,
                self.event_tx.clone(),
                self.render_notify.clone(),
                self.render_dirty.clone(),
            );
            workspace.id = context.previous_workspace_id;
            workspace.worktree_space = context.previous_worktree_space;
            let insert_idx = context.source_ws_idx.min(self.state.workspaces.len());
            if let Some(active) = self.state.active {
                if active >= insert_idx {
                    self.state.active = Some(active + 1);
                }
            }
            if self.state.selected >= insert_idx && !self.state.workspaces.is_empty() {
                self.state.selected += 1;
            }
            self.state.workspaces.insert(insert_idx, workspace);
        }
        self.sync_direct_input_routes_for_terminal(&terminal_id);
        self.state.mark_session_dirty();
        self.schedule_session_save();
    }

    pub(super) fn handle_pane_zoom(&mut self, id: String, params: PaneZoomParams) -> String {
        let Some((ws_idx, pane_id)) = self.resolve_optional_pane(params.pane_id.as_deref()) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let Some(tab_idx) = self.state.workspaces[ws_idx].find_tab_index_for_pane(pane_id) else {
            return pane_not_found(
                id,
                &self.public_pane_id(ws_idx, pane_id).unwrap_or_default(),
            );
        };
        let Some(pane_public_id) = self.public_pane_id(ws_idx, pane_id) else {
            return encode_error(id, "pane_not_found", "pane not found");
        };
        let command = match params.mode {
            PaneZoomMode::Toggle => PaneZoomCommand::Toggle,
            PaneZoomMode::On => PaneZoomCommand::On,
            PaneZoomMode::Off => PaneZoomCommand::Off,
        };
        let Some(outcome) = self.state.apply_pane_zoom(ws_idx, pane_id, command) else {
            return pane_not_found(id, &pane_public_id);
        };
        if outcome.changed || outcome.focus_changed {
            self.schedule_session_save();
        }
        self.state.mode = crate::app::Mode::Terminal;
        let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) else {
            return encode_error(id, "pane_layout_unavailable", "pane layout unavailable");
        };
        let focused_pane_id = layout.focused_pane_id.clone();
        if outcome.changed || outcome.focus_changed {
            self.emit_layout_updated_snapshot(layout.clone());
        }

        encode_success(
            id,
            ResponseResult::PaneZoom {
                zoom: PaneZoomResult {
                    changed: outcome.changed || outcome.focus_changed,
                    zoom_changed: outcome.changed,
                    focus_changed: outcome.focus_changed,
                    reason: outcome.reason.map(|reason| match reason {
                        PaneZoomNoopReason::SinglePane => PaneZoomReason::SinglePane,
                        PaneZoomNoopReason::AlreadyZoomed => PaneZoomReason::AlreadyZoomed,
                        PaneZoomNoopReason::AlreadyUnzoomed => PaneZoomReason::AlreadyUnzoomed,
                    }),
                    pane_id: pane_public_id,
                    focused_pane_id,
                    zoomed: outcome.zoomed,
                    layout,
                },
            },
        )
    }

    pub(super) fn handle_pane_input_set(
        &mut self,
        id: String,
        params: PaneInputSetParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(pane) = self
            .state
            .workspaces
            .get_mut(ws_idx)
            .and_then(|workspace| workspace.pane_state_mut(pane_id))
        else {
            return pane_not_found(id, &params.pane_id);
        };
        pane.right_click_passthrough = matches!(
            params.right_click,
            crate::api::schema::PaneRightClickTarget::Pane
        );
        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_rename(&mut self, id: String, params: PaneRenameParams) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|ws| ws.terminal_id(pane_id))
            .cloned()
        else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal) = self.state.terminals.get_mut(&terminal_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        match params.label.map(|label| label.trim().to_string()) {
            Some(label) if !label.is_empty() => terminal.set_manual_label(label),
            _ => terminal.clear_manual_label(),
        }
        self.state.mark_session_dirty();
        let pane = self.pane_info(ws_idx, pane_id).unwrap();

        encode_success(id, ResponseResult::PaneInfo { pane })
    }

    pub(super) fn handle_pane_read(&mut self, id: String, params: PaneReadParams) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(tab_idx) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|ws| ws.find_tab_index_for_pane(pane_id))
        else {
            return pane_not_found(id, &params.pane_id);
        };
        let (snapshot, workspace_id, hibernated, hibernated_since_unix_ms) =
            if let Some((pane, workspace_id)) = self.lookup_runtime(ws_idx, pane_id) {
                let snapshot = crate::app::api_helpers::read_terminal_snapshot(
                    pane,
                    params.source,
                    params.format,
                    params.lines,
                );
                (snapshot, workspace_id, false, None)
            } else if let Some(hibernation) = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|ws| ws.terminal_id(pane_id))
                .and_then(|terminal_id| self.state.terminals.get(terminal_id))
                .and_then(|terminal| terminal.hibernation.as_ref())
            {
                let snapshot = crate::app::api_helpers::read_hibernated_snapshot(
                    hibernation,
                    params.source,
                    params.format,
                    params.lines,
                );
                (
                    snapshot,
                    self.public_workspace_id(ws_idx),
                    true,
                    Some(hibernation.since_unix_ms),
                )
            } else {
                return pane_not_found(id, &params.pane_id);
            };

        encode_success(
            id,
            ResponseResult::PaneRead {
                read: PaneReadResult {
                    pane_id: public_pane_id,
                    workspace_id,
                    tab_id: self.public_tab_id(ws_idx, tab_idx).unwrap(),
                    source: params.source,
                    format: params.format,
                    text: snapshot.text,
                    revision: 0,
                    truncated: snapshot.truncated,
                    hibernated,
                    hibernated_since_unix_ms,
                },
            },
        )
    }

    pub(super) fn handle_pane_history(&mut self, id: String, params: PaneHistoryParams) -> String {
        use base64::Engine;

        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some((pane, _)) = self.lookup_runtime(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Ok(page) = pane.history_page(&params.cursor, params.clamped_lines()) else {
            return encode_error(
                id,
                "history_cursor_expired",
                format!(
                    "history cursor for pane {} is no longer valid; resync with a fresh pane.stream keyframe",
                    params.pane_id
                ),
            );
        };
        encode_success(
            id,
            ResponseResult::PaneHistory {
                pane_id: public_pane_id,
                history_b64: base64::engine::general_purpose::STANDARD.encode(page.ansi),
                rows: page.rows,
                cursor: page.cursor,
            },
        )
    }

    pub(super) fn handle_pane_report_agent(
        &mut self,
        id: String,
        params: PaneReportAgentParams,
    ) -> String {
        self.drain_direct_input_meta_at_api_boundary();
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(agent_label) = normalize_reported_agent_label(&params.agent) else {
            return invalid_agent(id);
        };
        if let Err(message) = validate_optional_resume_argv(params.resume_argv.as_deref()) {
            return encode_error(id, "invalid_resume_argv", message);
        }
        let report_is_newer = self
            .pane_terminal(ws_idx, pane_id)
            .is_some_and(|terminal| terminal.hook_report_is_newer(&params.source, params.seq));
        let session_ref = crate::agent_resume::session_ref_from_report(
            &params.source,
            &agent_label,
            params.agent_session_id,
            params.agent_session_path,
        );
        self.handle_internal_event(crate::events::AppEvent::HookStateReported {
            pane_id,
            session_ref: session_ref.clone(),
            session_cursor: params.agent_session_cursor,
            process_pid: params.agent_process_pid,
            source: params.source.clone(),
            agent_label: agent_label.clone(),
            state: detect_state_from_api(params.state),
            message: params
                .message
                .as_deref()
                .map(crate::gram_redact::redact_agent_message),
            seq: params.seq,
            background_jobs: params.background_jobs,
            compacting: params.compacting,
            stop_reason: params.stop_reason,
            provider_wait: params
                .provider_wait
                .map(|reason| crate::terminal::ProviderWait {
                    reason,
                    reset_unix_ms: params.provider_reset_unix_ms,
                }),
            setup_required: params.setup_required.map(|setup| setup.reason),
            heartbeat: params.heartbeat,
        });
        #[cfg(unix)]
        self.reconcile_agent_control(ws_idx, pane_id);
        let applied =
            report_is_newer && self.session_report_applied(ws_idx, pane_id, session_ref.as_ref());
        self.report_agent_resume(
            id,
            ws_idx,
            pane_id,
            params.source,
            agent_label,
            params.seq.filter(|_| applied),
            applied.then_some(params.resume_argv).flatten(),
        )
    }

    pub(super) fn handle_pane_report_agent_session(
        &mut self,
        id: String,
        params: PaneReportAgentSessionParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(agent_label) = normalize_reported_agent_label(&params.agent) else {
            return invalid_agent(id);
        };
        if let Err(message) = validate_optional_resume_argv(params.resume_argv.as_deref()) {
            return encode_error(id, "invalid_resume_argv", message);
        }
        let report_is_newer = self
            .pane_terminal(ws_idx, pane_id)
            .is_some_and(|terminal| terminal.hook_report_is_newer(&params.source, params.seq));
        let session_ref = crate::agent_resume::session_ref_from_report(
            &params.source,
            &agent_label,
            params.agent_session_id,
            params.agent_session_path.clone(),
        );
        let session_path = crate::agent_resume::session_path_from_report(
            &params.source,
            &agent_label,
            params.agent_session_path,
        );
        // Use the App-level event wrapper, not the pure AppState dispatcher:
        // session-transfer completion/rollback is reconciled there after the
        // official integration report updates terminal ownership. Calling
        // `handle_internal_event` directly left real socket reports stuck in
        // AwaitingTarget/RollingBack even though the correct harness was live.
        self.handle_internal_event_with_render_impact(
            crate::events::AppEvent::AgentSessionReported {
                pane_id,
                session_ref: session_ref.clone(),
                session_path,
                session_cursor: params.agent_session_cursor,
                process_pid: params.agent_process_pid,
                source: params.source.clone(),
                agent_label: agent_label.clone(),
                seq: params.seq,
                session_start_source: crate::agent_resume::normalize_session_start_source(
                    params.session_start_source,
                ),
            },
        );
        #[cfg(unix)]
        self.reconcile_agent_control(ws_idx, pane_id);
        let applied =
            report_is_newer && self.session_report_applied(ws_idx, pane_id, session_ref.as_ref());
        self.report_agent_resume(
            id,
            ws_idx,
            pane_id,
            params.source,
            agent_label,
            params.seq.filter(|_| applied),
            applied.then_some(params.resume_argv).flatten(),
        )
    }

    /// A resume command belongs to the session it was reported with, so it is
    /// kept only when Herdr accepted that session.
    fn session_report_applied(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        session_ref: Option<&crate::agent_resume::AgentSessionRef>,
    ) -> bool {
        session_ref.is_none_or(|session_ref| {
            self.pane_terminal(ws_idx, pane_id)
                .is_some_and(|terminal| terminal.session_ref_is_current(session_ref))
        })
    }

    fn pane_terminal(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
    ) -> Option<&crate::terminal::TerminalState> {
        let pane = self.state.workspaces.get(ws_idx)?.pane_state(pane_id)?;
        self.state.terminals.get(&pane.attached_terminal_id)
    }

    fn report_agent_resume(
        &mut self,
        id: String,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        source: String,
        agent_label: String,
        seq: Option<u64>,
        resume_argv: Option<Vec<String>>,
    ) -> String {
        let Some(argv) = resume_argv else {
            return encode_success(id, ResponseResult::Ok {});
        };
        let can_record = self
            .pane_terminal(ws_idx, pane_id)
            .is_some_and(|terminal| terminal.can_record_reported_resume(&source, &agent_label));
        if !can_record {
            return encode_error(
                id,
                "resume_not_accepted",
                "resume_argv requires the reporter to hold the pane; report its state with pane.report_agent first",
            );
        }
        self.handle_internal_event(crate::events::AppEvent::AgentResumeReported {
            pane_id,
            source,
            agent_label,
            seq,
            argv,
        });
        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_report_metadata(
        &mut self,
        id: String,
        params: PaneReportMetadataParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let agent_label = match params.agent.as_deref() {
            Some(agent) => match normalize_reported_agent_label(agent) {
                Some(agent_label) => Some(agent_label),
                None => return invalid_agent(id),
            },
            None => None,
        };
        let source = match normalize_metadata_source(params.source) {
            Ok(source) => source,
            Err(message) => return encode_error(id, "invalid_metadata_source", message),
        };
        let raw_title_set = params.title.is_some();
        let raw_display_agent_set = params.display_agent.is_some();
        let raw_state_labels_set = !params.state_labels.is_empty();
        let tokens = if params.tokens.is_empty() {
            None
        } else {
            match normalize_metadata_tokens(params.tokens) {
                Ok(tokens) => Some(tokens),
                Err(message) => return encode_error(id, "invalid_metadata_token", message),
            }
        };
        let ttl = match normalize_metadata_ttl(params.ttl_ms) {
            Ok(ttl) => ttl,
            Err(message) => return encode_error(id, "invalid_metadata_ttl", message),
        };
        let title = normalize_presentation_text(params.title);
        let display_agent = normalize_presentation_text(params.display_agent);
        let applies_to_source = match params.applies_to_source {
            Some(applies_to_source) => match normalize_metadata_source(applies_to_source) {
                Ok(applies_to_source) => Some(applies_to_source),
                Err(message) => return encode_error(id, "invalid_metadata_source", message),
            },
            None => None,
        };
        let state_labels = match normalize_state_labels(params.state_labels) {
            Ok(labels) => labels,
            Err(status) => {
                return encode_error(
                    id,
                    "invalid_state_label",
                    format!("unknown state label: {status}"),
                );
            }
        };
        if raw_title_set && params.clear_title
            || raw_display_agent_set && params.clear_display_agent
            || raw_state_labels_set && params.clear_state_labels
        {
            return encode_error(
                id,
                "invalid_metadata_request",
                "cannot set and clear the same metadata field",
            );
        }
        if title.is_none()
            && display_agent.is_none()
            && state_labels.is_empty()
            && tokens.is_none()
            && !params.clear_title
            && !params.clear_display_agent
            && !params.clear_state_labels
        {
            return encode_error(
                id,
                "invalid_metadata_request",
                "missing metadata field to set or clear",
            );
        }
        let presentation_requested = title.is_some()
            || display_agent.is_some()
            || !state_labels.is_empty()
            || params.clear_title
            || params.clear_display_agent
            || params.clear_state_labels;
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|workspace| workspace.pane_state(pane_id))
            .map(|pane| pane.attached_terminal_id.clone())
        else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal) = self.state.terminals.get_mut(&terminal_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        if terminal.metadata_report_blocked_by_process_exit(
            &source,
            agent_label.as_deref(),
            applies_to_source.as_deref(),
        ) {
            return encode_success(id, ResponseResult::Ok {});
        }
        if !terminal.metadata_report_sequence_is_fresh(&source, params.seq) {
            return encode_success(id, ResponseResult::Ok {});
        }
        let metadata_agent = crate::terminal::TerminalState::metadata_report_agent(
            &source,
            agent_label.as_deref(),
            applies_to_source.as_deref(),
        );
        if let Some(tokens) = tokens.as_ref() {
            if terminal.metadata_tokens.key_count_after_patch(tokens)
                > MAX_METADATA_TOKEN_KEYS_PER_RESOURCE
            {
                return encode_error(
                    id,
                    "metadata_token_limit",
                    format!(
                        "pane metadata may contain at most {MAX_METADATA_TOKEN_KEYS_PER_RESOURCE} tokens"
                    ),
                );
            }
        }
        match terminal.accept_metadata_report(&source, params.seq, tokens.is_some(), metadata_agent)
        {
            Ok(true) => {}
            Ok(false) => return encode_success(id, ResponseResult::Ok {}),
            Err(()) => {
                return encode_error(
                    id,
                    "metadata_sequence_source_limit",
                    format!(
                        "pane metadata may track at most {} sequenced sources",
                        crate::metadata_tokens::MAX_SEQUENCE_SOURCES
                    ),
                );
            }
        }
        let token_changed = tokens.is_some_and(|tokens| {
            let changed = terminal
                .metadata_tokens
                .patch(tokens, ttl, std::time::Instant::now());
            if changed {
                terminal.revision = terminal.revision.saturating_add(1);
            }
            changed
        });

        if presentation_requested {
            self.handle_internal_event(crate::events::AppEvent::HookMetadataReported {
                pane_id,
                source,
                agent_label,
                applies_to_source,
                title,
                display_agent,
                state_labels,
                clear_title: params.clear_title,
                clear_display_agent: params.clear_display_agent,
                clear_state_labels: params.clear_state_labels,
                seq: None,
                ttl,
            });
        }
        if token_changed {
            self.sync_agent_metadata_deadline();
            self.emit_pane_updated(ws_idx, pane_id);
        }

        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_clear_agent_authority(
        &mut self,
        id: String,
        params: PaneClearAgentAuthorityParams,
    ) -> String {
        let Some((_ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        self.handle_internal_event(crate::events::AppEvent::HookAuthorityCleared {
            pane_id,
            source: params.source,
            seq: params.seq,
        });

        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_release_agent(
        &mut self,
        id: String,
        params: PaneReleaseAgentParams,
    ) -> String {
        let Some((_ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(agent_label) = normalize_reported_agent_label(&params.agent) else {
            return invalid_agent(id);
        };
        self.handle_internal_event(crate::events::AppEvent::HookAgentReleased {
            pane_id,
            source: params.source,
            known_agent: crate::detect::parse_agent_label(&agent_label),
            agent_label,
            seq: params.seq,
        });

        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_report_agent_heartbeat(
        &mut self,
        id: String,
        params: crate::api::schema::PaneReportAgentHeartbeatParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(terminal) = self.state.workspaces[ws_idx]
            .terminal_id(pane_id)
            .and_then(|id| self.state.terminals.get_mut(id))
        else {
            return pane_not_found(id, &params.pane_id);
        };
        terminal.report_heartbeat(&params, crate::app::actions::current_unix_ms());
        encode_success(id, ResponseResult::Ok {})
    }

    /// `pane.report_agent_prompt`: advance the pane's prompt log
    /// ([`crate::persist::prompt_log::PromptLog::advance_consumed`]) when the
    /// integration holding the pane's hook authority saw a user prompt enter
    /// the running conversation. The request id tells a new report from a
    /// transport retry. A report from any other source changes nothing, so a
    /// stale or foreign integration cannot close prompts.
    pub(super) fn handle_pane_report_agent_prompt(
        &mut self,
        id: String,
        params: PaneReportAgentPromptParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(agent_label) = normalize_reported_agent_label(&params.agent) else {
            return invalid_agent(id);
        };
        let Some(terminal) = self.pane_terminal(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let holds_authority = terminal.hook_authority.as_ref().is_some_and(|authority| {
            authority.source == params.source && authority.agent_label == agent_label
        });
        if !holds_authority {
            tracing::debug!(
                pane_id = %params.pane_id,
                source = %params.source,
                "ignoring agent prompt report from a source without the pane's hook authority"
            );
            return encode_success(id, ResponseResult::Ok {});
        }
        let terminal_id = terminal.id.as_str().to_owned();
        self.state.prompt_log.advance_consumed(
            &terminal_id,
            &id,
            params.text.as_deref(),
            params
                .reply
                .as_deref()
                .map(crate::gram_redact::redact_agent_message)
                .as_deref(),
            crate::app::actions::current_unix_ms(),
        );
        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_send_text(
        &mut self,
        id: String,
        params: PaneSendTextParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        if params.bracketed && !runtime.bracketed_paste_enabled() {
            return encode_error(
                id,
                "bracketed_paste_unavailable",
                format!(
                    "the program in pane {} has not turned on bracketed paste; nothing was written",
                    params.pane_id
                ),
            );
        }
        let composer_baseline = runtime.detection_content_seq();
        let runtime_epoch = runtime.epoch();
        // Control bytes inside a paste are pasted text, not keys.
        let aborts_turn =
            !params.bracketed && super::super::api_helpers::api_text_aborts_turn(&params.text);
        let wrote_input = !params.text.is_empty();
        let bytes = if params.bracketed {
            Bytes::from(super::super::api_helpers::bracketed_paste(&params.text))
        } else {
            Bytes::from(params.text)
        };
        let terminal_id = self.pane_terminal_id(ws_idx, pane_id);
        let (pending_attribution, hook) = if !bytes.is_empty() {
            if let Some(terminal_id) = terminal_id {
                let (pending, hook) = crate::app::creation::PendingByteZeroAttribution::new(
                    std::sync::Arc::clone(&self.byte_zero_attribution_queue),
                    self.event_tx.clone(),
                    crate::app::creation::OrdinaryInputAttribution {
                        terminal_id,
                        runtime_epoch,
                        composer_write: Some((
                            crate::terminal::ComposerInputSource::Api,
                            composer_baseline,
                            true,
                            false,
                        )),
                        origins: crate::app::creation::TurnOriginSummary::from_origin(
                            wrote_input
                                .then(|| crate::app::creation::input_origin(params.input_source)),
                        ),
                    },
                );
                (Some(pending), Some(hook))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        if let Err(err) = runtime.try_send_bytes_with_hook(bytes, hook) {
            return encode_error(id, "pane_send_failed", err.to_string());
        }
        if let Some(pending) = pending_attribution {
            pending.finish(self);
        }
        if aborts_turn {
            let terminal_id = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|workspace| workspace.terminal_id(pane_id))
                .cloned();
            if let Some(terminal) = terminal_id
                .as_ref()
                .and_then(|terminal_id| self.state.terminals.get_mut(terminal_id))
            {
                terminal.mark_turn_aborted();
            }
        }

        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_send_input(
        &mut self,
        id: String,
        params: PaneSendInputParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let composer_baseline = runtime.detection_content_seq();
        let runtime_epoch = runtime.epoch();
        let aborts_turn = super::super::api_helpers::api_text_aborts_turn(&params.text)
            || super::super::api_helpers::api_keys_abort_turn(&params.keys);
        let bytes = match super::super::api_helpers::encode_api_input(
            runtime,
            &params.text,
            &params.keys,
        ) {
            Ok(bytes) => bytes,
            Err(key) => return encode_error(id, "invalid_key", format!("unsupported key {key}")),
        };
        if let Err(err) = runtime.validate_input_submission(&bytes) {
            return encode_error(id, "pane_send_failed", err.to_string());
        }
        let wrote_input = !bytes.is_empty();
        let create_if_absent = !params.text.is_empty();
        let terminal_id = self.pane_terminal_id(ws_idx, pane_id);
        let (pending_attribution, hook) = if wrote_input {
            if let Some(terminal_id) = terminal_id {
                let (pending, hook) = crate::app::creation::PendingByteZeroAttribution::new(
                    std::sync::Arc::clone(&self.byte_zero_attribution_queue),
                    self.event_tx.clone(),
                    crate::app::creation::OrdinaryInputAttribution {
                        terminal_id,
                        runtime_epoch,
                        composer_write: Some((
                            crate::terminal::ComposerInputSource::Api,
                            composer_baseline,
                            create_if_absent,
                            false,
                        )),
                        origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                            crate::app::creation::input_origin(params.input_source),
                        )),
                    },
                );
                (Some(pending), Some(hook))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        if let Err(err) = runtime.try_send_bytes_with_hook(Bytes::from(bytes), hook) {
            return encode_error(id, "pane_send_failed", err.to_string());
        }
        if let Some(pending) = pending_attribution {
            pending.finish(self);
        }
        if aborts_turn {
            let terminal_id = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|workspace| workspace.terminal_id(pane_id))
                .cloned();
            if let Some(terminal) = terminal_id
                .as_ref()
                .and_then(|terminal_id| self.state.terminals.get_mut(terminal_id))
            {
                terminal.mark_turn_aborted();
            }
        }

        encode_success(id, ResponseResult::Ok {})
    }

    pub(super) fn handle_pane_close(&mut self, id: String, target: PaneTarget) -> String {
        match self.close_pane(id.clone(), &target) {
            Ok(()) => encode_success(id, ResponseResult::Ok {}),
            Err(response) => response,
        }
    }

    /// Close a pane; `Err` carries the encoded error response.
    pub(super) fn close_pane(&mut self, id: String, target: &PaneTarget) -> Result<(), String> {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&target.pane_id) else {
            return Err(pane_not_found(id, &target.pane_id));
        };
        let Some(public_pane_id) = self.public_pane_id(ws_idx, pane_id) else {
            return Err(pane_not_found(id, &target.pane_id));
        };
        let workspace_id = self.public_workspace_id(ws_idx);
        let layout_update_target = self.layout_update_target_after_pane_removal(ws_idx, pane_id);
        if self.state.close_pane_would_close_workspace(ws_idx, pane_id) {
            self.require_restored_group_close_ready(
                &id,
                &self.state.workspace_close_indices(ws_idx),
            )?;
            if self.state.confirm_implicit_worktree_group_close(ws_idx) {
                return Err(encode_error(
                    id,
                    "confirmation_required",
                    "closing this pane would close a worktree group",
                ));
            }
        }
        let workspace_snapshot = self.workspace_info(ws_idx);
        let terminal_id = self.state.terminal_id_for_pane(ws_idx, pane_id);
        let should_close_workspace = {
            let Some(ws) = self.state.workspaces.get_mut(ws_idx) else {
                return Err(pane_not_found(id, &target.pane_id));
            };
            ws.close_pane(pane_id)
        };
        self.state
            .cleanup_removed_panes([(pane_id, Some(public_pane_id.clone()))]);
        if should_close_workspace {
            self.state.selected = ws_idx;
            self.state.close_selected_workspace();
            self.shutdown_detached_terminal_runtimes();
            self.emit_event(EventEnvelope {
                event: EventKind::PaneClosed,
                data: EventData::PaneClosed {
                    pane_id: public_pane_id,
                    workspace_id: workspace_id.clone(),
                },
            });
            self.emit_event(EventEnvelope {
                event: EventKind::WorkspaceClosed,
                data: EventData::WorkspaceClosed {
                    workspace_id,
                    workspace: Some(workspace_snapshot),
                },
            });
        } else {
            self.state.remove_unattached_terminal_ids(terminal_id);
            self.shutdown_detached_terminal_runtimes();
            self.schedule_session_save();
            self.emit_event(EventEnvelope {
                event: EventKind::PaneClosed,
                data: EventData::PaneClosed {
                    pane_id: public_pane_id,
                    workspace_id,
                },
            });
            if let Some((ws_idx, tab_idx)) = layout_update_target {
                self.emit_layout_updated_event(ws_idx, tab_idx);
            }
        }

        Ok(())
    }

    pub(super) fn handle_pane_send_keys(
        &mut self,
        id: String,
        params: PaneSendKeysParams,
    ) -> String {
        let Some((ws_idx, pane_id)) = self.parse_pane_id(&params.pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) else {
            return pane_not_found(id, &params.pane_id);
        };
        let composer_baseline = runtime.detection_content_seq();
        let encoded_keys = match encode_api_keys(runtime, &params.keys) {
            Ok(encoded_keys) => encoded_keys,
            Err(key) => return encode_error(id, "invalid_key", format!("unsupported key {key}")),
        };
        // Attribution follows the keys the pane accepted: none for a request
        // that wrote nothing, and the accepted ones even when a later key fails.
        let terminal_id = self.pane_terminal_id(ws_idx, pane_id);
        let origin = crate::app::creation::input_origin(params.input_source);
        let mut accepted = Vec::new();
        let mut send_error = None;
        let attribution_queue = std::sync::Arc::clone(&self.byte_zero_attribution_queue);
        let event_tx = self.event_tx.clone();
        if let Some(runtime) = self.lookup_runtime_sender(ws_idx, pane_id) {
            let runtime_epoch = runtime.epoch();
            for bytes in encoded_keys.into_iter().filter(|bytes| !bytes.is_empty()) {
                let (pending, hook) = if let Some(terminal_id) = terminal_id.as_ref() {
                    let (pending, hook) = crate::app::creation::PendingByteZeroAttribution::new(
                        std::sync::Arc::clone(&attribution_queue),
                        event_tx.clone(),
                        crate::app::creation::OrdinaryInputAttribution {
                            terminal_id: terminal_id.clone(),
                            runtime_epoch,
                            composer_write: Some((
                                crate::terminal::ComposerInputSource::Api,
                                composer_baseline,
                                false,
                                false,
                            )),
                            origins: crate::app::creation::TurnOriginSummary::from_origin(Some(
                                origin,
                            )),
                        },
                    );
                    (Some(pending), Some(hook))
                } else {
                    (None, None)
                };
                if let Err(err) = runtime.try_send_bytes_with_hook(Bytes::from(bytes), hook) {
                    send_error = Some(err);
                    break;
                }
                if let Some(pending) = pending {
                    accepted.push(pending);
                }
            }
        } else {
            return pane_not_found(id, &params.pane_id);
        }
        for pending in accepted {
            pending.finish(self);
        }
        if let Some(err) = send_error {
            return encode_error(id, "pane_send_failed", err.to_string());
        }
        if super::super::api_helpers::api_keys_abort_turn(&params.keys) {
            let terminal_id = self
                .state
                .workspaces
                .get(ws_idx)
                .and_then(|workspace| workspace.terminal_id(pane_id))
                .cloned();
            if let Some(terminal) = terminal_id
                .as_ref()
                .and_then(|terminal_id| self.state.terminals.get_mut(terminal_id))
            {
                terminal.mark_turn_aborted();
            }
        }

        encode_success(id, ResponseResult::Ok {})
    }
}

fn normalize_presentation_text(value: Option<String>) -> Option<String> {
    let trimmed = value?.trim().to_string();
    let normalized: String = trimmed
        .chars()
        .filter(|ch| !ch.is_control())
        .take(80)
        .collect();
    (!normalized.trim().is_empty()).then(|| normalized.trim().to_string())
}

fn normalize_state_labels(
    labels: std::collections::HashMap<String, String>,
) -> Result<std::collections::HashMap<String, String>, String> {
    labels
        .into_iter()
        .map(|(status, label)| {
            let status = status.trim().to_ascii_lowercase();
            if !matches!(
                status.as_str(),
                "idle" | "working" | "blocked" | "done" | "unknown"
            ) {
                return Err(status);
            }
            Ok(normalize_presentation_text(Some(label)).map(|label| (status, label)))
        })
        .filter_map(Result::transpose)
        .collect()
}

/// Why clients can't be asked to open this, `None` for http or https with a host,
/// on one line, reading the way it is written. Joiners are allowed: Persian and
/// Indic words in a path need them.
fn web_address_problem(url: &str) -> Option<&'static str> {
    if url.len() > 4096 {
        return Some("url must not be longer than 4096 bytes");
    }
    let hidden = url.contains(|c: char| {
        c.is_whitespace()
            || c.is_control()
            || (crate::app::tab_bar_status::is_unicode_format_control(c)
                && !matches!(c, '\u{200c}' | '\u{200d}'))
    });
    (hidden || crate::api::web_address::host(url).is_none()).then_some(
        "url must be an http or https address with a host and no spaces or hidden characters",
    )
}

fn pane_not_found(id: String, pane_id: &str) -> String {
    encode_error(id, "pane_not_found", format!("pane {pane_id} not found"))
}

impl App {
    fn resolve_optional_pane(&self, pane_id: Option<&str>) -> Option<(usize, PaneId)> {
        match pane_id {
            Some(pane_id) => self.parse_pane_id(pane_id),
            None => {
                let ws_idx = self.state.active?;
                let pane_id = self.state.workspaces.get(ws_idx)?.focused_pane_id()?;
                Some((ws_idx, pane_id))
            }
        }
    }

    fn resolve_swap_source(&self, pane_id: Option<&str>) -> Option<(usize, PaneId)> {
        self.resolve_optional_pane(pane_id)
    }

    fn directional_pane_target(
        &self,
        ws_idx: usize,
        tab_idx: usize,
        source_pane_id: PaneId,
        direction: PaneDirection,
    ) -> Option<PaneId> {
        let tab = self.state.workspaces.get(ws_idx)?.tabs.get(tab_idx)?;
        let panes = tab.layout.panes(self.state.view.terminal_area);
        let source = panes.iter().find(|pane| pane.id == source_pane_id)?;
        find_in_direction(source, direction.into(), &panes)
    }

    pub(super) fn pane_layout_snapshot(
        &self,
        ws_idx: usize,
        tab_idx: usize,
    ) -> Option<PaneLayoutSnapshot> {
        let ws = self.state.workspaces.get(ws_idx)?;
        let tab = ws.tabs.get(tab_idx)?;
        let area = self.state.view.terminal_area;
        let focused_pane_id = self.public_pane_id(ws_idx, tab.layout.focused())?;
        let panes = crate::ui::apply_pane_chrome(
            tab.layout.panes(area),
            self.state.pane_borders,
            self.state.pane_gaps,
            self.state.pane_outer_borders,
        )
        .into_iter()
        .filter_map(|pane| {
            Some(PaneLayoutPane {
                pane_id: self.public_pane_id(ws_idx, pane.id)?,
                focused: pane.is_focused,
                rect: pane.rect.into(),
            })
        })
        .collect();
        let splits = tab
            .layout
            .splits(area)
            .into_iter()
            .enumerate()
            .map(|(idx, split)| PaneLayoutSplit {
                id: split_path_id(idx, &split.path),
                direction: match split.direction {
                    ratatui::layout::Direction::Horizontal => {
                        crate::api::schema::SplitDirection::Right
                    }
                    ratatui::layout::Direction::Vertical => {
                        crate::api::schema::SplitDirection::Down
                    }
                },
                ratio: split.ratio,
                rect: split.area.into(),
            })
            .collect();

        Some(PaneLayoutSnapshot {
            workspace_id: self.public_workspace_id(ws_idx),
            tab_id: self.public_tab_id(ws_idx, tab_idx)?,
            zoomed: tab.zoomed,
            area: area.into(),
            focused_pane_id,
            panes,
            splits,
        })
    }

    pub(crate) fn emit_layout_updated_event(&mut self, ws_idx: usize, tab_idx: usize) {
        if let Some(layout) = self.pane_layout_snapshot(ws_idx, tab_idx) {
            self.emit_layout_updated_snapshot(layout);
        }
    }

    pub(super) fn emit_layout_updated_snapshot(&mut self, layout: PaneLayoutSnapshot) {
        self.emit_event(EventEnvelope {
            event: EventKind::LayoutUpdated,
            data: EventData::LayoutUpdated { layout },
        });
    }

    pub(crate) fn layout_update_target_after_pane_removal(
        &self,
        ws_idx: usize,
        pane_id: PaneId,
    ) -> Option<(usize, usize)> {
        let tab_idx = self
            .state
            .workspaces
            .get(ws_idx)?
            .find_tab_index_for_pane(pane_id)?;
        let pane_count = self
            .state
            .workspaces
            .get(ws_idx)?
            .tabs
            .get(tab_idx)?
            .layout
            .pane_count();
        (pane_count > 1).then_some((ws_idx, tab_idx))
    }
}

impl From<PaneDirection> for NavDirection {
    fn from(direction: PaneDirection) -> Self {
        match direction {
            PaneDirection::Left => NavDirection::Left,
            PaneDirection::Right => NavDirection::Right,
            PaneDirection::Up => NavDirection::Up,
            PaneDirection::Down => NavDirection::Down,
        }
    }
}

enum ResolvedPaneMoveDestination {
    ExistingTab {
        tab_id: String,
        target_pane_id: PaneId,
        split: crate::api::schema::SplitDirection,
        ratio: f32,
        cross_workspace: bool,
    },
    NewTab {
        workspace_id: String,
        label: Option<String>,
    },
    NewWorkspace {
        label: Option<String>,
        tab_label: Option<String>,
    },
}

struct PaneMoveRecoveryContext {
    source_ws_idx: usize,
    previous_workspace_id: String,
    previous_workspace_label: Option<String>,
    previous_tab_label: Option<String>,
    previous_worktree_space: Option<crate::workspace::WorktreeSpaceMembership>,
    identity_cwd: std::path::PathBuf,
}

fn encode_unchanged_pane_move(
    id: String,
    reason: PaneMoveReason,
    previous_pane_id: String,
    previous_workspace_id: String,
    previous_tab_id: String,
    pane: PaneInfo,
    source_layout: Option<PaneLayoutSnapshot>,
    target_layout: PaneLayoutSnapshot,
) -> String {
    let focused_pane_id = target_layout.focused_pane_id.clone();
    encode_success(
        id,
        ResponseResult::PaneMove {
            move_result: PaneMoveResult {
                changed: false,
                reason: Some(reason),
                previous_pane_id,
                previous_workspace_id,
                previous_tab_id,
                pane: Box::new(pane),
                source_layout: source_layout.map(Box::new),
                target_layout: Box::new(target_layout),
                created_workspace: None,
                created_tab: None,
                closed_workspace_id: None,
                closed_tab_id: None,
                focused_pane_id,
            },
        },
    )
}

fn split_direction_to_layout(
    direction: crate::api::schema::SplitDirection,
) -> ratatui::layout::Direction {
    match direction {
        crate::api::schema::SplitDirection::Right => ratatui::layout::Direction::Horizontal,
        crate::api::schema::SplitDirection::Down => ratatui::layout::Direction::Vertical,
    }
}

impl From<ratatui::layout::Rect> for PaneLayoutRect {
    fn from(rect: ratatui::layout::Rect) -> Self {
        Self {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: rect.height,
        }
    }
}

fn split_path_id(idx: usize, path: &[bool]) -> String {
    if path.is_empty() {
        return format!("split_{idx}_root");
    }
    let path = path
        .iter()
        .map(|right| if *right { "1" } else { "0" })
        .collect::<Vec<_>>()
        .join("");
    format!("split_{idx}_{path}")
}

fn invalid_agent(id: String) -> String {
    encode_error(id, "invalid_agent", "agent label must not be empty")
}

fn validate_optional_resume_argv(argv: Option<&[String]>) -> Result<(), String> {
    argv.map_or(Ok(()), crate::agent_resume::validate_resume_argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::schema::{ErrorResponse, SplitDirection, SuccessResponse},
        config::Config,
        detect::{Agent, AgentState},
        workspace::Workspace,
    };

    fn app_with_test_workspace() -> (App, String) {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![Workspace::test_new("metadata")];
        app.state.ensure_test_terminals();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        (app, public_pane_id)
    }

    #[test]
    fn pane_report_agent_refreshes_omp_runtime_proof_under_the_state_sequence_gate() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let session_path = std::env::current_dir()
            .unwrap()
            .join("omp-runtime-proof.jsonl")
            .display()
            .to_string();
        let session_ref = crate::agent_resume::AgentSessionRef::path(session_path.clone()).unwrap();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: session_ref.clone(),
            });
            terminal.set_reported_agent_session_runtime(
                "herdr:omp",
                "omp",
                &session_ref,
                Some("stale-leaf".into()),
                Some(41),
            );
        }

        let report =
            |seq: u64, cursor: Option<&str>, process_pid: Option<u32>| PaneReportAgentParams {
                pane_id: public_pane_id.clone(),
                source: "herdr:omp".into(),
                agent: "omp".into(),
                state: crate::api::schema::PaneAgentState::Idle,
                message: None,
                seq: Some(seq),
                agent_session_id: None,
                agent_session_path: Some(session_path.clone()),
                agent_session_cursor: cursor.map(str::to_string),
                agent_process_pid: process_pid,
                resume_argv: None,
                background_jobs: None,
                compacting: None,
                stop_reason: None,
                provider_wait: None,
                setup_required: None,
                provider_reset_unix_ms: None,
                heartbeat: false,
            };

        let response = app
            .handle_pane_report_agent("fresh".into(), report(10, Some("selected-leaf"), Some(42)));
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        let runtime = app.state.terminals[&terminal_id]
            .reported_agent_session_runtime_for("herdr:omp", "omp", &session_ref)
            .unwrap();
        assert_eq!(runtime.cursor.as_deref(), Some("selected-leaf"));
        assert_eq!(runtime.process_pid, Some(42));

        let response =
            app.handle_pane_report_agent("stale".into(), report(9, Some("stale-again"), Some(43)));
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        let runtime = app.state.terminals[&terminal_id]
            .reported_agent_session_runtime_for("herdr:omp", "omp", &session_ref)
            .unwrap();
        assert_eq!(runtime.cursor.as_deref(), Some("selected-leaf"));
        assert_eq!(runtime.process_pid, Some(42));

        let response =
            app.handle_pane_report_agent("missing-cursor".into(), report(11, None, Some(42)));
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        let runtime = app.state.terminals[&terminal_id]
            .reported_agent_session_runtime_for("herdr:omp", "omp", &session_ref)
            .unwrap();
        assert_eq!(runtime.cursor, None);
        assert_eq!(runtime.process_pid, Some(42));
    }

    #[test]
    fn pane_report_agent_params_parse_with_and_without_background_jobs() {
        let base = serde_json::json!({
            "pane_id": "w1:p1",
            "source": "herdr:omp",
            "agent": "omp",
            "state": "idle",
        });
        let without: PaneReportAgentParams = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(without.background_jobs, None);

        let mut with = base;
        with["background_jobs"] = serde_json::json!(3);
        let with: PaneReportAgentParams = serde_json::from_value(with).unwrap();
        assert_eq!(with.background_jobs, Some(3));
    }

    #[test]
    fn omp_heartbeat_tracks_the_reporter_not_the_age_of_the_turn() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        let path = std::env::current_dir().unwrap().join("omp-pulse.jsonl");
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(path.display().to_string())
                .unwrap(),
        });
        let report = |seq: u64, heartbeat: bool| {
            let mut params = serde_json::json!({
                "pane_id": public_pane_id, "source": "herdr:omp", "agent": "omp",
                "state": "idle", "seq": seq, "agent_session_path": path,
                "stop_reason": "usage_limit", "background_jobs": 2,
            });
            if heartbeat {
                params["heartbeat"] = true.into();
            }
            serde_json::from_value(params).unwrap()
        };
        let snapshots = |app: &App| {
            [
                serde_json::to_value(app.pane_info(0, pane_id).unwrap()).unwrap(),
                serde_json::to_value(app.listed_agent_info(0, pane_id).unwrap()).unwrap(),
            ]
        };
        app.handle_pane_report_agent("old".into(), report(1, false));
        for snapshot in snapshots(&app) {
            assert!(snapshot.get("state_stale").is_none());
        }
        app.handle_pane_report_agent("new".into(), report(2, true));
        let fresh = snapshots(&app);
        for snapshot in &fresh {
            assert_eq!(snapshot["state_stale"], false);
            assert_eq!(snapshot["stop_reason"], "usage_limit");
        }

        let pulse = |app: &mut App, state_seq: u64, seq: u64, source: &str| {
            let request = serde_json::from_value(serde_json::json!({
                "id": format!("pulse-{seq}"), "method": "pane.report_agent_heartbeat",
                "params": {"pane_id": public_pane_id, "source": source, "agent": "omp",
                           "state_seq": state_seq, "seq": seq},
            }))
            .unwrap();
            let _: SuccessResponse =
                serde_json::from_str(&app.handle_api_request(request)).unwrap();
        };
        pulse(&mut app, 2, 3, "herdr:omp");
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.report_heartbeat(
            &crate::api::schema::PaneReportAgentHeartbeatParams {
                pane_id: public_pane_id.clone(),
                source: "herdr:omp".into(),
                agent: "omp".into(),
                state_seq: 2,
                seq: 4,
            },
            1,
        );
        assert_eq!(terminal.state_stale(|| 180_000), Some(false));
        assert_eq!(terminal.state_stale(|| 180_001), Some(true));
        pulse(&mut app, 2, 4, "herdr:omp"); // duplicate
        pulse(&mut app, 1, 5, "herdr:omp"); // superseded state
        pulse(&mut app, 2, 5, "herdr:pi");
        app.handle_pane_report_agent("late".into(), report(1, true));
        for snapshot in snapshots(&app) {
            assert_eq!(snapshot["state_stale"], true);
        }
        pulse(&mut app, 2, 6, "herdr:omp");
        assert_eq!(snapshots(&app), fresh);
        assert_eq!(
            app.state.terminals[&terminal_id].reported_background_jobs,
            Some(2)
        );

        app.handle_pane_report_agent("legacy".into(), report(7, false));
        pulse(&mut app, 2, 8, "herdr:omp");
        for snapshot in snapshots(&app) {
            assert!(snapshot.get("state_stale").is_none());
        }
    }

    #[test]
    fn pi_heartbeat_requires_an_opted_in_state() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
        let path = std::env::current_dir().unwrap().join("pi-pulse.jsonl");
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:pi".into(),
            agent: "pi".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(path.display().to_string())
                .unwrap(),
        });
        for (seq, heartbeat) in [(1, true), (2, false)] {
            let params = serde_json::from_value(serde_json::json!({
                "pane_id": public_pane_id, "source": "herdr:pi", "agent": "pi",
                "state": "idle", "seq": seq, "agent_session_path": path, "heartbeat": heartbeat,
            }))
            .unwrap();
            app.handle_pane_report_agent(format!("pi-{seq}"), params);
            assert_eq!(
                app.pane_info(0, pane_id).unwrap().state_stale,
                heartbeat.then_some(false)
            );
        }
    }

    #[test]
    fn pane_report_agent_keeps_only_the_newest_reports_background_job_count() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let session_path = std::env::current_dir()
            .unwrap()
            .join("omp-background-jobs.jsonl")
            .display()
            .to_string();
        {
            let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(session_path.clone())
                    .unwrap(),
            });
        }
        let report = |seq: u64, background_jobs: Option<u32>| PaneReportAgentParams {
            pane_id: public_pane_id.clone(),
            source: "herdr:omp".into(),
            agent: "omp".into(),
            state: crate::api::schema::PaneAgentState::Idle,
            message: None,
            seq: Some(seq),
            agent_session_id: None,
            agent_session_path: Some(session_path.clone()),
            agent_session_cursor: None,
            agent_process_pid: None,
            resume_argv: None,
            background_jobs,
            compacting: None,
            stop_reason: None,
            provider_wait: None,
            setup_required: None,
            provider_reset_unix_ms: None,
            heartbeat: false,
        };
        let jobs = |app: &App| app.state.terminals[&terminal_id].reported_background_jobs;

        let response = app.handle_pane_report_agent("jobs".into(), report(10, Some(2)));
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(jobs(&app), Some(2));

        // A stale report is refused with its count.
        let response = app.handle_pane_report_agent("stale".into(), report(9, Some(0)));
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(jobs(&app), Some(2));

        // A report that carries no count leaves none, not the old one.
        let response = app.handle_pane_report_agent("uncounted".into(), report(11, None));
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(jobs(&app), None);
    }

    #[test]
    fn a_reported_message_keeps_its_reason_and_hides_its_secrets() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // Invented, and built here so that no key-like literal is in the source.
        let secret = "Zx9".repeat(12);
        let letters = "QaZwSxEdCr".repeat(4)[..34].to_owned();
        let pem = |edge: &str| format!("-----{edge} {} KEY-----", "PRIVATE");
        let key_file = format!("{}\nabc/def+ghi/jkl\n{}", pem("BEGIN"), pem("END"));
        let uuid = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
        let commit = "6fda7166".repeat(5);
        let lowercase = "4k2m9x8v".repeat(6);
        let hides = |message: &str, secrets: &[&str]| {
            let shown = secrets.iter().fold(message.to_owned(), |shown, secret| {
                shown.replace(secret, "[redacted]")
            });
            (message.to_owned(), shown)
        };
        let hidden = [
            // Keys and logins in no labelled place.
            hides(&format!("400 unknown account {secret}"), &[&secret]),
            hides(&format!("bad key csk-{lowercase}"), &[&lowercase]),
            hides(
                "session 01JGK3Q8ZV5W7X9Y2B4D6F8H0M saved",
                &["01JGK3Q8ZV5W7X9Y2B4D6F8H0M"],
            ),
            hides(
                &format!("403 for https://me:{secret}@proxy.test/v1?key={secret}&alt=sse"),
                &[&format!("me:{secret}"), &secret],
            ),
            (
                format!("400 bad key hf_{letters}"),
                "400 bad key [redacted credential, 37 chars]".to_owned(),
            ),
            (
                format!("400 bad key ya29.a0Af-{secret}"),
                "400 bad key [redacted credential, 46 chars]".to_owned(),
            ),
            (
                format!("cannot load {key_file} here"),
                format!(
                    "cannot load [redacted private key, {} chars] here",
                    key_file.len()
                ),
            ),
            // Behind a label that is one name, "API key", "secret" or "password".
            hides(
                &format!("401 Incorrect API key provided: sk-proj-{secret}"),
                &[&format!("sk-proj-{secret}")],
            ),
            hides("login failed: password=hunter2, retry", &["hunter2"]),
            hides("unknown key: password=hunter", &["hunter"]),
            hides(
                r#"refused {"secret_access_key": "abc/DEF+ghi/jkl"}"#,
                &["abc/DEF+ghi/jkl"],
            ),
            hides(&format!("invalid api key: {uuid}"), &[uuid]),
            hides(&format!("Your API key:\n{uuid}"), &[uuid]),
            hides("API key: horse", &["horse"]),
            hides("Password:\nhunter2", &["hunter2"]),
            hides("Password:\n```\nhunter2\n```", &["hunter2"]),
            hides("SECRET_KEY=correcthorsebattery", &["correcthorsebattery"]),
            hides("private_key: correct-horse-battery", &["correct-horse-battery"]),
            hides(&format!("refresh_token={}", &letters[..20]), &[&letters[..20]]),
            hides(
                "auth-token: horse, sessionKey=horse, signing key: abc-def-123, encryption_key=horse",
                &["horse", "abc-def-123"],
            ),
            hides(&format!("SECRET_KEY_BASE={commit}"), &[&commit]),
            hides("API_KEY_PROD=abc-def-123", &["abc-def-123"]),
            // The same labels in Markdown and code.
            hides("**Password:** hunter2", &["hunter2"]),
            hides("**Password:**\nhunter2", &["hunter2"]),
            hides("**API key**: abc-def-123", &["abc-def-123"]),
            hides("`API_KEY`: `abc-def-123`", &["abc-def-123"]),
            hides("Password: `correct horse battery`", &["correct horse battery"]),
            hides(r#"password := "hunter2""#, &["hunter2"]),
            hides(r#"secret => "hunter2""#, &["hunter2"]),
            hides("password => hunter2", &["hunter2"]),
            hides(
                r#"SECRET_KEY = "correct horse battery", retry"#,
                &["correct horse battery"],
            ),
            hides(r#"password = "correct\" horse", retry"#, &[r#"correct\" horse"#]),
            hides("password: 'correct horse battery'", &["correct horse battery"]),
            // Behind the same words with a space.
            hides("Private key: hunter2", &["hunter2"]),
            hides("Secret key: s3cr3t", &["s3cr3t"]),
            hides("Secret key: correct-horse-battery", &["correct-horse-battery"]),
            hides("Access token = hunter", &["hunter"]),
            hides(
                r#""access token": "correct horse battery""#,
                &["correct horse battery"],
            ),
            hides(&format!("Refresh token: {}", &letters[..26]), &[&letters[..26]]),
            hides("Access token:\nabc12", &["abc12"]),
            // Behind any other "key" or "token".
            hides(&format!("token: QaZw-{}", &letters[4..]), &[&format!("QaZw-{}", &letters[4..])]),
            hides(r#""token": "abc-def-123 expires soon""#, &["abc-def-123"]),
            // Behind a scheme.
            hides("401 Authorization: Bearer abc-def-123", &["abc-def-123"]),
            hides("401 Authorization: Bearer Xk29dkqmslwo", &["Xk29dkqmslwo"]),
            hides("Authorization: Basic dXNlcjpwYXNz", &["dXNlcjpwYXNz"]),
            hides("X-Api-Key: Basic dXNlcjpwYXNz", &["dXNlcjpwYXNz"]),
            hides("Invalid token: Bearer abc-def-123", &["abc-def-123"]),
            hides(&format!(r#"401 {{"token":"Bearer {commit}"}}"#), &[&commit]),
            hides(&format!("Invalid token: Bearer {}", &letters[..20]), &[&letters[..20]]),
            hides(
                "sent Bearer abcdef0123456789 and `Basic dXNlcjpwYXNz`",
                &["abcdef0123456789", "dXNlcjpwYXNz`"],
            ),
            hides(&format!("sent Bearer {}", &letters[..20]), &[&letters[..20]]),
            hides(&format!("**Authorization:** Bearer {}", &letters[..10]), &[&letters[..10]]),
            hides(
                &format!("Invalid token:\nAuthorization: Bearer {}", &letters[..10]),
                &[&letters[..10]],
            ),
            hides(
                &format!("Invalid token:\nAuthorization: Basic {}", &letters[..10]),
                &[&letters[..10]],
            ),
            // In a link behind a label.
            hides("authorization: https://docs.test/a?key=abc-def-123", &["abc-def-123"]),
            hides("authorization: https://login.test/cb?code=abc-def-123", &["abc-def-123"]),
            hides("token: https://x.test/hook/abc-def-123", &["abc-def-123"]),
            hides(
                "webhook key: https://discord.test/api/webhooks/1234/abcDEF",
                &["abcDEF"],
            ),
            // Under a label, in a quote, a list or a YAML block.
            hides("> **Password:**\n> hunter2", &["hunter2"]),
            hides("Your API key:\n> abc-def-123", &["abc-def-123"]),
            hides("Access token:\n> abcd1234efgh", &["abcd1234efgh"]),
            hides("password: >\n  hunter2", &["hunter2"]),
            hides("password: |-\n  hunter2", &["hunter2"]),
            hides("Password:\n* hunter2", &["hunter2"]),
            hides("Password:\n```hunter2\n```", &["hunter2"]),
            hides("API key: \"\nabc-def-123", &["abc-def-123"]),
            // Behind a label in a link, or in the value of another label.
            hides("token: https://x.test/a,password=hunter", &["hunter"]),
            hides("{key: https://x.test/a,secret: hunter}", &["hunter}"]),
            hides("token: https://x.test/a;api_key=hunter", &["hunter"]),
            hides("authorization: https://x.test/password=hunter", &["hunter"]),
            hides(
                "token: abcd1234;password: hunter",
                &["abcd1234;password:", "hunter"],
            ),
            hides("token: abc-key:12345678", &["abc-key:12345678"]),
            // In escaped JSON and CSV.
            hides(
                r#"{\"password\":\"hunter\\u0026secret\"}"#,
                &[r"hunter\\u0026secret"],
            ),
            hides(
                r#"{\"token\":\"abc12345\\/def67890\"}"#,
                &[r"abc12345\\/def67890"],
            ),
            hides(r#""{""password"":""hunter2""}""#, &["hunter2"]),
            // Behind names that start with a label.
            hides("API_KEY_PROD=1234567890123456", &["1234567890123456"]),
            hides("password_new=12345678", &["12345678"]),
            hides(&format!("SECRET_KEY_BASE={letters}"), &[&letters]),
            hides("secretKeyBase=abc-def-123", &["abc-def-123"]),
            // Behind signs that code uses too.
            hides("password => horse", &["horse"]),
            hides("token => abc-def-123", &["abc-def-123"]),
            hides("**password=** hunter2", &["hunter2"]),
            // Behind a scheme.
            hides("Authorization: Bearer correctHorse", &["correctHorse"]),
            hides("Authorization: Token abc-def-123", &["abc-def-123"]),
            hides("Authorization: ApiKey abc-def-123", &["abc-def-123"]),
            // Other labels, and more between a label and its value.
            hides("passphrase: hunter2", &["hunter2"]),
            hides("passwd=hunter2", &["hunter2"]),
            hides("credential: hunter2", &["hunter2"]),
            hides(r#"os.environ["API_KEY"] = "hunter2""#, &["hunter2"]),
            hides("[password] => hunter2", &["hunter2"]),
            hides("access token (new): hunter2", &["hunter2"]),
            hides("| Password | hunter2 |", &["hunter2"]),
            hides("password=hun&ter2", &["hun&ter2"]),
            // Behind names of two labels and more.
            hides(r#"{ secretAccessKey: "changeme" }"#, &["changeme"]),
            hides(r#""accessTokenSecret": "horse""#, &["horse"]),
            hides("privateKeyPassword=changeit", &["changeit"]),
            hides("privateKeyPassphrase: horse", &["horse"]),
            hides("SECRETACCESSKEY=horse", &["horse"]),
            hides("private-keyPassword=horse", &["horse"]),
            hides("api key_password=horse", &["horse"]),
            hides("apiKeyCredential=hunter2", &["hunter2"]),
            hides("awsSecretAccessKey=horse, MYAPP.apiKey2Secret=horse", &["horse"]),
            // With a sign in front, or a `&` behind it.
            hides(r#""{""password"":""$ecret99x""}""#, &["$ecret99x"]),
            hides(r#"{""token"":""-abc12345def""}"#, &["-abc12345def"]),
            hides(
                &format!("https://x.test/?token={letters}&debug"),
                &[&format!("{letters}&debug")],
            ),
            hides("secret: `&hunter22`", &["&hunter22"]),
            hides("private key: correct-horse-battery&foo", &["correct-horse-battery&foo"]),
            // In a cell, or behind a label with a note.
            hides("| API key | abcd/EFGH12 | src/auth.rs |", &["abcd/EFGH12"]),
            hides("password (new): horse and more", &["horse"]),
            hides("API key (new): horse", &["horse"]),
            hides("API key (new): hunter2 was refused", &["hunter2"]),
            // Words in place of the reason of an error.
            hides("password: correct horse battery", &["correct"]),
            hides("Access token: hunter2 was refused", &["hunter2"]),
            hides("Failed to refresh access token: E401", &["E401"]),
            // Literal contents take precedence over prose, Markdown and nested labels.
            hides(r#""access token": "RSA-2048""#, &["RSA-2048"]),
            hides("Authorization: Bearer ed25519", &["ed25519"]),
            hides(r#"password="==>=>>==""#, &["==>=>>=="]),
            hides("password = `*** hunter2`", &["*** hunter2"]),
            hides("password: `hunter2`s are not allowed", &["hunter2"]),
            hides("password: ``a`b``s", &["a`b"]),
            hides("Password:\n```json5\nhunter2\n```", &["hunter2"]),
            hides(r#"password="demo password:" keep this sentence"#, &["demo password:"]),
            hides(r#""{""password"":""  hunter2""}""#, &["  hunter2"]),
            hides(r#""{""password"":""a\""b""}""#, &[r#"a\""b"#]),
            hides("| Password | hunter2|enabled |", &["hunter2"]),
            hides(r"| Password | `mock1\|mock2` | ready |", &[r"mock1\|mock2"]),
            hides(r#"| Password | "mock1\|mock2" | ready |"#, &[r"mock1\|mock2"]),
            hides("API key (new): https://example.test/shortdemo", &["https://example.test/shortdemo"]),
            hides("pwd=hunter2", &["hunter2"]),
            hides("db_pwd=/mock/secret", &["/mock/secret"]),
            hides("pwd=/mockSecret345", &["/mockSecret345"]),
            hides("https://example.test/?pwd=/mock/secret&other=value", &["/mock/secret"]),
            hides(r#"pwd: "/mock/secret""#, &["/mock/secret"]),
            hides("password=/mock/secret", &["/mock/secret"]),
            hides(&format!(r#"curl -H "Authorization: Digest username=\"mock\", realm=\"Internal, response=ordinary\", response=\"{commit}\"" https://example.test/"#), &[&commit]),
            hides(&format!(r#"Authorization: Digest realm=\"a\\\", response=fake\", response=\"{commit}\""#), &[&commit]),
            hides(r#"Authorization: Digest realm="mock", response="abc-def-123""#, &["abc-def-123"]),
            hides(&format!(r#"Authorization: Digest realm="Internal, response=ordinary", response="{commit}""#), &[&commit]),
            hides(&format!(r#"Authorization: Digest realm="a\", response=fake", opaque=a==, Response = "{commit}""#), &[&commit]),
        ];
        let kept = [
            // Reasons behind a label.
            "command failed, pwd: /home/mock/project".to_owned(),
            "Build failed (PWD=/home/mock/project)".to_owned(),
            r"Build failed (PWD=C:\mock\project)".to_owned(),
            "401 invalid x-api-key".to_owned(),
            "Failed to refresh token: 401 Unauthorized: Your refresh token has already been used"
                .to_owned(),
            "Failed to refresh token: invalid_grant".to_owned(),
            "Failed to refresh access token: invalid_grant".to_owned(),
            "Failed to refresh access token: JSONDecodeError".to_owned(),
            "Failed to load private key: No such file or directory".to_owned(),
            "Failed to load private key: x509: malformed certificate".to_owned(),
            "Failed to load private key: PKCS#8 parsing error".to_owned(),
            "Failed to refresh access token: http2 stream error".to_owned(),
            "Failed to refresh access token: sign-in-required".to_owned(),
            "Failed to refresh access token: OpenAIError".to_owned(),
            "Failed to load the private key: PKCS#8 parsing error".to_owned(),
            "Failed to read the private key: ASN.1 parsing error".to_owned(),
            "Failed to refresh token: AADSTS70008: expired".to_owned(),
            r#"let password = "".to_owned();"#.to_owned(),
            r#"const password="";start();"#.to_owned(),
            "| Password | | abc123 | ready |".to_owned(),
            "Error refreshing OAuth access token: http2 stream error".to_owned(),
            r#"Unrecognized key: "strict""#.to_owned(),
            r#"Unexpected token: "line 12 of the file""#.to_owned(),
            "Duplicate key: email".to_owned(),
            "Duplicate key: createdAt".to_owned(),
            "Unknown key: additionalProperties".to_owned(),
            "Unknown key: Content-Security-Policy-Report-Only".to_owned(),
            "What should be the primary key: id or uuid?".to_owned(),
            "monkey: banana".to_owned(),
            "Enter your API key:\n\nOpen the settings page".to_owned(),
            "authorization: https://github.com/systemd/systemd/blob/v252/src/core/service.c#L4103-L4104"
                .to_owned(),
            // Code and field names.
            "- Rename `From/ToPrivateKey` => `DecodePrivateKey`/`EncodePrivateKey`".to_owned(),
            "map(key => users2[key])".to_owned(),
            "tokens.map(token => sha256(token))".to_owned(),
            "Click `Password:`, then `Open`".to_owned(),
            "if (e.key === KeyCode.Digit1)".to_owned(),
            "let key = PublicKey::from_base64(text)".to_owned(),
            "access_token_expires_at: 2026-12-28T01:44:11Z".to_owned(),
            r#""refresh_token_expires_in":15897600"#.to_owned(),
            "password_updated_at: 2026-12-28".to_owned(),
            "secret_name: prod-db-2026".to_owned(),
            "api_key_id: 12345678".to_owned(),
            "password=*** host=localhost".to_owned(),
            "secretKeyBase: horse, tokenExpiresAt: 12345678, apiKeyId: 12345678".to_owned(),
            r#"let password = ""; // or `password=""` in code"#.to_owned(),
            // What tables, lists and notes say about a key.
            "| password | varchar(255) | not null |".to_owned(),
            "| Password | OAuth2 |".to_owned(),
            "| Private key | RSA-2048 |".to_owned(),
            "| Session token | 24h |".to_owned(),
            "| password | src/auth/password.rs:42 | done |".to_owned(),
            "Private key:\n- ed25519 only".to_owned(),
            "API key (optional): press Enter".to_owned(),
            "the API key (see docs): it is required".to_owned(),
            // Ordinary words behind "basic" and "bearer".
            "Basic authentication needs the basic subscription".to_owned(),
            "Set up a basic TypeScript project".to_owned(),
            "a basic JavaScript example and a basic WebSocket server".to_owned(),
            "Wrote a basic README.md".to_owned(),
            "Basic setup_script.sh is done".to_owned(),
            "a basic step-by-step guide".to_owned(),
            "Authorization: Bearer undefined".to_owned(),
            r#"format!("Bearer {relay_secret}").as_str()"#.to_owned(),
            r#"WWW-Authenticate: Bearer resource_metadata="https://docs.test/a""#.to_owned(),
            "Bearer access_token, Bearer YOUR_API_KEY or Bearer ${API_TOKEN}".to_owned(),
            "a bearer JavaScript client".to_owned(),
            // Hashes and paths.
            format!("contract 0x{commit}"),
            "built /nix/store/zxv7n1kq9w2m4r8p5s3d6f0ghjklabci-herdr-0.7.0/bin/herdr".to_owned(),
            format!("pushed {commit} with src/app/api/panes.rs, run {uuid}"),
        ];
        let kept = kept.map(|message| (message.clone(), message));

        for (seq, (message, shown)) in hidden.into_iter().chain(kept).enumerate() {
            let params = serde_json::from_value(serde_json::json!({
                "pane_id": public_pane_id,
                "source": "custom:docs",
                "agent": "docs-bot",
                "state": "idle",
                "message": message,
                "seq": seq + 1,
            }))
            .unwrap();
            let response = app.handle_pane_report_agent("report".into(), params);
            let _: SuccessResponse = serde_json::from_str(&response).unwrap();
            let authority = app.state.terminals[&terminal_id].hook_authority.as_ref();
            assert_eq!(authority.unwrap().message, Some(shown));
        }
    }

    #[test]
    fn agent_get_tells_a_used_up_account_from_a_waiting_agent() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let session_path = std::env::current_dir()
            .unwrap()
            .join("omp-usage-limit.jsonl")
            .display()
            .to_string();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(session_path.clone()).unwrap(),
        });

        for (seq, state, stop_reason) in [
            (10, "idle", serde_json::json!("usage_limit")),
            (11, "working", serde_json::Value::Null),
            (12, "idle", serde_json::Value::Null),
        ] {
            let params = serde_json::from_value(serde_json::json!({
                "pane_id": public_pane_id,
                "source": "herdr:omp",
                "agent": "omp",
                "state": state,
                "seq": seq,
                "agent_session_path": session_path,
                "stop_reason": stop_reason,
            }))
            .unwrap();
            let response = app.handle_pane_report_agent("report".into(), params);
            let _: SuccessResponse = serde_json::from_str(&response).unwrap();

            let response = app.handle_agent_get(
                "get".into(),
                crate::api::schema::AgentTarget {
                    target: public_pane_id.clone(),
                },
            );
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(response["result"]["agent"]["stop_reason"], stop_reason);

            let (_, event) = app
                .event_hub
                .events_after(0)
                .into_iter()
                .rfind(|(_, event)| {
                    event.event == crate::api::schema::EventKind::PaneAgentStatusChanged
                })
                .expect("the report should emit a status event");
            let event = serde_json::to_value(event.data).unwrap();
            assert_eq!(
                event["agent_status"],
                response["result"]["agent"]["agent_status"]
            );
            assert_eq!(event["stop_reason"], stop_reason);
        }
    }

    #[test]
    fn a_usage_wait_is_reported_until_the_run_goes_on() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let session_path = std::env::current_dir()
            .unwrap()
            .join("omp-usage-wait.jsonl")
            .display()
            .to_string();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
        terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
            source: "herdr:omp".into(),
            agent: "omp".into(),
            session_ref: crate::agent_resume::AgentSessionRef::path(session_path.clone()).unwrap(),
        });

        let none = serde_json::Value::Null;
        let usage_limit = serde_json::json!("usage_limit");
        for (seq, state, wait, reset) in [
            (
                10,
                "blocked",
                &usage_limit,
                serde_json::json!(1_799_000_000_000_u64),
            ),
            // The provider moved the reset; the state and reason stay the same.
            (
                11,
                "blocked",
                &usage_limit,
                serde_json::json!(1_799_000_060_000_u64),
            ),
            (12, "blocked", &usage_limit, none.clone()),
            (13, "working", &none, none.clone()),
        ] {
            let params = serde_json::from_value(serde_json::json!({
                "pane_id": public_pane_id,
                "source": "herdr:omp",
                "agent": "omp",
                "state": state,
                "seq": seq,
                "agent_session_path": session_path,
                "provider_wait": wait,
                "provider_reset_unix_ms": reset,
                "heartbeat": true,
            }))
            .unwrap();
            let response = app.handle_pane_report_agent("report".into(), params);
            let _: SuccessResponse = serde_json::from_str(&response).unwrap();

            // A pulse must not clear the provider's wait, change the status
            // or notify an idle subscriber of another state transition.
            let before = app.event_hub.events_after(0).len();
            let request = serde_json::from_value(serde_json::json!({
                "id": "pulse", "method": "pane.report_agent_heartbeat",
                "params": {"pane_id": public_pane_id, "source": "herdr:omp", "agent": "omp",
                           "state_seq": seq, "seq": seq + 1},
            }))
            .unwrap();
            let _: SuccessResponse =
                serde_json::from_str(&app.handle_api_request(request)).unwrap();
            assert_eq!(app.event_hub.events_after(0).len(), before);

            let response = app.handle_agent_get(
                "get".into(),
                crate::api::schema::AgentTarget {
                    target: public_pane_id.clone(),
                },
            );
            let response: serde_json::Value = serde_json::from_str(&response).unwrap();
            let agent = &response["result"]["agent"];
            assert_eq!(agent["state_stale"], false);
            let (_, event) = app
                .event_hub
                .events_after(0)
                .into_iter()
                .rfind(|(_, event)| {
                    event.event == crate::api::schema::EventKind::PaneAgentStatusChanged
                })
                .expect("the report should emit a status event");
            let event = serde_json::to_value(event.data).unwrap();
            for shown in [agent, &event] {
                assert_eq!(shown["agent_status"], state);
                assert_eq!(&shown["provider_wait"], wait);
                assert_eq!(shown["provider_reset_unix_ms"], reset);
                assert_eq!(shown["stop_reason"], none);
            }
        }
    }

    #[test]
    fn a_report_held_for_process_detection_keeps_its_stop_reason() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let session_path = std::env::current_dir()
            .unwrap()
            .join("omp-held-usage-limit.jsonl")
            .display()
            .to_string();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Omp), AgentState::Idle);
        app.handle_internal_event(crate::events::AppEvent::StateChanged {
            pane_id,
            runtime_epoch: None,
            agent: Some(Agent::Omp),
            state: AgentState::Idle,
            visible_blocker: false,
            visible_working: false,
            process_exited: true,
            observed_at: std::time::Instant::now(),
        });

        // The restarted agent reports before its process is detected.
        let started = serde_json::from_value(serde_json::json!({
            "pane_id": public_pane_id,
            "source": "herdr:omp",
            "agent": "omp",
            "seq": 10,
            "agent_session_path": session_path,
            "session_start_source": "startup",
        }))
        .unwrap();
        app.handle_pane_report_agent_session("session".into(), started);
        let stopped = serde_json::from_value(serde_json::json!({
            "pane_id": public_pane_id,
            "source": "herdr:omp",
            "agent": "omp",
            "state": "idle",
            "seq": 11,
            "agent_session_path": session_path,
            "stop_reason": "usage_limit",
        }))
        .unwrap();
        app.handle_pane_report_agent("report".into(), stopped);
        assert!(app.state.terminals[&terminal_id].hook_authority.is_none());

        app.handle_internal_event(crate::events::AppEvent::AgentProcessDetected {
            pane_id,
            runtime_epoch: None,
            agent: Agent::Omp,
            observed_at: std::time::Instant::now(),
        });

        let response = app.handle_agent_get(
            "get".into(),
            crate::api::schema::AgentTarget {
                target: public_pane_id,
            },
        );
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["result"]["agent"]["agent_status"], "idle");
        assert_eq!(response["result"]["agent"]["stop_reason"], "usage_limit");
    }

    #[test]
    fn pane_report_agent_compacting_updates_state_and_emits_status_event() {
        use crate::api::schema::{EventKind, PaneAgentCompacting};

        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0]
            .pane_state(pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        let session_path = "/tmp/herdr-compacting-test.jsonl".to_string();
        if let Some(terminal) = app.state.terminals.get_mut(&terminal_id) {
            terminal.set_detected_state(Some(Agent::Omp), AgentState::Idle);
            terminal.set_persisted_agent_session(crate::agent_resume::PersistedAgentSession {
                source: "herdr:omp".into(),
                agent: "omp".into(),
                session_ref: crate::agent_resume::AgentSessionRef::path(session_path.clone())
                    .unwrap(),
            });
        }
        let report =
            |seq: u64,
             state: crate::api::schema::PaneAgentState,
             compacting: Option<PaneAgentCompacting>| PaneReportAgentParams {
                pane_id: public_pane_id.clone(),
                source: "herdr:omp".into(),
                agent: "omp".into(),
                state,
                message: None,
                seq: Some(seq),
                agent_session_id: None,
                agent_session_path: Some(session_path.clone()),
                agent_session_cursor: None,
                agent_process_pid: None,
                resume_argv: None,
                background_jobs: None,
                compacting,
                stop_reason: None,
                provider_wait: None,
                setup_required: None,
                provider_reset_unix_ms: None,
                heartbeat: false,
            };
        let status_events = |app: &App| {
            app.event_hub
                .events_after(0)
                .into_iter()
                .filter(|(_, e)| e.event == EventKind::PaneAgentStatusChanged)
                .count()
        };

        // Initial Idle report.
        let _: SuccessResponse = serde_json::from_str(&app.handle_pane_report_agent(
            "init".into(),
            report(1, crate::api::schema::PaneAgentState::Idle, None),
        ))
        .unwrap();
        assert_eq!(app.state.terminals[&terminal_id].reported_compacting, None);
        let before_start = status_events(&app);

        // Start compaction while still Idle: state stays Idle, but status event still fires.
        let _: SuccessResponse = serde_json::from_str(&app.handle_pane_report_agent(
            "start".into(),
            report(
                2,
                crate::api::schema::PaneAgentState::Idle,
                Some(PaneAgentCompacting {
                    active: true,
                    reason: Some("threshold".into()),
                    manual: false,
                }),
            ),
        ))
        .unwrap();
        let started = app.state.terminals[&terminal_id]
            .reported_compacting
            .clone()
            .expect("compacting should be active");
        assert_eq!(started.reason.as_deref(), Some("threshold"));
        assert!(!started.manual);
        assert!(started.since_ms > 0);
        assert!(
            status_events(&app) > before_start,
            "compaction start should emit pane.agent_status_changed"
        );

        // Repeat active report with same reason/manual preserves since_ms.
        let _: SuccessResponse = serde_json::from_str(&app.handle_pane_report_agent(
            "repeat".into(),
            report(
                3,
                crate::api::schema::PaneAgentState::Idle,
                Some(PaneAgentCompacting {
                    active: true,
                    reason: Some("threshold".into()),
                    manual: false,
                }),
            ),
        ))
        .unwrap();
        assert_eq!(
            app.state.terminals[&terminal_id].reported_compacting,
            Some(started)
        );

        // End compaction while still Idle: clears state and emits status event.
        let before_end = status_events(&app);
        let _: SuccessResponse = serde_json::from_str(&app.handle_pane_report_agent(
            "end".into(),
            report(
                4,
                crate::api::schema::PaneAgentState::Idle,
                Some(PaneAgentCompacting {
                    active: false,
                    reason: None,
                    manual: false,
                }),
            ),
        ))
        .unwrap();
        assert_eq!(app.state.terminals[&terminal_id].reported_compacting, None);
        assert!(
            status_events(&app) > before_end,
            "compaction end should emit pane.agent_status_changed"
        );
    }

    #[test]
    fn pane_input_set_changes_only_the_target_pane() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let target = app.state.workspaces[0].tabs[0].root_pane;
        let other = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);

        let response = app.handle_pane_input_set(
            "req".into(),
            PaneInputSetParams {
                pane_id: public_pane_id,
                right_click: crate::api::schema::PaneRightClickTarget::Pane,
            },
        );

        let response: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert!(matches!(response.result, ResponseResult::Ok {}));
        assert!(
            app.state.workspaces[0]
                .pane_state(target)
                .unwrap()
                .right_click_passthrough
        );
        assert!(
            !app.state.workspaces[0]
                .pane_state(other)
                .unwrap()
                .right_click_passthrough
        );
    }

    fn app_with_send_key_runtime(
        capacity: usize,
    ) -> (App, String, tokio::sync::mpsc::Receiver<bytes::Bytes>) {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (runtime, rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, capacity);
        app.state.insert_test_runtime(pane_id, runtime);
        (app, public_pane_id, rx)
    }

    fn app_with_scrollback_runtime() -> (App, String, PaneId) {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let lines = (0..20)
            .map(|line| format!("line {line:02}\n"))
            .collect::<String>();
        let runtime = crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
            20,
            5,
            1000,
            lines.as_bytes(),
        );
        app.state.insert_test_runtime(pane_id, runtime);
        (app, public_pane_id, pane_id)
    }

    #[test]
    fn api_pane_turns_reports_eviction_and_rejects_invalid_watermarks() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        let epoch = terminal.turn_epoch;
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
        for completed_unix_ms in 1..=65 {
            terminal.record_completed_turn(
                completed_unix_ms,
                crate::terminal::state::TurnCompletionContext::default(),
            );
        }
        let pane = app.pane_info(0, pane_id).unwrap();
        assert_eq!(pane.last_completed_turn.map(|turn| turn.turn), Some(65));
        let agent = app.agent_info(0, pane_id).unwrap();
        assert_eq!(agent.last_completed_turn.map(|turn| turn.turn), Some(65));

        let response = app.handle_pane_turns(
            "turns".into(),
            crate::api::schema::PaneTurnsParams {
                pane_id: public_pane_id.clone(),
                since: Some(1),
                expected_epoch: Some(epoch),
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneTurns { turns } = success.result else {
            panic!("expected pane turns response");
        };
        assert!(!turns.truncated);
        assert_eq!(turns.oldest_available, Some(2));
        assert_eq!(turns.records.len(), 64);

        let from_none = app.handle_pane_turns(
            "none".into(),
            crate::api::schema::PaneTurnsParams {
                pane_id: public_pane_id.clone(),
                since: None,
                expected_epoch: Some(epoch),
            },
        );
        let from_zero = app.handle_pane_turns(
            "zero".into(),
            crate::api::schema::PaneTurnsParams {
                pane_id: public_pane_id.clone(),
                since: Some(0),
                expected_epoch: Some(epoch),
            },
        );
        let from_none: SuccessResponse = serde_json::from_str(&from_none).unwrap();
        let from_zero: SuccessResponse = serde_json::from_str(&from_zero).unwrap();
        assert_eq!(from_none.result, from_zero.result);
        let ResponseResult::PaneTurns { turns } = from_none.result else {
            panic!("expected pane turns response");
        };
        assert!(turns.truncated);

        let newest = app.handle_pane_turns(
            "newest".into(),
            crate::api::schema::PaneTurnsParams {
                pane_id: public_pane_id.clone(),
                since: Some(65),
                expected_epoch: Some(epoch),
            },
        );
        let newest: SuccessResponse = serde_json::from_str(&newest).unwrap();
        let ResponseResult::PaneTurns { turns } = newest.result else {
            panic!("expected pane turns response");
        };
        assert!(!turns.truncated);
        assert!(turns.records.is_empty());

        let response = app.handle_pane_turns(
            "ahead".into(),
            crate::api::schema::PaneTurnsParams {
                pane_id: public_pane_id.clone(),
                since: Some(66),
                expected_epoch: Some(epoch),
            },
        );
        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "invalid_params");

        let response = app.handle_pane_turns(
            "epoch".into(),
            crate::api::schema::PaneTurnsParams {
                pane_id: public_pane_id,
                since: None,
                expected_epoch: Some(epoch + 1),
            },
        );
        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "turn_epoch_mismatch");
    }

    #[test]
    fn pane_info_exposes_live_turn_hints_before_first_completion() {
        let (mut app, _public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Working);
        let epoch = terminal.turn_epoch;

        let pane = app.pane_info(0, pane_id).unwrap();

        assert_eq!(pane.turn, Some(0));
        assert_eq!(pane.turn_epoch, Some(epoch));
        assert!(pane.last_completed_turn.is_none());
    }

    fn set_pty_params(
        public_pane_id: &str,
        cols: u16,
        rows: u16,
        lock: bool,
        viewer_id: Option<&str>,
    ) -> PaneSetPtySizeParams {
        PaneSetPtySizeParams {
            pane_id: Some(public_pane_id.to_string()),
            cols,
            rows,
            cell_width_px: None,
            cell_height_px: None,
            lock,
            viewer_id: viewer_id.map(str::to_string),
            ttl_ms: None,
            require_stream: false,
            lease_token: None,
        }
    }

    fn stream_params(public_pane_id: &str, viewer_id: Option<&str>) -> PaneStreamParams {
        PaneStreamParams {
            pane_id: public_pane_id.to_string(),
            include_history: true,
            resume_from: None,
            epoch: None,
            max_frame_bytes: None,
            scrollback_lines: None,
            viewer_id: viewer_id.map(str::to_string),
            stream_attachment_id: None,
        }
    }

    fn stream_params_attached(
        public_pane_id: &str,
        viewer_id: Option<&str>,
        attachment_id: u64,
    ) -> PaneStreamParams {
        let mut params = stream_params(public_pane_id, viewer_id);
        params.stream_attachment_id = Some(attachment_id);
        params
    }

    fn pty_size(app: &App, pane_id: PaneId) -> (u16, u16) {
        app.state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime present")
            .current_size()
    }

    #[test]
    fn effective_pty_size_picks_max_cols_wholesale() {
        let mut state = crate::app::state::AppState::test_new();
        let terminal_id = crate::terminal::TerminalId::alloc();

        // No leases → None.
        assert_eq!(state.effective_pty_size(&terminal_id), None);

        let far = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        state.upsert_pty_width_lease(
            &terminal_id,
            "narrow".into(),
            crate::app::state::WidthLease {
                cols: 80,
                rows: 50,
                cell_width_px: 7,
                cell_height_px: 15,
                expires_at: far,
                token: None,
            },
        );
        state.upsert_pty_width_lease(
            &terminal_id,
            "wide".into(),
            crate::app::state::WidthLease {
                cols: 200,
                rows: 30,
                cell_width_px: 9,
                cell_height_px: 18,
                expires_at: far,
                token: None,
            },
        );

        // The widest lease wins WHOLESALE: its own rows (30) and cell metrics
        // (9x18), never a mix with the narrow lease's taller rows (50).
        assert_eq!(
            state.effective_pty_size(&terminal_id),
            Some((30, 200, 9, 18))
        );
    }

    #[test]
    fn pty_width_lease_state_invariants_hold() {
        // Empty state: no leases or pending shrinks — invariants pass.
        crate::app::state::AppState::test_new().assert_invariants_for_test();

        // A consistent non-empty state carrying a lease on a real terminal upholds
        // the lease/pending-shrink invariants.
        let mut state = crate::app::state::AppState::test_with_adversarial_identity_state();
        let pane_id = state.workspaces[0].tabs[0].root_pane;
        let terminal_id = state.terminal_id_for_pane(0, pane_id).unwrap();
        let far = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        state.upsert_pty_width_lease(
            &terminal_id,
            "viewer".into(),
            crate::app::state::WidthLease {
                cols: 120,
                rows: 40,
                cell_width_px: 0,
                cell_height_px: 0,
                expires_at: far,
                token: None,
            },
        );
        state.assert_invariants_for_test();
    }

    #[test]
    fn pty_geometry_externally_owned_reflects_leases_and_direct_attach() {
        let mut state = crate::app::state::AppState::test_new();
        let terminal_id = crate::terminal::TerminalId::alloc();
        assert!(!state.pty_geometry_externally_owned(&terminal_id));

        // Direct-attach ownership alone.
        state.direct_attach_resize_locks.insert(terminal_id.clone());
        assert!(state.pty_geometry_externally_owned(&terminal_id));

        // A width lease alone.
        state.direct_attach_resize_locks.remove(&terminal_id);
        let far = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        state.upsert_pty_width_lease(
            &terminal_id,
            "viewer".into(),
            crate::app::state::WidthLease {
                cols: 80,
                rows: 24,
                cell_width_px: 0,
                cell_height_px: 0,
                expires_at: far,
                token: None,
            },
        );
        assert!(state.pty_geometry_externally_owned(&terminal_id));

        // Both sources at once.
        state.direct_attach_resize_locks.insert(terminal_id.clone());
        assert!(state.pty_geometry_externally_owned(&terminal_id));

        // Clearing both drops ownership; the two sources are independent.
        state.direct_attach_resize_locks.remove(&terminal_id);
        assert!(state.remove_pty_width_lease(&terminal_id, "viewer"));
        assert!(!state.pty_geometry_externally_owned(&terminal_id));
        state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_widest_viewer_wins_no_narrow_shrink() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // Viewer A takes a WIDE lease on an 80x24 runtime — a grow, applied now.
        let response = app.handle_pane_set_pty_size(
            "a".into(),
            set_pty_params(&public_pane_id, 100, 40, true, Some("A")),
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PanePtySize {
            cols, rows, locked, ..
        } = success.result
        else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows), (100, 40));
        assert!(locked);
        assert_eq!(pty_size(&app, pane_id), (40, 100));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // Viewer B sets a NARROWER size while A holds wider: the arbiter keeps A's
        // width, so the pane does NOT shrink and B sees the real (wide) winsize.
        let response = app.handle_pane_set_pty_size(
            "b".into(),
            set_pty_params(&public_pane_id, 60, 30, true, Some("B")),
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PanePtySize { cols, rows, .. } = success.result else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows), (100, 40));
        assert_eq!(pty_size(&app, pane_id), (40, 100));
        // Both viewers hold a lease.
        assert_eq!(
            app.state
                .pty_width_leases
                .get(&terminal_id)
                .map(|m| m.len()),
            Some(2)
        );
    }

    #[tokio::test]
    async fn pty_size_lease_explicit_set_applies_grow_and_shrink_immediately() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;

        // An explicit grow applies immediately.
        app.handle_pane_set_pty_size(
            "grow".into(),
            set_pty_params(&public_pane_id, 150, 50, true, Some("A")),
        );
        assert_eq!(pty_size(&app, pane_id), (50, 150));

        // The same (widest) viewer narrowing ITSELF via an explicit lock=true set
        // is a deliberate synchronous resize and applies immediately too — a
        // single viewer behaves as it does today. (The debounce is only for a
        // wider viewer LEAVING; see `pty_size_lease_widest_drop_...`.)
        let response = app.handle_pane_set_pty_size(
            "shrink".into(),
            set_pty_params(&public_pane_id, 90, 30, true, Some("A")),
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PanePtySize { cols, rows, .. } = success.result else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows), (90, 30));
        assert_eq!(pty_size(&app, pane_id), (30, 90));
        // No pending shrink was armed — it applied straight away.
        assert!(app.state.pty_pending_shrinks.is_empty());
    }

    #[tokio::test]
    async fn pty_size_lease_widest_stream_close_shrinks_to_next_after_debounce() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        app.handle_pane_set_pty_size(
            "a".into(),
            set_pty_params(&public_pane_id, 150, 50, true, Some("A")),
        );
        app.handle_pane_set_pty_size(
            "b".into(),
            set_pty_params(&public_pane_id, 90, 30, true, Some("B")),
        );
        // Wide A wins.
        assert_eq!(pty_size(&app, pane_id), (50, 150));

        // A's `pane.stream` closes (a lease DROP by the tick, not an explicit
        // call): effective drops to B's width, but the shrink is DEBOUNCED to
        // avoid thrashing the PTY down when a wider viewer disconnects.
        app.handle_pane_stream_close("close-a".into(), stream_params(&public_pane_id, Some("A")));
        assert_eq!(pty_size(&app, pane_id), (50, 150));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // A sweep BEFORE the debounce deadline does not apply the shrink yet.
        app.expire_pty_leases_and_apply_shrinks(std::time::Instant::now());
        assert_eq!(pty_size(&app, pane_id), (50, 150));

        // After the debounce the pane shrinks to the next-widest viewer (B).
        app.expire_pty_leases_and_apply_shrinks(
            std::time::Instant::now()
                + crate::app::state::PTY_SHRINK_DEBOUNCE
                + std::time::Duration::from_secs(1),
        );
        assert_eq!(pty_size(&app, pane_id), (30, 90));
    }

    #[tokio::test]
    async fn pty_size_lease_explicit_release_is_immediate_and_honours_remaining() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        app.handle_pane_set_pty_size(
            "a".into(),
            set_pty_params(&public_pane_id, 150, 50, true, Some("A")),
        );
        app.handle_pane_set_pty_size(
            "b".into(),
            set_pty_params(&public_pane_id, 90, 30, true, Some("B")),
        );
        assert_eq!(pty_size(&app, pane_id), (50, 150));

        // The NARROW viewer B releases explicitly: A still holds wider, so the
        // arbiter keeps A's width — B's release must not shrink the pane.
        app.handle_pane_set_pty_size(
            "b-release".into(),
            set_pty_params(&public_pane_id, 90, 30, false, Some("B")),
        );
        assert_eq!(pty_size(&app, pane_id), (50, 150));

        // The WIDE viewer A releases explicitly while a narrower B is gone: no
        // lease remains, so the release applies its own requested size once as
        // the parting handoff and relinquishes ownership immediately (no
        // debounce, no persisted lock).
        let response = app.handle_pane_set_pty_size(
            "a-release".into(),
            set_pty_params(&public_pane_id, 70, 20, false, Some("A")),
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PanePtySize {
            cols, rows, locked, ..
        } = success.result
        else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows, locked), (70, 20, false));
        assert_eq!(pty_size(&app, pane_id), (20, 70));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
    }

    #[tokio::test]
    async fn pty_size_lease_last_release_reverts_to_layout_ownership() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        app.handle_pane_set_pty_size(
            "a".into(),
            set_pty_params(&public_pane_id, 120, 45, true, Some("A")),
        );
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // Releasing the only lease relinquishes ownership — no lease remains, so
        // the arbiter returns None and the TUI reclaims the winsize via the gate.
        app.handle_pane_set_pty_size(
            "a-release".into(),
            set_pty_params(&public_pane_id, 120, 45, false, Some("A")),
        );
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        assert_eq!(app.state.effective_pty_size(&terminal_id), None);
    }

    #[tokio::test]
    async fn pty_size_lease_ask_cols_matched_upgrade_grows_rows_and_restores_viewer() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // Another viewer holds a wide-but-short lease (200x8).
        let mut wide_short = set_pty_params(&public_pane_id, 200, 8, true, Some("viewer-wide"));
        wide_short.cell_width_px = Some(9);
        wide_short.cell_height_px = Some(18);
        app.handle_pane_set_pty_size("wide".into(), wide_short);
        assert_eq!(pty_size(&app, pane_id), (8, 200));

        // Initial 100x40 ask lease loses on cols and reports the wider viewer's (200, 8).
        let first = app.handle_pane_set_pty_size(
            "ask-1".into(),
            set_pty_params(&public_pane_id, 100, 40, true, Some("herdr:ask:req")),
        );
        let first: SuccessResponse = serde_json::from_str(&first).unwrap();
        let ResponseResult::PanePtySize { cols, rows, .. } = first.result else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows), (200, 8));

        // Matching applied cols (200x40) ties on cols and wins on rows immediately.
        let second = app.handle_pane_set_pty_size(
            "ask-2".into(),
            set_pty_params(&public_pane_id, cols, 40, true, Some("herdr:ask:req")),
        );
        let second: SuccessResponse = serde_json::from_str(&second).unwrap();
        let ResponseResult::PanePtySize { cols, rows, .. } = second.result else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows), (200, 40));
        assert_eq!(pty_size(&app, pane_id), (40, 200));

        // Releasing the ask lease immediately restores the wide viewer's geometry wholesale.
        app.handle_pane_set_pty_size(
            "ask-release".into(),
            set_pty_params(&public_pane_id, 200, 40, false, Some("herdr:ask:req")),
        );
        assert_eq!(pty_size(&app, pane_id), (8, 200));
        assert_eq!(
            app.state.effective_pty_size(&terminal_id),
            Some((8, 200, 9, 18))
        );
        assert_eq!(
            app.state
                .pty_width_leases
                .get(&terminal_id)
                .map(|m| m.len()),
            Some(1)
        );
    }

    #[tokio::test]
    async fn pty_size_lease_ask_headless_restores_exact_geometry_and_leaves_no_lock() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        app.state.active = Some(0);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let (runtime, _rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(160, 8, 64);
        app.state.insert_test_runtime(pane_id, runtime);
        assert_eq!(pty_size(&app, pane_id), (8, 160));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));

        // Atomic acquire on headless 160x8 pane expands to 160x40 in one call.
        let acquire = app.handle_pane_ask_lease_acquire(
            "ask-acq".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 42,
            },
        );
        let acquire: SuccessResponse = serde_json::from_str(&acquire).unwrap();
        let ResponseResult::PanePtySize {
            cols, rows, locked, ..
        } = acquire.result
        else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows, locked), (160, 40, true));
        assert_eq!(pty_size(&app, pane_id), (40, 160));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // Release restores exact pre-lease 160x8 geometry and drops all ownership.
        app.handle_pane_ask_lease_release(
            "ask-rel".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id.clone(),
                lease_id: 42,
            },
        );
        assert_eq!(pty_size(&app, pane_id), (8, 160));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        assert_eq!(app.state.effective_pty_size(&terminal_id), None);
        assert!(app.state.pty_ask_leases.is_empty());

        // Canary: a narrower viewer taking a lease is NOT blocked by any lingering
        // 160x40 lock.
        app.handle_pane_set_pty_size(
            "canary".into(),
            set_pty_params(&public_pane_id, 90, 20, true, Some("canary")),
        );
        assert_eq!(pty_size(&app, pane_id), (20, 90));
        app.handle_pane_set_pty_size(
            "canary-rel".into(),
            set_pty_params(&public_pane_id, 90, 20, false, Some("canary")),
        );
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        app.state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_ask_atomic_expand_with_wide_short_viewer_and_restore() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        app.state.active = Some(0);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        let mut wide_short = set_pty_params(&public_pane_id, 200, 8, true, Some("viewer-wide"));
        wide_short.cell_width_px = Some(9);
        wide_short.cell_height_px = Some(18);
        app.handle_pane_set_pty_size("wide".into(), wide_short);
        assert_eq!(pty_size(&app, pane_id), (8, 200));

        // One atomic call expands 200x8 -> 200x40 while preserving cell metrics.
        let acquire = app.handle_pane_ask_lease_acquire(
            "ask-acq".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 7,
            },
        );
        let acquire: SuccessResponse = serde_json::from_str(&acquire).unwrap();
        let ResponseResult::PanePtySize {
            cols, rows, locked, ..
        } = acquire.result
        else {
            panic!("expected pane pty size response");
        };
        assert_eq!((cols, rows, locked), (200, 40, true));
        assert_eq!(pty_size(&app, pane_id), (40, 200));
        assert_eq!(
            app.state.effective_pty_size(&terminal_id),
            Some((40, 200, 9, 18))
        );

        // Even if a wider-but-short viewer joins mid-ask, rows stay >= 40.
        let mut wider_short = set_pty_params(&public_pane_id, 240, 8, true, Some("viewer-wider"));
        wider_short.cell_width_px = Some(10);
        wider_short.cell_height_px = Some(20);
        app.handle_pane_set_pty_size("wider".into(), wider_short);
        assert_eq!(pty_size(&app, pane_id), (40, 240));
        app.handle_pane_set_pty_size(
            "wider-rel".into(),
            set_pty_params(&public_pane_id, 240, 8, false, Some("viewer-wider")),
        );
        assert_eq!(pty_size(&app, pane_id), (40, 200));

        // Releasing the Ask lease restores viewer-wide's 200x8 geometry wholesale.
        app.handle_pane_ask_lease_release(
            "ask-rel".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id.clone(),
                lease_id: 7,
            },
        );
        assert_eq!(pty_size(&app, pane_id), (8, 200));
        assert_eq!(
            app.state.effective_pty_size(&terminal_id),
            Some((8, 200, 9, 18))
        );
        assert!(app.state.pty_ask_leases.is_empty());
        app.state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_ask_ttl_expiry_on_headless_pane_restores_exact_geometry() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        app.state.active = Some(0);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let (runtime, _rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(160, 8, 64);
        app.state.insert_test_runtime(pane_id, runtime);

        app.handle_pane_ask_lease_acquire(
            "ask-ttl".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id,
                lease_id: 99,
            },
        );
        assert_eq!(pty_size(&app, pane_id), (40, 160));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        let changed = app.expire_pty_leases_and_apply_shrinks(
            std::time::Instant::now()
                + crate::app::state::ASK_VIEWPORT_LEASE_TTL
                + std::time::Duration::from_secs(1),
        );
        assert!(changed);
        assert_eq!(pty_size(&app, pane_id), (8, 160));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        assert!(app.state.pty_ask_leases.is_empty());
        app.state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_ask_holds_height_against_pending_shrink_and_viewer_parting_release() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        app.state.active = Some(0);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // Wide tall viewer A (250x40) + short viewer B (200x8).
        app.handle_pane_set_pty_size(
            "a".into(),
            set_pty_params(&public_pane_id, 250, 40, true, Some("A")),
        );
        app.handle_pane_set_pty_size(
            "b".into(),
            set_pty_params(&public_pane_id, 200, 8, true, Some("B")),
        );
        // A's stream closes, arming a debounced shrink to 200x8 while runtime is still 250x40.
        app.handle_pane_stream_close("close-a".into(), stream_params(&public_pane_id, Some("A")));
        assert_eq!(pty_size(&app, pane_id), (40, 250));

        // Ask sees the pending shrink to 8 rows and acquires a lease to prevent mid-ask shrink.
        let acquire = app.handle_pane_ask_lease_acquire(
            "ask-acq".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 101,
            },
        );
        let acquire: SuccessResponse = serde_json::from_str(&acquire).unwrap();
        let ResponseResult::PanePtySize { locked, .. } = acquire.result else {
            panic!("expected pane pty size response");
        };
        assert!(locked);

        // Even past the shrink debounce, rows stay 40 while Ask is active.
        app.expire_pty_leases_and_apply_shrinks(
            std::time::Instant::now()
                + crate::app::state::PTY_SHRINK_DEBOUNCE
                + std::time::Duration::from_secs(1),
        );
        assert_eq!(pty_size(&app, pane_id).0, 40);

        // If viewer B explicitly releases with a parting size 120x24 while Ask is active,
        // Ask keeps 40 rows until release, then restores parting 120x24.
        app.handle_pane_set_pty_size(
            "b-rel".into(),
            set_pty_params(&public_pane_id, 120, 24, false, Some("B")),
        );
        assert_eq!(pty_size(&app, pane_id).0, 40);

        app.handle_pane_ask_lease_release(
            "ask-rel".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id,
                lease_id: 101,
            },
        );
        assert_eq!(pty_size(&app, pane_id), (24, 120));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        app.state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_ask_successor_acquires_own_lease_against_first_restore_geometry() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        app.state.active = Some(0);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let (runtime, _rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(160, 8, 64);
        runtime.resize(8, 160, 9, 18);
        app.state.insert_test_runtime(pane_id, runtime);

        // First Ask expands headless 160x8 (9x18 px cells) to 160x40.
        let acq1 = app.handle_pane_ask_lease_acquire(
            "ask-1".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 1,
            },
        );
        let acq1: SuccessResponse = serde_json::from_str(&acq1).unwrap();
        assert!(matches!(
            acq1.result,
            ResponseResult::PanePtySize {
                rows: 40,
                cols: 160,
                locked: true,
                ..
            }
        ));

        // Second Ask starts while first Ask is still active at 40 rows: it MUST
        // acquire its own lease instead of borrowing the first Ask's height.
        let acq2 = app.handle_pane_ask_lease_acquire(
            "ask-2".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 2,
            },
        );
        let acq2: SuccessResponse = serde_json::from_str(&acq2).unwrap();
        let ResponseResult::PanePtySize {
            rows: rows2,
            locked: locked2,
            ..
        } = acq2.result
        else {
            panic!("expected pane pty size response");
        };
        assert!(
            locked2,
            "successor Ask must acquire its own lease while a prior Ask supplies the height"
        );
        assert_eq!(rows2, 40);

        // Releasing the first Ask must NOT shrink the pane underneath the second Ask.
        app.handle_pane_ask_lease_release(
            "rel-1".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id.clone(),
                lease_id: 1,
            },
        );
        assert_eq!(
            pty_size(&app, pane_id),
            (40, 160),
            "first Ask release must keep 40 rows while successor Ask still holds lease 2"
        );

        // Releasing the second Ask restores the original 160x8 geometry including cell pixels.
        app.handle_pane_ask_lease_release(
            "rel-2".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id,
                lease_id: 2,
            },
        );
        let final_geom = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_geometry();
        assert_eq!(final_geom, (8, 160, 9, 18));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        app.state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_ask_preserves_pixel_metrics_on_headless_and_parting_handoff() {
        // 1) Headless pane with non-zero cell pixels: both explicit release and TTL expiry preserve them.
        let (mut app, public_pane_id) = app_with_test_workspace();
        app.state.active = Some(0);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (runtime, _rx) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(160, 8, 64);
        runtime.resize(8, 160, 9, 18);
        app.state.insert_test_runtime(pane_id, runtime);

        app.handle_pane_ask_lease_acquire(
            "ask-px-1".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 11,
            },
        );
        app.handle_pane_ask_lease_release(
            "ask-px-rel-1".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id.clone(),
                lease_id: 11,
            },
        );
        let geom_after_rel = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_geometry();
        assert_eq!(
            geom_after_rel,
            (8, 160, 9, 18),
            "headless release must preserve pre-lease pixel metrics"
        );

        // TTL expiry on headless pane also preserves pixel metrics.
        app.handle_pane_ask_lease_acquire(
            "ask-px-2".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 12,
            },
        );
        app.expire_pty_leases_and_apply_shrinks(
            std::time::Instant::now()
                + crate::app::state::ASK_VIEWPORT_LEASE_TTL
                + std::time::Duration::from_secs(1),
        );
        let geom_after_ttl = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_geometry();
        assert_eq!(
            geom_after_ttl,
            (8, 160, 9, 18),
            "headless TTL expiry must preserve pre-lease pixel metrics"
        );

        // 2) Viewer parting handoff with explicit cell pixels (11x19) while Ask lease is active:
        //    preserved on both explicit release and TTL expiry.
        let mut viewer = set_pty_params(&public_pane_id, 200, 8, true, Some("V"));
        viewer.cell_width_px = Some(9);
        viewer.cell_height_px = Some(18);
        app.handle_pane_set_pty_size("v-lock".into(), viewer);
        app.handle_pane_ask_lease_acquire(
            "ask-px-3".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 13,
            },
        );
        let mut parting = set_pty_params(&public_pane_id, 120, 24, false, Some("V"));
        parting.cell_width_px = Some(11);
        parting.cell_height_px = Some(19);
        app.handle_pane_set_pty_size("v-parting".into(), parting);
        app.handle_pane_ask_lease_release(
            "ask-px-rel-3".into(),
            crate::api::schema::PaneAskLeaseReleaseParams {
                pane_id: public_pane_id.clone(),
                lease_id: 13,
            },
        );
        let geom_after_parting = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_geometry();
        assert_eq!(
            geom_after_parting,
            (24, 120, 11, 19),
            "deferred viewer parting handoff must preserve explicit cell pixel metrics on release"
        );

        let mut viewer2 = set_pty_params(&public_pane_id, 200, 8, true, Some("V2"));
        viewer2.cell_width_px = Some(9);
        viewer2.cell_height_px = Some(18);
        app.handle_pane_set_pty_size("v2-lock".into(), viewer2);
        app.handle_pane_ask_lease_acquire(
            "ask-px-4".into(),
            crate::api::schema::PaneAskLeaseAcquireParams {
                pane_id: public_pane_id.clone(),
                lease_id: 14,
            },
        );
        let mut parting2 = set_pty_params(&public_pane_id, 120, 24, false, Some("V2"));
        parting2.cell_width_px = Some(11);
        parting2.cell_height_px = Some(19);
        app.handle_pane_set_pty_size("v2-parting".into(), parting2);
        app.expire_pty_leases_and_apply_shrinks(
            std::time::Instant::now()
                + crate::app::state::ASK_VIEWPORT_LEASE_TTL
                + std::time::Duration::from_secs(1),
        );
        let geom_after_parting_ttl = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_geometry();
        assert_eq!(
            geom_after_parting_ttl,
            (24, 120, 11, 19),
            "deferred viewer parting handoff must preserve explicit cell pixel metrics on TTL expiry"
        );
        app.state.assert_invariants_for_test();
    }

    #[tokio::test]
    async fn pty_size_lease_dropped_when_viewer_stream_closes() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        app.handle_pane_set_pty_size(
            "a".into(),
            set_pty_params(&public_pane_id, 120, 45, true, Some("A")),
        );
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // A close carrying NO viewer_id (a legacy/synthesized close) must NOT drop
        // the lease.
        app.handle_pane_stream_close("close-none".into(), stream_params(&public_pane_id, None));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // The viewer's own stream closing (its viewer_id) drops the lease — the
        // PRIMARY liveness signal — and, with no lease left, ownership reverts.
        app.handle_pane_stream_close("close-a".into(), stream_params(&public_pane_id, Some("A")));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        assert_eq!(app.state.effective_pty_size(&terminal_id), None);
    }

    #[tokio::test]
    async fn pty_stream_viewers_shares_count_across_pane_id_spellings() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let alt_spelling = format!("p_{}", pane_id.raw());
        assert_ne!(alt_spelling, public_pane_id);

        // Viewer A opens two concurrent streams on the SAME pane under two
        // different pane-id spellings, and holds a width lease.
        app.handle_pane_stream_open("open-1".into(), stream_params(&public_pane_id, Some("A")));
        app.handle_pane_stream_open("open-2".into(), stream_params(&alt_spelling, Some("A")));
        app.handle_pane_set_pty_size(
            "lease-a".into(),
            set_pty_params(&public_pane_id, 130, 42, true, Some("A")),
        );
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // Closing the stream under the first spelling must NOT drop the lease
        // while the second spelling's stream still watches the same terminal.
        app.handle_pane_stream_close("close-1".into(), stream_params(&public_pane_id, Some("A")));
        assert!(app.state.has_stream_viewer(&terminal_id, "A"));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // Closing the second stream drops the viewer's last stream and its lease.
        app.handle_pane_stream_close("close-2".into(), stream_params(&alt_spelling, Some("A")));
        assert!(!app.state.has_stream_viewer(&terminal_id, "A"));
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
    }

    #[tokio::test]
    async fn pty_stream_close_after_workspace_reorder_releases_original_terminal() {
        let (mut app, _pane_a_public, _rx_a) = app_with_send_key_runtime(64);
        let mut ws_b = crate::workspace::Workspace::test_new("ws-b");
        let pane_b = ws_b.tabs[0].root_pane;
        let (runtime_b, _rx_b) = crate::terminal::TerminalRuntime::test_with_channel(80, 24);
        ws_b.test_runtimes.insert(pane_b, runtime_b);
        app.state.workspaces.push(ws_b);
        app.state.ensure_test_terminals();

        let pane_a = app.state.workspaces[0].tabs[0].root_pane;
        let tid_a = app.state.terminal_id_for_pane(0, pane_a).unwrap();
        let tid_b = app.state.terminal_id_for_pane(1, pane_b).unwrap();
        assert_ne!(tid_a, tid_b);
        assert_eq!(app.parse_pane_id("1-1"), Some((0, pane_a)));
        assert_eq!(app.parse_pane_id("2-1"), Some((1, pane_b)));

        // Viewer A opens a stream via ordinal `1-1` (terminal A) and acquires a lease on A.
        app.handle_pane_stream_open(
            "open-a".into(),
            stream_params_attached("1-1", Some("A"), 101),
        );
        app.handle_pane_set_pty_size(
            "lease-a".into(),
            set_pty_params("1-1", 130, 40, true, Some("A")),
        );
        assert!(app.state.has_stream_viewer(&tid_a, "A"));
        assert!(app.state.pty_geometry_externally_owned(&tid_a));

        // Reorder workspaces so workspace B moves to index 0: ordinal `1-1` now resolves to B!
        let ws_b_id = app.state.workspaces[1].id.clone();
        let move_resp = app.handle_workspace_move(
            "move-b".into(),
            crate::api::schema::WorkspaceMoveParams {
                workspace_id: ws_b_id,
                insert_index: 0,
            },
        );
        let _: SuccessResponse = serde_json::from_str(&move_resp).expect("workspace.move succeeds");
        assert_eq!(app.parse_pane_id("1-1"), Some((0, pane_b)));
        assert_eq!(app.parse_pane_id("2-1"), Some((1, pane_a)));

        // Viewer A opens a second stream via ordinal `1-1` (now terminal B) and acquires a lease on B.
        app.handle_pane_stream_open(
            "open-b".into(),
            stream_params_attached("1-1", Some("A"), 102),
        );
        app.handle_pane_set_pty_size(
            "lease-b".into(),
            set_pty_params("1-1", 140, 44, true, Some("A")),
        );
        assert!(app.state.has_stream_viewer(&tid_b, "A"));
        assert!(app.state.pty_geometry_externally_owned(&tid_b));

        // Closing the FIRST stream (opened when `1-1` meant A) must release A
        // and leave B's viewer count, width lease, and live output ring intact.
        app.handle_pane_stream_close(
            "close-a".into(),
            stream_params_attached("1-1", Some("A"), 101),
        );
        assert!(!app.state.has_stream_viewer(&tid_a, "A"));
        assert!(!app.state.pty_geometry_externally_owned(&tid_a));
        assert!(
            app.state.has_stream_viewer(&tid_b, "A"),
            "closing A's stream must not decrement B's viewer count"
        );
        assert!(
            app.state.pty_geometry_externally_owned(&tid_b),
            "closing A's stream must not release B's width lease"
        );
        assert!(
            crate::api::output_registry::lookup_attachment(102).is_some(),
            "B's attachment ring must remain live"
        );
        assert!(
            crate::api::output_registry::lookup("1-1").is_some(),
            "closing A's stream must not unpublish B's live ring under 1-1"
        );

        // Closing the second stream finally releases B.
        app.handle_pane_stream_close(
            "close-b".into(),
            stream_params_attached("1-1", Some("A"), 102),
        );
        assert!(!app.state.has_stream_viewer(&tid_b, "A"));
        assert!(!app.state.pty_geometry_externally_owned(&tid_b));
        assert!(crate::api::output_registry::lookup_attachment(102).is_none());
    }

    #[tokio::test]
    async fn require_stream_unlock_without_lease_or_stream_skips_parting_resize() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let initial = pty_size(&app, pane_id);

        let mut params = set_pty_params(&public_pane_id, 120, 40, false, Some("guest-1"));
        params.require_stream = true;
        let response = app.handle_pane_set_pty_size("guest-unlock".into(), params);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PanePtySize {
            cols, rows, locked, ..
        } = success.result
        else {
            panic!("expected pane pty size response");
        };
        assert_eq!((rows, cols), initial);
        assert!(!locked);
        assert_eq!(pty_size(&app, pane_id), initial);
    }

    #[tokio::test]
    async fn pty_size_lease_ttl_expiry_evicts_dead_viewer_on_tick() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // A short-TTL lease with no stream to tie liveness to (backstop only).
        let mut params = set_pty_params(&public_pane_id, 120, 45, true, Some("A"));
        params.ttl_ms = Some(1);
        app.handle_pane_set_pty_size("a".into(), params);
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // The sweep with a `now` past the TTL evicts the dead viewer's lease.
        let changed = app.expire_pty_leases_and_apply_shrinks(
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        assert!(changed);
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        assert_eq!(app.state.effective_pty_size(&terminal_id), None);
    }

    #[tokio::test]
    async fn pty_size_lease_no_viewer_id_still_pins_for_legacy_clients() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // A legacy caller with no viewer_id still pins (via the sentinel key).
        app.handle_pane_set_pty_size(
            "legacy".into(),
            set_pty_params(&public_pane_id, 120, 45, true, None),
        );
        assert_eq!(pty_size(&app, pane_id), (45, 120));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));
        assert_eq!(
            app.state.effective_pty_size(&terminal_id),
            Some((45, 120, 0, 0))
        );

        // Explicit release (still no viewer_id) drops the sentinel lease.
        app.handle_pane_set_pty_size(
            "legacy-release".into(),
            set_pty_params(&public_pane_id, 120, 45, false, None),
        );
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
    }

    #[tokio::test]
    async fn pty_size_lease_missing_runtime_lock_true_leaves_leases_untouched() {
        // A pane with terminal metadata but no runtime must fail without minting a
        // lease.
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        assert!(app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .is_none());

        let response = app.handle_pane_set_pty_size(
            "lock-no-runtime".into(),
            set_pty_params(&public_pane_id, 100, 40, true, Some("A")),
        );
        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "pane_not_found");
        assert!(!app.state.pty_geometry_externally_owned(&terminal_id));
        assert!(app.state.pty_width_leases.is_empty());
    }

    #[tokio::test]
    async fn pty_size_lease_missing_runtime_lock_false_leaves_leases_untouched() {
        // A failing lock=false request must not drop an existing lease.
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
        let far = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        app.state.upsert_pty_width_lease(
            &terminal_id,
            crate::app::state::DEFAULT_LEASE_VIEWER.into(),
            crate::app::state::WidthLease {
                cols: 100,
                rows: 40,
                cell_width_px: 0,
                cell_height_px: 0,
                expires_at: far,
                token: None,
            },
        );
        assert!(app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .is_none());

        let response = app.handle_pane_set_pty_size(
            "release-no-runtime".into(),
            set_pty_params(&public_pane_id, 120, 50, false, None),
        );
        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "pane_not_found");
        // The pre-existing lease survives because the request failed.
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));
    }

    #[tokio::test]
    async fn pty_size_lease_and_direct_attach_are_independent() {
        let (mut app, public_pane_id, _rx) = app_with_send_key_runtime(64);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();

        // API takes a width lease.
        app.handle_pane_set_pty_size(
            "api".into(),
            set_pty_params(&public_pane_id, 100, 40, true, Some("A")),
        );
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));
        assert!(!app.state.direct_attach_resize_locks.contains(&terminal_id));

        // A direct-attach client connects then disconnects: its separate set is
        // toggled, but the API lease is untouched and survives the churn.
        app.state
            .direct_attach_resize_locks
            .insert(terminal_id.clone());
        app.state.direct_attach_resize_locks.remove(&terminal_id);
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));

        // With a direct-attach client owning the size, releasing the API lease
        // clears only the lease; the direct-attach lock keeps ownership.
        app.state
            .direct_attach_resize_locks
            .insert(terminal_id.clone());
        app.handle_pane_set_pty_size(
            "api-release".into(),
            set_pty_params(&public_pane_id, 100, 40, false, Some("A")),
        );
        assert!(!app.state.pty_width_leases.contains_key(&terminal_id));
        assert!(app.state.direct_attach_resize_locks.contains(&terminal_id));
        assert!(app.state.pty_geometry_externally_owned(&terminal_id));
    }

    fn metadata_params(pane_id: String) -> PaneReportMetadataParams {
        PaneReportMetadataParams {
            pane_id,
            source: "user:metadata.test-1".into(),
            agent: None,
            applies_to_source: None,
            title: Some("activity".into()),
            display_agent: None,
            state_labels: std::collections::HashMap::new(),
            tokens: std::collections::HashMap::new(),
            clear_title: false,
            clear_display_agent: false,
            clear_state_labels: false,
            seq: None,
            ttl_ms: None,
        }
    }

    fn metadata_error_code(response: &str) -> String {
        let response: ErrorResponse = serde_json::from_str(response).unwrap();
        response.error.code
    }

    #[tokio::test]
    async fn api_pane_send_keys_accepts_control_navigation_chords() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(4);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec![
                    "ctrl+h".into(),
                    "ctrl+j".into(),
                    "ctrl+k".into(),
                    "ctrl+l".into(),
                ],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x08]));
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x0a]));
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x0b]));
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x0c]));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_keys_encodes_shift_tab_as_backtab() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["shift+tab".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"\x1b[Z"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_clear_pane_mutates_endpoint_owned_history() {
        let (mut app, public_pane_id, pane_id) = app_with_scrollback_runtime();
        let request = crate::api::schema::Request {
            id: "clear".into(),
            method: crate::api::schema::Method::PaneClear(PaneTarget {
                pane_id: public_pane_id,
            }),
        };
        assert!(crate::api::request_changes_ui(&request));
        let response = app.handle_api_request(request);
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        let runtime = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap();
        assert_eq!(runtime.scroll_metrics().unwrap().max_offset_from_bottom, 0);
    }

    #[tokio::test]
    async fn api_pane_get_exposes_scroll_metrics() {
        let (mut app, public_pane_id, pane_id) = app_with_scrollback_runtime();
        let runtime = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime");
        runtime.scroll_up(3);

        let response = app.handle_pane_get(
            "req".into(),
            PaneTarget {
                pane_id: public_pane_id,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneInfo { pane } = success.result else {
            panic!("expected pane info response");
        };
        let scroll = pane.scroll.expect("scroll metrics");
        assert_eq!(scroll.offset_from_bottom, 3);
        assert!(scroll.max_offset_from_bottom >= scroll.offset_from_bottom);
        assert_eq!(scroll.viewport_rows, 5);
    }

    #[tokio::test]
    async fn api_pane_scroll_sets_and_clamps_endpoint_owned_history() {
        let (mut app, public_pane_id, pane_id) = app_with_scrollback_runtime();
        let runtime = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime");
        let max_offset = runtime
            .scroll_metrics()
            .expect("scroll metrics")
            .max_offset_from_bottom;

        let response = app.handle_pane_scroll(
            "req".into(),
            PaneScrollParams {
                pane_id: public_pane_id,
                offset_from_bottom: u64::MAX,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneInfo { pane } = success.result else {
            panic!("expected pane info response");
        };
        assert_eq!(
            pane.scroll.expect("scroll metrics").offset_from_bottom,
            max_offset as u64
        );
    }

    #[tokio::test]
    async fn api_pane_selection_read_uses_endpoint_terminal_text() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state.insert_test_runtime(
            pane_id,
            crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
                20,
                5,
                1000,
                b"hello world",
            ),
        );

        let runtime = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .unwrap();
        let revision = runtime.content_seq();
        runtime.test_process_pty_bytes(b"\r\nagent is still working");
        assert_ne!(runtime.content_seq(), revision);
        let mut params = PaneSelectionReadParams {
            pane_id: public_pane_id.clone(),
            anchor: crate::api::schema::PaneTextPoint { row: 0, col: 0 },
            cursor: crate::api::schema::PaneTextPoint { row: 0, col: 4 },
            content_revision: Some(revision),
        };
        assert_eq!(
            app.pane_selection_text(&params).unwrap_err().0,
            "stale_content"
        );
        params.content_revision = None;
        let response = app.handle_pane_selection_read("req".into(), params);

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            success.result,
            ResponseResult::PaneSelection {
                pane_id: public_pane_id,
                text: "hello".into(),
            }
        );
    }

    #[tokio::test]
    async fn api_copy_motion_uses_endpoint_terminal_word_semantics() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state.insert_test_runtime(
            pane_id,
            crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
                20,
                5,
                1000,
                b"hello world",
            ),
        );

        let response = app.handle_pane_copy_motion(
            "req".into(),
            PaneCopyMotionParams {
                pane_id: public_pane_id.clone(),
                cursor: crate::api::schema::PaneTextPoint { row: 0, col: 0 },
                motion: PaneCopyMotion::NextWordStart,
                content_revision: None,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            success.result,
            ResponseResult::PaneCopyMotion {
                pane_id: public_pane_id,
                cursor: crate::api::schema::PaneTextPoint { row: 0, col: 6 },
                content_revision: 0,
            }
        );
    }

    #[tokio::test]
    async fn api_paragraph_motion_preserves_the_copy_cursor_column() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state.insert_test_runtime(
            pane_id,
            crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
                20,
                5,
                1000,
                b"one\r\n\r\nthree",
            ),
        );
        let response = app.handle_pane_copy_motion(
            "req".into(),
            PaneCopyMotionParams {
                pane_id: public_pane_id.clone(),
                cursor: PaneTextPoint { row: 0, col: 2 },
                motion: PaneCopyMotion::NextParagraph,
                content_revision: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            success.result,
            ResponseResult::PaneCopyMotion {
                pane_id: public_pane_id,
                cursor: PaneTextPoint { row: 1, col: 2 },
                content_revision: 0,
            }
        );
    }

    #[tokio::test]
    async fn api_copy_search_uses_endpoint_terminal_matches_and_wraps() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state.insert_test_runtime(
            pane_id,
            crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
                20,
                5,
                1000,
                b"alpha beta alpha",
            ),
        );

        let content_revision = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime")
            .content_seq();
        let response = app.handle_pane_copy_search(
            "req".into(),
            PaneCopySearchParams {
                pane_id: public_pane_id.clone(),
                query: "alpha".into(),
                direction: PaneCopySearchDirection::Forward,
                cursor: PaneTextPoint { row: 0, col: 0 },
                content_revision,
                previous: None,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneCopySearch {
            pane_id,
            matches,
            current,
            total,
            current_global,
            ..
        } = success.result
        else {
            panic!("expected copy search response");
        };
        assert_eq!(pane_id, public_pane_id);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].start, PaneTextPoint { row: 0, col: 0 });
        assert_eq!(matches[1].start, PaneTextPoint { row: 0, col: 11 });
        assert_eq!(current, Some(1));
        assert_eq!(current_global, Some(1));
        assert_eq!(total, 2);
    }

    #[tokio::test]
    async fn api_copy_search_bounds_returned_matches_but_keeps_exact_total() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let text = "a ".repeat(1500);
        app.state.insert_test_runtime(
            pane_id,
            crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
                200,
                20,
                4000,
                text.as_bytes(),
            ),
        );
        let content_revision = app
            .state
            .runtime_for_pane_in_workspace(&app.terminal_runtimes, 0, pane_id)
            .expect("runtime")
            .content_seq();

        let response = app.handle_pane_copy_search(
            "req".into(),
            PaneCopySearchParams {
                pane_id: public_pane_id,
                query: "a".into(),
                direction: PaneCopySearchDirection::Forward,
                cursor: PaneTextPoint { row: 0, col: 0 },
                content_revision,
                previous: None,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneCopySearch { matches, total, .. } = success.result else {
            panic!("expected copy search response");
        };
        assert_eq!(total, 1500);
        assert_eq!(matches.len(), 1024);
    }

    #[tokio::test]
    async fn api_copy_search_rejects_stale_content_revision() {
        let (mut app, public_pane_id) = app_with_test_workspace();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state.insert_test_runtime(
            pane_id,
            crate::terminal::TerminalRuntime::test_with_scrollback_bytes(
                20,
                5,
                1000,
                b"alpha beta",
            ),
        );
        let response = app.handle_pane_copy_search(
            "req".into(),
            PaneCopySearchParams {
                pane_id: public_pane_id,
                query: "alpha".into(),
                direction: PaneCopySearchDirection::Forward,
                cursor: PaneTextPoint { row: 0, col: 0 },
                content_revision: 2,
                previous: None,
            },
        );
        assert!(response.contains("stale_content"));
    }

    #[tokio::test]
    async fn api_edit_scrollback_rejects_a_pane_that_is_no_longer_focused() {
        let (mut app, public_pane_id, _pane_id) = app_with_scrollback_runtime();
        app.state.active = None;

        let response = app.handle_pane_edit_scrollback(
            "req".into(),
            PaneTarget {
                pane_id: public_pane_id,
            },
        );

        assert_eq!(metadata_error_code(&response), "stale_pane_target");
        assert!(app.overlay_panes.is_empty());
    }

    #[tokio::test]
    async fn api_pane_read_reports_when_older_rows_are_omitted() {
        let (mut app, public_pane_id, _pane_id) = app_with_scrollback_runtime();

        let response = app.handle_pane_read(
            "req".into(),
            PaneReadParams {
                pane_id: public_pane_id,
                source: crate::api::schema::ReadSource::Recent,
                lines: Some(2),
                format: crate::api::schema::ReadFormat::Text,
                strip_ansi: true,
                intent: crate::api::schema::ReadIntent::Interactive,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneRead { read } = success.result else {
            panic!("expected pane read response");
        };
        assert!(read.text.contains("line 19"));
        assert!(read.truncated);
    }

    #[tokio::test]
    async fn api_pane_send_keys_preserves_legacy_control_c_aliases() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(3);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["C-c".into(), "c-c".into(), "ctrl+c".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x03]));
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x03]));
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x03]));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_keys_does_not_type_super_chord_into_legacy_pane() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        assert_eq!(
            app.lookup_runtime_sender(0, internal_pane_id)
                .unwrap()
                .keyboard_protocol(),
            crate::input::KeyboardProtocol::Legacy
        );

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["cmd+c".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert_eq!(success.result, ResponseResult::Ok {});
        // Neither a bare "c" (#3710) nor a Kitty report the shell prints (#4356).
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_keys_reports_super_chord_to_kitty_pane() {
        let (mut app, pane_id) = app_with_test_workspace();
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80,
                24,
                0,
                b"\x1b[>1u",
                1,
            );
        app.state.insert_test_runtime(internal_pane_id, runtime);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["cmd+c".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(
            rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x1b[99;9u")
        );
    }

    #[tokio::test]
    async fn api_pane_send_keys_accepts_literal_plus() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["+".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"+"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_keys_sends_shifted_punctuation_as_text_in_kitty_mode() {
        let (mut app, pane_id) = app_with_test_workspace();
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let (runtime, mut rx) =
            crate::terminal::TerminalRuntime::test_with_channel_and_scrollback_bytes(
                80,
                24,
                0,
                b"\x1b[>7u",
                1,
            );
        app.state.insert_test_runtime(internal_pane_id, runtime);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["shift+?".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"?"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_input_brackets_text_and_enter_atomically() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.lookup_runtime_sender(0, internal_pane_id)
            .unwrap()
            .test_process_pty_bytes(b"\x1b[?2004h");

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendInput(PaneSendInputParams {
                input_source: None,
                pane_id,
                text: "A != B".into(),
                keys: vec!["Enter".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(
            rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x1b[200~A != B\x1b[201~\r")
        );
        assert!(rx.try_recv().is_err());
    }

    /// A `pane.send_text` request as a client sends it.
    fn send_text_request(
        pane_id: &str,
        text: &str,
        bracketed: bool,
    ) -> crate::api::schema::Request {
        serde_json::from_value(serde_json::json!({
            "id": "req",
            "method": "pane.send_text",
            "params": {"pane_id": pane_id, "text": text, "bracketed": bracketed},
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn api_pane_send_text_bracketed_wraps_when_the_program_enabled_bracketed_paste() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.lookup_runtime_sender(0, internal_pane_id)
            .unwrap()
            .test_process_pty_bytes(b"\x1b[?2004h");

        let response =
            app.handle_api_request(send_text_request(&pane_id, "echo one\necho two\n", true));

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(
            rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x1b[200~echo one\necho two\n\x1b[201~")
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_text_bracketed_is_refused_and_writes_nothing_without_bracketed_paste() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);

        let response = app.handle_api_request(send_text_request(&pane_id, "rm -rf ~\n", true));

        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "bracketed_paste_unavailable");
        assert!(rx.try_recv().is_err(), "nothing reaches the pane");

        // Without `bracketed` the text is written as it is, as before.
        let response = app.handle_api_request(send_text_request(&pane_id, "ls\n", false));
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"ls\n"));
    }

    #[tokio::test]
    async fn api_pane_send_text_bracketed_neutralises_an_embedded_paste_end() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.lookup_runtime_sender(0, internal_pane_id)
            .unwrap()
            .test_process_pty_bytes(b"\x1b[?2004h");
        // Removing the inner end marker of the second one joins its halves
        // into another end marker, which must go too.
        let text = "a\x1b[201~b\x1b[20\x1b[201~1~c\n";

        let response = app.handle_api_request(send_text_request(&pane_id, text, true));

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(
            rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x1b[200~abc\n\x1b[201~")
        );
    }

    /// A `pane.send_bracketed_text` request as a client sends it.
    fn send_bracketed_text_request(pane_id: &str, text: &str) -> crate::api::schema::Request {
        serde_json::from_value(serde_json::json!({
            "id": "req",
            "method": "pane.send_bracketed_text",
            "params": {"pane_id": pane_id, "text": text},
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn api_pane_send_bracketed_text_wraps_when_the_program_enabled_bracketed_paste() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.lookup_runtime_sender(0, internal_pane_id)
            .unwrap()
            .test_process_pty_bytes(b"\x1b[?2004h");

        let response = app.handle_api_request(send_bracketed_text_request(
            &pane_id,
            "echo one\x1b[201~\necho two\n",
        ));

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(
            rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"\x1b[200~echo one\necho two\n\x1b[201~")
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_bracketed_text_is_refused_and_writes_nothing_without_bracketed_paste() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);

        let response = app.handle_api_request(send_bracketed_text_request(&pane_id, "rm -rf ~\n"));

        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "bracketed_paste_unavailable");
        assert!(rx.try_recv().is_err(), "nothing reaches the pane");
    }

    #[tokio::test]
    async fn api_pane_send_input_keys_accept_key_combo_chords() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendInput(PaneSendInputParams {
                input_source: None,
                pane_id,
                text: String::new(),
                keys: vec!["ctrl+j".into()],
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from(vec![0x0a]));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_input_raw_etx_marks_nearby_idle_as_aborted() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(1);
        let internal_pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.terminal_id_for_pane(0, internal_pane_id).unwrap();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Pi), AgentState::Working);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendInput(PaneSendInputParams {
                input_source: None,
                pane_id,
                text: "\x03".into(),
                keys: Vec::new(),
            }),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.result, ResponseResult::Ok {});
        assert_eq!(rx.try_recv().unwrap(), bytes::Bytes::from_static(b"\x03"));
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_detected_state(Some(Agent::Pi), AgentState::Idle);
        let record = terminal
            .record_completed_turn(42, crate::terminal::state::TurnCompletionContext::default());
        assert_eq!(record.outcome, crate::terminal::TurnOutcome::Aborted);
    }

    #[tokio::test]
    async fn api_pane_send_keys_rejects_invalid_keys_before_writing() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(2);

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id,
                keys: vec!["ctrl+h".into(), "not-a-key".into()],
            }),
        });

        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "invalid_key");
        assert_eq!(error.error.message, "unsupported key not-a-key");
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn api_pane_send_input_rejects_prefix_bindings_before_writing_text_or_keys() {
        let (mut app, pane_id, mut rx) = app_with_send_key_runtime(4);
        let raw_key = " prefix+h ".to_string();

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneSendInput(PaneSendInputParams {
                input_source: None,
                pane_id,
                text: "hello".into(),
                keys: vec!["ctrl+h".into(), raw_key.clone()],
            }),
        });

        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "invalid_key");
        assert_eq!(error.error.message, format!("unsupported key {raw_key}"));
        assert!(rx.try_recv().is_err());
    }

    fn app_with_linked_worktree() -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![Workspace::test_new("issue")];
        app.state.ensure_test_terminals();
        app.state.workspaces[0].worktree_space = Some(crate::workspace::WorktreeSpaceMembership {
            key: "repo-key".into(),
            label: "herdr".into(),
            repo_root: "/repo/herdr".into(),
            checkout_path: "/repo/herdr-issue".into(),
            is_linked_worktree: true,
        });
        app
    }

    fn seed_terminal_states(app: &mut App) {
        for ws in &app.state.workspaces {
            for tab in &ws.tabs {
                for pane in tab.panes.values() {
                    app.state
                        .terminals
                        .entry(pane.attached_terminal_id.clone())
                        .or_insert_with(|| {
                            crate::terminal::TerminalState::new(
                                pane.attached_terminal_id.clone(),
                                std::path::PathBuf::from("/herdr-test"),
                            )
                        });
                }
            }
        }
    }

    #[test]
    fn api_pane_close_closes_linked_worktree_workspace_only() {
        let mut app = app_with_linked_worktree();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();

        let response = app.handle_pane_close(
            "req".into(),
            PaneTarget {
                pane_id: public_pane_id,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
        assert!(app.state.workspaces.is_empty());
    }

    #[test]
    fn api_pane_current_prefers_caller_pane_id() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.ensure_test_terminals();
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        let root_public = app.public_pane_id(0, root).unwrap();
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_current(
            "req".into(),
            crate::api::schema::PaneCurrentParams {
                caller_pane_id: Some(right_public.clone()),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneCurrent { pane } = success.result else {
            panic!("expected pane current response");
        };
        assert_eq!(pane.pane_id, right_public);
        assert!(!pane.focused);
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(root));
        assert_ne!(pane.pane_id, root_public);
    }

    #[test]
    fn api_pane_current_falls_back_to_focused_pane() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        let root_public = app.public_pane_id(0, root).unwrap();

        let response = app.handle_pane_current(
            "req".into(),
            crate::api::schema::PaneCurrentParams::default(),
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneCurrent { pane } = success.result else {
            panic!("expected pane current response");
        };
        assert_eq!(pane.pane_id, root_public);
        assert!(pane.focused);
    }

    #[test]
    fn api_pane_current_dispatches_through_socket_request() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let root_public = app.public_pane_id(0, root).unwrap();

        let response = app.handle_api_request(crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneCurrent(
                crate::api::schema::PaneCurrentParams::default(),
            ),
        });

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneCurrent { pane } = success.result else {
            panic!("expected pane current response");
        };
        assert_eq!(pane.pane_id, root_public);
    }

    #[test]
    fn api_pane_current_reports_invalid_caller_pane_id() {
        let mut app = app_with_linked_worktree();

        let response = app.handle_pane_current(
            "req".into(),
            crate::api::schema::PaneCurrentParams {
                caller_pane_id: Some("missing".into()),
            },
        );

        assert_eq!(metadata_error_code(&response), "pane_not_found");
    }

    #[test]
    fn api_pane_current_reports_no_active_pane() {
        let mut app = app_with_linked_worktree();
        app.state.active = None;

        let response = app.handle_pane_current(
            "req".into(),
            crate::api::schema::PaneCurrentParams::default(),
        );

        assert_eq!(metadata_error_code(&response), "pane_not_found");
    }

    #[test]
    fn api_pane_swap_explicit_source_and_target_preserves_focus_and_returns_layout() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let target = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(source);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let source_public = app.public_pane_id(0, source).unwrap();
        let target_public = app.public_pane_id(0, target).unwrap();

        let response = app.handle_pane_swap(
            "req".into(),
            PaneSwapParams {
                source_pane_id: Some(source_public.clone()),
                target_pane_id: Some(target_public.clone()),
                ..PaneSwapParams::default()
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneSwap { swap } = success.result else {
            panic!("expected pane swap response");
        };
        assert!(swap.changed);
        assert_eq!(swap.reason, None);
        assert_eq!(swap.source_pane_id, source_public);
        assert_eq!(swap.target_pane_id, Some(target_public));
        assert_eq!(swap.focused_pane_id, swap.source_pane_id);
        assert_eq!(swap.layout.focused_pane_id, swap.source_pane_id);
        assert_eq!(swap.layout.panes.len(), 2);
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(source));
    }

    #[test]
    fn api_pane_swap_direction_no_neighbor_returns_unchanged_layout() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        app.state.workspaces[0].tabs[0].layout.focus_pane(source);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let source_public = app.public_pane_id(0, source).unwrap();

        let response = app.handle_pane_swap(
            "req".into(),
            PaneSwapParams {
                pane_id: Some(source_public.clone()),
                direction: Some(PaneDirection::Left),
                ..PaneSwapParams::default()
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneSwap { swap } = success.result else {
            panic!("expected pane swap response");
        };
        assert!(!swap.changed);
        assert_eq!(swap.reason, Some(PaneSwapReason::NoNeighbor));
        assert_eq!(swap.source_pane_id, source_public);
        assert_eq!(swap.target_pane_id, None);
        assert_eq!(swap.layout.panes.len(), 1);
        assert!(app.event_hub.events_after(0).is_empty());
    }

    #[test]
    fn api_pane_swap_explicit_missing_target_returns_not_found_noop() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let source_public = app.public_pane_id(0, source).unwrap();

        let response = app.handle_pane_swap(
            "req".into(),
            PaneSwapParams {
                source_pane_id: Some(source_public.clone()),
                target_pane_id: Some("missing-pane".into()),
                ..PaneSwapParams::default()
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneSwap { swap } = success.result else {
            panic!("expected pane swap response");
        };
        assert!(!swap.changed);
        assert_eq!(swap.reason, Some(PaneSwapReason::NotFound));
        assert_eq!(swap.source_pane_id, source_public);
        assert_eq!(swap.target_pane_id, Some("missing-pane".into()));
        assert_eq!(swap.layout.panes.len(), 1);
    }

    #[test]
    fn api_pane_swap_explicit_missing_source_returns_not_found_noop() {
        let mut app = app_with_linked_worktree();
        let target = app.state.workspaces[0].tabs[0].root_pane;
        let target_public = app.public_pane_id(0, target).unwrap();

        let response = app.handle_pane_swap(
            "req".into(),
            PaneSwapParams {
                source_pane_id: Some("missing-pane".into()),
                target_pane_id: Some(target_public.clone()),
                ..PaneSwapParams::default()
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneSwap { swap } = success.result else {
            panic!("expected pane swap response");
        };
        assert!(!swap.changed);
        assert_eq!(swap.reason, Some(PaneSwapReason::NotFound));
        assert_eq!(swap.source_pane_id, "missing-pane");
        assert_eq!(swap.target_pane_id, Some(target_public));
        assert_eq!(swap.layout.panes.len(), 1);
    }

    #[test]
    fn api_pane_swap_explicit_cross_workspace_preserves_target_id() {
        let mut app = app_with_linked_worktree();
        app.state.workspaces.push(Workspace::test_new("other"));
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let target = app.state.workspaces[1].tabs[0].root_pane;
        let source_public = app.public_pane_id(0, source).unwrap();
        let target_public = app.public_pane_id(1, target).unwrap();

        let response = app.handle_pane_swap(
            "req".into(),
            PaneSwapParams {
                source_pane_id: Some(source_public.clone()),
                target_pane_id: Some(target_public.clone()),
                ..PaneSwapParams::default()
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneSwap { swap } = success.result else {
            panic!("expected pane swap response");
        };
        assert!(!swap.changed);
        assert_eq!(swap.reason, Some(PaneSwapReason::CrossTab));
        assert_eq!(swap.source_pane_id, source_public);
        assert_eq!(swap.target_pane_id, Some(target_public));
        assert_eq!(swap.layout.workspace_id, app.public_workspace_id(0));
    }

    #[test]
    fn api_pane_move_to_existing_tab_preserves_internal_pane_and_terminal() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let source_terminal = app.state.workspaces[0].tabs[0]
            .terminal_id(source)
            .unwrap()
            .clone();
        let target_tab = app.state.workspaces[0].test_add_tab(Some("target"));
        let target = app.state.workspaces[0].tabs[target_tab].root_pane;
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();
        let source_tab_public = app.public_tab_id(0, 0).unwrap();
        let target_public = app.public_pane_id(0, target).unwrap();
        let target_tab_public = app.public_tab_id(0, target_tab).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public.clone(),
                destination: PaneMoveDestination::Tab {
                    tab_id: target_tab_public.clone(),
                    target_pane_id: Some(target_public),
                    split: SplitDirection::Right,
                    ratio: Some(0.25),
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert_eq!(move_result.reason, None);
        assert_eq!(move_result.previous_pane_id, source_public);
        assert_eq!(move_result.previous_tab_id, source_tab_public);
        assert_eq!(move_result.pane.pane_id, move_result.previous_pane_id);
        assert_eq!(move_result.pane.tab_id, target_tab_public);
        assert_eq!(move_result.pane.terminal_id, source_terminal.to_string());
        assert_eq!(move_result.closed_tab_id, Some(source_tab_public));
        assert_eq!(move_result.closed_workspace_id, None);
        assert_eq!(move_result.target_layout.panes.len(), 2);
        assert_eq!(app.state.workspaces[0].tabs.len(), 1);
        assert_eq!(app.state.workspaces[0].tabs[0].layout.focused(), source);
        assert_eq!(
            app.state.workspaces[0].tabs[0].terminal_id(source),
            Some(&source_terminal)
        );
    }
    #[test]
    fn api_pane_move_to_existing_tab_across_workspace_reassigns_public_pane_id() {
        let mut app = app_with_linked_worktree();
        app.state.workspaces.push(Workspace::test_new("other"));
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let source_terminal = app.state.workspaces[0].tabs[0]
            .terminal_id(source)
            .unwrap()
            .clone();
        let target = app.state.workspaces[1].tabs[0].root_pane;
        seed_terminal_states(&mut app);
        app.state
            .terminals
            .get_mut(&source_terminal)
            .unwrap()
            .set_detected_state(Some(Agent::Pi), AgentState::Idle);
        let previous_pane_id = app.public_pane_id(0, source).unwrap();
        let previous_workspace_id = app.public_workspace_id(0);
        let target_workspace_id = app.public_workspace_id(1);
        let target_tab_id = app.public_tab_id(1, 0).unwrap();
        let target_pane_id = app.public_pane_id(1, target).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: previous_pane_id.clone(),
                destination: PaneMoveDestination::Tab {
                    tab_id: target_tab_id.clone(),
                    target_pane_id: Some(target_pane_id),
                    split: SplitDirection::Down,
                    ratio: None,
                },
                focus: false,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert_eq!(move_result.previous_pane_id, previous_pane_id);
        assert_eq!(move_result.previous_workspace_id, previous_workspace_id);
        assert_eq!(move_result.closed_workspace_id, Some(previous_workspace_id));
        assert_ne!(move_result.pane.pane_id, move_result.previous_pane_id);
        assert!(move_result
            .pane
            .pane_id
            .starts_with(&format!("{target_workspace_id}:p")));
        assert_eq!(move_result.pane.workspace_id, target_workspace_id);
        assert_eq!(move_result.pane.tab_id, target_tab_id);
        assert_eq!(move_result.pane.terminal_id, source_terminal.to_string());
        assert_eq!(app.state.workspaces.len(), 1);
        assert_eq!(
            app.state.workspaces[0].tabs[0].terminal_id(source),
            Some(&source_terminal)
        );
        assert_eq!(app.parse_pane_id(&previous_pane_id), Some((0, source)));
        assert!(matches!(
            app.resolve_agent_target(&previous_pane_id),
            Err(crate::app::terminal_targets::TerminalTargetError::NotFound { .. })
        ));
        assert!(app.resolve_agent_target(&move_result.pane.pane_id).is_ok());
    }

    #[test]
    fn api_pane_move_legacy_target_tab_id_survives_source_workspace_removal() {
        let mut app = app_with_linked_worktree();
        app.state.workspaces.push(Workspace::test_new("other"));
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let source_terminal = app.state.workspaces[0].tabs[0]
            .terminal_id(source)
            .unwrap()
            .clone();
        let target = app.state.workspaces[1].tabs[0].root_pane;
        seed_terminal_states(&mut app);
        let source_workspace_id = app.public_workspace_id(0);
        let target_workspace_id = app.public_workspace_id(1);
        let target_tab_id = app.public_tab_id(1, 0).unwrap();
        let source_public = app.public_pane_id(0, source).unwrap();
        let target_public = app.public_pane_id(1, target).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public,
                destination: PaneMoveDestination::Tab {
                    tab_id: "t_2_1".into(),
                    target_pane_id: Some(target_public),
                    split: SplitDirection::Right,
                    ratio: None,
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert_eq!(app.state.workspaces.len(), 1);
        assert_eq!(move_result.closed_workspace_id, Some(source_workspace_id));
        assert_eq!(move_result.pane.workspace_id, target_workspace_id);
        assert_eq!(move_result.pane.tab_id, target_tab_id);
        assert_eq!(move_result.pane.terminal_id, source_terminal.to_string());
        assert_eq!(
            app.state.workspaces[0].tabs[0].terminal_id(source),
            Some(&source_terminal)
        );
    }

    #[test]
    fn api_pane_move_to_new_tab_creates_tab_without_spawning_terminal() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        let source_terminal = app.state.workspaces[0].tabs[0]
            .terminal_id(source)
            .unwrap()
            .clone();
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public.clone(),
                destination: PaneMoveDestination::NewTab {
                    workspace_id: None,
                    label: Some("moved".into()),
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert_eq!(
            move_result
                .created_tab
                .as_ref()
                .map(|tab| tab.label.as_str()),
            Some("moved")
        );
        assert_eq!(
            move_result.created_tab.as_ref().map(|tab| tab.focused),
            Some(true)
        );
        assert_eq!(move_result.closed_tab_id, None);
        assert_eq!(move_result.pane.pane_id, source_public);
        assert_eq!(move_result.pane.terminal_id, source_terminal.to_string());
        assert_eq!(app.state.workspaces[0].tabs.len(), 2);
        assert!(app.state.workspaces[0].tabs[0].terminal_id(right).is_some());
        assert_eq!(
            app.state.workspaces[0].tabs[1].terminal_id(source),
            Some(&source_terminal)
        );
        let envelopes = app.event_hub.events_after(0);
        let events: Vec<_> = envelopes
            .iter()
            .map(|(_, envelope)| envelope.event)
            .collect();
        assert_eq!(
            events,
            vec![
                EventKind::TabCreated,
                EventKind::PaneMoved,
                EventKind::LayoutUpdated,
                EventKind::LayoutUpdated,
            ]
        );
        match &envelopes[0].1.data {
            EventData::TabCreated { tab } => assert!(tab.focused),
            other => panic!("expected tab created event, got {other:?}"),
        }
        assert!(matches!(
            &envelopes[2].1.data,
            EventData::LayoutUpdated { layout }
                if layout.tab_id == app.public_tab_id(0, 0).unwrap()
        ));
        assert!(matches!(
            &envelopes[3].1.data,
            EventData::LayoutUpdated { layout }
                if layout.tab_id == app.public_tab_id(0, 1).unwrap()
        ));
    }

    #[test]
    fn api_pane_move_only_pane_to_new_tab_uses_app_render_handles() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public,
                destination: PaneMoveDestination::NewTab {
                    workspace_id: None,
                    label: Some("moved".into()),
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert!(std::sync::Arc::ptr_eq(
            &app.state.workspaces[0].tabs[0].render_notify,
            &app.render_notify
        ));
        assert!(std::sync::Arc::ptr_eq(
            &app.state.workspaces[0].tabs[0].render_dirty,
            &app.render_dirty
        ));
    }

    #[test]
    fn api_pane_move_to_new_workspace_closes_empty_source_workspace() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let source_terminal = app.state.workspaces[0].tabs[0]
            .terminal_id(source)
            .unwrap()
            .clone();
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();
        let source_workspace = app.public_workspace_id(0);

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public.clone(),
                destination: PaneMoveDestination::NewWorkspace {
                    label: Some("promoted".into()),
                    tab_label: Some("main".into()),
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert_eq!(move_result.closed_workspace_id, Some(source_workspace));
        assert_eq!(
            move_result
                .created_workspace
                .as_ref()
                .map(|ws| ws.label.as_str()),
            Some("promoted")
        );
        assert_eq!(
            move_result.created_workspace.as_ref().map(|ws| ws.focused),
            Some(true)
        );
        assert_eq!(
            move_result
                .created_tab
                .as_ref()
                .map(|tab| tab.label.as_str()),
            Some("main")
        );
        assert_eq!(
            move_result.created_tab.as_ref().map(|tab| tab.focused),
            Some(true)
        );
        assert_ne!(move_result.pane.pane_id, source_public);
        assert_eq!(move_result.pane.terminal_id, source_terminal.to_string());
        assert_eq!(app.state.workspaces.len(), 1);
        assert_eq!(
            app.state.workspaces[0].tabs[0].terminal_id(source),
            Some(&source_terminal)
        );
        assert!(std::sync::Arc::ptr_eq(
            &app.state.workspaces[0].tabs[0].render_notify,
            &app.render_notify
        ));
        assert!(std::sync::Arc::ptr_eq(
            &app.state.workspaces[0].tabs[0].render_dirty,
            &app.render_dirty
        ));
        let envelopes = app.event_hub.events_after(0);
        let events: Vec<_> = envelopes
            .iter()
            .map(|(_, envelope)| envelope.event)
            .collect();
        assert_eq!(
            events,
            vec![
                EventKind::TabClosed,
                EventKind::WorkspaceClosed,
                EventKind::WorkspaceCreated,
                EventKind::TabCreated,
                EventKind::PaneMoved,
                EventKind::LayoutUpdated,
            ]
        );
        match &envelopes[2].1.data {
            EventData::WorkspaceCreated { workspace } => assert!(workspace.focused),
            other => panic!("expected workspace created event, got {other:?}"),
        }
        match &envelopes[3].1.data {
            EventData::TabCreated { tab } => assert!(tab.focused),
            other => panic!("expected tab created event, got {other:?}"),
        }
        match &envelopes[5].1.data {
            EventData::LayoutUpdated { layout } => assert_eq!(
                layout.tab_id,
                app.public_tab_id(0, 0)
                    .expect("created workspace should have a first tab")
            ),
            other => panic!("expected layout updated event, got {other:?}"),
        }
    }

    #[test]
    fn api_pane_move_same_tab_returns_same_tab_noop() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();
        let source_tab = app.public_tab_id(0, 0).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public,
                destination: PaneMoveDestination::Tab {
                    tab_id: source_tab,
                    target_pane_id: None,
                    split: SplitDirection::Right,
                    ratio: None,
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(!move_result.changed);
        assert_eq!(move_result.reason, Some(PaneMoveReason::SameTab));
        assert_eq!(app.state.workspaces[0].tabs.len(), 1);
    }

    #[test]
    fn api_pane_move_rejects_target_pane_outside_target_tab() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let target_tab = app.state.workspaces[0].test_add_tab(Some("target"));
        let other_tab = app.state.workspaces[0].test_add_tab(Some("other"));
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();
        let target_tab_public = app.public_tab_id(0, target_tab).unwrap();
        let wrong_target = app
            .public_pane_id(0, app.state.workspaces[0].tabs[other_tab].root_pane)
            .unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public,
                destination: PaneMoveDestination::Tab {
                    tab_id: target_tab_public,
                    target_pane_id: Some(wrong_target),
                    split: SplitDirection::Right,
                    ratio: None,
                },
                focus: true,
            },
        );

        let error: crate::api::schema::ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "target_pane_not_found");
        assert_eq!(app.state.workspaces[0].tabs.len(), 3);
    }

    #[test]
    fn api_pane_move_existing_tab_no_focus_preserves_previous_target_focus() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let target_tab = app.state.workspaces[0].test_add_tab(Some("target"));
        let previously_focused = app.state.workspaces[0].tabs[target_tab].root_pane;
        app.state.workspaces[0].active_tab = target_tab;
        let explicit_target =
            app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[target_tab]
            .layout
            .focus_pane(previously_focused);
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();
        let target_tab_public = app.public_tab_id(0, target_tab).unwrap();
        let explicit_target_public = app.public_pane_id(0, explicit_target).unwrap();
        let previously_focused_public = app.public_pane_id(0, previously_focused).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public,
                destination: PaneMoveDestination::Tab {
                    tab_id: target_tab_public,
                    target_pane_id: Some(explicit_target_public),
                    split: SplitDirection::Right,
                    ratio: None,
                },
                focus: false,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(move_result.changed);
        assert_eq!(move_result.focused_pane_id, previously_focused_public);
        assert_eq!(
            app.state.workspaces[0].tabs[0].layout.focused(),
            previously_focused
        );
    }

    #[test]
    fn api_pane_move_recovery_restores_removed_source_workspace() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let source_terminal = app.state.workspaces[0].tabs[0]
            .terminal_id(source)
            .unwrap()
            .clone();
        let previous_workspace_id = app.public_workspace_id(0);
        let context = PaneMoveRecoveryContext {
            source_ws_idx: 0,
            previous_workspace_id: previous_workspace_id.clone(),
            previous_workspace_label: app.state.workspaces[0].custom_name.clone(),
            previous_tab_label: app.state.workspaces[0].tabs[0].custom_name.clone(),
            previous_worktree_space: app.state.workspaces[0].worktree_space.clone(),
            identity_cwd: app.state.workspaces[0].identity_cwd.clone(),
        };
        let taken = app.state.workspaces[0]
            .take_pane_for_move(source)
            .expect("source pane should be movable");
        app.state.workspaces.remove(0);
        app.state.active = None;
        app.state.selected = 0;

        app.recover_failed_pane_move(context, taken.moved);

        assert_eq!(app.state.workspaces.len(), 1);
        assert_eq!(app.state.workspaces[0].id, previous_workspace_id);
        assert_eq!(
            app.state.workspaces[0].tabs[0].terminal_id(source),
            Some(&source_terminal)
        );
        assert_eq!(
            app.parse_pane_id(&format!("{previous_workspace_id}:p1")),
            Some((0, source))
        );
    }

    #[test]
    fn api_pane_move_to_zoomed_target_returns_target_layout() {
        let mut app = app_with_linked_worktree();
        let source = app.state.workspaces[0].tabs[0].root_pane;
        let target_tab = app.state.workspaces[0].test_add_tab(Some("target"));
        let target = app.state.workspaces[0].tabs[target_tab].root_pane;
        app.state.workspaces[0].tabs[target_tab].zoomed = true;
        seed_terminal_states(&mut app);
        let source_public = app.public_pane_id(0, source).unwrap();
        let target_tab_public = app.public_tab_id(0, target_tab).unwrap();
        let target_public = app.public_pane_id(0, target).unwrap();

        let response = app.handle_pane_move(
            "req".into(),
            PaneMoveParams {
                pane_id: source_public,
                destination: PaneMoveDestination::Tab {
                    tab_id: target_tab_public.clone(),
                    target_pane_id: Some(target_public),
                    split: SplitDirection::Right,
                    ratio: None,
                },
                focus: true,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneMove { move_result } = success.result else {
            panic!("expected pane move response");
        };
        assert!(!move_result.changed);
        assert_eq!(move_result.reason, Some(PaneMoveReason::ZoomedTab));
        assert_eq!(move_result.target_layout.tab_id, target_tab_public);
        assert_eq!(
            move_result
                .source_layout
                .as_ref()
                .map(|layout| layout.tab_id.as_str()),
            app.public_tab_id(0, 0).as_deref()
        );
    }

    #[test]
    fn api_pane_zoom_current_toggles_zoom() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let _right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        let root_public = app.public_pane_id(0, root).unwrap();

        let response = app.handle_pane_zoom("req".into(), PaneZoomParams::default());

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(zoom.changed);
        assert!(zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert_eq!(zoom.reason, None);
        assert_eq!(zoom.pane_id, root_public);
        assert_eq!(zoom.focused_pane_id, zoom.pane_id);
        assert!(zoom.zoomed);
        assert!(zoom.layout.zoomed);
        assert!(matches!(
            &app.event_hub.events_after(0).last().expect("layout event").1.data,
            EventData::LayoutUpdated { layout }
                if layout.tab_id == app.public_tab_id(0, 0).unwrap() && layout.zoomed
        ));

        let response = app.handle_pane_zoom("req".into(), PaneZoomParams::default());
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(zoom.changed);
        assert!(zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert!(!zoom.zoomed);
        assert!(!zoom.layout.zoomed);
        assert!(matches!(
            &app.event_hub.events_after(0).last().expect("layout event").1.data,
            EventData::LayoutUpdated { layout }
                if layout.tab_id == app.public_tab_id(0, 0).unwrap() && !layout.zoomed
        ));
    }

    #[test]
    fn api_pane_zoom_single_pane_returns_noop() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let root_public = app.public_pane_id(0, root).unwrap();

        let response = app.handle_pane_zoom(
            "req".into(),
            PaneZoomParams {
                pane_id: Some(root_public.clone()),
                mode: PaneZoomMode::Toggle,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(!zoom.changed);
        assert!(!zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert_eq!(zoom.reason, Some(PaneZoomReason::SinglePane));
        assert_eq!(zoom.pane_id, root_public);
        assert!(!zoom.zoomed);
        assert!(!app.state.workspaces[0].tabs[0].zoomed);
    }

    #[test]
    fn api_pane_zoom_on_and_off_are_idempotent() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let _right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        let root_public = app.public_pane_id(0, root).unwrap();

        let response = app.handle_pane_zoom(
            "req".into(),
            PaneZoomParams {
                pane_id: Some(root_public.clone()),
                mode: PaneZoomMode::On,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(zoom.changed);
        assert!(zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert!(zoom.zoomed);

        let response = app.handle_pane_zoom(
            "req".into(),
            PaneZoomParams {
                pane_id: Some(root_public.clone()),
                mode: PaneZoomMode::On,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(!zoom.changed);
        assert!(!zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert_eq!(zoom.reason, Some(PaneZoomReason::AlreadyZoomed));
        assert!(zoom.zoomed);

        let response = app.handle_pane_zoom(
            "req".into(),
            PaneZoomParams {
                pane_id: Some(root_public),
                mode: PaneZoomMode::Off,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(zoom.changed);
        assert!(zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert!(!zoom.zoomed);

        let response = app.handle_pane_zoom(
            "req".into(),
            PaneZoomParams {
                pane_id: None,
                mode: PaneZoomMode::Off,
            },
        );
        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(!zoom.changed);
        assert!(!zoom.zoom_changed);
        assert!(!zoom.focus_changed);
        assert_eq!(zoom.reason, Some(PaneZoomReason::AlreadyUnzoomed));
        assert!(!zoom.zoomed);
    }

    #[test]
    fn api_pane_zoom_idempotent_mode_reports_focus_change() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        app.state.workspaces[0].tabs[0].zoomed = true;
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_zoom(
            "req".into(),
            PaneZoomParams {
                pane_id: Some(right_public),
                mode: PaneZoomMode::On,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneZoom { zoom } = success.result else {
            panic!("expected pane zoom response");
        };
        assert!(zoom.changed);
        assert!(!zoom.zoom_changed);
        assert!(zoom.focus_changed);
        assert_eq!(zoom.reason, Some(PaneZoomReason::AlreadyZoomed));
        assert!(zoom.zoomed);
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(right));
        assert!(matches!(
            &app.event_hub.events_after(0).last().expect("layout event").1.data,
            EventData::LayoutUpdated { layout }
                if layout.focused_pane_id == app.public_pane_id(0, right).unwrap()
        ));
    }

    #[test]
    fn api_pane_zoom_params_serialize_modes() {
        let request = crate::api::schema::Request {
            id: "req".into(),
            method: crate::api::schema::Method::PaneZoom(PaneZoomParams {
                pane_id: Some("issue-1".into()),
                mode: PaneZoomMode::On,
            }),
        };

        let encoded = serde_json::to_string(&request).unwrap();
        assert!(encoded.contains("\"method\":\"pane.zoom\""));
        assert!(encoded.contains("\"mode\":\"on\""));

        let decoded: crate::api::schema::Request = serde_json::from_str(&encoded).unwrap();
        let crate::api::schema::Method::PaneZoom(params) = decoded.method else {
            panic!("expected pane zoom request");
        };
        assert_eq!(params.pane_id, Some("issue-1".into()));
        assert_eq!(params.mode, PaneZoomMode::On);
    }

    #[test]
    fn api_pane_layout_returns_public_ids_rects_and_splits() {
        let mut app = app_with_linked_worktree();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let root_public = app.public_pane_id(0, root).unwrap();
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_layout(
            "req".into(),
            crate::api::schema::PaneLayoutParams {
                pane_id: Some(root_public.clone()),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneLayout { layout } = success.result else {
            panic!("expected pane layout response");
        };
        assert_eq!(layout.focused_pane_id, root_public);
        assert!(layout.panes.iter().any(|pane| pane.pane_id == root_public));
        assert!(layout.panes.iter().any(|pane| pane.pane_id == right_public));
        assert_eq!(layout.splits.len(), 1);
        assert_eq!(
            layout.splits[0].direction,
            crate::api::schema::SplitDirection::Right
        );
    }

    #[test]
    fn api_pane_neighbor_returns_directional_neighbor_public_id() {
        let mut app = app_with_linked_worktree();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let root_public = app.public_pane_id(0, root).unwrap();
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_neighbor(
            "req".into(),
            crate::api::schema::PaneNeighborParams {
                pane_id: Some(root_public.clone()),
                direction: PaneDirection::Right,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneNeighbor { neighbor } = success.result else {
            panic!("expected pane neighbor response");
        };
        assert_eq!(neighbor.pane_id, root_public);
        assert_eq!(neighbor.direction, PaneDirection::Right);
        assert_eq!(neighbor.neighbor_pane_id, Some(right_public));
    }

    #[test]
    fn api_pane_edges_reports_physical_layout_edges() {
        let mut app = app_with_linked_worktree();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_edges(
            "req".into(),
            crate::api::schema::PaneEdgesParams {
                pane_id: Some(right_public.clone()),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneEdges { edges } = success.result else {
            panic!("expected pane edges response");
        };
        assert_eq!(edges.pane_id, right_public);
        assert!(!edges.left);
        assert!(edges.right);
        assert!(edges.up);
        assert!(edges.down);
    }

    #[test]
    fn api_pane_resize_changes_target_ratio_without_changing_focus() {
        let mut app = app_with_linked_worktree();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(right);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let root_public = app.public_pane_id(0, root).unwrap();
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_resize(
            "req".into(),
            crate::api::schema::PaneResizeParams {
                pane_id: Some(root_public.clone()),
                direction: PaneDirection::Right,
                amount: Some(0.1),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneResize { resize } = success.result else {
            panic!("expected pane resize response");
        };
        assert!(resize.changed);
        assert_eq!(resize.reason, None);
        assert_eq!(resize.pane_id, root_public);
        assert_eq!(resize.focused_pane_id, right_public);
        assert_eq!(resize.layout.focused_pane_id, right_public);
        assert!((resize.layout.splits[0].ratio - 0.6).abs() < f32::EPSILON);
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(right));
        assert!(matches!(
            &app.event_hub.events_after(0).last().expect("layout event").1.data,
            EventData::LayoutUpdated { layout }
                if layout.tab_id == app.public_tab_id(0, 0).unwrap()
                    && (layout.splits[0].ratio - 0.6).abs() < f32::EPSILON
        ));
    }

    #[test]
    fn api_pane_focus_direction_focuses_neighbor() {
        let mut app = app_with_linked_worktree();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        let right = app.state.workspaces[0].test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let root_public = app.public_pane_id(0, root).unwrap();
        let right_public = app.public_pane_id(0, right).unwrap();

        let response = app.handle_pane_focus_direction(
            "req".into(),
            crate::api::schema::PaneFocusDirectionParams {
                pane_id: Some(root_public.clone()),
                direction: PaneDirection::Right,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneFocusDirection { focus } = success.result else {
            panic!("expected pane focus direction response");
        };
        assert!(focus.changed);
        assert_eq!(focus.reason, None);
        assert_eq!(focus.source_pane_id, root_public);
        assert_eq!(focus.focused_pane_id, Some(right_public.clone()));
        assert_eq!(focus.layout.focused_pane_id, right_public);
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(right));
    }

    #[test]
    fn api_pane_focus_focuses_direct_target_across_tabs_and_workspaces() {
        let mut app = app_with_linked_worktree();
        app.state.workspaces.push(Workspace::test_new("other"));
        let target_tab_idx = app.state.workspaces[1].test_add_tab(Some("target"));
        app.state.workspaces[1].switch_tab(target_tab_idx);
        let target_pane = app.state.workspaces[1].tabs[target_tab_idx].root_pane;
        app.state.ensure_test_terminals();
        let target_public = app.public_pane_id(1, target_pane).unwrap();
        app.state.switch_workspace(0);
        assert_eq!(app.state.active, Some(0));

        let response = app.handle_pane_focus(
            "req".into(),
            crate::api::schema::PaneTarget {
                pane_id: target_public.clone(),
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneInfo { pane } = success.result else {
            panic!("expected pane info response");
        };
        assert_eq!(pane.pane_id, target_public);
        assert_eq!(app.state.active, Some(1));
        assert_eq!(app.state.workspaces[1].active_tab, target_tab_idx);
        assert_eq!(app.state.workspaces[1].focused_pane_id(), Some(target_pane));
        assert_eq!(app.state.mode, Mode::Terminal);
    }

    #[test]
    fn api_pane_focus_marks_already_focused_done_pane_seen() {
        let mut app = app_with_linked_worktree();
        app.state.active = Some(0);
        app.state.selected = 0;
        app.state.outer_terminal_focus = Some(false);

        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        app.state.terminals.get_mut(&terminal_id).unwrap().state = crate::detect::AgentState::Idle;
        app.state.workspaces[0].tabs[0]
            .panes
            .get_mut(&pane_id)
            .unwrap()
            .seen = false;
        app.state.workspaces[0].tabs[0].layout.focus_pane(pane_id);

        let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
        let response = app.handle_pane_focus(
            "req".into(),
            PaneTarget {
                pane_id: public_pane_id,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneInfo { pane } = success.result else {
            panic!("expected pane info response");
        };
        assert_eq!(pane.agent_status, crate::api::schema::AgentStatus::Idle);
    }

    #[test]
    fn api_pane_focus_rejects_invalid_pane_id() {
        let mut app = app_with_linked_worktree();

        let response = app.handle_pane_focus(
            "req".into(),
            crate::api::schema::PaneTarget {
                pane_id: "pane_missing".into(),
            },
        );

        let error: ErrorResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(error.error.code, "pane_not_found");
    }

    #[test]
    fn api_pane_focus_direction_no_neighbor_is_noop() {
        let mut app = app_with_linked_worktree();
        let root = app.state.workspaces[0].tabs[0].root_pane;
        app.state.workspaces[0].tabs[0].layout.focus_pane(root);
        crate::ui::compute_view_with_runtime_registry(
            &mut app.state,
            &crate::terminal::TerminalRuntimeRegistry::new(),
            ratatui::layout::Rect::new(0, 0, 100, 20),
        );
        let root_public = app.public_pane_id(0, root).unwrap();

        let response = app.handle_pane_focus_direction(
            "req".into(),
            crate::api::schema::PaneFocusDirectionParams {
                pane_id: Some(root_public.clone()),
                direction: PaneDirection::Left,
            },
        );

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        let ResponseResult::PaneFocusDirection { focus } = success.result else {
            panic!("expected pane focus direction response");
        };
        assert!(!focus.changed);
        assert_eq!(focus.reason, Some(PaneFocusDirectionReason::NoNeighbor));
        assert_eq!(focus.source_pane_id, root_public.clone());
        assert_eq!(focus.focused_pane_id, Some(root_public));
        assert_eq!(app.state.workspaces[0].focused_pane_id(), Some(root));
    }

    #[test]
    fn pane_metadata_tokens_patch_and_clear_through_dispatcher() {
        let (mut app, pane_id) = app_with_test_workspace();
        for (tokens, expected) in [
            (
                std::collections::HashMap::from([
                    ("summary".into(), Some("reviewing auth".into())),
                    ("model".into(), Some("opus".into())),
                ]),
                std::collections::HashMap::from([
                    ("summary".into(), "reviewing auth".into()),
                    ("model".into(), "opus".into()),
                ]),
            ),
            (
                std::collections::HashMap::from([
                    ("summary".into(), Some("done".into())),
                    ("model".into(), None),
                ]),
                std::collections::HashMap::from([("summary".into(), "done".into())]),
            ),
        ] {
            let mut params = metadata_params(pane_id.clone());
            params.title = None;
            params.tokens = tokens;
            let response = app.handle_api_request(crate::api::schema::Request {
                id: "set".into(),
                method: crate::api::schema::Method::PaneReportMetadata(params),
            });
            let success: SuccessResponse = serde_json::from_str(&response).unwrap();
            assert_eq!(success.result, ResponseResult::Ok {});

            let response = app.handle_api_request(crate::api::schema::Request {
                id: "get".into(),
                method: crate::api::schema::Method::PaneGet(PaneTarget {
                    pane_id: pane_id.clone(),
                }),
            });
            let success: SuccessResponse = serde_json::from_str(&response).unwrap();
            let ResponseResult::PaneInfo { pane } = success.result else {
                panic!("expected pane info");
            };
            assert_eq!(pane.tokens, expected);
        }
        let (_, internal_pane_id) = app.parse_pane_id(&pane_id).unwrap();
        let terminal_id = app.state.workspaces[0]
            .pane_state(internal_pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        assert!(app.state.terminals[&terminal_id].agent_metadata.is_empty());
    }

    #[test]
    fn pane_tokens_are_independent_from_presentation_guards() {
        let (mut app, pane_id) = app_with_test_workspace();
        let (_, internal_pane_id) = app.parse_pane_id(&pane_id).unwrap();
        let terminal_id = app.state.workspaces[0]
            .pane_state(internal_pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Claude), AgentState::Working);
        let mut params = metadata_params(pane_id);
        params.title = None;
        params.agent = Some("codex".into());
        params.tokens =
            std::collections::HashMap::from([("summary".into(), Some("global".into()))]);

        let response = app.handle_pane_report_metadata("guarded".into(), params);

        let _: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(
            app.state.terminals[&terminal_id].metadata_tokens.values(),
            std::collections::HashMap::from([("summary".into(), "global".into())])
        );
    }

    #[test]
    fn pane_metadata_uses_one_sequence_for_presentation_and_tokens() {
        let (mut app, pane_id) = app_with_test_workspace();
        let mut presentation = metadata_params(pane_id.clone());
        presentation.seq = Some(10);
        let response = app.handle_pane_report_metadata("presentation".into(), presentation);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let mut stale_token = metadata_params(pane_id.clone());
        stale_token.title = None;
        stale_token.tokens =
            std::collections::HashMap::from([("summary".into(), Some("stale".into()))]);
        stale_token.seq = Some(9);
        let response = app.handle_pane_report_metadata("stale".into(), stale_token);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let (_, internal_pane_id) = app.parse_pane_id(&pane_id).unwrap();
        let terminal_id = app.state.workspaces[0]
            .pane_state(internal_pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        assert!(app.state.terminals[&terminal_id]
            .metadata_tokens
            .values()
            .is_empty());
    }

    #[test]
    fn pane_metadata_ignored_after_process_exit_does_not_poison_sequence() {
        let (mut app, pane_id) = app_with_test_workspace();
        let (_, internal_pane_id) = app.parse_pane_id(&pane_id).unwrap();
        let terminal_id = app.state.workspaces[0]
            .pane_state(internal_pane_id)
            .unwrap()
            .attached_terminal_id
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state(Some(Agent::Pi), AgentState::Idle);

        let mut initial = metadata_params(pane_id.clone());
        initial.source = "custom:pi-metadata".into();
        initial.agent = Some("pi".into());
        initial.seq = Some(100);
        let response = app.handle_pane_report_metadata("initial".into(), initial);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let mut initial_tokens = metadata_params(pane_id.clone());
        initial_tokens.source = "custom:pi-tokens".into();
        initial_tokens.agent = Some("pi".into());
        initial_tokens.title = None;
        initial_tokens.tokens =
            std::collections::HashMap::from([("generation".into(), Some("old".into()))]);
        initial_tokens.seq = Some(100);
        let response = app.handle_pane_report_metadata("initial-tokens".into(), initial_tokens);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let exit_at = std::time::Instant::now() + std::time::Duration::from_millis(1);
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state_with_screen_signals_at(
                Some(Agent::Pi),
                AgentState::Idle,
                false,
                false,
                false,
                true,
                exit_at,
            );
        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state_with_screen_signals_at(
                None,
                AgentState::Unknown,
                false,
                false,
                false,
                false,
                exit_at + std::time::Duration::from_millis(1),
            );

        let mut stale = metadata_params(pane_id.clone());
        stale.source = "custom:pi-metadata".into();
        stale.agent = Some("pi".into());
        stale.title = Some("stale".into());
        stale.seq = Some(200);
        let response = app.handle_pane_report_metadata("stale".into(), stale);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let mut official = metadata_params(pane_id.clone());
        official.source = "herdr:pi".into();
        official.seq = Some(200);
        let response = app.handle_pane_report_metadata("official".into(), official);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let terminal = &app.state.terminals[&terminal_id];
        assert!(terminal.metadata_report_sequence_is_fresh("custom:pi-metadata", Some(1)));
        assert!(terminal.metadata_report_sequence_is_fresh("custom:pi-tokens", Some(1)));
        assert!(terminal.metadata_report_sequence_is_fresh("herdr:pi", Some(1)));

        app.state
            .terminals
            .get_mut(&terminal_id)
            .unwrap()
            .set_detected_state_with_screen_signals_at(
                Some(Agent::Pi),
                AgentState::Idle,
                false,
                false,
                false,
                false,
                exit_at + std::time::Duration::from_millis(2),
            );
        let mut fresh = metadata_params(pane_id.clone());
        fresh.source = "custom:pi-metadata".into();
        fresh.agent = Some("pi".into());
        fresh.title = Some("fresh".into());
        fresh.seq = Some(1);
        let response = app.handle_pane_report_metadata("fresh".into(), fresh);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let mut fresh_tokens = metadata_params(pane_id);
        fresh_tokens.source = "custom:pi-tokens".into();
        fresh_tokens.agent = Some("pi".into());
        fresh_tokens.title = None;
        fresh_tokens.tokens =
            std::collections::HashMap::from([("generation".into(), Some("new".into()))]);
        fresh_tokens.seq = Some(1);
        let response = app.handle_pane_report_metadata("fresh-tokens".into(), fresh_tokens);
        let _: SuccessResponse = serde_json::from_str(&response).unwrap();

        let terminal = &app.state.terminals[&terminal_id];
        assert_eq!(
            terminal.agent_metadata["custom:pi-metadata"]
                .title
                .as_deref(),
            Some("fresh")
        );
        assert_eq!(
            terminal
                .metadata_tokens
                .values()
                .get("generation")
                .map(String::as_str),
            Some("new")
        );
    }

    #[test]
    fn pane_report_metadata_accepts_documented_source_chars_and_max_ttl() {
        let (mut app, pane_id) = app_with_test_workspace();
        let mut params = metadata_params(pane_id);
        params.ttl_ms = Some(METADATA_TTL_MAX_MS);

        let response = app.handle_pane_report_metadata("req".into(), params);

        let success: SuccessResponse = serde_json::from_str(&response).unwrap();
        assert_eq!(success.id, "req");
    }

    #[test]
    fn pane_report_metadata_rejects_invalid_source_shape() {
        let (mut app, pane_id) = app_with_test_workspace();
        for source in ["", "user metadata", "user/metadata", "user:\u{7f}metadata"] {
            let mut params = metadata_params(pane_id.clone());
            params.source = source.into();

            let response = app.handle_pane_report_metadata("req".into(), params);

            assert_eq!(metadata_error_code(&response), "invalid_metadata_source");
        }
    }

    #[test]
    fn pane_report_metadata_rejects_long_source() {
        let (mut app, pane_id) = app_with_test_workspace();
        let mut params = metadata_params(pane_id);
        params.source = "a".repeat(METADATA_SOURCE_MAX_CHARS + 1);

        let response = app.handle_pane_report_metadata("req".into(), params);

        assert_eq!(metadata_error_code(&response), "invalid_metadata_source");
    }

    #[test]
    fn pane_report_metadata_rejects_invalid_applies_to_source() {
        let (mut app, pane_id) = app_with_test_workspace();
        let mut params = metadata_params(pane_id);
        params.applies_to_source = Some("herdr source".into());

        let response = app.handle_pane_report_metadata("req".into(), params);

        assert_eq!(metadata_error_code(&response), "invalid_metadata_source");
    }

    #[test]
    fn pane_report_metadata_rejects_ttl_outside_supported_range() {
        let (mut app, pane_id) = app_with_test_workspace();
        for ttl_ms in [0, METADATA_TTL_MAX_MS + 1] {
            let mut params = metadata_params(pane_id.clone());
            params.ttl_ms = Some(ttl_ms);

            let response = app.handle_pane_report_metadata("req".into(), params);

            assert_eq!(metadata_error_code(&response), "invalid_metadata_ttl");
        }
    }

    #[test]
    fn pane_show_tool_validates_pane_preview_path_and_terminal_target() {
        let (mut app, pane_id) = app_with_test_workspace();
        let temp_dir =
            std::env::temp_dir().join(format!("herdr-show-tool-validate-{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let dir_path = temp_dir.to_string_lossy().into_owned();
        let missing_path = temp_dir.join("missing.txt").to_string_lossy().into_owned();

        let unknown_pane = app.handle_pane_show_tool(
            "req_unknown".into(),
            PaneShowToolParams {
                pane_id: "w99:p99".into(),
                tool: PaneToolKind::Files,
                path: None,
                terminal_id: None,
                url: None,
            },
        );
        assert_eq!(metadata_error_code(&unknown_pane), "pane_not_found");

        let missing_preview_path = app.handle_pane_show_tool(
            "req_no_path".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Preview,
                path: None,
                terminal_id: None,
                url: None,
            },
        );
        assert_eq!(metadata_error_code(&missing_preview_path), "invalid_params");

        let relative_preview_path = app.handle_pane_show_tool(
            "req_rel_path".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Preview,
                path: Some("relative/file.txt".into()),
                terminal_id: None,
                url: None,
            },
        );
        assert_eq!(
            metadata_error_code(&relative_preview_path),
            "invalid_params"
        );

        let nonexistent_preview_path = app.handle_pane_show_tool(
            "req_missing_file".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Preview,
                path: Some(missing_path),
                terminal_id: None,
                url: None,
            },
        );
        assert_eq!(
            metadata_error_code(&nonexistent_preview_path),
            "invalid_params"
        );

        let dir_preview_path = app.handle_pane_show_tool(
            "req_dir".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Preview,
                path: Some(dir_path),
                terminal_id: None,
                url: None,
            },
        );
        assert_eq!(metadata_error_code(&dir_preview_path), "invalid_params");

        let missing_terminal_id = app.handle_pane_show_tool(
            "req_no_term".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Terminal,
                path: None,
                terminal_id: None,
                url: None,
            },
        );
        assert_eq!(metadata_error_code(&missing_terminal_id), "invalid_params");

        let unknown_terminal_id = app.handle_pane_show_tool(
            "req_bad_term".into(),
            PaneShowToolParams {
                pane_id,
                tool: PaneToolKind::Terminal,
                path: None,
                terminal_id: Some("w99:p99".into()),
                url: None,
            },
        );
        assert_eq!(metadata_error_code(&unknown_terminal_id), "pane_not_found");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn pane_show_tool_browser_passes_on_only_web_addresses() {
        let (mut app, pane_id) = app_with_test_workspace();
        let show = |app: &mut App, url: Option<&str>| {
            let seq = app.event_hub.current_sequence();
            let response = app.handle_pane_show_tool(
                "req".into(),
                PaneShowToolParams {
                    pane_id: pane_id.clone(),
                    tool: PaneToolKind::Browser,
                    path: None,
                    terminal_id: None,
                    url: url.map(str::to_owned),
                },
            );
            let sent: Vec<_> = app
                .event_hub
                .events_after(seq)
                .into_iter()
                .filter_map(|(_, ev)| match ev.data {
                    EventData::PaneToolRequested { url, .. } => Some(url),
                    _ => None,
                })
                .collect();
            (response, sent)
        };

        for url in [
            "http://localhost:5173/shop?id=1",
            "HTTPS://example.com",
            "http://[::1]:5173/",
            "https://bücher.example/größe",
            "http://me@example.com/a@b",
            "https://fa.wikipedia.org/wiki/می\u{200c}خواهم",
        ] {
            let (_, sent) = show(&mut app, Some(url));
            assert_eq!(sent, vec![Some(url.to_owned())], "{url}");
        }
        assert_eq!(show(&mut app, None).1, vec![None]);
        for url in [
            "",
            "http://:80",
            "http://@",
            "http://user@/x",
            "http://\\evil.com",
            "http://example.com\\@evil.com",
            "http://ex\u{202e}moc.elpmaxe/",
            "http://a\u{200b}b.com",
            "http://a\u{200c}b.com",
            "http://a\u{200d}b.com/x",
            "http://localhost:0",
            "http://localhost:+80",
            "http://localhost:99999",
            "http://[::1",
            "http://[nope]/",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "localhost:5173",
            "http://",
            "https:///path",
            "http://a b",
            "http://a\nb",
        ] {
            let (response, sent) = show(&mut app, Some(url));
            assert_eq!(metadata_error_code(&response), "invalid_params", "{url}");
            assert_eq!(sent, Vec::<Option<String>>::new(), "{url}");
        }
        let long = format!("http://localhost/{}", "a".repeat(4096));
        let (response, sent) = show(&mut app, Some(&long));
        assert!(response.contains("longer than 4096 bytes"), "{response}");
        assert_eq!(sent, Vec::<Option<String>>::new());
    }

    #[test]
    fn pane_show_tool_emits_pane_tool_requested_event_for_all_tools() {
        let (mut app, pane_id) = app_with_test_workspace();
        let temp_dir =
            std::env::temp_dir().join(format!("herdr-show-tool-emit-{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let file_path = temp_dir.join("report.md");
        std::fs::write(&file_path, b"hello").unwrap();
        let file_path_str = file_path.to_string_lossy().into_owned();
        let (ws_idx, raw_pane_id) = app.parse_pane_id(&pane_id).unwrap();
        let terminal_id = app
            .pane_terminal_id(ws_idx, raw_pane_id)
            .unwrap()
            .to_string();

        let seq_before = app.event_hub.current_sequence();

        let preview_resp = app.handle_pane_show_tool(
            "req_preview".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Preview,
                path: Some(file_path_str.clone()),
                terminal_id: None,
                url: None,
            },
        );
        let parsed: SuccessResponse = serde_json::from_str(&preview_resp).unwrap();
        assert_eq!(parsed.result, ResponseResult::Ok {});

        // Terminal target accepts either a public pane_id or an internal terminal_id.
        let term_resp = app.handle_pane_show_tool(
            "req_term".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Terminal,
                path: None,
                terminal_id: Some(terminal_id),
                url: None,
            },
        );
        let parsed: SuccessResponse = serde_json::from_str(&term_resp).unwrap();
        assert_eq!(parsed.result, ResponseResult::Ok {});

        let files_resp = app.handle_pane_show_tool(
            "req_files".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Files,
                path: None,
                terminal_id: None,
                url: None,
            },
        );
        let parsed: SuccessResponse = serde_json::from_str(&files_resp).unwrap();
        assert_eq!(parsed.result, ResponseResult::Ok {});

        let prompts_resp = app.handle_pane_show_tool(
            "req_prompts".into(),
            PaneShowToolParams {
                pane_id: pane_id.clone(),
                tool: PaneToolKind::Prompts,
                path: None,
                terminal_id: None,
                url: None,
            },
        );
        let parsed: SuccessResponse = serde_json::from_str(&prompts_resp).unwrap();
        assert_eq!(parsed.result, ResponseResult::Ok {});

        let events: Vec<_> = app
            .event_hub
            .events_after(seq_before)
            .into_iter()
            .filter(|(_, ev)| ev.event == EventKind::PaneToolRequested)
            .map(|(_, ev)| ev.data)
            .collect();
        assert_eq!(events.len(), 4);

        match &events[0] {
            EventData::PaneToolRequested {
                pane_id: emitted_pane,
                tool,
                path,
                terminal_id,
                url,
                requested_at_ms,
            } => {
                assert_eq!(emitted_pane, &pane_id);
                assert_eq!(*tool, PaneToolKind::Preview);
                assert_eq!(path.as_deref(), Some(file_path_str.as_str()));
                assert_eq!(*terminal_id, None);
                assert_eq!(*url, None);
                assert!(*requested_at_ms > 0);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        match &events[1] {
            EventData::PaneToolRequested {
                pane_id: emitted_pane,
                tool,
                path,
                terminal_id,
                url,
                requested_at_ms,
            } => {
                assert_eq!(emitted_pane, &pane_id);
                assert_eq!(*tool, PaneToolKind::Terminal);
                assert_eq!(*path, None);
                assert_eq!(*url, None);
                assert_eq!(terminal_id.as_deref(), Some(pane_id.as_str()));
                assert!(*requested_at_ms > 0);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        match &events[2] {
            EventData::PaneToolRequested {
                pane_id: emitted_pane,
                tool,
                path,
                terminal_id,
                ..
            } => {
                assert_eq!(emitted_pane, &pane_id);
                assert_eq!(*tool, PaneToolKind::Files);
                assert_eq!(*path, None);
                assert_eq!(*terminal_id, None);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        match &events[3] {
            EventData::PaneToolRequested {
                pane_id: emitted_pane,
                tool,
                path,
                terminal_id,
                ..
            } => {
                assert_eq!(emitted_pane, &pane_id);
                assert_eq!(*tool, PaneToolKind::Prompts);
                assert_eq!(*path, None);
                assert_eq!(*terminal_id, None);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
