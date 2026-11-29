//! Prompt log API handlers (`prompt_log.list`, `prompt_log.mark_read`),
//! change-event emission, and off-main-loop transcript text resolution for
//! terminal-typed prompts on `omp` and `agy` agents.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::agent_transcript::{self, PageRequest};
use crate::api::schema::{
    EventData, EventEnvelope, EventKind, PromptLogListParams, PromptLogMarkReadParams,
    ResponseResult, TranscriptAuthor, TranscriptEntry,
};
use crate::app::actions::current_unix_ms;
use crate::app::api::responses::encode_success;
use crate::app::api::transcript::{TranscriptKind, TranscriptSource};
use crate::app::App;
use crate::detect::AgentState;
use crate::terminal::TurnOrigin;

/// Minimum interval between repeated transcript lookup attempts for the same
/// unresolved terminal entry.
const TERMINAL_TEXT_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
/// Maximum timestamp skew between a prompt log entry's `created_unix_ms` and a
/// transcript `User` entry's `ts_ms` when matching a terminal-typed prompt.
const TERMINAL_TEXT_MATCH_WINDOW_MS: u64 = 60_000;
/// Maximum number of unresolved entries to dispatch per enrichment pass so a
/// burst cannot spawn unbounded threads.
const MAX_CONCURRENT_TEXT_LOOKUPS: usize = 4;

impl App {
    /// Emit `prompt_log.changed` and schedule a debounced background save
    /// whenever the in-memory prompt log revision advanced.
    pub(crate) fn emit_prompt_log_changed_if_needed(&mut self) {
        let revision = self.state.prompt_log.revision();
        if revision == self.last_emitted_prompt_log_revision {
            return;
        }
        self.last_emitted_prompt_log_revision = revision;
        self.emit_event(EventEnvelope {
            event: EventKind::PromptLogChanged,
            data: EventData::PromptLogChanged { revision },
        });
        self.sync_session_save_schedule();
    }

    pub(crate) fn handle_prompt_log_list(
        &mut self,
        id: String,
        params: PromptLogListParams,
    ) -> String {
        self.maybe_enrich_prompt_log_terminal_texts();

        let needs_you_terminals: HashSet<&str> = self
            .state
            .terminals
            .iter()
            .filter(|(_, terminal)| terminal.state == AgentState::Blocked || terminal.input_pending)
            .map(|(terminal_id, _)| terminal_id.as_str())
            .collect();

        let view = self.state.prompt_log.list(
            params.include_guests,
            params.limit,
            params.before_id.as_deref(),
            &needs_you_terminals,
        );

        encode_success(
            id,
            ResponseResult::PromptLogList {
                entries: view.entries,
                open: view.open,
                unread: view.unread,
                revision: view.revision,
            },
        )
    }

    pub(crate) fn handle_prompt_log_mark_read(
        &mut self,
        id: String,
        params: PromptLogMarkReadParams,
    ) -> String {
        let (marked, revision) =
            self.state
                .prompt_log
                .mark_read(params.ids.as_deref(), params.all, current_unix_ms());
        self.emit_prompt_log_changed_if_needed();
        encode_success(id, ResponseResult::PromptLogMarkedRead { marked, revision })
    }

    /// Spawn off-main-loop transcript lookups for unresolved terminal-typed
    /// entries whose live pane runs `omp` or `agy`. Never performs disk I/O on
    /// the main loop.
    pub(crate) fn maybe_enrich_prompt_log_terminal_texts(&mut self) {
        let unresolved = self.state.prompt_log.unresolved_terminal_entries();
        if unresolved.is_empty() {
            return;
        }
        let now = Instant::now();
        for (entry_id, terminal_id, created_unix_ms) in unresolved {
            if self.prompt_log_text_in_flight.len() >= MAX_CONCURRENT_TEXT_LOOKUPS {
                break;
            }
            if self.prompt_log_text_in_flight.contains(&entry_id) {
                continue;
            }
            if self
                .prompt_log_text_last_attempt
                .get(&entry_id)
                .is_some_and(|last| {
                    now.saturating_duration_since(*last) < TERMINAL_TEXT_RETRY_COOLDOWN
                })
            {
                continue;
            }
            let Some(public_pane_id) = self.public_pane_id_for_terminal(&terminal_id) else {
                continue;
            };
            let Ok(source) = self.agent_transcript_source(&public_pane_id) else {
                continue;
            };
            self.prompt_log_text_in_flight.insert(entry_id.clone());
            self.prompt_log_text_last_attempt
                .insert(entry_id.clone(), now);
            let event_tx = self.event_tx.clone();
            let entry_id_for_thread = entry_id.clone();
            if let Err(err) = crate::thread_spawn::spawn_named("herdr-prompt-log-text", move || {
                let text = resolve_terminal_prompt_text(&source, created_unix_ms);
                let _ = event_tx.blocking_send(crate::events::AppEvent::PromptLogTextResolved {
                    entry_id: entry_id_for_thread,
                    text,
                });
            }) {
                tracing::warn!(err = %err, "failed to spawn prompt log text lookup thread");
                self.prompt_log_text_in_flight.remove(&entry_id);
            }
        }
    }

    pub(crate) fn handle_prompt_log_text_resolved(
        &mut self,
        entry_id: String,
        text: Option<String>,
    ) {
        self.prompt_log_text_in_flight.remove(&entry_id);
        if let Some(text) = text {
            if self
                .state
                .prompt_log
                .fill_text(&entry_id, &text, current_unix_ms())
            {
                self.prompt_log_text_last_attempt.remove(&entry_id);
                self.emit_prompt_log_changed_if_needed();
            }
        }
    }

    fn public_pane_id_for_terminal(&self, terminal_id: &str) -> Option<String> {
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for (pane_id, pane) in &tab.panes {
                    if pane.attached_terminal_id.as_str() == terminal_id {
                        return self.public_pane_id(ws_idx, *pane_id);
                    }
                }
            }
        }
        None
    }
}

/// Read the newest few turns from an `omp` or `agy` transcript on a worker
/// thread and pick the owner `User` entry matching `created_unix_ms`.
pub(crate) fn resolve_terminal_prompt_text(
    source: &TranscriptSource,
    created_unix_ms: u64,
) -> Option<String> {
    let request = PageRequest {
        limit: Some(5),
        other_prompts: source.other_prompts.clone(),
        ..PageRequest::default()
    };
    let page = match &source.kind {
        TranscriptKind::Omp { path } => agent_transcript::read_page(path, &request).ok()?,
        TranscriptKind::Agy {
            shell_pid,
            reported_session_id,
            reported_session_path,
            #[cfg(test)]
            direct_path,
        } => {
            #[cfg(test)]
            let db_path = direct_path.clone().or_else(|| {
                agent_transcript::agy::resolve_db_path(
                    *shell_pid,
                    reported_session_id.as_deref(),
                    reported_session_path.as_deref(),
                )
            });
            #[cfg(not(test))]
            let db_path = agent_transcript::agy::resolve_db_path(
                *shell_pid,
                reported_session_id.as_deref(),
                reported_session_path.as_deref(),
            );
            let path = db_path?;
            agent_transcript::agy::read_page(&path, &request).ok()?
        }
    };
    pick_owner_user_text(&page.entries, created_unix_ms)
}

fn pick_owner_user_text(entries: &[TranscriptEntry], created_unix_ms: u64) -> Option<String> {
    let mut best: Option<(u64, &str)> = None;
    let mut latest_without_ts: Option<&str> = None;
    for entry in entries {
        let TranscriptEntry::User {
            ts_ms,
            text,
            author,
            origin,
            ..
        } = entry
        else {
            continue;
        };
        if *author != TranscriptAuthor::Owner || *origin == Some(TurnOrigin::Other) {
            continue;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if *ts_ms == 0 {
            latest_without_ts = Some(trimmed);
            continue;
        }
        let delta = ts_ms.abs_diff(created_unix_ms);
        if delta <= TERMINAL_TEXT_MATCH_WINDOW_MS
            && best.is_none_or(|(best_delta, _)| delta <= best_delta)
        {
            best = Some((delta, trimmed));
        }
    }
    best.map(|(_, text)| text.to_owned())
        .or_else(|| latest_without_ts.map(str::to_owned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_owner_user_text_skips_guests_and_other_origin_and_picks_closest_timestamp() {
        let entries = vec![
            TranscriptEntry::User {
                id: "u1".into(),
                ts_ms: 10_000,
                text: "earlier owner".into(),
                author: TranscriptAuthor::Owner,
                author_name: None,
                origin: None,
            },
            TranscriptEntry::User {
                id: "u2".into(),
                ts_ms: 20_000,
                text: "script prompt".into(),
                author: TranscriptAuthor::Owner,
                author_name: None,
                origin: Some(TurnOrigin::Other),
            },
            TranscriptEntry::User {
                id: "u3".into(),
                ts_ms: 20_500,
                text: "guest prompt".into(),
                author: TranscriptAuthor::Guest,
                author_name: Some("alice".into()),
                origin: None,
            },
            TranscriptEntry::User {
                id: "u4".into(),
                ts_ms: 21_000,
                text: "typed in terminal".into(),
                author: TranscriptAuthor::Owner,
                author_name: None,
                origin: Some(TurnOrigin::Mine),
            },
        ];
        assert_eq!(
            pick_owner_user_text(&entries, 20_800).as_deref(),
            Some("typed in terminal")
        );
    }
}
