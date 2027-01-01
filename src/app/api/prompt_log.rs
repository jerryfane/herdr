//! Prompt log API handlers (`prompt_log.list`, `prompt_log.mark_read`), the
//! per-tick sync boundary that publishes `prompt_log.changed`, and
//! off-main-loop transcript text lookups for terminal-typed prompts on `omp`
//! and `agy` agents.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use crate::agent_transcript::PageRequest;
use crate::api::schema::{
    EventData, EventEnvelope, EventKind, PromptLogListParams, PromptLogMarkReadParams,
    ResponseResult, TranscriptAuthor, TranscriptEntry,
};
use crate::app::actions::current_unix_ms;
use crate::app::api::responses::{encode_error, encode_success};
use crate::app::api::transcript::TranscriptSource;
use crate::app::App;
use crate::detect::AgentState;
use crate::events::{AppEvent, PromptLogTextPage};
use crate::persist::prompt_log::LIST_PAGE_MAX_BYTES;
use crate::terminal::TurnOrigin;

/// Wait between transcript lookups for the same unresolved terminal entry.
const TEXT_LOOKUP_RETRY: Duration = Duration::from_secs(5);
/// Lookups per entry before it stays textless.
const MAX_TEXT_LOOKUP_ATTEMPTS: u8 = 6;
/// How long after an entry was created its prompt may still be stamped in
/// the transcript (detection lag and clock skew).
const TERMINAL_TEXT_MATCH_WINDOW_MS: u64 = 60_000;
/// Transcript lookup threads running at once.
const MAX_CONCURRENT_TEXT_LOOKUPS: usize = 4;
/// Newest transcript entries read per lookup.
const TEXT_LOOKUP_PAGE_ENTRIES: u32 = 20;

/// A pending text lookup for one terminal-typed entry, bound to the agent's
/// transcript and to the instant the agent went idle before the prompt.
#[derive(Debug)]
pub(crate) struct PromptLogTextLookup {
    source: TranscriptSource,
    /// The transcript session the first read came from; later reads from
    /// another session never fill the entry.
    session_id: Option<String>,
    /// Transcript prompts stamped before this instant are never this entry's.
    after_unix_ms: u64,
    attempts: u8,
    next_attempt: Instant,
    in_flight: bool,
}

/// How a transcript page's owner prompts match one entry.
#[derive(Debug, PartialEq, Eq)]
enum TextMatch<'a> {
    One(&'a str),
    Ambiguous,
    None,
}

impl App {
    /// The single prompt log boundary, run once per server loop tick: apply
    /// finished saves, expire old entries, start and retry text lookups,
    /// publish `prompt_log.changed` when the listed log changed (a revision
    /// bump or a `needs_you` change), arm a save, and set the next wakeup.
    pub(crate) fn sync_prompt_log(&mut self) {
        self.apply_prompt_log_save_status();
        let now_ms = current_unix_ms();
        let now = Instant::now();
        self.state.prompt_log.expire_due(now_ms);
        self.bind_new_prompt_log_text_lookups(now);

        let revision = self.state.prompt_log.revision();
        let revision_changed = revision != self.last_emitted_prompt_log_revision;
        if revision_changed {
            self.agent_messages.agents_changed();
            let log = &self.state.prompt_log;
            self.prompt_log_text_lookups.retain(|entry_id, lookup| {
                lookup.in_flight || log.unresolved_terminal_entry(entry_id).is_some()
            });
        }
        self.dispatch_prompt_log_text_lookups(now);

        let needs_you_changed = self.refresh_prompt_log_needs_you(revision_changed);
        if revision_changed || needs_you_changed {
            self.last_emitted_prompt_log_revision = revision;
            self.emit_event(EventEnvelope {
                event: EventKind::PromptLogChanged,
                data: EventData::PromptLogChanged { revision },
            });
        }
        self.schedule_prompt_log_save();

        let expiry = self
            .state
            .prompt_log
            .next_expiry_unix_ms()
            .map(|due_ms| now + Duration::from_millis(due_ms.saturating_sub(now_ms)));
        let retry = self
            .prompt_log_text_lookups
            .values()
            .filter(|lookup| !lookup.in_flight)
            .map(|lookup| lookup.next_attempt)
            .min();
        self.prompt_log_deadline = expiry.into_iter().chain(retry).min();
    }

    pub(crate) fn handle_prompt_log_list(
        &mut self,
        id: String,
        params: PromptLogListParams,
    ) -> String {
        let filter_terminal_id = if let Some(tid) = params.terminal_id {
            Some(tid)
        } else if let Some(target) = params
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match self.resolve_agent_target(target) {
                Ok(resolved) => Some(resolved.terminal_id),
                Err(err) => {
                    let body = self.agent_target_error_body(err);
                    return encode_error(id, &body.code, body.message);
                }
            }
        } else {
            None
        };
        let needs_you_terminals = self.prompt_log_needs_you_terminals();
        let view = match self.state.prompt_log.list_filtered(
            params.include_guests,
            params.limit,
            params.before_id.as_deref(),
            LIST_PAGE_MAX_BYTES,
            &needs_you_terminals,
            filter_terminal_id.as_deref(),
        ) {
            Ok(view) => view,
            Err(message) => return encode_error(id, "invalid_params", message),
        };

        encode_success(
            id,
            ResponseResult::PromptLogList {
                entries: view.entries,
                open: view.open,
                unread: view.unread,
                revision: view.revision,
                next_before_id: view.next_before_id,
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
        encode_success(id, ResponseResult::PromptLogMarkedRead { marked, revision })
    }

    pub(crate) fn handle_prompt_log_submission_settled(&mut self, entry_id: &str, delivered: bool) {
        self.state
            .prompt_log
            .settle_chat_prompt(entry_id, delivered, current_unix_ms());
    }

    pub(crate) fn handle_prompt_log_text_resolved(
        &mut self,
        entry_id: String,
        page: Option<PromptLogTextPage>,
    ) {
        let Some(lookup) = self.prompt_log_text_lookups.get_mut(&entry_id) else {
            return;
        };
        lookup.in_flight = false;
        let Some(entry) = self.state.prompt_log.unresolved_terminal_entry(&entry_id) else {
            self.prompt_log_text_lookups.remove(&entry_id);
            return;
        };
        let upper_unix_ms = entry
            .created_unix_ms
            .saturating_add(TERMINAL_TEXT_MATCH_WINDOW_MS)
            .min(entry.replied_unix_ms.unwrap_or(u64::MAX));
        let text = match page {
            Some(page)
                if lookup
                    .session_id
                    .as_ref()
                    .is_some_and(|s| *s != page.session_id) =>
            {
                tracing::debug!(
                    entry_id = %entry_id,
                    session_id = %page.session_id,
                    "prompt log text lookup read another transcript session"
                );
                Err(false)
            }
            Some(page) => {
                let found =
                    match match_terminal_prompt(&page.prompts, lookup.after_unix_ms, upper_unix_ms)
                    {
                        TextMatch::One(text) => Ok(text.to_owned()),
                        TextMatch::Ambiguous => Err(true),
                        TextMatch::None => Err(false),
                    };
                lookup.session_id.get_or_insert(page.session_id);
                found
            }
            None => Err(false),
        };
        match text {
            Ok(text) => {
                self.prompt_log_text_lookups.remove(&entry_id);
                self.state
                    .prompt_log
                    .fill_text(&entry_id, &text, current_unix_ms());
            }
            Err(true) => {
                tracing::debug!(entry_id = %entry_id, "prompt log text is ambiguous; left empty");
                self.prompt_log_text_lookups.remove(&entry_id);
            }
            Err(false) if lookup.attempts >= MAX_TEXT_LOOKUP_ATTEMPTS => {
                self.prompt_log_text_lookups.remove(&entry_id);
            }
            Err(false) => {}
        }
    }

    /// Bind a text lookup to every terminal entry created since the last tick
    /// whose pane runs an agent with a readable transcript.
    fn bind_new_prompt_log_text_lookups(&mut self, now: Instant) {
        for new_entry in self.state.prompt_log.take_new_terminal_entries() {
            let Some(public_pane_id) = self.public_pane_id_for_terminal(&new_entry.terminal_id)
            else {
                continue;
            };
            let Ok(source) = self.agent_transcript_source(&public_pane_id) else {
                continue;
            };
            self.prompt_log_text_lookups.insert(
                new_entry.entry_id,
                PromptLogTextLookup {
                    source,
                    session_id: None,
                    after_unix_ms: new_entry.after_unix_ms,
                    attempts: 0,
                    next_attempt: now,
                    in_flight: false,
                },
            );
        }
    }

    /// Start due lookups on worker threads; the transcript read never runs
    /// on the main loop.
    fn dispatch_prompt_log_text_lookups(&mut self, now: Instant) {
        let mut in_flight = self
            .prompt_log_text_lookups
            .values()
            .filter(|lookup| lookup.in_flight)
            .count();
        for (entry_id, lookup) in &mut self.prompt_log_text_lookups {
            if in_flight >= MAX_CONCURRENT_TEXT_LOOKUPS {
                break;
            }
            if lookup.in_flight
                || lookup.next_attempt > now
                || lookup.attempts >= MAX_TEXT_LOOKUP_ATTEMPTS
            {
                continue;
            }
            lookup.attempts = lookup.attempts.saturating_add(1);
            lookup.next_attempt = now + TEXT_LOOKUP_RETRY;
            let mut source = lookup.source.clone();
            let after_unix_ms = lookup.after_unix_ms;
            let event_tx = self.event_tx.clone();
            let thread_entry_id = entry_id.clone();
            let spawned = crate::thread_spawn::spawn_named("herdr-prompt-log-text", move || {
                let page = read_owner_prompts(&mut source, after_unix_ms);
                let resolved = AppEvent::PromptLogTextResolved {
                    entry_id: thread_entry_id,
                    page,
                };
                if event_tx.blocking_send(resolved).is_err() {
                    tracing::debug!("app event channel closed before a prompt log lookup ended");
                }
            });
            match spawned {
                Ok(_) => {
                    lookup.in_flight = true;
                    in_flight += 1;
                }
                Err(err) => {
                    tracing::warn!(err = %err, "failed to spawn prompt log text lookup thread");
                }
            }
        }
        self.prompt_log_text_lookups
            .retain(|_, lookup| lookup.in_flight || lookup.attempts < MAX_TEXT_LOOKUP_ATTEMPTS);
    }

    /// Live terminals that need the owner: blocked, or waiting on input.
    fn prompt_log_needs_you_terminals(&self) -> HashSet<&str> {
        self.state
            .terminals
            .iter()
            .filter(|(_, terminal)| terminal.state == AgentState::Blocked || terminal.input_pending)
            .map(|(terminal_id, _)| terminal_id.as_str())
            .collect()
    }

    /// Recompute which listed entries carry `needs_you`. Cheap when nothing
    /// moved: the projection is rebuilt only when the log changed or the set
    /// of needs-you terminals did. Returns true if the projection changed.
    fn refresh_prompt_log_needs_you(&mut self, revision_changed: bool) -> bool {
        let signature = self
            .state
            .terminals
            .iter()
            .filter(|(_, terminal)| terminal.state == AgentState::Blocked || terminal.input_pending)
            .fold(0u64, |signature, (terminal_id, _)| {
                let mut hasher = DefaultHasher::new();
                terminal_id.as_str().hash(&mut hasher);
                signature ^ hasher.finish()
            });
        if !revision_changed && signature == self.prompt_log_needs_you_signature {
            return false;
        }
        self.prompt_log_needs_you_signature = signature;
        let projection = {
            let needs_you_terminals = self.prompt_log_needs_you_terminals();
            let terminals = self
                .state
                .prompt_log
                .needs_you_projection(&needs_you_terminals);
            if terminals.is_empty() {
                0
            } else {
                let mut hasher = DefaultHasher::new();
                terminals.hash(&mut hasher);
                hasher.finish()
            }
        };
        let changed = projection != self.prompt_log_needs_you_projection;
        self.prompt_log_needs_you_projection = projection;
        changed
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

/// Read the newest transcript entries on a worker thread and keep the owner
/// prompts stamped at or after `after_unix_ms`.
fn read_owner_prompts(
    source: &mut TranscriptSource,
    after_unix_ms: u64,
) -> Option<PromptLogTextPage> {
    source.follow_moved_omp_file();
    let request = PageRequest {
        limit: Some(TEXT_LOOKUP_PAGE_ENTRIES),
        brokered_prompts: source.brokered_prompts.clone(),
        skip_ci_checks: true,
        ..PageRequest::default()
    };
    let page = match source.read_page(&request) {
        Ok(page) => page,
        Err(err) => {
            tracing::debug!(?err, "prompt log text lookup could not read the transcript");
            return None;
        }
    };
    Some(PromptLogTextPage {
        prompts: owner_prompts(&page.entries, after_unix_ms),
        session_id: page.session_id,
    })
}

/// Owner-typed, timestamped, non-empty user prompts at or after
/// `after_unix_ms`, oldest first. Guest and script (`Other`) prompts never
/// fill an owner terminal entry; untimestamped prompts cannot be placed.
fn owner_prompts(entries: &[TranscriptEntry], after_unix_ms: u64) -> Vec<(u64, String)> {
    entries
        .iter()
        .filter_map(|entry| {
            let TranscriptEntry::User {
                ts_ms,
                text,
                author,
                origin,
                ..
            } = entry
            else {
                return None;
            };
            let text = text.trim();
            (*author == TranscriptAuthor::Owner
                && *origin != Some(TurnOrigin::Other)
                && !text.is_empty()
                && *ts_ms != 0
                && *ts_ms >= after_unix_ms)
                .then(|| (*ts_ms, text.to_owned()))
        })
        .collect()
}

/// The one owner prompt stamped inside `[after_unix_ms, upper_unix_ms]`.
/// Two or more are ambiguous: the entry stays textless rather than guess.
fn match_terminal_prompt(
    prompts: &[(u64, String)],
    after_unix_ms: u64,
    upper_unix_ms: u64,
) -> TextMatch<'_> {
    let mut candidates = prompts
        .iter()
        .filter(|(ts_ms, _)| (after_unix_ms..=upper_unix_ms).contains(ts_ms));
    match (candidates.next(), candidates.next()) {
        (Some((_, text)), None) => TextMatch::One(text),
        (Some(_), Some(_)) => TextMatch::Ambiguous,
        (None, _) => TextMatch::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::schema::PromptLogState;
    use crate::app::api::transcript::TranscriptKind;

    fn user(
        ts_ms: u64,
        text: &str,
        author: TranscriptAuthor,
        origin: Option<TurnOrigin>,
    ) -> TranscriptEntry {
        let author_name = (author == TranscriptAuthor::Guest).then(|| "alice".into());
        TranscriptEntry::User {
            id: format!("u{ts_ms}"),
            ts_ms,
            text: text.into(),
            author,
            author_name,
            author_via: None,
            origin,
        }
    }

    fn prompts(items: &[(u64, &str)]) -> Vec<(u64, String)> {
        items
            .iter()
            .map(|(ts_ms, text)| (*ts_ms, (*text).to_owned()))
            .collect()
    }

    fn test_app() -> (App, crate::api::EventHub) {
        let event_hub = crate::api::EventHub::default();
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            event_hub.clone(),
        );
        let mut workspace = crate::workspace::Workspace::test_new("prompt-log");
        workspace.test_split(ratatui::layout::Direction::Horizontal);
        app.state.workspaces = vec![workspace];
        app.state.ensure_test_terminals();
        (app, event_hub)
    }

    #[test]
    fn owner_prompts_are_found_after_the_omp_session_file_moved() {
        let mut session = crate::agent_transcript::tests::Fixture::in_agent_dir("prompt-log-moved");
        session.user("hello");
        let old_path = session.path.clone();
        let new_dir = old_path
            .parent()
            .and_then(std::path::Path::parent)
            .unwrap()
            .join("--tmp-prompt-log-moved--");
        std::fs::create_dir_all(&new_dir).unwrap();
        std::fs::rename(&old_path, new_dir.join(old_path.file_name().unwrap())).unwrap();

        let mut source = TranscriptSource {
            kind: TranscriptKind::Omp { path: old_path },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };
        let page = read_owner_prompts(&mut source, 0).expect("moved chat is read");
        assert_eq!(page.prompts.len(), 1);
        assert_eq!(page.prompts[0].1, "hello");
    }

    fn prompt_log_events(event_hub: &crate::api::EventHub) -> Vec<u64> {
        event_hub
            .events_after(0)
            .into_iter()
            .filter_map(|(_, event)| match event.data {
                EventData::PromptLogChanged { revision } => Some(revision),
                _ => None,
            })
            .collect()
    }

    fn record_terminal_entry(app: &mut App, terminal_id: &str, now_ms: u64) -> String {
        app.state
            .prompt_log
            .record_terminal_prompt(
                now_ms,
                "p1".into(),
                terminal_id.into(),
                Some("omp".into()),
                None,
                Some(now_ms.saturating_sub(1_000)),
            )
            .expect("terminal entry recorded")
    }

    fn bind_lookup(app: &mut App, entry_id: &str, after_unix_ms: u64, session_id: Option<&str>) {
        app.prompt_log_text_lookups.insert(
            entry_id.to_owned(),
            PromptLogTextLookup {
                source: TranscriptSource {
                    kind: TranscriptKind::Omp {
                        path: std::path::PathBuf::from("/nonexistent/session.jsonl"),
                    },
                    agent: "omp".into(),
                    pane_id: "p1".into(),
                    brokered_prompts: Vec::new(),
                    compacting: None,
                },
                session_id: session_id.map(str::to_owned),
                after_unix_ms,
                attempts: 1,
                next_attempt: Instant::now() + TEXT_LOOKUP_RETRY,
                in_flight: true,
            },
        );
    }

    fn first_terminal_id(app: &App) -> String {
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        app.state.workspaces[0]
            .terminal_id(pane_id)
            .expect("pane terminal")
            .as_str()
            .to_owned()
    }

    fn entry_text(app: &App, entry_id: &str) -> Option<String> {
        app.state
            .prompt_log
            .entries()
            .iter()
            .find(|entry| entry.id == entry_id)
            .and_then(|entry| entry.text.clone())
    }

    #[test]
    fn owner_prompts_skip_guests_scripts_untimestamped_and_pre_watermark_prompts() {
        let entries = vec![
            user(10_000, "before idle", TranscriptAuthor::Owner, None),
            user(
                20_000,
                "script prompt",
                TranscriptAuthor::Owner,
                Some(TurnOrigin::Other),
            ),
            user(20_500, "guest prompt", TranscriptAuthor::Guest, None),
            user(0, "no timestamp", TranscriptAuthor::Owner, None),
            user(21_000, "  ", TranscriptAuthor::Owner, None),
            user(
                21_500,
                " typed in terminal ",
                TranscriptAuthor::Owner,
                Some(TurnOrigin::Mine),
            ),
        ];
        assert_eq!(
            owner_prompts(&entries, 15_000),
            prompts(&[(21_500, "typed in terminal")])
        );
    }

    #[test]
    fn match_terminal_prompt_needs_exactly_one_prompt_inside_the_window() {
        let page = prompts(&[(10_000, "earlier turn"), (21_000, "this turn")]);
        assert_eq!(
            match_terminal_prompt(&page, 15_000, 80_000),
            TextMatch::One("this turn")
        );
        // An earlier turn's prompt never fills the entry once the watermark
        // excludes it.
        assert_eq!(
            match_terminal_prompt(&page[..1], 15_000, 80_000),
            TextMatch::None
        );
        // A prompt stamped after the reply belongs to a later turn.
        assert_eq!(
            match_terminal_prompt(&page, 15_000, 20_000),
            TextMatch::None
        );
        // Two candidates: leave the entry empty rather than guess.
        let two = prompts(&[(16_000, "first"), (21_000, "second")]);
        assert_eq!(
            match_terminal_prompt(&two, 15_000, 80_000),
            TextMatch::Ambiguous
        );
    }

    #[test]
    fn text_lookup_fills_only_from_its_bound_session() {
        let (mut app, _event_hub) = test_app();
        let terminal_id = first_terminal_id(&app);
        let now_ms = current_unix_ms();
        let entry_id = record_terminal_entry(&mut app, &terminal_id, now_ms);
        bind_lookup(&mut app, &entry_id, now_ms - 1_000, Some("s1"));

        app.handle_prompt_log_text_resolved(
            entry_id.clone(),
            Some(PromptLogTextPage {
                session_id: "s2".into(),
                prompts: prompts(&[(now_ms - 500, "other session")]),
            }),
        );
        assert_eq!(entry_text(&app, &entry_id), None);
        assert!(app.prompt_log_text_lookups.contains_key(&entry_id));

        app.handle_prompt_log_text_resolved(
            entry_id.clone(),
            Some(PromptLogTextPage {
                session_id: "s1".into(),
                prompts: prompts(&[(now_ms - 500, "bound session")]),
            }),
        );
        assert_eq!(
            entry_text(&app, &entry_id).as_deref(),
            Some("bound session")
        );
        assert!(app.prompt_log_text_lookups.is_empty());
    }

    #[test]
    fn ambiguous_text_lookup_leaves_the_entry_textless_and_stops() {
        let (mut app, _event_hub) = test_app();
        let terminal_id = first_terminal_id(&app);
        let now_ms = current_unix_ms();
        let entry_id = record_terminal_entry(&mut app, &terminal_id, now_ms);
        bind_lookup(&mut app, &entry_id, now_ms - 1_000, None);

        app.handle_prompt_log_text_resolved(
            entry_id.clone(),
            Some(PromptLogTextPage {
                session_id: "s1".into(),
                prompts: prompts(&[(now_ms - 800, "first"), (now_ms - 400, "second")]),
            }),
        );

        assert_eq!(entry_text(&app, &entry_id), None);
        assert!(app.prompt_log_text_lookups.is_empty());
    }

    #[test]
    fn text_lookups_are_pruned_when_their_entry_leaves_the_store() {
        let (mut app, event_hub) = test_app();
        let terminal_id = first_terminal_id(&app);
        // Recorded just past the retention age: the next tick expires it
        // without any other mutation.
        let expired_ms = current_unix_ms() - crate::persist::prompt_log::MAX_AGE_MS - 10;
        let entry_id = record_terminal_entry(&mut app, &terminal_id, expired_ms);
        bind_lookup(&mut app, &entry_id, expired_ms - 1_000, None);
        app.prompt_log_text_lookups
            .get_mut(&entry_id)
            .expect("lookup")
            .in_flight = false;

        app.sync_prompt_log();

        assert!(app.state.prompt_log.entries().is_empty());
        assert!(app.prompt_log_text_lookups.is_empty());
        assert_eq!(
            prompt_log_events(&event_hub),
            vec![app.state.prompt_log.revision()]
        );
    }

    #[test]
    fn sync_boundary_publishes_each_change_once_including_needs_you_and_pane_exit() {
        let (mut app, event_hub) = test_app();
        let terminal_id = first_terminal_id(&app);
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        record_terminal_entry(&mut app, &terminal_id, current_unix_ms());

        app.sync_prompt_log();
        let revision = app.state.prompt_log.revision();
        assert_eq!(prompt_log_events(&event_hub), vec![revision]);
        app.sync_prompt_log();
        assert_eq!(prompt_log_events(&event_hub).len(), 1, "no duplicate emit");

        // The agent blocks: `needs_you` flips without a revision bump.
        let terminal_key = app.state.workspaces[0]
            .terminal_id(pane_id)
            .expect("pane terminal")
            .clone();
        app.state
            .terminals
            .get_mut(&terminal_key)
            .expect("terminal")
            .state = AgentState::Blocked;
        app.sync_prompt_log();
        assert_eq!(prompt_log_events(&event_hub), vec![revision, revision]);
        app.sync_prompt_log();
        assert_eq!(prompt_log_events(&event_hub).len(), 2);

        // The pane exits: its open entry becomes gone and that is published.
        app.handle_internal_event(AppEvent::PaneDied {
            pane_id,
            runtime_epoch: None,
            exit_reason: crate::platform::ChildExitReason::Exited,
        });
        app.sync_prompt_log();
        let events = prompt_log_events(&event_hub);
        assert_eq!(events.len(), 3);
        assert_eq!(events[2], app.state.prompt_log.revision());
        assert_eq!(
            app.state.prompt_log.entries()[0].state,
            PromptLogState::Gone
        );
    }

    #[test]
    fn a_failed_submission_removes_its_pending_entry_without_publishing() {
        let (mut app, event_hub) = test_app();
        let terminal_id = first_terminal_id(&app);
        let entry_id = app.state.prompt_log.record_chat_prompt(
            current_unix_ms(),
            "p1".into(),
            terminal_id,
            Some("omp".into()),
            None,
            crate::api::schema::PromptLogAuthor::Owner,
            None,
            "hello",
            false,
        );
        app.sync_prompt_log();

        app.handle_prompt_log_submission_settled(&entry_id, false);
        app.sync_prompt_log();

        assert!(app.state.prompt_log.entries().is_empty());
        assert!(prompt_log_events(&event_hub).is_empty());
    }

    #[test]
    fn prompt_log_list_rejects_a_cursor_that_is_not_listed() {
        let (mut app, _event_hub) = test_app();
        let terminal_id = first_terminal_id(&app);
        let entry_id = record_terminal_entry(&mut app, &terminal_id, current_unix_ms());
        let list = |app: &mut App, before_id: &str| -> serde_json::Value {
            let params = PromptLogListParams {
                before_id: Some(before_id.to_owned()),
                ..PromptLogListParams::default()
            };
            serde_json::from_str(&app.handle_prompt_log_list("l".into(), params)).unwrap()
        };

        let last_page = list(&mut app, &entry_id);
        assert_eq!(last_page["result"]["entries"], serde_json::json!([]));

        let stale = list(&mut app, "evicted-id");
        assert_eq!(stale["error"]["code"], "invalid_params", "{stale}");
        assert_eq!(
            stale["error"]["message"], "before_id is not an entry in this list",
            "{stale}"
        );
    }

    #[test]
    fn a_prompt_report_advances_the_log_only_from_the_pane_hook_authority() {
        let (mut app, _event_hub) = test_app();
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let public_pane_id = {
            let workspace = &app.state.workspaces[0];
            let number = workspace.public_pane_number(pane_id).expect("pane number");
            crate::workspace::public_pane_id_for_number(&workspace.id, number)
        };
        let terminal_id = first_terminal_id(&app);
        let record = |app: &mut App, text: &str, agent_was_working: bool| {
            app.state.prompt_log.record_chat_prompt(
                current_unix_ms(),
                public_pane_id.clone(),
                terminal_id.clone(),
                Some("omp".into()),
                None,
                crate::api::schema::PromptLogAuthor::Owner,
                None,
                text,
                agent_was_working,
            )
        };
        let chat = |app: &mut App, text: &str, agent_was_working: bool| {
            let id = record(app, text, agent_was_working);
            assert!(app
                .state
                .prompt_log
                .settle_chat_prompt(&id, true, current_unix_ms()));
            id
        };
        let first = chat(&mut app, "first", false);
        let second = chat(&mut app, "second", true);
        let request_ids = std::cell::Cell::new(0);
        let report_text =
            |app: &mut App, pane_id: &str, source: &str, agent: &str, text: &str, reply: &str| {
                let params = crate::api::schema::PaneReportAgentPromptParams {
                    pane_id: pane_id.to_owned(),
                    source: source.to_owned(),
                    agent: agent.to_owned(),
                    text: Some(text.into()),
                    reply: Some(reply.into()),
                };
                request_ids.set(request_ids.get() + 1);
                let request_id = format!("r{}", request_ids.get());
                let response: serde_json::Value =
                    serde_json::from_str(&app.handle_pane_report_agent_prompt(request_id, params))
                        .unwrap();
                response
            };
        let report = |app: &mut App, pane_id: &str, source: &str, agent: &str| {
            report_text(app, pane_id, source, agent, "second", "first done")
        };
        let state_of = |app: &App, id: &str| {
            app.state
                .prompt_log
                .entries()
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| (entry.state, entry.reply.clone()))
        };
        let unchanged = |app: &App| {
            assert_eq!(state_of(app, &first), Some((PromptLogState::Working, None)));
            assert_eq!(state_of(app, &second), Some((PromptLogState::Queued, None)));
        };

        // Nobody reports this pane's state yet.
        let response = report(&mut app, &public_pane_id, "herdr:omp", "omp");
        assert!(response.get("error").is_none(), "{response}");
        unchanged(&app);

        let pane_terminal = app.state.workspaces[0]
            .terminal_id(pane_id)
            .cloned()
            .expect("pane terminal");
        let terminal = app
            .state
            .terminals
            .get_mut(&pane_terminal)
            .expect("terminal");
        terminal.hook_authority = Some(crate::terminal::state::HookAuthority {
            source: "herdr:omp".into(),
            agent_label: "omp".into(),
            state: AgentState::Working,
            message: None,
            stop_reason: None,
            provider_wait: None,
            setup_required: None,
            heartbeat: None,
            reported_at: Instant::now(),
            session_ref: None,
        });

        // Another source, or the right source naming another agent.
        report(&mut app, &public_pane_id, "herdr:pi", "omp");
        report(&mut app, &public_pane_id, "herdr:omp", "pi");
        unchanged(&app);

        // The integration holding the authority reports `second` taken in.
        let response = report(&mut app, &public_pane_id, "herdr:omp", "omp");
        assert!(response.get("error").is_none(), "{response}");
        assert_eq!(
            state_of(&app, &first),
            Some((PromptLogState::Replied, Some("first done".into())))
        );
        assert_eq!(
            state_of(&app, &second),
            Some((PromptLogState::Working, None))
        );

        // A report that beats the settlement of its prompt's Enter applies
        // once the Enter lands.
        let third = record(&mut app, "third", true);
        let response = report_text(
            &mut app,
            &public_pane_id,
            "herdr:omp",
            "omp",
            "third",
            "second done, password=hunter2",
        );
        assert!(response.get("error").is_none(), "{response}");
        assert_eq!(
            state_of(&app, &second),
            Some((PromptLogState::Working, None))
        );
        app.handle_prompt_log_submission_settled(&third, true);
        assert_eq!(
            state_of(&app, &second),
            Some((
                PromptLogState::Replied,
                Some("second done, password=[redacted]".into())
            ))
        );
        assert_eq!(
            state_of(&app, &third),
            Some((PromptLogState::Working, None))
        );

        let missing = report(&mut app, "w9:p9", "herdr:omp", "omp");
        assert_eq!(missing["error"]["code"], "pane_not_found", "{missing}");
    }
}
