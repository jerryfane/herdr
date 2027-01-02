//! `agent.files` request handler, `pane.show_tool` preview tracking, and
//! background `agent.files_changed` watcher.
//!
//! All disk I/O (transcript reads, file existence checks, guest-root
//! canonicalization) happens on worker threads, never on the main loop.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::agent_transcript::agent_files::{self, AgentFilesPage, ExtraFileMention, FileStamp};
use crate::api::schema::{
    AgentFilesParams, EventData, EventEnvelope, EventKind, Method, Request, ResponseResult,
};
use crate::app::App;
use crate::events::{AppEvent, AppEventSender};
use crate::terminal::TerminalId;

use super::responses::{encode_error, encode_error_body, encode_success};
use super::transcript::{TranscriptKind, TranscriptSource};

/// Active `agent.files_changed` subscriber count.
static AGENT_FILES_SUBSCRIBERS: AtomicUsize = AtomicUsize::new(0);

/// RAII guard held by an active `agent.files_changed` subscription.
pub(crate) struct AgentFilesInterest;

impl AgentFilesInterest {
    pub(crate) fn new() -> Self {
        AGENT_FILES_SUBSCRIBERS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for AgentFilesInterest {
    fn drop(&mut self) {
        AGENT_FILES_SUBSCRIBERS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn has_agent_files_subscribers() -> bool {
    AGENT_FILES_SUBSCRIBERS.load(Ordering::Acquire) > 0
}

const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const MAX_SHOWN_FILES_PER_SESSION: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionShownFiles {
    session_key: String,
    mentions: Vec<ExtraFileMention>,
}

/// Tracks `pane.show_tool` (`tool: "preview"`) paths per terminal, scoped to
/// the active conversation so a new session/topic never inherits old files.
#[derive(Default)]
pub(crate) struct AgentFilesState {
    shown: HashMap<TerminalId, SessionShownFiles>,
    watcher: Option<AgentFilesWorker>,
    next_probe: Option<Instant>,
    dirty: bool,
}

struct WatchProbeItem {
    terminal_id: TerminalId,
    pane_id: String,
    kind: TranscriptKind,
    extra: Vec<ExtraFileMention>,
}

struct AgentFilesWorker {
    batches: mpsc::Sender<Vec<WatchProbeItem>>,
    alive: Arc<()>,
    in_flight: bool,
}

impl AgentFilesWorker {
    fn spawn(event_tx: AppEventSender) -> std::io::Result<Self> {
        let (batches, rx) = mpsc::channel();
        let alive = Arc::new(());
        let worker_alive = Arc::clone(&alive);
        crate::thread_spawn::spawn_named("herdr-agent-files-watch", move || {
            let _alive = worker_alive;
            run_watch_worker(rx, event_tx);
        })?;
        Ok(Self {
            batches,
            alive,
            in_flight: false,
        })
    }

    fn is_gone(&self) -> bool {
        Arc::strong_count(&self.alive) == 1
    }
}

struct WatchedEntry {
    path: PathBuf,
    stamp: Option<FileStamp>,
    extra_hash: [u8; 32],
    last_revision: u64,
    /// The newest named files (one default page) and whether each existed.
    files: Vec<(PathBuf, bool)>,
}

fn run_watch_worker(rx: mpsc::Receiver<Vec<WatchProbeItem>>, event_tx: AppEventSender) {
    let mut seen: HashMap<TerminalId, WatchedEntry> = HashMap::new();
    while let Ok(batch) = rx.recv() {
        let mut changed = Vec::new();
        let mut live_ids = Vec::with_capacity(batch.len());

        for mut item in batch {
            live_ids.push(item.terminal_id.clone());
            let Some(resolved_path) =
                resolve_watch_path(&mut item.kind, &item.terminal_id, &event_tx)
            else {
                seen.remove(&item.terminal_id);
                continue;
            };
            let stamp = match &item.kind {
                TranscriptKind::Omp { .. } => FileStamp::of_omp_session(&resolved_path),
                _ => FileStamp::of_path(&resolved_path),
            };
            let extra_hash = hash_extra_mentions(&item.extra);

            if let Some(prev) = seen.get(&item.terminal_id) {
                if prev.path == resolved_path
                    && prev.stamp == stamp
                    && prev.extra_hash == extra_hash
                    && prev
                        .files
                        .iter()
                        .all(|(path, existed)| path.is_file() == *existed)
                {
                    // Unchanged conversation: zero transcript reads, zero events.
                    continue;
                }
            }

            let Ok(page) = read_files_for_kind(&item.kind, None, &item.extra, None, None, None)
            else {
                continue;
            };
            let files = page
                .files
                .into_iter()
                .map(|file| (PathBuf::from(file.path), file.exists))
                .collect();

            match seen.get_mut(&item.terminal_id) {
                Some(prev) => {
                    let rev_changed = prev.last_revision != page.revision;
                    prev.path = resolved_path;
                    prev.stamp = stamp;
                    prev.extra_hash = extra_hash;
                    prev.last_revision = page.revision;
                    prev.files = files;
                    if rev_changed {
                        changed.push((item.pane_id, page.revision));
                    }
                }
                None => {
                    seen.insert(
                        item.terminal_id,
                        WatchedEntry {
                            path: resolved_path,
                            stamp,
                            extra_hash,
                            last_revision: page.revision,
                            files,
                        },
                    );
                }
            }
        }

        seen.retain(|tid, _| live_ids.contains(tid));

        if event_tx
            .blocking_send(AppEvent::AgentFilesRefreshed { changed })
            .is_err()
        {
            break;
        }
    }
}

fn resolve_watch_path(
    kind: &mut TranscriptKind,
    terminal_id: &TerminalId,
    event_tx: &AppEventSender,
) -> Option<PathBuf> {
    match kind {
        TranscriptKind::Omp { path } => {
            match crate::agent_transcript::omp_path::resolve_omp_session_path(path) {
                crate::agent_transcript::omp_path::OmpSessionPathResolution::Relocated(
                    new_path,
                ) => {
                    let old_path = std::mem::replace(path, new_path.clone());
                    let _ = event_tx.try_send(AppEvent::OmpSessionPathRelocated {
                        terminal_id: terminal_id.clone(),
                        old_path,
                        new_path: new_path.clone(),
                    });
                    Some(new_path)
                }
                crate::agent_transcript::omp_path::OmpSessionPathResolution::Existing(resolved) => {
                    Some(resolved)
                }
                crate::agent_transcript::omp_path::OmpSessionPathResolution::Missing => {
                    Some(path.clone())
                }
            }
        }
        TranscriptKind::External {
            format,
            reported_session_id,
            reported_session_path,
            config_dirs,
        } => crate::agent_transcript::external::resolve_session_path(
            *format,
            reported_session_id.as_deref(),
            reported_session_path.as_deref(),
            config_dirs,
        ),
        TranscriptKind::Agy { .. } => None,
    }
}

fn hash_extra_mentions(extra: &[ExtraFileMention]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for m in extra {
        hasher.update(m.path.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        if let Some(title) = &m.title {
            hasher.update(title.as_bytes());
        }
        hasher.update(b"\0");
        hasher.update(m.named_unix_ms.to_le_bytes());
    }
    hasher.finalize().into()
}

fn session_key_for_kind(kind: &TranscriptKind) -> Option<String> {
    match kind {
        // omp's `/move` changes the folder; the file name stays and has the session id.
        TranscriptKind::Omp { path } => {
            Some(format!("omp:{}", path.file_name()?.to_string_lossy()))
        }
        TranscriptKind::External {
            format,
            reported_session_id,
            reported_session_path,
            ..
        } => {
            let id = reported_session_id
                .as_deref()
                .or_else(|| reported_session_path.as_deref().and_then(|p| p.to_str()))?;
            Some(format!("{}:{id}", format.harness_name()))
        }
        TranscriptKind::Agy { .. } => None,
    }
}

struct AgentFilesError {
    code: String,
    message: String,
}

impl AgentFilesError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

fn read_files_for_kind(
    kind: &TranscriptKind,
    topic: Option<&str>,
    extra: &[ExtraFileMention],
    guest_root: Option<&std::path::Path>,
    before: Option<&str>,
    limit: Option<u32>,
) -> Result<AgentFilesPage, AgentFilesError> {
    match kind {
        TranscriptKind::Omp { path } => {
            let extra_for_scope: &[ExtraFileMention] = if topic.is_some() { &[] } else { extra };
            agent_files::list_files_for_omp(path, topic, extra_for_scope, guest_root, before, limit)
                .map_err(|err| AgentFilesError::new(err.code(), err.message()))
        }
        TranscriptKind::External {
            format,
            reported_session_id,
            reported_session_path,
            config_dirs,
        } => {
            if topic.is_some() {
                return Err(AgentFilesError::new(
                    "topic_not_found",
                    "topics are not supported for this agent",
                ));
            }
            let Some(path) = crate::agent_transcript::external::resolve_session_path(
                *format,
                reported_session_id.as_deref(),
                reported_session_path.as_deref(),
                config_dirs,
            ) else {
                return Err(AgentFilesError::new(
                    "transcript_unsupported",
                    "the agent has not opened a conversation file",
                ));
            };
            agent_files::list_files_for_external(
                *format,
                &path,
                reported_session_id.as_deref(),
                extra,
                guest_root,
                before,
                limit,
            )
            .map_err(|err| AgentFilesError::new(err.code(), err.message()))
        }
        TranscriptKind::Agy { .. } => Err(AgentFilesError::new(
            "transcript_unsupported",
            "agent.files supports omp, Claude Code, and Codex conversations",
        )),
    }
}

pub(crate) fn agent_files_response(
    id: String,
    source: &TranscriptSource,
    extra: &[ExtraFileMention],
    params: AgentFilesParams,
) -> String {
    match read_files_for_kind(
        &source.kind,
        params.topic.as_deref(),
        extra,
        params.guest_root.as_deref(),
        params.before.as_deref(),
        params.limit,
    ) {
        Ok(page) => encode_success(
            id,
            ResponseResult::AgentFiles {
                files: page.files,
                revision: page.revision,
                before: page.before,
            },
        ),
        Err(err) => encode_error(id, &err.code, err.message),
    }
}

impl App {
    /// Record a `pane.show_tool` preview path for `pane_id`'s current session.
    pub(crate) fn record_agent_shown_file(
        &mut self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        raw_path: &str,
        named_unix_ms: u64,
    ) {
        let Some(terminal_id) = self
            .state
            .workspaces
            .get(ws_idx)
            .and_then(|ws| ws.terminal_id(pane_id))
            .cloned()
        else {
            return;
        };
        let Some(terminal) = self.state.terminals.get(&terminal_id) else {
            return;
        };
        let agent_label = self.agent_info(ws_idx, pane_id).and_then(|info| info.agent);
        let Ok(kind) = self.transcript_kind(ws_idx, pane_id, terminal, agent_label.as_deref())
        else {
            return;
        };
        let Some(session_key) = session_key_for_kind(&kind) else {
            return;
        };
        let Some(normalized) =
            crate::agent_transcript::inline_images::normalize_local_image_path(raw_path)
        else {
            return;
        };

        let entry = self
            .agent_files
            .shown
            .entry(terminal_id)
            .or_insert_with(|| SessionShownFiles {
                session_key: session_key.clone(),
                mentions: Vec::new(),
            });
        if entry.session_key != session_key {
            entry.session_key = session_key;
            entry.mentions.clear();
        }
        entry.mentions.push(ExtraFileMention {
            path: normalized,
            title: None,
            named_unix_ms,
        });
        if entry.mentions.len() > MAX_SHOWN_FILES_PER_SESSION {
            let excess = entry.mentions.len() - MAX_SHOWN_FILES_PER_SESSION;
            entry.mentions.drain(..excess);
        }
        self.agent_files.dirty = true;
    }

    fn extra_mentions_for_terminal(
        &self,
        terminal_id: &TerminalId,
        kind: &TranscriptKind,
    ) -> Vec<ExtraFileMention> {
        let Some(session_key) = session_key_for_kind(kind) else {
            return Vec::new();
        };
        self.agent_files
            .shown
            .get(terminal_id)
            .filter(|entry| entry.session_key == session_key)
            .map(|entry| entry.mentions.clone())
            .unwrap_or_default()
    }

    /// Answers `agent.files` through `respond_to` from a worker thread so no
    /// file reads or existence checks run on the main loop.
    pub(crate) fn handle_deferred_agent_files_request(
        &self,
        request: Request,
        respond_to: mpsc::Sender<String>,
    ) -> bool {
        let Method::AgentFiles(params) = request.method else {
            return false;
        };
        let id = request.id;
        let resolved = match self.resolve_agent_target(&params.target) {
            Ok(r) => r,
            Err(err) => {
                let _ = respond_to.send(encode_error_body(id, self.agent_target_error_body(err)));
                return true;
            }
        };
        let terminal_id = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|ws| ws.terminal_id(resolved.pane_id))
            .cloned();
        let mut source = match self.agent_transcript_source(&params.target) {
            Ok(source) => source,
            Err(error) => {
                let _ = respond_to.send(encode_error_body(id, error));
                return true;
            }
        };
        let extra = terminal_id
            .as_ref()
            .map(|tid| self.extra_mentions_for_terminal(tid, &source.kind))
            .unwrap_or_default();

        let reply = respond_to.clone();
        let reply_id = id.clone();
        let event_tx = self.event_tx.clone();
        let spawned = crate::thread_spawn::spawn_named("herdr-agent-files", move || {
            super::transcript::notify_omp_relocation(&mut source, terminal_id.as_ref(), &event_tx);
            let _ = reply.send(agent_files_response(reply_id, &source, &extra, params));
        });
        if let Err(err) = spawned {
            tracing::warn!(err = %err, "failed to spawn agent files worker");
            let _ = respond_to.send(encode_error(
                id,
                "transcript_unavailable",
                format!("could not start the agent files reader: {err}"),
            ));
        }
        true
    }

    /// Periodically probe live omp/Claude/Codex panes off the main loop while
    /// at least one client is subscribed to `agent.files_changed`.
    pub(crate) fn sync_agent_files(&mut self, now: Instant) {
        if !has_agent_files_subscribers() {
            self.agent_files.dirty = false;
            self.agent_files.next_probe = None;
            return;
        }
        let due = self.agent_files.next_probe.is_none_or(|at| now >= at);
        if self
            .agent_files
            .watcher
            .as_ref()
            .is_some_and(|w| w.in_flight && !w.is_gone())
        {
            if due {
                self.agent_files.next_probe = Some(now + PROBE_INTERVAL);
            }
            return;
        }
        if !(self.agent_files.dirty || due) {
            return;
        }

        let mut items = Vec::new();
        for (ws_idx, ws) in self.state.workspaces.iter().enumerate() {
            for tab in &ws.tabs {
                for (pane_id, pane) in &tab.panes {
                    let terminal_id = &pane.attached_terminal_id;
                    let Some(terminal) = self.state.terminals.get(terminal_id) else {
                        continue;
                    };
                    let Some(info) = self.agent_info(ws_idx, *pane_id) else {
                        continue;
                    };
                    let Ok(kind) =
                        self.transcript_kind(ws_idx, *pane_id, terminal, info.agent.as_deref())
                    else {
                        continue;
                    };
                    if matches!(kind, TranscriptKind::Agy { .. }) {
                        continue;
                    }
                    let extra = self.extra_mentions_for_terminal(terminal_id, &kind);
                    items.push(WatchProbeItem {
                        terminal_id: terminal_id.clone(),
                        pane_id: info.pane_id,
                        kind,
                        extra,
                    });
                }
            }
        }

        self.agent_files.dirty = false;
        self.agent_files.next_probe = Some(now + PROBE_INTERVAL);

        if items.is_empty() {
            return;
        }

        let needs_spawn = self
            .agent_files
            .watcher
            .as_ref()
            .is_none_or(AgentFilesWorker::is_gone);
        if needs_spawn {
            match AgentFilesWorker::spawn(self.event_tx.clone()) {
                Ok(worker) => self.agent_files.watcher = Some(worker),
                Err(err) => {
                    tracing::warn!(err = %err, "failed to spawn agent files watcher");
                    return;
                }
            }
        }
        if let Some(worker) = self.agent_files.watcher.as_mut() {
            if worker.batches.send(items).is_ok() {
                worker.in_flight = true;
            }
        }
    }

    pub(crate) fn handle_agent_files_refreshed(&mut self, changed: Vec<(String, u64)>) {
        if let Some(worker) = self.agent_files.watcher.as_mut() {
            worker.in_flight = false;
        }
        for (pane_id, revision) in changed {
            self.emit_event(EventEnvelope {
                event: EventKind::AgentFilesChanged,
                data: EventData::AgentFilesChanged { pane_id, revision },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn r2_f1_agent_files_and_watcher_follow_moved_omp_session() {
        let base = std::env::temp_dir().join(format!(
            "herdr-r2-f1-omp-move-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let old_dir = base.join("sessions").join("--tmp-old--");
        let new_dir = base.join("sessions").join("--tmp-new--");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();

        let file_name = "2026-12-28T01-00-00-000Z_sess-r2-f1.jsonl";
        let old_path = old_dir.join(file_name);
        let new_path = new_dir.join(file_name);

        let initial_lines = concat!(
            r#"{"type":"session","version":3,"id":"sess-r2-f1","timestamp":"2026-12-28T01:00:00Z","cwd":"/tmp"}"#,
            "\n",
            r#"{"type":"message","id":"u1","parentId":null,"timestamp":"2026-12-28T01:00:01Z","message":{"role":"user","content":"make report","timestamp":1735347601000}}"#,
            "\n",
            r#"{"type":"message","id":"a1","parentId":"u1","timestamp":"2026-12-28T01:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":"Wrote /tmp/r2-f1-moved.pdf"}],"stopReason":"stop","timestamp":1735347602000}}"#,
            "\n"
        );
        std::fs::write(&old_path, initial_lines).unwrap();
        // Simulate omp `/move` relocating the session file before anything reads it.
        std::fs::rename(&old_path, &new_path).unwrap();

        // Part A: `agent.files` request through App must follow the moved file.
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("omp-move-files")];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app.state.terminals.get_mut(&terminal_id).unwrap();
        terminal.set_agent_name("worker".into());
        terminal.set_detected_state(
            Some(crate::detect::Agent::Omp),
            crate::detect::AgentState::Idle,
        );
        let public_pane = app.public_pane_id(0, pane_id).unwrap();
        let report_session = |app: &mut App, seq: u64, path: &std::path::Path| {
            let _ = app.handle_api_request(Request {
                id: format!("sess-{seq}"),
                method: Method::PaneReportAgentSession(
                    crate::api::schema::PaneReportAgentSessionParams {
                        pane_id: public_pane.clone(),
                        source: "herdr:omp".into(),
                        agent: "omp".into(),
                        seq: Some(seq),
                        agent_session_id: None,
                        agent_session_path: Some(path.display().to_string()),
                        agent_session_cursor: None,
                        agent_process_pid: None,
                        session_start_source: Some("startup".into()),
                        resume_argv: None,
                    },
                ),
            });
        };
        report_session(&mut app, 1, &old_path);
        app.record_agent_shown_file(0, pane_id, "/tmp/r2-f1-shown.pdf", 1_735_347_601_500);

        let (resp_tx, resp_rx) = mpsc::channel();
        let handled = app.handle_deferred_agent_files_request(
            Request {
                id: "af-moved".into(),
                method: Method::AgentFiles(AgentFilesParams {
                    target: public_pane.clone(),
                    topic: None,
                    before: None,
                    limit: None,
                    guest_root: None,
                }),
            },
            resp_tx,
        );
        assert!(handled);
        let raw_reply = resp_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("agent.files reply");
        let parsed: serde_json::Value = serde_json::from_str(&raw_reply).unwrap();
        let files = parsed["result"]["files"]
            .as_array()
            .expect("agent.files result.files array");
        assert!(
            files
                .iter()
                .any(|f| f["path"].as_str() == Some("/tmp/r2-f1-moved.pdf")),
            "agent.files must return files from moved omp session, got: {parsed}"
        );

        // omp reports the new place itself, maybe before the move was noticed
        // here: files shown in a preview still belong to the same conversation.
        report_session(&mut app, 2, &new_path);
        let moved_kind = TranscriptKind::Omp {
            path: new_path.clone(),
        };
        assert_eq!(
            app.extra_mentions_for_terminal(&terminal_id, &moved_kind)
                .len(),
            1
        );
        app.record_agent_shown_file(0, pane_id, "/tmp/r2-f1-shown-2.pdf", 1_735_347_601_600);
        assert_eq!(
            app.extra_mentions_for_terminal(&terminal_id, &moved_kind)
                .len(),
            2
        );

        // Part B: Watcher must follow the moved file and emit AgentFilesChanged when a new file is appended.
        let (batch_tx, batch_rx) = mpsc::channel();
        let (event_tx, mut event_rx) = crate::events::app_event_channel(16);
        let worker_handle = std::thread::spawn(move || {
            run_watch_worker(batch_rx, event_tx);
        });

        let make_batch = || {
            vec![WatchProbeItem {
                terminal_id: terminal_id.clone(),
                pane_id: public_pane.clone(),
                kind: TranscriptKind::Omp {
                    path: old_path.clone(),
                },
                extra: Vec::new(),
            }]
        };
        batch_tx.send(make_batch()).unwrap();
        let mut saw_first_refresh = false;
        while let Some(ev) = event_rx.recv().await {
            if matches!(ev, AppEvent::AgentFilesRefreshed { .. }) {
                saw_first_refresh = true;
                break;
            }
        }
        assert!(saw_first_refresh);

        // Append a second assistant reply to the moved file.
        use std::io::Write as _;
        let second_file = base.join("second.pdf");
        std::fs::write(&second_file, "pdf").unwrap();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&new_path)
            .unwrap();
        writeln!(
            f,
            r#"{{"type":"message","id":"a2","parentId":"a1","timestamp":"2026-12-28T01:00:05Z","message":{{"role":"assistant","content":[{{"type":"text","text":"Also wrote {}"}}],"stopReason":"stop","timestamp":1735347605000}}}}"#,
            second_file.display()
        )
        .unwrap();
        drop(f);

        batch_tx.send(make_batch()).unwrap();
        let mut emitted = Vec::new();
        while let Some(ev) = event_rx.recv().await {
            if let AppEvent::AgentFilesRefreshed { changed } = ev {
                emitted = changed;
                break;
            }
        }

        // A named file that disappears changes the list without a new reply, once.
        std::fs::remove_file(&second_file).unwrap();
        let mut changes_after_removal = Vec::new();
        for _ in 0..2 {
            batch_tx.send(make_batch()).unwrap();
            while let Some(ev) = event_rx.recv().await {
                if let AppEvent::AgentFilesRefreshed { changed } = ev {
                    changes_after_removal.push(changed.len());
                    break;
                }
            }
        }
        drop(batch_tx);
        worker_handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(
            emitted.len(),
            1,
            "watcher must emit AgentFilesChanged for moved omp session, got: {emitted:?}"
        );
        assert_eq!(emitted[0].0, public_pane);
        assert_eq!(changes_after_removal, [1, 0]);
    }
}
