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
}

fn run_watch_worker(rx: mpsc::Receiver<Vec<WatchProbeItem>>, event_tx: AppEventSender) {
    run_watch_worker_with(rx, event_tx, |item| {
        read_files_for_kind(&item.kind, None, &item.extra, None, None, Some(1))
    });
}

fn run_watch_worker_with<F>(
    rx: mpsc::Receiver<Vec<WatchProbeItem>>,
    event_tx: AppEventSender,
    mut read_item: F,
) where
    F: FnMut(&WatchProbeItem) -> Result<AgentFilesPage, AgentFilesError>,
{
    let mut seen: HashMap<TerminalId, WatchedEntry> = HashMap::new();
    while let Ok(batch) = rx.recv() {
        let mut changed = Vec::new();
        let mut live_ids = Vec::with_capacity(batch.len());

        for item in batch {
            live_ids.push(item.terminal_id.clone());
            let Some(resolved_path) = resolve_watch_path(&item.kind) else {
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
                {
                    // Unchanged conversation: zero transcript reads, zero events.
                    continue;
                }
            }

            let read_result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_item(&item)));
            let page = match read_result {
                Ok(Ok(page)) => page,
                Ok(Err(_)) => continue,
                Err(_) => {
                    tracing::error!(
                        pane_id = %item.pane_id,
                        "agent.files watch panicked while reading conversation; skipping until file changes"
                    );
                    match seen.get_mut(&item.terminal_id) {
                        Some(prev) => {
                            prev.path = resolved_path;
                            prev.stamp = stamp;
                            prev.extra_hash = extra_hash;
                        }
                        None => {
                            seen.insert(
                                item.terminal_id,
                                WatchedEntry {
                                    path: resolved_path,
                                    stamp,
                                    extra_hash,
                                    last_revision: 0,
                                },
                            );
                        }
                    }
                    continue;
                }
            };

            match seen.get_mut(&item.terminal_id) {
                Some(prev) => {
                    let rev_changed = prev.last_revision != page.revision;
                    prev.path = resolved_path;
                    prev.stamp = stamp;
                    prev.extra_hash = extra_hash;
                    prev.last_revision = page.revision;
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

fn resolve_watch_path(kind: &TranscriptKind) -> Option<PathBuf> {
    match kind {
        TranscriptKind::Omp { path } => Some(path.clone()),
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
        TranscriptKind::Omp { path } => Some(format!("omp:{}", path.to_string_lossy())),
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
        let source = match self.agent_transcript_source(&params.target) {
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
        let spawned = crate::thread_spawn::spawn_named("herdr-agent-files", move || {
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn watch_worker_survives_panicking_pane_and_delivers_other_panes() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-watch-isolation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let bad_path = dir.join("bad.jsonl");
        let good_path = dir.join("good.jsonl");
        std::fs::write(&bad_path, b"{}\n").unwrap();
        std::fs::write(&good_path, b"{}\n").unwrap();

        let (batch_tx, batch_rx) = mpsc::channel();
        let (event_tx, mut event_rx) = crate::events::app_event_channel(8);
        let bad_calls = Arc::new(AtomicUsize::new(0));
        let bad_calls_worker = Arc::clone(&bad_calls);
        let good_rev = Arc::new(AtomicUsize::new(1));
        let good_rev_worker = Arc::clone(&good_rev);

        let handle = std::thread::spawn(move || {
            run_watch_worker_with(batch_rx, event_tx, move |item| {
                if item.pane_id == "pane-bad" {
                    bad_calls_worker.fetch_add(1, Ordering::SeqCst);
                    panic!("simulated bad conversation");
                }
                Ok(AgentFilesPage {
                    files: Vec::new(),
                    revision: good_rev_worker.load(Ordering::SeqCst) as u64,
                    before: None,
                })
            });
        });

        let make_batch = || {
            vec![
                WatchProbeItem {
                    terminal_id: TerminalId::from_persisted("t-bad".to_string()),
                    pane_id: "pane-bad".to_string(),
                    kind: TranscriptKind::Omp {
                        path: bad_path.clone(),
                    },
                    extra: Vec::new(),
                },
                WatchProbeItem {
                    terminal_id: TerminalId::from_persisted("t-good".to_string()),
                    pane_id: "pane-good".to_string(),
                    kind: TranscriptKind::Omp {
                        path: good_path.clone(),
                    },
                    extra: Vec::new(),
                },
            ]
        };

        // First batch: pane-bad panics, pane-good initializes baseline without killing worker.
        batch_tx.send(make_batch()).unwrap();
        let ev1 = event_rx.recv().await.expect("first refresh event");
        assert!(matches!(ev1, AppEvent::AgentFilesRefreshed { changed } if changed.is_empty()));
        assert_eq!(bad_calls.load(Ordering::SeqCst), 1);

        // Second batch: update good_path so pane-good emits AgentFilesChanged;
        // pane-bad's file is unchanged so it is NOT retried.
        good_rev.store(2, Ordering::SeqCst);
        std::fs::write(&good_path, b"{\"updated\":true}\n").unwrap();
        batch_tx.send(make_batch()).unwrap();
        let ev2 = event_rx.recv().await.expect("second refresh event");
        match ev2 {
            AppEvent::AgentFilesRefreshed { changed } => {
                assert_eq!(changed, vec![("pane-good".to_string(), 2)]);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(
            bad_calls.load(Ordering::SeqCst),
            1,
            "unchanged panicking pane must not re-panic on every tick"
        );

        drop(batch_tx);
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
