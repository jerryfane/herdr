use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{App, SESSION_SAVE_DEBOUNCE};

enum SessionSaveJob {
    Clear,
    Save {
        snapshot: crate::persist::SessionSnapshot,
        history: Option<crate::persist::SessionHistorySnapshot>,
    },
}

struct BackgroundSaveBatch {
    session: Option<SessionSaveJob>,
    prompt_log: Option<PromptLogSave>,
}

struct PromptLogSave {
    dir: PathBuf,
    snapshot: crate::persist::prompt_log::PromptLogSnapshot,
    status: Arc<PromptLogSaveStatus>,
}

/// What prompt log writes reported back. The log is marked saved only from
/// `committed`, after the write and replace succeeded.
#[derive(Debug, Default)]
pub(crate) struct PromptLogSaveStatus {
    /// Newest generation on disk.
    committed: AtomicU64,
    /// Newest generation whose write failed. A failed generation is not
    /// retried on the debounce timer; the next change or shutdown retries it.
    failed: AtomicU64,
}

impl App {
    pub(super) fn schedule_session_save(&mut self) {
        // What is worth saving is what may change the list of agents.
        self.agent_messages.agents_changed();
        if self.policy.persist_session {
            self.pane_exit_checkpoint_pending = false;
            self.prompt_log_only_save = false;
            self.session_save_deadline = Some(Instant::now() + SESSION_SAVE_DEBOUNCE);
        }
    }

    pub(crate) fn sync_session_save_schedule(&mut self) {
        if self.state.session_dirty {
            self.state.session_dirty = false;
            self.schedule_session_save();
        } else {
            self.schedule_prompt_log_save();
        }
    }

    /// Arm a debounced save for a dirty prompt log unless a save is already
    /// due or this generation already failed to write.
    pub(super) fn schedule_prompt_log_save(&mut self) {
        let generation = self.state.prompt_log.generation();
        if self.policy.persist_session
            && self.state.prompt_log.is_dirty()
            && self.session_save_deadline.is_none()
            && generation > self.prompt_log_save_status.failed.load(Ordering::Acquire)
        {
            self.prompt_log_only_save = true;
            self.session_save_deadline = Some(Instant::now() + SESSION_SAVE_DEBOUNCE);
        }
    }

    /// Mark the prompt log saved up to the newest committed generation.
    pub(super) fn apply_prompt_log_save_status(&mut self) {
        let committed = self
            .prompt_log_save_status
            .committed
            .load(Ordering::Acquire);
        self.state.prompt_log.mark_saved(committed);
    }

    fn reap_finished_session_save(&mut self) {
        if self
            .session_save_thread
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
        {
            if let Some(thread) = self.session_save_thread.take() {
                let _ = thread.join();
            }
        }
        self.apply_prompt_log_save_status();
    }

    fn capture_session_save_job(&self) -> SessionSaveJob {
        // Archived agents are paneless, so a session with only archived agents
        // still has state worth persisting — clearing would lose them.
        if self.state.workspaces.is_empty() && self.state.archived_agents.is_empty() {
            SessionSaveJob::Clear
        } else {
            let snapshot = crate::persist::capture(
                &self.state.workspaces,
                &self.state.terminals,
                &self.terminal_runtimes,
                self.state.active,
                self.state.selected,
                &self.state.archived_agents,
            );
            let history = self.persist_pane_history.then(|| {
                crate::persist::capture_history(
                    &snapshot,
                    &self.state.workspaces,
                    &self.terminal_runtimes,
                )
            });
            SessionSaveJob::Save { snapshot, history }
        }
    }

    fn capture_prompt_log_save(&self) -> Option<PromptLogSave> {
        Some(PromptLogSave {
            dir: self.prompt_log_dir.clone(),
            snapshot: self.state.prompt_log.dirty_snapshot()?,
            status: Arc::clone(&self.prompt_log_save_status),
        })
    }

    pub(crate) fn start_background_session_save(&mut self) {
        if !self.policy.persist_session {
            self.session_save_deadline = None;
            return;
        }

        self.reap_finished_session_save();
        let keep_checkpoint = self.pane_exit_checkpoint_protected();
        if keep_checkpoint && !self.state.prompt_log.is_dirty() {
            self.session_save_deadline = None;
            return;
        }

        if self.session_save_thread.is_some() {
            self.session_save_deadline = Some(Instant::now() + Duration::from_millis(250));
            return;
        }

        // A deadline set only for the prompt log skips the session snapshot,
        // and so does a standing pane-exit checkpoint.
        let save_session =
            !keep_checkpoint && (!self.prompt_log_only_save || self.state.session_dirty);
        self.state.session_dirty = false;
        self.prompt_log_only_save = false;
        let batch = BackgroundSaveBatch {
            session: save_session.then(|| self.capture_session_save_job()),
            prompt_log: self.capture_prompt_log_save(),
        };
        if batch.session.is_none() && batch.prompt_log.is_none() {
            self.session_save_deadline = None;
            return;
        }
        if save_session {
            // The snapshot replaces the checkpoint.
            self.pane_exit_checkpoint_pending = false;
        }
        self.session_save_deadline = None;
        let writer = self.session_writer.clone();
        match crate::thread_spawn::Builder::new()
            .name("herdr-session-save".into())
            .spawn(move || run_save_batch(batch, &writer))
        {
            // The prompt log stays dirty until the thread reports the commit.
            Ok(thread) => self.session_save_thread = Some(thread),
            Err(err) => {
                tracing::warn!(err = %err, "failed to spawn session save thread; saving inline");
                let inline_batch = BackgroundSaveBatch {
                    session: save_session.then(|| self.capture_session_save_job()),
                    prompt_log: self.capture_prompt_log_save(),
                };
                run_save_batch(inline_batch, &self.session_writer);
                self.apply_prompt_log_save_status();
            }
        }
    }

    pub(crate) fn save_session_now(&mut self) {
        if let Some(thread) = self.session_save_thread.take() {
            let _ = thread.join();
        }
        self.apply_prompt_log_save_status();

        if !self.policy.persist_session {
            self.session_save_deadline = None;
            return;
        }

        let batch = BackgroundSaveBatch {
            session: Some(self.capture_session_save_job()),
            prompt_log: self.capture_prompt_log_save(),
        };
        run_save_batch(batch, &self.session_writer);
        self.apply_prompt_log_save_status();
        self.pane_exit_checkpoint_pending = false;
        self.prompt_log_only_save = false;
        self.session_save_deadline = None;
    }

    /// Write the prompt log to disk now, without the session snapshot: ahead
    /// of a live handoff, as the replacement server loads it from disk while
    /// it restores and this one saves nothing once the handoff commits, and
    /// at shutdown while a pane-exit checkpoint stands. An in-flight
    /// background save finishes first, so its older snapshot cannot land
    /// after this one. A failed write is returned so the handoff can stop
    /// before it starts a replacement that would load a stale log.
    pub(crate) fn save_prompt_log_now(&mut self) -> std::io::Result<()> {
        if let Some(thread) = self.session_save_thread.take() {
            let _ = thread.join();
        }
        self.apply_prompt_log_save_status();
        if !self.policy.persist_session {
            return Ok(());
        }
        let Some(save) = self.capture_prompt_log_save() else {
            return Ok(());
        };
        let result = write_prompt_log_save(&save);
        self.apply_prompt_log_save_status();
        result
    }

    /// True while session.json holds the layout from before a signaled pane
    /// exit and nothing durable changed since: saves leave it in place, and
    /// only the prompt log is written.
    pub(super) fn pane_exit_checkpoint_protected(&self) -> bool {
        self.pane_exit_checkpoint_pending && !self.state.session_dirty
    }

    pub(crate) fn checkpoint_session_before_pane_exit(&mut self) {
        if !self.policy.persist_session || self.pane_exit_checkpoint_protected() {
            return;
        }
        self.save_session_now();
        self.pane_exit_checkpoint_pending = true;
        self.state.session_dirty = false;
    }

    pub(crate) fn finish_checkpointed_pane_exit(&mut self) {
        if self.pane_exit_checkpoint_pending {
            self.state.session_dirty = false;
            self.session_save_deadline = None;
        }
    }

    pub(crate) fn save_session_on_shutdown(&mut self) {
        if self.pane_exit_checkpoint_protected() {
            self.session_save_deadline = None;
            if let Err(err) = self.save_prompt_log_now() {
                tracing::warn!(err = %err, "failed to save prompt log on shutdown");
            }
            return;
        }
        self.save_session_now();
    }
}

fn run_save_batch(
    batch: BackgroundSaveBatch,
    writer: &std::sync::Mutex<crate::persist::SessionWriter>,
) {
    if let Some(job) = batch.session {
        run_session_save_job(job, writer);
    }
    if let Some(save) = batch.prompt_log {
        if let Err(err) = write_prompt_log_save(&save) {
            tracing::warn!(
                err = %err,
                revision = save.snapshot.revision(),
                dir = %save.dir.display(),
                "failed to save prompt log; it stays dirty until the next change or shutdown"
            );
        }
    }
}

/// Write one prompt-log snapshot and record its generation as committed or
/// failed, for the app to apply with `apply_prompt_log_save_status`.
fn write_prompt_log_save(save: &PromptLogSave) -> std::io::Result<()> {
    let generation = save.snapshot.generation();
    let result = crate::persist::prompt_log::save_snapshot_in(&save.dir, &save.snapshot);
    let mark = if result.is_ok() {
        &save.status.committed
    } else {
        &save.status.failed
    };
    mark.fetch_max(generation, Ordering::AcqRel);
    result
}

fn run_session_save_job(
    job: SessionSaveJob,
    writer: &std::sync::Mutex<crate::persist::SessionWriter>,
) {
    let mut writer = match writer.lock() {
        Ok(writer) => writer,
        Err(err) => {
            tracing::warn!(err = %err, "session writer is poisoned; refusing to modify session");
            return;
        }
    };
    match job {
        SessionSaveJob::Clear => writer.clear(),
        SessionSaveJob::Save { snapshot, history } => writer.save(&snapshot, history.as_ref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::schema::{PromptLogAuthor, PromptLogState};
    use crate::app::AppPolicy;

    /// Points config (and so session data) at a fresh temp dir for one test.
    struct ConfigHome {
        path: PathBuf,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl ConfigHome {
        fn new(tag: &str, session: Option<&str>) -> Self {
            let guard = crate::config::test_config_env_lock()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let path = std::env::temp_dir().join(format!(
                "herdr-prompt-log-save-{tag}-{}-{}",
                std::process::id(),
                crate::persist::prompt_log::new_id(1)
            ));
            std::env::set_var("XDG_CONFIG_HOME", &path);
            match session {
                Some(name) => std::env::set_var(crate::session::SESSION_ENV_VAR, name),
                None => std::env::remove_var(crate::session::SESSION_ENV_VAR),
            }
            Self {
                path,
                _guard: guard,
            }
        }
    }

    impl Drop for ConfigHome {
        fn drop(&mut self) {
            std::env::remove_var("XDG_CONFIG_HOME");
            std::env::remove_var(crate::session::SESSION_ENV_VAR);
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn app_with_policy(policy: AppPolicy) -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        App::new(
            &crate::config::Config::default(),
            policy,
            None,
            api_rx,
            crate::api::EventHub::default(),
        )
    }

    fn persisting_app() -> App {
        app_with_policy(AppPolicy {
            persist_session: true,
            ..AppPolicy::TEST
        })
    }

    fn record_and_settle(app: &mut App, terminal_id: &str, now_ms: u64) -> String {
        let id = app.state.prompt_log.record_chat_prompt(
            now_ms,
            "w1:p1".into(),
            terminal_id.into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
            "hi",
            false,
        );
        assert!(app.state.prompt_log.settle_chat_prompt(&id, true, now_ms));
        id
    }

    /// Save a chat prompt acknowledged while the agent was busy with an
    /// unlogged turn, as the store holds it when the server stops before that
    /// turn finishes.
    fn save_queued_prompt(now_ms: u64) -> String {
        let mut log = crate::persist::prompt_log::PromptLog::default();
        let id = log.record_chat_prompt(
            now_ms,
            "w1:p1".into(),
            "term-1".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
            "queued",
            true,
        );
        assert!(log.settle_chat_prompt(&id, true, now_ms));
        crate::persist::prompt_log::save_snapshot_in(
            &crate::session::data_dir(),
            &log.dirty_snapshot().expect("dirty"),
        )
        .unwrap();
        id
    }

    fn prompt_state(app: &App, id: &str) -> Option<PromptLogState> {
        app.state
            .prompt_log
            .entries()
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.state)
    }

    fn join_save_thread(app: &mut App) {
        if let Some(thread) = app.session_save_thread.take() {
            thread.join().unwrap();
        }
    }

    #[test]
    fn prompt_log_lives_in_the_named_session_data_dir() {
        let home = ConfigHome::new("named", Some("alpha"));
        let named_dir = crate::session::data_dir_for(Some("alpha"));
        assert!(named_dir.ends_with("sessions/alpha"));
        let mut seeded = crate::persist::prompt_log::PromptLog::default();
        let id = seeded.record_chat_prompt(
            crate::app::actions::current_unix_ms(),
            "w1:p1".into(),
            "term-1".into(),
            None,
            None,
            PromptLogAuthor::Owner,
            None,
            "alpha only",
            false,
        );
        seeded.settle_chat_prompt(&id, true, crate::app::actions::current_unix_ms());
        crate::persist::prompt_log::save_snapshot_in(
            &named_dir,
            &seeded.dirty_snapshot().expect("dirty"),
        )
        .unwrap();

        let mut app = persisting_app();
        assert_eq!(app.prompt_log_dir, named_dir);
        assert!(app
            .state
            .prompt_log
            .entries()
            .iter()
            .any(|entry| entry.id == id));

        // Saving writes the named session's file, never the default one.
        record_and_settle(&mut app, "term-2", crate::app::actions::current_unix_ms());
        app.sync_session_save_schedule();
        app.start_background_session_save();
        join_save_thread(&mut app);
        app.reap_finished_session_save();
        assert!(!app.state.prompt_log.is_dirty());
        let default_store = crate::session::data_dir_for(None).join("prompt-log.json");
        assert!(!default_store.exists());
        let loaded =
            crate::persist::prompt_log::load_in(&named_dir, crate::app::actions::current_unix_ms());
        assert_eq!(loaded.revision(), app.state.prompt_log.revision());
        drop(home);
    }

    #[test]
    fn prompt_log_is_marked_clean_only_after_the_write_commits() {
        let home = ConfigHome::new("commit", None);
        let mut app = persisting_app();
        record_and_settle(&mut app, "term-1", 1_000);

        app.sync_session_save_schedule();
        app.start_background_session_save();
        // Spawning the writer does not mark the log clean.
        assert!(app.state.prompt_log.is_dirty());
        join_save_thread(&mut app);
        app.reap_finished_session_save();
        assert!(!app.state.prompt_log.is_dirty());
        let loaded = crate::persist::prompt_log::load_in(&app.prompt_log_dir, 2_000);
        assert_eq!(loaded.revision(), app.state.prompt_log.revision());
        drop(home);
    }

    #[test]
    fn failed_prompt_log_write_stays_dirty_and_is_retried_on_shutdown() {
        let home = ConfigHome::new("fail", None);
        let mut app = persisting_app();
        // The store path is a directory, so the replace step fails.
        let store = app.prompt_log_dir.join("prompt-log.json");
        std::fs::create_dir_all(store.join("blocker")).unwrap();
        record_and_settle(&mut app, "term-1", 1_000);

        app.sync_session_save_schedule();
        app.start_background_session_save();
        join_save_thread(&mut app);
        app.reap_finished_session_save();
        assert!(app.state.prompt_log.is_dirty());
        // The failed revision is not re-armed on the debounce timer.
        app.sync_session_save_schedule();
        assert_eq!(app.session_save_deadline, None);

        // Shutdown retries it and, once the path is writable, commits it.
        std::fs::remove_dir_all(&store).unwrap();
        app.save_session_on_shutdown();
        assert!(!app.state.prompt_log.is_dirty());
        let loaded = crate::persist::prompt_log::load_in(&app.prompt_log_dir, 2_000);
        assert_eq!(loaded.revision(), app.state.prompt_log.revision());
        drop(home);
    }

    #[test]
    fn cold_start_retires_saved_open_prompts_so_the_next_prompt_gets_its_own_reply() {
        let home = ConfigHome::new("cold-start", None);
        let now_ms = crate::app::actions::current_unix_ms();
        let stale = save_queued_prompt(now_ms);
        let mut app = app_with_policy(AppPolicy {
            restore_session: true,
            persist_session: true,
            ..AppPolicy::TEST
        });

        // The restarted agent is idle and lost the queued input: the next
        // prompt runs at once and its completion stores its own reply.
        let next = record_and_settle(&mut app, "term-1", now_ms + 1_000);
        assert_eq!(prompt_state(&app, &next), Some(PromptLogState::Working));
        assert!(app.state.prompt_log.complete_turn(
            "term-1",
            crate::terminal::TurnOutcome::Completed,
            now_ms + 2_000,
            Some("next done"),
        ));
        let entry = app
            .state
            .prompt_log
            .entries()
            .iter()
            .find(|entry| entry.id == next)
            .unwrap();
        assert_eq!(entry.state, PromptLogState::Replied);
        assert_eq!(entry.reply.as_deref(), Some("next done"));
        assert_eq!(prompt_state(&app, &stale), Some(PromptLogState::Gone));
        drop(home);
    }

    #[cfg(unix)]
    #[test]
    fn live_handoff_keeps_saved_open_prompts() {
        let home = ConfigHome::new("handoff", None);
        let queued = save_queued_prompt(crate::app::actions::current_unix_ms());
        // Boot like the handoff replacement server: its agents keep running.
        let handoff = AppPolicy::HANDOFF_REPLACEMENT;
        let app = app_with_policy(AppPolicy {
            restore_session: handoff.restore_session,
            persist_session: handoff.persist_session,
            inherits_live_agents: handoff.inherits_live_agents,
            ..AppPolicy::TEST
        });
        assert_eq!(prompt_state(&app, &queued), Some(PromptLogState::Queued));
        assert!(!app.state.prompt_log.is_dirty());
        drop(home);
    }
}
