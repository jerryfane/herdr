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
    /// Newest revision on disk.
    committed: AtomicU64,
    /// Newest revision whose write failed. A failed revision is not retried
    /// on the debounce timer; the next change or shutdown retries it.
    failed: AtomicU64,
}

impl App {
    pub(super) fn schedule_session_save(&mut self) {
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
    /// due or this revision already failed to write.
    pub(super) fn schedule_prompt_log_save(&mut self) {
        let revision = self.state.prompt_log.revision();
        if self.policy.persist_session
            && self.state.prompt_log.is_dirty()
            && self.session_save_deadline.is_none()
            && revision > self.prompt_log_save_status.failed.load(Ordering::Acquire)
        {
            self.prompt_log_only_save = true;
            self.session_save_deadline = Some(Instant::now() + SESSION_SAVE_DEBOUNCE);
        }
    }

    /// Mark the prompt log saved up to the newest committed revision.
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
        if self.pane_exit_checkpoint_pending
            && !self.state.session_dirty
            && !self.state.prompt_log.is_dirty()
        {
            self.session_save_deadline = None;
            return;
        }

        if self.session_save_thread.is_some() {
            self.session_save_deadline = Some(Instant::now() + Duration::from_millis(250));
            return;
        }

        // A deadline set only for the prompt log skips the session snapshot.
        let save_session = !self.prompt_log_only_save || self.state.session_dirty;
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
        self.pane_exit_checkpoint_pending = false;
        self.session_save_deadline = None;
        let writer = self.session_writer.clone();
        match std::thread::Builder::new()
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

    pub(crate) fn checkpoint_session_before_pane_exit(&mut self) {
        if !self.policy.persist_session
            || (self.pane_exit_checkpoint_pending && !self.state.session_dirty)
        {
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
        if let Some(thread) = self.session_save_thread.take() {
            let _ = thread.join();
        }
        self.apply_prompt_log_save_status();
        if self.pane_exit_checkpoint_pending
            && !self.state.session_dirty
            && !self.state.prompt_log.is_dirty()
        {
            self.session_save_deadline = None;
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
        let revision = save.snapshot.revision();
        match crate::persist::prompt_log::save_snapshot_in(&save.dir, &save.snapshot) {
            Ok(()) => {
                save.status.committed.fetch_max(revision, Ordering::AcqRel);
            }
            Err(err) => {
                tracing::warn!(
                    err = %err,
                    revision,
                    dir = %save.dir.display(),
                    "failed to save prompt log; it stays dirty until the next change or shutdown"
                );
                save.status.failed.fetch_max(revision, Ordering::AcqRel);
            }
        }
    }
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
    use crate::api::schema::PromptLogAuthor;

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

    fn persisting_app() -> App {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy {
                persist_session: true,
                ..crate::app::AppPolicy::TEST
            },
            None,
            api_rx,
            crate::api::EventHub::default(),
        )
    }

    fn record_and_settle(app: &mut App, terminal_id: &str, now_ms: u64) {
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
}
