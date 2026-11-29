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
    prompt_log: Option<crate::persist::prompt_log::PromptLogSnapshot>,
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
        } else if self.policy.persist_session
            && self.state.prompt_log.is_dirty()
            && self.session_save_deadline.is_none()
        {
            self.prompt_log_only_save = true;
            self.session_save_deadline = Some(Instant::now() + SESSION_SAVE_DEBOUNCE);
        }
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

    pub(crate) fn start_background_session_save(&mut self) {
        if !self.policy.persist_session {
            self.session_save_deadline = None;
            return;
        }

        if self.pane_exit_checkpoint_pending
            && !self.state.session_dirty
            && !self.state.prompt_log.is_dirty()
        {
            self.session_save_deadline = None;
            return;
        }

        self.reap_finished_session_save();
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
            prompt_log: self.state.prompt_log.dirty_snapshot(),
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
            Ok(thread) => {
                self.state.prompt_log.clear_dirty();
                self.session_save_thread = Some(thread);
            }
            Err(err) => {
                tracing::warn!(err = %err, "failed to spawn session save thread; saving inline");
                let inline_batch = BackgroundSaveBatch {
                    session: save_session.then(|| self.capture_session_save_job()),
                    prompt_log: self.state.prompt_log.take_dirty_snapshot(),
                };
                run_save_batch(inline_batch, &self.session_writer);
            }
        }
    }

    pub(crate) fn save_session_now(&mut self) {
        if let Some(thread) = self.session_save_thread.take() {
            let _ = thread.join();
        }

        if !self.policy.persist_session {
            self.session_save_deadline = None;
            return;
        }

        let batch = BackgroundSaveBatch {
            session: Some(self.capture_session_save_job()),
            prompt_log: self.state.prompt_log.take_dirty_snapshot(),
        };
        run_save_batch(batch, &self.session_writer);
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
    if let Some(snapshot) = batch.prompt_log {
        if let Err(err) = crate::persist::prompt_log::save_snapshot(&snapshot) {
            tracing::warn!(err = %err, "failed to save prompt log");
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
