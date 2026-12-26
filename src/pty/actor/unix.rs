use std::{
    collections::VecDeque,
    io::{Read, Write},
    os::fd::{AsRawFd, OwnedFd, RawFd},
    sync::{
        atomic::{AtomicU64, Ordering as AtomicOrdering},
        mpsc as std_mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::pty::fd;

// Actor handle methods must call wake_actor() after queuing work. The idle
// timeout is only a fallback for missed wakes; PTY and wake readiness drive
// normal responsiveness.
const ACTOR_IDLE_POLL_MS: i32 = 1000;
/// Unified bounded queue capacity shared by admission, deadline expiry, and
/// poll timer scanning so accepted submissions never sit hidden behind a split
/// staging buffer.
const ACTOR_COMMAND_BUFFER: usize = 2048;
const HANDOFF_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActorState {
    Running,
    Quiesced,
    Released,
}

pub(crate) struct PtyReadResult {
    pub terminal_responses: Vec<Bytes>,
}

impl PtyReadResult {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            terminal_responses: Vec::new(),
        }
    }
}

type ReadCallback = Box<dyn FnMut(&[u8]) -> PtyReadResult + Send + 'static>;
type ReaderExitCallback = Box<dyn FnOnce() + Send + 'static>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PtyResize {
    rows: u16,
    cols: u16,
    cell_width_px: u32,
    cell_height_px: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PtyResizeRequest {
    resize: PtyResize,
    terminal_responses: Vec<Bytes>,
}

#[derive(Default)]
struct SharedPtyControls {
    resize: Option<PtyResizeRequest>,
    nudge: Option<PtyResize>,
    terminal_responses: Vec<Bytes>,
}

pub(crate) struct PtyIoActorConfig {
    pub pane_id: u32,
    pub master_fd: OwnedFd,
    pub initially_quiesced: bool,
    pub on_read: ReadCallback,
    pub on_reader_exit: Option<ReaderExitCallback>,
}

enum PtyIoDataCommand {
    WriteUserInput {
        bytes: Bytes,
        on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
    },
    /// Non-composer terminal event (e.g., DECSET 1004 focus report or mouse report).
    /// Sequenced FIFO with user input on the data queue, but does NOT advance
    /// `latest_write_seq` or supersede composer attribution.
    WriteTerminalEvent(Bytes),
    SubmitUserInput {
        text: Bytes,
        enter: Bytes,
        delay: Duration,
        deadline: Option<Instant>,
        guard: Option<super::SubmissionGuard>,
        reply: std_mpsc::Sender<super::SubmissionAck>,
    },
}

enum PtyIoControlCommand {
    BeginHandoff(std_mpsc::Sender<std::io::Result<()>>),
    DuplicateForHandoff(std_mpsc::Sender<std::io::Result<RawFd>>),
    ForegroundProcessGroup(std_mpsc::Sender<Option<u32>>),
    RollbackHandoff(std_mpsc::Sender<std::io::Result<()>>),
    ReleaseAfterCommit(std_mpsc::Sender<std::io::Result<()>>),
    Shutdown,
}

struct SharedDataQueue {
    accepting: bool,
    closed: bool,
    capacity: usize,
    commands: VecDeque<PtyIoDataCommand>,
    earliest_deadline: Option<Instant>,
}

impl SharedDataQueue {
    fn new(accepting: bool, capacity: usize) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            accepting,
            closed: false,
            capacity,
            commands: VecDeque::new(),
            earliest_deadline: None,
        }))
    }

    fn note_deadline(&mut self, deadline: Option<Instant>) {
        if let Some(deadline) = deadline {
            self.earliest_deadline = Some(
                self.earliest_deadline
                    .map_or(deadline, |current| current.min(deadline)),
            );
        }
    }

    fn recompute_earliest_deadline(&mut self) {
        let mut earliest: Option<Instant> = None;
        for command in &self.commands {
            if let PtyIoDataCommand::SubmitUserInput {
                deadline: Some(deadline),
                ..
            } = command
            {
                earliest = Some(earliest.map_or(*deadline, |current| current.min(*deadline)));
            }
        }
        self.earliest_deadline = earliest;
    }
}

struct DataQueueSenderGuard {
    queue: Arc<Mutex<SharedDataQueue>>,
}

impl Drop for DataQueueSenderGuard {
    fn drop(&mut self) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.accepting = false;
        queue.closed = true;
    }
}

#[derive(Clone)]
pub(crate) struct PtyIoActorHandle {
    data_queue: Arc<Mutex<SharedDataQueue>>,
    _sender_guard: Arc<DataQueueSenderGuard>,
    control_tx: std_mpsc::Sender<PtyIoControlCommand>,
    wake: fd::WakeWriter,
    controls: Arc<Mutex<SharedPtyControls>>,
    response_order: Arc<Mutex<()>>,
    input_guard: crate::platform::PtyInputGuard,
    latest_write_seq: Arc<AtomicU64>,
}

impl PtyIoActorHandle {
    pub(crate) fn latest_write_seq(&self) -> u64 {
        self.latest_write_seq.load(AtomicOrdering::Acquire)
    }

    pub(crate) fn validate_input_submission(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.input_guard.validate(bytes)
    }

    #[cfg(test)]
    pub(crate) fn try_write_user_input(
        &self,
        bytes: Bytes,
    ) -> Result<(), mpsc::error::TrySendError<Bytes>> {
        self.try_write_user_input_with_hook(bytes, None)
    }

    pub(crate) fn try_write_user_input_with_hook(
        &self,
        bytes: Bytes,
        on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
    ) -> Result<(), mpsc::error::TrySendError<Bytes>> {
        let mut queue = self
            .data_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !queue.accepting || queue.closed {
            return Err(mpsc::error::TrySendError::Closed(bytes));
        }
        if queue.commands.len() >= queue.capacity {
            return Err(mpsc::error::TrySendError::Full(bytes));
        }
        queue.commands.push_back(PtyIoDataCommand::WriteUserInput {
            bytes,
            on_first_byte_written,
        });
        drop(queue);
        self.wake_actor();
        Ok(())
    }

    pub(crate) fn try_write_terminal_event(
        &self,
        bytes: Bytes,
    ) -> Result<(), mpsc::error::TrySendError<Bytes>> {
        let mut queue = self
            .data_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !queue.accepting || queue.closed {
            return Err(mpsc::error::TrySendError::Closed(bytes));
        }
        if queue.commands.len() >= queue.capacity {
            return Err(mpsc::error::TrySendError::Full(bytes));
        }
        queue
            .commands
            .push_back(PtyIoDataCommand::WriteTerminalEvent(bytes));
        drop(queue);
        self.wake_actor();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn queue_user_input_submission(
        &self,
        text: Bytes,
        enter: Bytes,
        delay: Duration,
    ) -> std::io::Result<std_mpsc::Receiver<super::SubmissionAck>> {
        self.queue_user_input_submission_guarded(text, enter, delay, None, None)
    }

    pub(crate) fn queue_user_input_submission_guarded(
        &self,
        text: Bytes,
        enter: Bytes,
        delay: Duration,
        deadline: Option<Instant>,
        guard: Option<super::SubmissionGuard>,
    ) -> std::io::Result<std_mpsc::Receiver<super::SubmissionAck>> {
        let mut queue = self
            .data_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !queue.accepting || queue.closed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pty actor closed",
            ));
        }
        if queue.commands.len() >= queue.capacity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "pty input queue is full",
            ));
        }
        let (reply_tx, reply_rx) = std_mpsc::channel();
        queue.note_deadline(deadline);
        queue.commands.push_back(PtyIoDataCommand::SubmitUserInput {
            text,
            enter,
            delay,
            deadline,
            guard,
            reply: reply_tx,
        });
        drop(queue);
        self.wake_actor();
        Ok(reply_rx)
    }

    pub(crate) fn write_terminal_response(&self, response: impl FnOnce() -> Option<Bytes>) {
        let _order = self
            .response_order
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(bytes) = response() else {
            return;
        };
        if !bytes.is_empty() {
            self.controls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .terminal_responses
                .push(bytes);
            self.wake_actor();
        }
    }

    pub(crate) fn resize(
        &self,
        rows: u16,
        cols: u16,
        cell_width_px: u32,
        cell_height_px: u32,
        terminal_responses: Vec<Bytes>,
    ) {
        {
            let mut controls = self
                .controls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            controls.resize = Some(PtyResizeRequest {
                resize: PtyResize {
                    rows,
                    cols,
                    cell_width_px,
                    cell_height_px,
                },
                terminal_responses,
            });
        }
        self.wake_actor();
    }

    pub(crate) fn nudge_child_redraw_after_handoff(
        &self,
        rows: u16,
        cols: u16,
        cell_width_px: u32,
        cell_height_px: u32,
    ) {
        {
            let mut controls = self
                .controls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            controls.nudge = Some(PtyResize {
                rows,
                cols,
                cell_width_px,
                cell_height_px,
            });
        }
        self.wake_actor();
    }

    pub(crate) fn begin_handoff(&self, timeout: Duration) -> std::io::Result<()> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        {
            let mut queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !queue.accepting || queue.closed {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "PTY handoff is already in progress",
                ));
            }
            queue.accepting = false;
            if self
                .control_tx
                .send(PtyIoControlCommand::BeginHandoff(reply_tx))
                .is_err()
            {
                queue.accepting = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "pty actor closed",
                ));
            }
            self.wake_actor();
        }
        match reply_rx.recv_timeout(timeout) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                let _ = self.rollback_handoff();
                Err(err)
            }
            Err(_) => {
                let _ = self.rollback_handoff();
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for PTY actor to quiesce",
                ))
            }
        }
    }

    pub(crate) fn duplicate_for_handoff(&self) -> std::io::Result<RawFd> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.control_tx
            .send(PtyIoControlCommand::DuplicateForHandoff(reply_tx))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty actor closed"))?;
        self.wake_actor();
        reply_rx.recv_timeout(Duration::from_secs(1)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out waiting for PTY handoff duplicate",
            )
        })?
    }

    pub(crate) fn foreground_process_group_id(&self) -> Option<u32> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.control_tx
            .send(PtyIoControlCommand::ForegroundProcessGroup(reply_tx))
            .ok()?;
        self.wake_actor();
        reply_rx.recv_timeout(Duration::from_secs(1)).ok()?
    }

    pub(crate) fn rollback_handoff(&self) -> std::io::Result<()> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.control_tx
            .send(PtyIoControlCommand::RollbackHandoff(reply_tx))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty actor closed"))?;
        self.wake_actor();
        // The actor reopens the input queue itself, so a late rollback still
        // takes effect after this wait gives up.
        reply_rx.recv_timeout(Duration::from_secs(1)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out waiting for PTY handoff rollback",
            )
        })?
    }

    pub(crate) fn release_after_commit(&self) -> std::io::Result<()> {
        {
            let mut queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.accepting = false;
        }
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.control_tx
            .send(PtyIoControlCommand::ReleaseAfterCommit(reply_tx))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty actor closed"))?;
        self.wake_actor();
        reply_rx.recv_timeout(Duration::from_secs(1)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out waiting for PTY actor release",
            )
        })?
    }

    pub(crate) fn shutdown(&self) {
        {
            let mut queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.accepting = false;
        }
        if self.control_tx.send(PtyIoControlCommand::Shutdown).is_ok() {
            self.wake_actor();
        }
    }

    fn wake_actor(&self) {
        if let Err(err) = self.wake.wake() {
            debug!(err = %err, "failed to wake PTY actor");
        }
    }
}

pub(crate) struct PtyIoActor;

impl PtyIoActor {
    pub(crate) fn spawn(config: PtyIoActorConfig) -> std::io::Result<PtyIoActorHandle> {
        Self::spawn_inner(config, None)
    }

    fn spawn_inner(
        config: PtyIoActorConfig,
        poll_observer: Option<std_mpsc::Sender<()>>,
    ) -> std::io::Result<PtyIoActorHandle> {
        fd::set_cloexec(config.master_fd.as_raw_fd())?;
        fd::set_nonblocking(config.master_fd.as_raw_fd())?;

        let data_queue = SharedDataQueue::new(!config.initially_quiesced, ACTOR_COMMAND_BUFFER);
        let (control_tx, control_rx) = std_mpsc::channel();
        let wake_pipe = fd::create_wake_pipe()?;
        let controls = Arc::new(Mutex::new(SharedPtyControls::default()));
        let response_order = Arc::new(Mutex::new(()));
        let file = Arc::new(std::fs::File::from(config.master_fd));
        let sender_guard = Arc::new(DataQueueSenderGuard {
            queue: Arc::clone(&data_queue),
        });
        let latest_write_seq = Arc::new(AtomicU64::new(0));
        let handle = PtyIoActorHandle {
            data_queue: Arc::clone(&data_queue),
            _sender_guard: sender_guard,
            control_tx,
            wake: wake_pipe.writer,
            controls: Arc::clone(&controls),
            response_order: Arc::clone(&response_order),
            input_guard: crate::platform::PtyInputGuard::new(&file),
            latest_write_seq: Arc::clone(&latest_write_seq),
        };

        let mut runner = PtyIoActorRunner {
            pane_id: config.pane_id,
            file,
            data_queue,
            control_rx,
            state: if config.initially_quiesced {
                ActorState::Quiesced
            } else {
                ActorState::Running
            },
            pending_writes: VecDeque::new(),
            current_write_offset: 0,
            active_submission: None,
            pending_handoff: None,
            wake_read_fd: wake_pipe.read_fd,
            controls,
            response_order,
            latest_write_seq,
            on_read: config.on_read,
            on_reader_exit: config.on_reader_exit,
            poll_observer,
        };
        crate::thread_spawn::Builder::new()
            .name(format!("herdr-pty-{}", config.pane_id))
            .spawn(move || runner.run())
            .map_err(|err| std::io::Error::other(err.to_string()))?;

        Ok(handle)
    }

    #[cfg(test)]
    fn spawn_with_poll_observer(
        config: PtyIoActorConfig,
        poll_observer: std_mpsc::Sender<()>,
    ) -> std::io::Result<PtyIoActorHandle> {
        Self::spawn_inner(config, Some(poll_observer))
    }
}

struct PtyIoActorRunner {
    pane_id: u32,
    file: Arc<std::fs::File>,
    data_queue: Arc<Mutex<SharedDataQueue>>,
    control_rx: std_mpsc::Receiver<PtyIoControlCommand>,
    state: ActorState,
    pending_writes: VecDeque<PendingWrite>,
    current_write_offset: usize,
    active_submission: Option<ActiveSubmission>,
    pending_handoff: Option<std_mpsc::Sender<std::io::Result<()>>>,
    wake_read_fd: OwnedFd,
    controls: Arc<Mutex<SharedPtyControls>>,
    response_order: Arc<Mutex<()>>,
    latest_write_seq: Arc<AtomicU64>,
    on_read: ReadCallback,
    on_reader_exit: Option<ReaderExitCallback>,
    poll_observer: Option<std_mpsc::Sender<()>>,
}

struct ActiveSubmission {
    enter: Bytes,
    delay: Duration,
    deadline: Option<Instant>,
    text_written: bool,
    write_seq: Option<u64>,
    phase: SubmissionPhase,
    guard: Option<super::SubmissionGuard>,
    reply: std_mpsc::Sender<super::SubmissionAck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlushOutcome {
    Pending,
    CompletedBoundary(SubmissionBoundary),
    SubmissionAborted,
}

struct PendingWrite {
    bytes: Bytes,
    boundary: Option<SubmissionBoundary>,
    is_user_input: bool,
    on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubmissionBoundary {
    Text,
    Enter,
}

enum SubmissionPhase {
    WritingText,
    WaitingUntil(Instant),
    WritingEnter,
}

impl PtyIoActorRunner {
    fn enqueue_write(
        &mut self,
        bytes: Bytes,
        is_user_input: bool,
        on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
    ) {
        if !bytes.is_empty() {
            self.pending_writes.push_back(PendingWrite {
                bytes,
                boundary: None,
                is_user_input,
                on_first_byte_written,
            });
        }
    }

    fn enqueue_submission_write(&mut self, bytes: Bytes, boundary: SubmissionBoundary) {
        if !bytes.is_empty() || boundary == SubmissionBoundary::Text {
            self.pending_writes.push_back(PendingWrite {
                bytes,
                boundary: Some(boundary),
                is_user_input: boundary == SubmissionBoundary::Text,
                on_first_byte_written: None,
            });
        }
    }
    fn fail_pending_writes(&mut self, kind: std::io::ErrorKind, message: &'static str) {
        self.pending_writes.clear();
        self.current_write_offset = 0;
        self.fail_active_submission(std::io::Error::new(kind, message));
        self.fail_queued_submissions(kind, message);
    }

    fn fail_queued_submissions(&mut self, kind: std::io::ErrorKind, message: &'static str) {
        let drained: VecDeque<PtyIoDataCommand> = {
            let mut queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.earliest_deadline = None;
            std::mem::take(&mut queue.commands)
        };
        for command in drained {
            if let PtyIoDataCommand::SubmitUserInput { guard, reply, .. } = command {
                if let Some(watch) = guard.as_ref().and_then(|guard| guard.watch.as_ref()) {
                    watch
                        .abandoned
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let _ = reply.send(super::SubmissionAck::unwritten(std::io::Error::new(
                    kind, message,
                )));
            }
        }
    }

    /// Lock-free deadline check for the active unwritten submission, safe to
    /// call immediately before the byte-0 `write()` syscall without touching
    /// the shared admission mutex. Returns `true` when the active submission
    /// expired and was aborted.
    fn expire_active_submission_if_deadline_passed(&mut self) -> bool {
        let active_expired = self.active_submission.as_ref().is_some_and(|submission| {
            !submission.text_written
                && submission
                    .deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
        });
        if active_expired {
            if let Some(pos) = self
                .pending_writes
                .iter()
                .position(|write| write.boundary == Some(SubmissionBoundary::Text))
            {
                debug_assert!(pos > 0 || self.current_write_offset == 0);
                self.pending_writes.remove(pos);
            }
            if let Some(submission) = self.active_submission.take() {
                if let Some(watch) = submission
                    .guard
                    .as_ref()
                    .and_then(|guard| guard.watch.as_ref())
                {
                    watch
                        .abandoned
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let _ = submission.reply.send(super::SubmissionAck::unwritten(
                    super::input_submission_timed_out(),
                ));
            }
        }
        active_expired
    }

    /// Expire queued unwritten submissions whose deadline has passed. Skips
    /// scanning altogether when no queued command has an overdue deadline, and
    /// mutates the `VecDeque` in place (zero allocation) when removing expired
    /// items.
    fn expire_queued_submissions_if_deadline_passed(&mut self) {
        let expired = {
            let mut queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(earliest) = queue.earliest_deadline else {
                return;
            };
            let now = Instant::now();
            if now < earliest {
                return;
            }
            let mut expired = Vec::new();
            let mut next_earliest: Option<Instant> = None;
            let count = queue.commands.len();
            for _ in 0..count {
                let Some(command) = queue.commands.pop_front() else {
                    break;
                };
                match command {
                    PtyIoDataCommand::SubmitUserInput {
                        deadline: Some(deadline),
                        guard,
                        reply,
                        ..
                    } if now >= deadline => {
                        expired.push((guard, reply));
                    }
                    other => {
                        if let PtyIoDataCommand::SubmitUserInput {
                            deadline: Some(deadline),
                            ..
                        } = &other
                        {
                            next_earliest = Some(
                                next_earliest.map_or(*deadline, |current| current.min(*deadline)),
                            );
                        }
                        queue.commands.push_back(other);
                    }
                }
            }
            queue.earliest_deadline = next_earliest;
            expired
        };
        for (guard, reply) in expired {
            if let Some(watch) = guard.as_ref().and_then(|guard| guard.watch.as_ref()) {
                watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = reply.send(super::SubmissionAck::unwritten(
                super::input_submission_timed_out(),
            ));
        }
    }

    fn run(&mut self) {
        let mut should_exit = false;
        while !should_exit {
            should_exit = self.drain_commands();
            if should_exit || self.state == ActorState::Released {
                break;
            }

            self.apply_pending_controls();
            let mut submission_finished = self.expire_active_submission_if_deadline_passed();
            self.expire_queued_submissions_if_deadline_passed();

            if !self.pending_writes.is_empty() {
                match self.flush_pending_writes_once() {
                    Ok(FlushOutcome::CompletedBoundary(boundary)) => {
                        self.complete_submission_boundary(boundary);
                        submission_finished |= self.active_submission.is_none();
                    }
                    Ok(FlushOutcome::SubmissionAborted) => {
                        submission_finished = true;
                    }
                    Ok(FlushOutcome::Pending) => {}
                    Err(err) => {
                        self.fail_active_submission(err);
                        break;
                    }
                }
            }
            if self.schedule_submission_enter() {
                submission_finished = true;
            }
            if self.active_submission.is_none()
                && (self.pending_handoff.is_some()
                    || (submission_finished && self.has_queued_data_commands()))
            {
                continue;
            }

            if let Some(poll_observer) = &self.poll_observer {
                let _ = poll_observer.send(());
            }

            match fd::poll_pty_and_wake(
                self.file.as_raw_fd(),
                self.wake_read_fd.as_raw_fd(),
                self.state == ActorState::Running,
                !self.pending_writes.is_empty(),
                self.poll_timeout_ms(),
            ) {
                Ok(readiness) => {
                    if readiness.wake_ready {
                        if let Err(err) = fd::drain_wake_fd(self.wake_read_fd.as_raw_fd()) {
                            debug!(pane = self.pane_id, err = %err, "PTY actor wake drain failed");
                            break;
                        }
                        continue;
                    }
                    if self.state == ActorState::Running
                        && readiness.pty_read_ready
                        && !self.read_once()
                    {
                        break;
                    }
                    self.expire_active_submission_if_deadline_passed();
                    self.expire_queued_submissions_if_deadline_passed();
                    if readiness.pty_write_ready && !self.pending_writes.is_empty() {
                        match self.flush_pending_writes_once() {
                            Ok(FlushOutcome::CompletedBoundary(boundary)) => {
                                self.complete_submission_boundary(boundary);
                            }
                            Ok(FlushOutcome::SubmissionAborted) | Ok(FlushOutcome::Pending) => {}
                            Err(err) => {
                                self.fail_active_submission(err);
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    debug!(pane = self.pane_id, err = %err, "PTY actor poll failed");
                    break;
                }
            }
        }

        self.close_input_queue();
        if let Some(on_reader_exit) = self.on_reader_exit.take() {
            on_reader_exit();
        }
        debug!(pane = self.pane_id, "PTY actor exiting");
    }

    fn has_queued_data_commands(&self) -> bool {
        !self
            .data_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .commands
            .is_empty()
    }

    fn drain_commands(&mut self) -> bool {
        if self.drain_control_commands() {
            return true;
        }
        if self.active_submission.is_some() {
            return false;
        }
        if let Some(reply) = self.pending_handoff.take() {
            self.defer_or_begin_handoff(reply);
            return false;
        }
        self.drain_data_commands()
    }

    fn drain_control_commands(&mut self) -> bool {
        let mut should_exit = false;
        loop {
            match self.control_rx.try_recv() {
                Ok(command) => {
                    if self.handle_control_command(command) {
                        should_exit = true;
                        break;
                    }
                }
                Err(std_mpsc::TryRecvError::Empty) => break,
                Err(std_mpsc::TryRecvError::Disconnected) => {
                    should_exit = true;
                    break;
                }
            }
        }
        should_exit
    }

    fn drain_data_commands(&mut self) -> bool {
        let mut should_exit = false;
        loop {
            let (command, closed) = {
                let mut queue = self
                    .data_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let command = queue.commands.pop_front();
                let popped_earliest = matches!(
                    &command,
                    Some(PtyIoDataCommand::SubmitUserInput {
                        deadline: Some(deadline),
                        ..
                    }) if queue.earliest_deadline == Some(*deadline)
                );
                if popped_earliest || queue.commands.is_empty() {
                    queue.recompute_earliest_deadline();
                }
                (command, queue.closed)
            };
            let Some(command) = command else {
                if closed {
                    should_exit = true;
                }
                break;
            };
            if self.handle_data_command(command) {
                should_exit = true;
                break;
            }
            if self.active_submission.is_some() {
                break;
            }
        }
        should_exit
    }

    fn handle_data_command(&mut self, command: PtyIoDataCommand) -> bool {
        match command {
            PtyIoDataCommand::WriteUserInput {
                bytes,
                on_first_byte_written,
            } => {
                if self.state == ActorState::Running {
                    self.enqueue_write(bytes, true, on_first_byte_written);
                }
            }
            PtyIoDataCommand::WriteTerminalEvent(bytes) => {
                if self.state == ActorState::Running {
                    self.enqueue_write(bytes, false, None);
                }
            }
            PtyIoDataCommand::SubmitUserInput {
                text,
                enter,
                delay,
                deadline,
                guard,
                reply,
            } => {
                if self.state == ActorState::Running {
                    // Never evaluate `before_text` or `deadline` at dequeue time:
                    // prior buffered writes may still be ahead in `pending_writes`.
                    // Both are enforced right before writing byte 0 in the writer loop.
                    self.enqueue_submission_write(text, SubmissionBoundary::Text);
                    self.active_submission = Some(ActiveSubmission {
                        enter,
                        delay,
                        deadline,
                        text_written: false,
                        write_seq: None,
                        phase: SubmissionPhase::WritingText,
                        guard,
                        reply,
                    });
                } else {
                    if let Some(watch) = guard.as_ref().and_then(|guard| guard.watch.as_ref()) {
                        watch
                            .abandoned
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = reply.send(super::SubmissionAck::unwritten(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "pty actor is not accepting input",
                    )));
                }
            }
        }
        false
    }

    fn handle_control_command(&mut self, command: PtyIoControlCommand) -> bool {
        match command {
            PtyIoControlCommand::BeginHandoff(reply) => {
                self.defer_or_begin_handoff(reply);
            }
            PtyIoControlCommand::DuplicateForHandoff(reply) => {
                let result = if self.state == ActorState::Quiesced {
                    fd::duplicate_cloexec_fd(self.file.as_raw_fd())
                } else {
                    Err(std::io::Error::other(
                        "PTY actor must be quiesced before handoff duplication",
                    ))
                };
                let _ = reply.send(result);
            }
            PtyIoControlCommand::ForegroundProcessGroup(reply) => {
                let result =
                    crate::platform::foreground_process_group_id_for_tty_fd(self.file.as_raw_fd());
                let _ = reply.send(result);
            }
            PtyIoControlCommand::RollbackHandoff(reply) => {
                self.pending_handoff.take();
                let result = if self.state == ActorState::Released {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "PTY actor was released before handoff rollback",
                    ))
                } else {
                    self.state = ActorState::Running;
                    let mut queue = self
                        .data_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if !queue.closed {
                        queue.accepting = true;
                    }
                    Ok(())
                };
                let _ = reply.send(result);
            }
            PtyIoControlCommand::ReleaseAfterCommit(reply) => {
                self.state = ActorState::Released;
                self.fail_pending_writes(
                    std::io::ErrorKind::BrokenPipe,
                    "PTY actor released before completing input",
                );
                let _ = reply.send(Ok(()));
                return true;
            }
            PtyIoControlCommand::Shutdown => return true,
        }
        false
    }

    fn defer_or_begin_handoff(&mut self, reply: std_mpsc::Sender<std::io::Result<()>>) {
        if self.active_submission.is_none() {
            self.drain_pre_quiesce_commands();
        }
        if self.active_submission.is_some() {
            self.pending_handoff = Some(reply);
        } else {
            let result = self.begin_handoff();
            let _ = reply.send(result);
        }
    }

    fn begin_handoff(&mut self) -> std::io::Result<()> {
        self.drain_pre_quiesce_commands();
        if self.active_submission.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "PTY input submission is still in progress",
            ));
        }
        self.apply_pending_controls();
        if self.state == ActorState::Released {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "PTY actor was released before handoff quiesce",
            ));
        }
        let deadline = Instant::now() + HANDOFF_DRAIN_TIMEOUT;
        let _ = self.flush_pending_writes_once()?;
        while !self.pending_writes.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out draining PTY writes before handoff",
                ));
            }
            let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            let readiness = fd::poll_pty_and_wake(
                self.file.as_raw_fd(),
                self.wake_read_fd.as_raw_fd(),
                true,
                true,
                timeout_ms,
            )?;
            if readiness.wake_ready {
                fd::drain_wake_fd(self.wake_read_fd.as_raw_fd())?;
            }
            if readiness.pty_read_ready && !self.read_once() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "PTY closed while draining writes before handoff",
                ));
            }
            if readiness.pty_write_ready {
                let _ = self.flush_pending_writes_once()?;
            }
        }
        self.state = ActorState::Quiesced;
        Ok(())
    }

    fn drain_pre_quiesce_commands(&mut self) {
        loop {
            let command = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .commands
                .pop_front();
            let Some(command) = command else {
                break;
            };
            if self.handle_data_command(command) {
                break;
            }
            if self.active_submission.is_some() {
                break;
            }
        }
    }

    fn apply_pending_controls(&mut self) {
        let (resize, nudge, terminal_responses) = {
            let mut controls = self
                .controls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                controls.resize.take(),
                controls.nudge.take(),
                std::mem::take(&mut controls.terminal_responses),
            )
        };
        if self.state == ActorState::Released {
            return;
        }
        if let Some(request) = resize {
            self.resize(request.resize);
            self.enqueue_terminal_responses(request.terminal_responses);
        }
        if let Some(nudge) = nudge {
            self.nudge(nudge);
        }
        self.enqueue_terminal_responses(terminal_responses);
    }

    fn read_once(&mut self) -> bool {
        let mut buf = [0u8; 8192];
        match self.file.as_ref().read(&mut buf) {
            Ok(0) => false,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => true,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => true,
            Err(err) => {
                debug!(pane = self.pane_id, err = %err, "PTY actor read failed");
                false
            }
            Ok(n) => {
                let response_order = Arc::clone(&self.response_order);
                let _order = response_order
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let result = (self.on_read)(&buf[..n]);
                self.controls
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .terminal_responses
                    .extend(result.terminal_responses);
                drop(_order);
                let terminal_responses = std::mem::take(
                    &mut self
                        .controls
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .terminal_responses,
                );
                self.enqueue_terminal_responses(terminal_responses);
                true
            }
        }
    }

    fn enqueue_terminal_responses(&mut self, terminal_responses: Vec<Bytes>) {
        if self.state == ActorState::Released {
            return;
        }
        for bytes in terminal_responses {
            self.enqueue_write(bytes, false, None);
        }
    }

    fn complete_submission_boundary(&mut self, boundary: SubmissionBoundary) {
        match boundary {
            SubmissionBoundary::Text => {
                let complete_now = self.active_submission.as_ref().is_some_and(|submission| {
                    submission.enter.is_empty() && submission.delay.is_zero()
                });
                if complete_now {
                    if let Some(submission) = self.active_submission.take() {
                        debug_assert!(matches!(submission.phase, SubmissionPhase::WritingText));
                        let _ = submission.reply.send(super::SubmissionAck {
                            text_written: submission.text_written,
                            write_seq: submission.write_seq,
                            result: Ok(()),
                        });
                    }
                    return;
                }
                let Some(submission) = self.active_submission.as_mut() else {
                    return;
                };
                debug_assert!(matches!(submission.phase, SubmissionPhase::WritingText));
                submission.phase = SubmissionPhase::WaitingUntil(Instant::now() + submission.delay);
            }
            SubmissionBoundary::Enter => {
                let Some(submission) = self.active_submission.take() else {
                    return;
                };
                debug_assert!(matches!(submission.phase, SubmissionPhase::WritingEnter));
                if let Some(watch) = submission
                    .guard
                    .as_ref()
                    .and_then(|guard| guard.watch.as_ref())
                {
                    watch
                        .submitted
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let _ = submission.reply.send(super::SubmissionAck {
                    text_written: submission.text_written,
                    write_seq: submission.write_seq,
                    result: Ok(()),
                });
            }
        }
    }

    /// Advance a delayed submission past its submit delay. Returns `true` when
    /// `active_submission` transitioned from `Some` to `None` (either withheld
    /// by the Enter guard or completed with empty `enter`) so the actor loop
    /// immediately admits any queued commands instead of polling until deadline.
    fn schedule_submission_enter(&mut self) -> bool {
        let Some(ActiveSubmission {
            enter,
            phase: SubmissionPhase::WaitingUntil(deadline),
            ..
        }) = self.active_submission.as_ref()
        else {
            return false;
        };
        if Instant::now() >= *deadline {
            let enter = enter.clone();
            // The Enter guard (`occupant_unchanged`) runs at the Enter write
            // boundary in `flush_pending_writes_once`, immediately before the
            // first Enter byte, not here: the poll between scheduling and the
            // write would let a scope change slip past a check made now.
            if enter.is_empty() {
                let submission = self.active_submission.take().unwrap();
                let _ = submission.reply.send(super::SubmissionAck {
                    text_written: submission.text_written,
                    write_seq: submission.write_seq,
                    result: Ok(()),
                });
                return true;
            } else {
                self.active_submission.as_mut().unwrap().phase = SubmissionPhase::WritingEnter;
                self.enqueue_submission_write(enter, SubmissionBoundary::Enter);
            }
        }
        false
    }

    fn poll_timeout_ms(&self) -> i32 {
        let mut earliest: Option<Instant> =
            self.active_submission
                .as_ref()
                .and_then(|submission| match submission.phase {
                    SubmissionPhase::WaitingUntil(enter_at) => Some(enter_at),
                    SubmissionPhase::WritingText if !submission.text_written => submission.deadline,
                    SubmissionPhase::WritingText | SubmissionPhase::WritingEnter => None,
                });
        {
            let queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(deadline) = queue.earliest_deadline {
                earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
            }
        }
        let Some(deadline) = earliest else {
            return ACTOR_IDLE_POLL_MS;
        };
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1)
            .min(ACTOR_IDLE_POLL_MS as u128) as i32
    }

    fn fail_active_submission(&mut self, err: std::io::Error) {
        if let Some(submission) = self.active_submission.take() {
            if let Some(watch) = submission
                .guard
                .as_ref()
                .and_then(|guard| guard.watch.as_ref())
            {
                watch
                    .abandoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = submission.reply.send(super::SubmissionAck {
                text_written: submission.text_written,
                write_seq: submission.write_seq,
                result: Err(err),
            });
        }
    }

    fn close_input_queue(&mut self) {
        {
            let mut queue = self
                .data_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.accepting = false;
            queue.closed = true;
        }
        self.fail_active_submission(input_submission_closed_error());
        self.fail_queued_submissions(
            std::io::ErrorKind::BrokenPipe,
            "PTY actor closed before input submission",
        );
    }

    /// The Enter guard of the active submission, checked right before the
    /// first Enter byte is written (and on every retry after `WouldBlock`
    /// while no Enter byte has been written).
    fn active_submission_enter_allowed(&self) -> bool {
        self.active_submission
            .as_ref()
            .and_then(|submission| submission.guard.as_ref())
            .is_none_or(|guard| (guard.occupant_unchanged)())
    }

    fn withhold_active_submission_enter(&mut self) {
        let Some(submission) = self.active_submission.take() else {
            return;
        };
        if let Some(watch) = submission
            .guard
            .as_ref()
            .and_then(|guard| guard.watch.as_ref())
        {
            watch
                .abandoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        tracing::warn!(
            event = "pty.submission.withheld",
            subsystem = "pty",
            "delayed PTY input withheld: Enter guard failed at the Enter write boundary"
        );
        let _ = submission.reply.send(super::SubmissionAck {
            text_written: submission.text_written,
            write_seq: submission.write_seq,
            result: Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "pane occupant changed before prompt submission",
            )),
        });
    }

    fn flush_pending_writes_once(&mut self) -> std::io::Result<FlushOutcome> {
        while let Some(front_boundary) = self.pending_writes.front().map(|write| write.boundary) {
            let is_byte_zero = self.current_write_offset == 0;
            let is_text_byte_zero =
                front_boundary == Some(SubmissionBoundary::Text) && is_byte_zero;
            let is_enter_byte_zero =
                front_boundary == Some(SubmissionBoundary::Enter) && is_byte_zero;
            if is_enter_byte_zero && !self.active_submission_enter_allowed() {
                self.pending_writes.pop_front();
                self.withhold_active_submission_enter();
                return Ok(FlushOutcome::SubmissionAborted);
            }
            if is_text_byte_zero {
                if self.expire_active_submission_if_deadline_passed() {
                    return Ok(FlushOutcome::SubmissionAborted);
                }
                let guard_refused = self
                    .active_submission
                    .as_ref()
                    .and_then(|submission| submission.guard.as_ref())
                    .and_then(|guard| guard.before_text.as_ref())
                    .is_some_and(|check| !check());
                if guard_refused {
                    self.pending_writes.pop_front();
                    if let Some(submission) = self.active_submission.take() {
                        if let Some(watch) = submission
                            .guard
                            .as_ref()
                            .and_then(|guard| guard.watch.as_ref())
                        {
                            watch
                                .abandoned
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        tracing::warn!(
                            event = "pty.submission.text_withheld",
                            subsystem = "pty",
                            "PTY input text withheld at actor byte-0 boundary: pre-write guard failed"
                        );
                        let _ = submission.reply.send(super::SubmissionAck::unwritten(
                            super::submission_text_unwritten(&std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "pane state changed before prompt text write",
                            )),
                        ));
                    }
                    return Ok(FlushOutcome::SubmissionAborted);
                }
                if self
                    .pending_writes
                    .front()
                    .is_some_and(|write| write.bytes.is_empty())
                {
                    self.pending_writes.pop_front();
                    return Ok(FlushOutcome::CompletedBoundary(SubmissionBoundary::Text));
                }
                // Check deadline with zero locking immediately before the
                // `write()` syscall so neither a slow `before_text` guard nor
                // shared admission mutex contention can ever write byte 0 past
                // the submission deadline.
                if self.expire_active_submission_if_deadline_passed() {
                    return Ok(FlushOutcome::SubmissionAborted);
                }
            }
            let pre_write_order_seq = if is_text_byte_zero {
                self.active_submission
                    .as_ref()
                    .and_then(|submission| submission.guard.as_ref())
                    .is_some_and(|guard| guard.on_first_byte_written.is_some())
                    .then(crate::events::next_app_event_order_seq)
            } else if is_byte_zero
                && front_boundary.is_none()
                && self.pending_writes.front().is_some_and(|write| {
                    write.is_user_input && write.on_first_byte_written.is_some()
                })
            {
                Some(crate::events::next_app_event_order_seq())
            } else {
                None
            };
            let write_result = {
                let write = self.pending_writes.front().unwrap();
                let chunk = &write.bytes[self.current_write_offset..];
                self.file.as_ref().write(chunk)
            };
            match write_result {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "PTY actor write returned zero bytes",
                    ));
                }
                Ok(written) => {
                    if is_text_byte_zero {
                        if let Some(submission) = self.active_submission.as_mut() {
                            let seq = super::next_pty_write_seq();
                            self.latest_write_seq.store(seq, AtomicOrdering::Release);
                            submission.text_written = true;
                            submission.write_seq = Some(seq);
                            if let Some(hook) = submission
                                .guard
                                .as_mut()
                                .and_then(|guard| guard.on_first_byte_written.take())
                            {
                                let order_seq = pre_write_order_seq
                                    .unwrap_or_else(crate::events::next_app_event_order_seq);
                                hook(seq, order_seq);
                            }
                        }
                    } else if is_byte_zero
                        && front_boundary.is_none()
                        && self
                            .pending_writes
                            .front()
                            .is_some_and(|write| write.is_user_input)
                    {
                        let seq = super::next_pty_write_seq();
                        self.latest_write_seq.store(seq, AtomicOrdering::Release);
                        if let Some(hook) = self
                            .pending_writes
                            .front_mut()
                            .and_then(|write| write.on_first_byte_written.take())
                        {
                            let order_seq = pre_write_order_seq
                                .unwrap_or_else(crate::events::next_app_event_order_seq);
                            hook(seq, order_seq);
                        }
                    }
                    self.current_write_offset += written;
                    let completed_len = self.pending_writes.front().unwrap().bytes.len();
                    if self.current_write_offset >= completed_len {
                        let completed = self.pending_writes.pop_front().unwrap();
                        self.current_write_offset = 0;
                        if let Some(boundary) = completed.boundary {
                            self.file.as_ref().flush()?;
                            return Ok(FlushOutcome::CompletedBoundary(boundary));
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    return Ok(FlushOutcome::Pending);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    return Ok(FlushOutcome::Pending);
                }
                Err(err) => {
                    warn!(pane = self.pane_id, err = %err, "PTY actor write failed");
                    self.pending_writes.clear();
                    self.current_write_offset = 0;
                    return Err(err);
                }
            }
        }
        self.file.as_ref().flush()?;
        Ok(FlushOutcome::Pending)
    }

    fn resize(&self, resize: PtyResize) {
        self.log_resize_result(fd::resize_pty_fd(
            self.file.as_raw_fd(),
            resize.rows,
            resize.cols,
            resize.cell_width_px,
            resize.cell_height_px,
        ));
    }

    fn nudge(&mut self, resize: PtyResize) {
        if self.state == ActorState::Released {
            return;
        }
        let nudge = if resize.rows > 2 {
            (
                resize.rows - 1,
                resize.cols,
                resize.cell_width_px,
                resize.cell_height_px,
            )
        } else {
            (
                resize.rows,
                resize.cols.saturating_sub(1).max(4),
                resize.cell_width_px,
                resize.cell_height_px,
            )
        };
        if nudge
            == (
                resize.rows,
                resize.cols,
                resize.cell_width_px,
                resize.cell_height_px,
            )
        {
            return;
        }
        self.log_resize_result(fd::resize_pty_fd(
            self.file.as_raw_fd(),
            nudge.0,
            nudge.1,
            nudge.2,
            nudge.3,
        ));
        std::thread::sleep(Duration::from_millis(30));
        self.log_resize_result(fd::resize_pty_fd(
            self.file.as_raw_fd(),
            resize.rows,
            resize.cols,
            resize.cell_width_px,
            resize.cell_height_px,
        ));
    }

    fn log_resize_result(&self, result: std::io::Result<()>) {
        if let Err(err) = result {
            debug!(pane = self.pane_id, err = %err, "PTY resize failed");
        }
    }
}

fn input_submission_closed_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "PTY actor closed during input submission",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd, IntoRawFd},
        os::unix::net::UnixStream,
        sync::atomic::{AtomicBool, Ordering},
    };

    fn test_wake_pair() -> (fd::WakeWriter, OwnedFd) {
        let pipe = fd::create_wake_pipe().expect("wake pipe");
        (pipe.writer, pipe.read_fd)
    }

    fn actor_with_socket_pair(
        initially_quiesced: bool,
    ) -> (PtyIoActorHandle, UnixStream, std_mpsc::Receiver<Bytes>) {
        actor_with_socket_pair_and_poll_observer(initially_quiesced, None)
    }

    fn actor_with_socket_pair_and_poll_observer(
        initially_quiesced: bool,
        poll_observer: Option<std_mpsc::Sender<()>>,
    ) -> (PtyIoActorHandle, UnixStream, std_mpsc::Receiver<Bytes>) {
        let (actor_socket, peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        peer.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("peer timeout");
        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let (read_tx, read_rx) = std_mpsc::channel();
        let config = PtyIoActorConfig {
            pane_id: 1,
            master_fd: owned,
            initially_quiesced,
            on_read: Box::new(move |bytes| {
                read_tx
                    .send(Bytes::copy_from_slice(bytes))
                    .expect("read callback receiver alive");
                PtyReadResult::empty()
            }),
            on_reader_exit: None,
        };
        let handle = if let Some(poll_observer) = poll_observer {
            PtyIoActor::spawn_with_poll_observer(config, poll_observer)
        } else {
            PtyIoActor::spawn(config)
        }
        .expect("actor spawn");
        (handle, peer, read_rx)
    }

    fn actor_runner_for_unit_test() -> (PtyIoActorRunner, UnixStream) {
        let (actor_socket, peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let data_queue = SharedDataQueue::new(true, ACTOR_COMMAND_BUFFER);
        let (_control_tx, control_rx) = std_mpsc::channel();
        let wake_pipe = fd::create_wake_pipe().expect("wake pipe");
        let runner = PtyIoActorRunner {
            pane_id: 1,
            file: Arc::new(std::fs::File::from(owned)),
            data_queue,
            control_rx,
            state: ActorState::Running,
            pending_writes: VecDeque::new(),
            current_write_offset: 0,
            active_submission: None,
            pending_handoff: None,
            wake_read_fd: wake_pipe.read_fd,
            controls: Arc::new(Mutex::new(SharedPtyControls::default())),
            response_order: Arc::new(Mutex::new(())),
            latest_write_seq: Arc::new(AtomicU64::new(0)),
            on_read: Box::new(|_| PtyReadResult::empty()),
            on_reader_exit: None,
            poll_observer: None,
        };
        (runner, peer)
    }

    #[test]
    fn actor_ignores_empty_user_input_write() {
        let (mut runner, _peer) = actor_runner_for_unit_test();

        assert!(
            !runner.handle_data_command(PtyIoDataCommand::WriteUserInput {
                bytes: Bytes::new(),
                on_first_byte_written: None,
            })
        );

        assert!(runner.pending_writes.is_empty());
    }

    #[test]
    fn submission_boundary_does_not_wait_for_following_protocol_write() {
        let (mut runner, _peer) = actor_runner_for_unit_test();
        runner.enqueue_submission_write(Bytes::from_static(b"prompt"), SubmissionBoundary::Text);
        runner.enqueue_write(Bytes::from_static(b"response"), false, None);

        assert_eq!(
            runner.flush_pending_writes_once().unwrap(),
            FlushOutcome::CompletedBoundary(SubmissionBoundary::Text)
        );
        assert_eq!(
            runner.pending_writes[0].bytes,
            Bytes::from_static(b"response")
        );
    }

    #[test]
    fn actor_writes_user_input_to_owned_fd() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);

        handle
            .try_write_user_input(Bytes::from_static(b"hello"))
            .expect("write command accepted");

        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).expect("peer receives write");
        assert_eq!(&buf, b"hello");
        handle.shutdown();
    }

    #[test]
    fn actor_delays_enter_from_completed_prompt_write() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let text = Bytes::from(vec![b'x'; 4 * 1024 * 1024]);
        let text_len = text.len();
        let delay = Duration::from_millis(200);
        let reader = std::thread::spawn(move || {
            std::thread::sleep(delay);
            let mut received = vec![0; text_len];
            peer.read_exact(&mut received)
                .expect("peer receives prompt");
            let prompt_completed = Instant::now();
            let mut enter = [0; 1];
            peer.read_exact(&mut enter).expect("peer receives enter");
            let enter_received = Instant::now();
            let mut user = [0; 4];
            peer.read_exact(&mut user)
                .expect("peer receives queued input");
            (prompt_completed, enter_received, enter, user)
        });

        let completion = handle
            .queue_user_input_submission(text, Bytes::from_static(b"\r"), delay)
            .expect("submission queues");
        handle
            .try_write_user_input(Bytes::from_static(b"user"))
            .expect("ordinary input queues behind submission");
        let ack = completion.recv().expect("actor reports submission");
        assert!(ack.text_written);
        assert!(ack.write_seq.is_some());
        ack.result.expect("submission completes");
        let (prompt_completed, enter_received, enter, user) = reader.join().expect("reader joins");

        assert_eq!(enter, *b"\r");
        assert_eq!(user, *b"user");
        assert!(enter_received.duration_since(prompt_completed) >= delay / 2);

        let err = match handle.queue_user_input_submission(
            Bytes::from_static(b"prompt"),
            Bytes::from_static(b"\r"),
            Duration::ZERO,
        ) {
            Ok(completion) => {
                let ack = completion.recv().expect("actor reports submission");
                assert!(!ack.text_written);
                assert!(ack.write_seq.is_none());
                ack.result.expect_err("closed PTY rejects submission")
            }
            Err(err) => err,
        };

        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::WriteZero
                | crate::pty::actor::SUBMISSION_TEXT_UNWRITTEN
        ));
    }

    #[test]
    fn actor_completes_empty_submission_parts() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        peer.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("peer timeout");

        let completion = handle
            .queue_user_input_submission(Bytes::new(), Bytes::from_static(b"\r"), Duration::ZERO)
            .expect("empty prompt submission queues");
        let mut enter = [0; 1];
        peer.read_exact(&mut enter)
            .expect("peer receives enter for empty prompt");
        assert_eq!(enter, *b"\r");
        let empty_ack = completion
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reports empty prompt submission");
        assert!(!empty_ack.text_written);
        empty_ack.result.expect("empty prompt submission completes");

        let completion = handle
            .queue_user_input_submission(
                Bytes::from_static(b"prompt"),
                Bytes::new(),
                Duration::from_millis(40),
            )
            .expect("empty enter submission queues");
        let handoff_handle = handle.clone();
        let handoff =
            std::thread::spawn(move || handoff_handle.begin_handoff(Duration::from_millis(250)));
        let mut prompt = [0; 6];
        peer.read_exact(&mut prompt)
            .expect("peer receives prompt before empty enter");
        assert_eq!(&prompt, b"prompt");
        let enter_ack = completion
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reports empty enter submission");
        assert!(enter_ack.text_written);
        assert!(enter_ack.write_seq.is_some());
        enter_ack.result.expect("empty enter submission completes");
        handoff
            .join()
            .expect("handoff thread joins")
            .expect("handoff resumes without an idle poll after submission");
        handle.shutdown();
    }

    #[test]
    fn actor_reports_peer_closure_during_submission_delay() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let completion = handle
            .queue_user_input_submission(
                Bytes::from_static(b"prompt"),
                Bytes::from_static(b"\r"),
                Duration::from_secs(1),
            )
            .expect("submission queues");
        let mut prompt = [0; 6];
        peer.read_exact(&mut prompt).expect("peer receives prompt");
        drop(peer);

        let ack = completion
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reports peer closure");
        assert!(ack.text_written);
        assert!(ack.write_seq.is_some());
        let err = ack
            .result
            .expect_err("peer closure fails the active submission");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn actor_fails_buffered_submissions_on_exit() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let active = handle
            .queue_user_input_submission(
                Bytes::from_static(b"first"),
                Bytes::from_static(b"\r"),
                Duration::from_secs(1),
            )
            .expect("first submission queues");
        let mut prompt = [0; 5];
        peer.read_exact(&mut prompt).expect("peer receives prompt");
        let buffered = handle
            .queue_user_input_submission(
                Bytes::from_static(b"second"),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
            )
            .expect("second submission queues");

        drop(peer);
        let active_ack = active
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reports active submission");
        assert!(active_ack.text_written);
        let active_err = active_ack
            .result
            .expect_err("peer closure fails active submission");
        let buffered_ack = buffered
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reports buffered submission");
        assert!(!buffered_ack.text_written);
        assert!(buffered_ack.write_seq.is_none());
        let buffered_err = buffered_ack
            .result
            .expect_err("peer closure fails buffered submission");

        assert_eq!(active_err.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(buffered_err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn actor_rejects_submission_after_io_loop_exits() {
        let (actor_socket, peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let handle_slot = Arc::new(Mutex::new(None::<PtyIoActorHandle>));
        let (attempt_tx, attempt_rx) = std_mpsc::channel();
        let config = PtyIoActorConfig {
            pane_id: 1,
            master_fd: owned,
            initially_quiesced: false,
            on_read: Box::new(|_| PtyReadResult::empty()),
            on_reader_exit: Some(Box::new({
                let handle_slot = Arc::clone(&handle_slot);
                move || {
                    let handle = handle_slot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .expect("actor handle installed")
                        .clone();
                    let attempt = handle.queue_user_input_submission(
                        Bytes::from_static(b"prompt"),
                        Bytes::from_static(b"\r"),
                        Duration::ZERO,
                    );
                    attempt_tx.send(attempt).expect("attempt receiver alive");
                }
            })),
        };
        let handle = PtyIoActor::spawn(config).expect("actor spawn");
        *handle_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);

        drop(peer);
        let err = match attempt_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("reader exit callback attempts submission")
        {
            Ok(completion) => {
                let ack = completion
                    .recv_timeout(Duration::from_secs(1))
                    .expect("actor reports submission");
                assert!(!ack.text_written);
                ack.result.expect_err("closed actor rejects submission")
            }
            Err(err) => err,
        };

        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn actor_wakes_idle_poll_for_user_input() {
        let (poll_tx, poll_rx) = std_mpsc::channel();
        let (handle, mut peer, _read_rx) =
            actor_with_socket_pair_and_poll_observer(false, Some(poll_tx));
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .expect("peer timeout");
        poll_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("actor entered idle poll");

        let start = Instant::now();
        handle
            .try_write_user_input(Bytes::from_static(b"x"))
            .expect("write command accepted");

        let mut buf = [0u8; 1];
        peer.read_exact(&mut buf)
            .expect("peer receives write without waiting for actor poll timeout");
        assert_eq!(&buf, b"x");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "actor write should be driven by wake fd, not the idle poll timeout"
        );
        handle.shutdown();
    }

    #[test]
    fn actor_reads_output_while_input_is_backpressured() {
        let (mut actor_socket, mut peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        peer.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("peer timeout");

        let fill = [0xAA; 8192];
        let mut prefilled = 0;
        loop {
            match actor_socket.write(&fill) {
                Ok(written) => prefilled += written,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("failed to fill actor write buffer: {err}"),
            }
        }
        assert!(prefilled > 0, "actor write buffer should accept some bytes");

        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let (read_tx, read_rx) = std_mpsc::channel();
        let handle = PtyIoActor::spawn(PtyIoActorConfig {
            pane_id: 1,
            master_fd: owned,
            initially_quiesced: false,
            on_read: Box::new(move |bytes| {
                read_tx
                    .send(Bytes::copy_from_slice(bytes))
                    .expect("read callback receiver alive");
                PtyReadResult::empty()
            }),
            on_reader_exit: None,
        })
        .expect("actor spawn");

        let marker = Bytes::from_static(b"queued-input");
        let completion = handle
            .queue_user_input_submission(marker.clone(), Bytes::from_static(b"\r"), Duration::ZERO)
            .expect("submission accepted");

        const OUTPUT_LEN: usize = 128 * 1024;
        let mut peer_writer = peer.try_clone().expect("clone peer writer");
        let output_writer = std::thread::spawn(move || {
            peer_writer
                .write_all(&vec![0xBB; OUTPUT_LEN])
                .expect("peer writes sustained output");
        });
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut output_len = 0;
        while output_len < OUTPUT_LEN {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "actor did not keep reading blocked peer output"
            );
            let output = read_rx
                .recv_timeout(remaining)
                .expect("actor keeps reading while input remains blocked");
            assert!(output.iter().all(|byte| *byte == 0xBB));
            output_len += output.len();
        }
        assert_eq!(output_len, OUTPUT_LEN);
        output_writer.join().expect("output writer joins");

        let handoff_handle = handle.clone();
        let handoff =
            std::thread::spawn(move || handoff_handle.begin_handoff(Duration::from_secs(1)));

        let mut received_input = vec![0; prefilled + marker.len() + 1];
        peer.read_exact(&mut received_input)
            .expect("peer receives prefill and queued input");
        assert!(received_input[..prefilled].iter().all(|byte| *byte == 0xAA));
        assert_eq!(
            &received_input[prefilled..prefilled + marker.len()],
            marker.as_ref()
        );
        assert_eq!(received_input.last(), Some(&b'\r'));
        let ack = completion
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reports submission");
        assert!(ack.text_written);
        ack.result.expect("submission completes");
        handoff
            .join()
            .expect("handoff thread joins")
            .expect("handoff waits for submission");
        handle.shutdown();
    }

    #[test]
    fn actor_wakes_idle_poll_for_handoff_control() {
        let (poll_tx, poll_rx) = std_mpsc::channel();
        let (handle, _peer, _read_rx) =
            actor_with_socket_pair_and_poll_observer(false, Some(poll_tx));
        poll_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("actor entered idle poll");

        let start = Instant::now();
        let handoff_handle = handle.clone();
        let handoff =
            std::thread::spawn(move || handoff_handle.begin_handoff(Duration::from_secs(1)));

        handoff
            .join()
            .expect("handoff thread joins")
            .expect("handoff control should wake idle actor");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "handoff control should be driven by wake fd, not the idle poll timeout"
        );
        handle.shutdown();
    }

    #[test]
    fn poll_ignores_pty_hup_without_pty_interest() {
        let (actor_socket, peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        drop(peer);
        let wake_pipe = fd::create_wake_pipe().expect("wake pipe");

        let readiness = fd::poll_pty_and_wake(
            actor_socket.as_raw_fd(),
            wake_pipe.read_fd.as_raw_fd(),
            false,
            false,
            10,
        )
        .expect("poll succeeds");

        assert!(!readiness.pty_read_ready);
        assert!(!readiness.pty_write_ready);
        assert!(!readiness.wake_ready);
    }

    #[test]
    fn actor_delivers_fd_reads_to_callback() {
        let (handle, mut peer, read_rx) = actor_with_socket_pair(false);

        peer.write_all(b"from-peer").expect("peer write");

        let read = read_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("actor read callback");
        assert_eq!(read, Bytes::from_static(b"from-peer"));
        handle.shutdown();
    }

    #[test]
    fn begin_handoff_stops_reads_and_rejects_user_writes_until_rollback() {
        let (handle, mut peer, read_rx) = actor_with_socket_pair(false);

        handle
            .begin_handoff(Duration::from_secs(1))
            .expect("handoff quiesced");
        let err = handle
            .begin_handoff(Duration::from_secs(1))
            .expect_err("concurrent handoff rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(handle
            .try_write_user_input(Bytes::from_static(b"blocked"))
            .is_err());

        peer.write_all(b"held").expect("peer write during quiesce");
        assert!(
            read_rx.recv_timeout(Duration::from_millis(150)).is_err(),
            "actor must not read while quiesced"
        );

        handle.rollback_handoff().expect("rollback resumes actor");
        let read = read_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("actor reads held bytes after rollback");
        assert_eq!(read, Bytes::from_static(b"held"));

        handle
            .try_write_user_input(Bytes::from_static(b"after"))
            .expect("write accepted after rollback");
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).expect("peer receives after");
        assert_eq!(&buf, b"after");
        handle.shutdown();
    }

    #[test]
    fn rollback_reopens_input_after_the_caller_stopped_waiting() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        handle
            .begin_handoff(Duration::from_secs(1))
            .expect("handoff quiesced");

        let (reply_tx, reply_rx) = std_mpsc::channel();
        drop(reply_rx);
        handle
            .control_tx
            .send(PtyIoControlCommand::RollbackHandoff(reply_tx))
            .expect("actor alive");
        handle.wake_actor();

        let deadline = Instant::now() + Duration::from_secs(5);
        while handle
            .try_write_user_input(Bytes::from_static(b"after"))
            .is_err()
        {
            assert!(Instant::now() < deadline, "input stays blocked");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).expect("peer receives after");
        assert_eq!(&buf, b"after");
        handle
            .begin_handoff(Duration::from_secs(1))
            .expect("a later handoff can start");
        handle.shutdown();
    }

    #[test]
    fn duplicate_for_handoff_requires_quiesced_actor() {
        let (handle, mut peer, read_rx) = actor_with_socket_pair(false);

        assert!(handle.duplicate_for_handoff().is_err());
        handle
            .begin_handoff(Duration::from_secs(1))
            .expect("handoff quiesced");
        let duplicate = handle
            .duplicate_for_handoff()
            .expect("handoff duplicate created");
        assert!(duplicate >= 0);
        unsafe {
            libc::close(duplicate);
        }
        handle.rollback_handoff().expect("rollback resumes actor");

        peer.write_all(b"still-live").expect("peer write");
        let read = read_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("actor still reads after duplicate closes");
        assert_eq!(read, Bytes::from_static(b"still-live"));
        handle.shutdown();
    }

    #[tokio::test]
    async fn input_preflight_preserves_handoff_and_shutdown_write_gates() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let runtime = crate::terminal::TerminalRuntime::test_with_actor(handle.clone());
        handle.begin_handoff(Duration::from_secs(1)).unwrap();
        // A successful preflight is not permission to bypass the existing gate.
        runtime.validate_input_submission(b"blocked").unwrap();
        assert!(runtime
            .try_send_bytes(Bytes::from_static(b"blocked"))
            .is_err());
        handle.rollback_handoff().unwrap();
        runtime.validate_input_submission(b"after").unwrap();
        runtime
            .try_send_bytes(Bytes::from_static(b"after"))
            .unwrap();
        let mut bytes = [0; 5];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"after");
        handle.shutdown();
        assert!(runtime
            .try_send_bytes(Bytes::from_static(b"closed"))
            .is_err());
    }

    #[test]
    fn resize_and_nudge_keep_latest_request_when_command_queue_is_full() {
        let data_queue = SharedDataQueue::new(true, 1);
        let (control_tx, _control_rx) = std_mpsc::channel();
        data_queue
            .lock()
            .expect("data queue lock")
            .commands
            .push_back(PtyIoDataCommand::WriteUserInput {
                bytes: Bytes::from_static(b"fill"),
                on_first_byte_written: None,
            });
        let controls = Arc::new(Mutex::new(SharedPtyControls::default()));
        let (wake, _wake_read_fd) = test_wake_pair();
        let handle = PtyIoActorHandle {
            data_queue: Arc::clone(&data_queue),
            _sender_guard: Arc::new(DataQueueSenderGuard { queue: data_queue }),
            control_tx,
            wake,
            controls: Arc::clone(&controls),
            response_order: Arc::new(Mutex::new(())),
            input_guard: Default::default(),
            latest_write_seq: Arc::new(AtomicU64::new(0)),
        };

        handle.resize(20, 80, 8, 16, vec![Bytes::from_static(b"old")]);
        handle.resize(40, 120, 9, 18, vec![Bytes::from_static(b"new")]);
        handle.nudge_child_redraw_after_handoff(41, 121, 10, 20);
        handle.write_terminal_response(|| Some(Bytes::from_static(b"response")));

        let controls = controls.lock().expect("controls lock");
        assert_eq!(
            controls.resize,
            Some(PtyResizeRequest {
                resize: PtyResize {
                    rows: 40,
                    cols: 120,
                    cell_width_px: 9,
                    cell_height_px: 18,
                },
                terminal_responses: vec![Bytes::from_static(b"new")],
            })
        );
        assert_eq!(
            controls.nudge,
            Some(PtyResize {
                rows: 41,
                cols: 121,
                cell_width_px: 10,
                cell_height_px: 20,
            })
        );
        assert_eq!(
            controls.terminal_responses,
            vec![Bytes::from_static(b"response")]
        );
    }

    #[test]
    fn appearance_transition_report_precedes_query_of_new_scheme() {
        let (actor_socket, mut peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let data_queue = SharedDataQueue::new(true, ACTOR_COMMAND_BUFFER);
        let (control_tx, control_rx) = std_mpsc::channel();
        let wake_pipe = fd::create_wake_pipe().expect("wake pipe");
        let controls = Arc::new(Mutex::new(SharedPtyControls::default()));
        let response_order = Arc::new(Mutex::new(()));
        let latest_write_seq = Arc::new(AtomicU64::new(0));
        let light = Arc::new(AtomicBool::new(false));
        let query_light = Arc::clone(&light);
        let runner = PtyIoActorRunner {
            pane_id: 1,
            file: Arc::new(std::fs::File::from(owned)),
            data_queue: Arc::clone(&data_queue),
            control_rx,
            state: ActorState::Running,
            pending_writes: VecDeque::new(),
            current_write_offset: 0,
            active_submission: None,
            pending_handoff: None,
            wake_read_fd: wake_pipe.read_fd,
            controls: Arc::clone(&controls),
            response_order: Arc::clone(&response_order),
            latest_write_seq: Arc::clone(&latest_write_seq),
            on_read: Box::new(move |_| PtyReadResult {
                terminal_responses: vec![if query_light.load(Ordering::Acquire) {
                    Bytes::from_static(b"query-light")
                } else {
                    Bytes::from_static(b"query-dark")
                }],
            }),
            on_reader_exit: None,
            poll_observer: None,
        };
        let handle = PtyIoActorHandle {
            data_queue: Arc::clone(&data_queue),
            _sender_guard: Arc::new(DataQueueSenderGuard { queue: data_queue }),
            control_tx,
            wake: wake_pipe.writer,
            controls,
            response_order,
            input_guard: crate::platform::PtyInputGuard::new(&runner.file),
            latest_write_seq,
        };
        let (changed_tx, changed_rx) = std_mpsc::channel();
        let (continue_tx, continue_rx) = std_mpsc::channel();

        let appearance = std::thread::spawn(move || {
            handle.write_terminal_response(|| {
                light.store(true, Ordering::Release);
                changed_tx.send(()).expect("notify appearance change");
                continue_rx.recv().expect("continue appearance report");
                Some(Bytes::from_static(b"live-light"))
            });
        });
        changed_rx.recv().expect("appearance changed");
        peer.write_all(b"query").expect("write query");
        let reader = std::thread::spawn(move || {
            let mut runner = runner;
            assert!(runner.read_once());
            runner
        });
        continue_tx.send(()).expect("release appearance report");
        appearance.join().expect("appearance thread joins");
        let runner = reader.join().expect("reader thread joins");

        assert_eq!(
            runner
                .pending_writes
                .iter()
                .map(|write| (write.bytes.clone(), write.boundary))
                .collect::<Vec<_>>(),
            vec![
                (Bytes::from_static(b"live-light"), None),
                (Bytes::from_static(b"query-light"), None),
            ]
        );
    }

    #[test]
    fn resize_writes_terminal_responses_after_applying_resize() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let response = Bytes::from_static(b"\x1B[48;40;100;720;900t");

        handle.resize(40, 100, 9, 18, vec![response.clone()]);

        let mut buf = vec![0; response.len()];
        peer.read_exact(&mut buf)
            .expect("peer receives resize response");
        assert_eq!(Bytes::from(buf), response);
        handle.shutdown();
    }

    #[test]
    fn handoff_control_is_not_blocked_by_full_data_queue() {
        let data_queue = SharedDataQueue::new(true, 1);
        let (control_tx, control_rx) = std_mpsc::channel();
        data_queue
            .lock()
            .expect("data queue lock")
            .commands
            .push_back(PtyIoDataCommand::WriteUserInput {
                bytes: Bytes::from_static(b"fill"),
                on_first_byte_written: None,
            });
        let (wake, _wake_read_fd) = test_wake_pair();
        let handle = PtyIoActorHandle {
            data_queue: Arc::clone(&data_queue),
            _sender_guard: Arc::new(DataQueueSenderGuard { queue: data_queue }),
            control_tx,
            wake,
            controls: Arc::new(Mutex::new(SharedPtyControls::default())),
            response_order: Arc::new(Mutex::new(())),
            input_guard: Default::default(),
            latest_write_seq: Arc::new(AtomicU64::new(0)),
        };

        let handoff = std::thread::spawn(move || handle.begin_handoff(Duration::from_secs(1)));
        match control_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("handoff control command")
        {
            PtyIoControlCommand::BeginHandoff(reply) => {
                reply.send(Ok(())).expect("handoff waiter alive");
            }
            _ => panic!("expected begin handoff command"),
        }

        handoff
            .join()
            .expect("handoff thread joins")
            .expect("handoff succeeds despite full data queue");
    }

    #[test]
    fn begin_handoff_drains_user_writes_already_in_command_queue() {
        let (actor_socket, mut peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        peer.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("peer timeout");
        let data_queue = SharedDataQueue::new(true, ACTOR_COMMAND_BUFFER);
        let (_control_tx, control_rx) = std_mpsc::channel();
        data_queue
            .lock()
            .expect("data queue lock")
            .commands
            .push_back(PtyIoDataCommand::WriteUserInput {
                bytes: Bytes::from_static(b"queued-before-ack"),
                on_first_byte_written: None,
            });
        let mut runner = PtyIoActorRunner {
            pane_id: 1,
            file: Arc::new(std::fs::File::from(unsafe {
                OwnedFd::from_raw_fd(actor_socket.into_raw_fd())
            })),
            data_queue,
            control_rx,
            state: ActorState::Running,
            pending_writes: VecDeque::new(),
            current_write_offset: 0,
            active_submission: None,
            pending_handoff: None,
            wake_read_fd: fd::create_wake_pipe().expect("wake pipe").read_fd,
            controls: Arc::new(Mutex::new(SharedPtyControls::default())),
            response_order: Arc::new(Mutex::new(())),
            latest_write_seq: Arc::new(AtomicU64::new(0)),
            on_read: Box::new(|_| PtyReadResult::empty()),
            on_reader_exit: None,
            poll_observer: None,
        };

        runner.begin_handoff().expect("handoff drains queued write");

        let mut buf = [0u8; 17];
        peer.read_exact(&mut buf)
            .expect("queued write reaches peer before quiesce ack");
        assert_eq!(&buf, b"queued-before-ack");
        assert_eq!(runner.state, ActorState::Quiesced);
    }

    #[test]
    fn release_after_commit_prevents_further_io() {
        let (handle, mut peer, read_rx) = actor_with_socket_pair(false);

        handle.release_after_commit().expect("actor released");
        assert!(handle
            .try_write_user_input(Bytes::from_static(b"blocked"))
            .is_err());

        let _ = peer.write_all(b"ignored");
        assert!(read_rx.recv_timeout(Duration::from_millis(150)).is_err());
    }

    #[test]
    fn blocked_unix_writer_rechecks_before_text_right_before_byte_0() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        // Fill socket buffer so the writer blocks behind buffered bytes.
        let filler = Bytes::from(vec![b'X'; 64 * 1024]);
        let mut total_filler = 0usize;
        for _ in 0..32 {
            handle
                .try_write_user_input(filler.clone())
                .expect("queue filler");
            total_filler += filler.len();
        }
        std::thread::sleep(Duration::from_millis(50));

        // Guard is TRUE at dequeue time, then turns FALSE while blocked before byte 0.
        let allowed = Arc::new(AtomicBool::new(true));
        let guard_flag = Arc::clone(&allowed);
        let hook_fired = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&hook_fired);
        let reply_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"0"),
                Bytes::new(),
                Duration::ZERO,
                None,
                Some(super::super::SubmissionGuard {
                    before_text: Some(Arc::new(move || guard_flag.load(Ordering::SeqCst))),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue guarded 0");

        std::thread::sleep(Duration::from_millis(50));
        allowed.store(false, Ordering::SeqCst);

        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(e) => panic!("peer read error: {e}"),
            }
        }

        let ack = reply_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reply");
        assert_eq!(
            received.len(),
            total_filler,
            "stale 0 byte must not leak into blocked socket"
        );
        assert!(!ack.text_written);
        assert!(ack.write_seq.is_none());
        assert!(!hook_fired.load(Ordering::SeqCst));
        assert_eq!(
            ack.result.unwrap_err().kind(),
            super::super::SUBMISSION_TEXT_UNWRITTEN
        );

        // Subsequent writes still succeed on the live actor.
        let next_rx = handle
            .queue_user_input_submission(
                Bytes::from_static(b"ok"),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
            )
            .expect("next submission queues");
        let mut tail = [0u8; 3];
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        peer.read_exact(&mut tail)
            .expect("peer reads next submission");
        assert_eq!(&tail, b"ok\r");
        let next_ack = next_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("next ack");
        assert!(next_ack.text_written);
        assert!(next_ack.write_seq.is_some());
        next_ack.result.expect("next submission succeeds");
        handle.shutdown();
    }

    #[test]
    fn blocked_unix_writer_expires_submission_at_deadline_without_writing() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let filler = Bytes::from(vec![b'Y'; 64 * 1024]);
        let mut total_filler = 0usize;
        for _ in 0..32 {
            handle
                .try_write_user_input(filler.clone())
                .expect("queue filler");
            total_filler += filler.len();
        }
        std::thread::sleep(Duration::from_millis(50));

        let hook_fired = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&hook_fired);
        let started = Instant::now();
        let reply_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"0"),
                Bytes::new(),
                Duration::ZERO,
                Some(started + Duration::from_millis(80)),
                Some(super::super::SubmissionGuard {
                    before_text: Some(Arc::new(|| true)),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue deadline-bound 0");

        // Do NOT drain peer yet: actor must wake on the deadline and time out promptly.
        let ack = reply_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("deadline expires promptly while writer is blocked");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "must wake on deadline rather than idle poll"
        );
        assert!(!ack.text_written);
        assert!(ack.write_seq.is_none());
        assert!(!hook_fired.load(Ordering::SeqCst));
        assert_eq!(ack.result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        // Drain peer after timeout: zero bytes of `0` may ever arrive.
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(e) => panic!("peer read error: {e}"),
            }
        }
        assert_eq!(
            received.len(),
            total_filler,
            "expired 0 must never be written after socket drains"
        );
        handle.shutdown();
    }

    #[test]
    fn shutdown_with_blocked_queued_submission_reports_text_unwritten() {
        let (handle, _peer, _read_rx) = actor_with_socket_pair(false);
        let filler = Bytes::from(vec![b'Z'; 64 * 1024]);
        for _ in 0..32 {
            handle
                .try_write_user_input(filler.clone())
                .expect("queue filler");
        }
        std::thread::sleep(Duration::from_millis(50));

        let hook_fired = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&hook_fired);
        let reply_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"never-written"),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                Some(super::super::SubmissionGuard {
                    before_text: Some(Arc::new(|| true)),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue submission");

        std::thread::sleep(Duration::from_millis(30));
        handle.shutdown();

        let ack = reply_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("shutdown replies to queued submission");
        assert!(
            !ack.text_written,
            "shutdown before byte 0 must report text_written=false"
        );
        assert!(ack.write_seq.is_none());
        assert!(!hook_fired.load(Ordering::SeqCst));
        assert_eq!(
            ack.result.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn unix_writer_rechecks_deadline_after_before_text_guard_returns() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let hook_fired = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&hook_fired);
        let deadline = Instant::now() + Duration::from_millis(40);
        let reply_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"0"),
                Bytes::new(),
                Duration::ZERO,
                Some(deadline),
                Some(super::super::SubmissionGuard {
                    before_text: Some(Arc::new(|| {
                        std::thread::sleep(Duration::from_millis(75));
                        true
                    })),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue submission");

        let ack = reply_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("submission replies");
        assert!(
            !ack.text_written,
            "post-guard deadline expiry must NOT write byte 0"
        );
        assert!(ack.write_seq.is_none());
        assert!(!hook_fired.load(Ordering::SeqCst));
        assert_eq!(ack.result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        peer.set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        let mut buf = [0u8; 16];
        let read_res = peer.read(&mut buf);
        assert!(
            matches!(
                read_res,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
            ),
            "zero bytes may be written after post-guard deadline expiry, got {read_res:?}"
        );
        handle.shutdown();
    }

    #[test]
    fn queued_dismissal_expires_at_deadline_while_active_submission_blocked() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let big_payload = Bytes::from(vec![b'A'; 2 * 1024 * 1024]);
        let active_rx = handle
            .queue_user_input_submission_guarded(
                big_payload.clone(),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                None,
            )
            .expect("queue 2 MiB active submission");
        std::thread::sleep(Duration::from_millis(40));

        let hook_fired = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&hook_fired);
        let started = Instant::now();
        let dismiss_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"0"),
                Bytes::new(),
                Duration::ZERO,
                Some(started + Duration::from_millis(50)),
                Some(super::super::SubmissionGuard {
                    before_text: Some(Arc::new(|| true)),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue 50ms dismissal behind blocked 2 MiB submission");

        // Dismissal MUST expire promptly while the 2 MiB submission is still blocked!
        let dismiss_ack = dismiss_rx.recv_timeout(Duration::from_millis(150)).expect(
            "queued dismissal must expire at 50ms deadline while 2 MiB submission is blocked",
        );
        assert!(!dismiss_ack.text_written);
        assert!(dismiss_ack.write_seq.is_none());
        assert!(!hook_fired.load(Ordering::SeqCst));
        assert_eq!(
            dismiss_ack.result.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );

        // Now drain the socket: active 2 MiB submission completes, and `0` is NEVER written!
        peer.set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(e) => panic!("peer read error: {e}"),
            }
        }
        let active_ack = active_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("active 2 MiB submission completes");
        assert!(active_ack.text_written);
        active_ack.result.expect("active submission succeeds");
        assert_eq!(
            received.len(),
            big_payload.len() + 1,
            "only 2 MiB + CR may arrive; expired `0` must never be written"
        );
        assert_eq!(&received[received.len() - 1..], b"\r");
        handle.shutdown();
    }

    #[test]
    fn queued_dismissal_expires_promptly_behind_1024_ordinary_commands() {
        let (handle, peer, _read_rx) = actor_with_socket_pair(false);
        let big_payload = Bytes::from(vec![b'A'; 2 * 1024 * 1024]);
        let active_rx = handle
            .queue_user_input_submission_guarded(
                big_payload,
                Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                None,
            )
            .expect("queue 2 MiB active submission");
        std::thread::sleep(Duration::from_millis(30));

        // Queue 1,024 ordinary commands behind the blocked active submission.
        for _ in 0..1024 {
            handle
                .try_write_user_input(Bytes::from_static(b"x"))
                .expect("ordinary command accepted");
        }

        // Now queue a 75 ms dismissal submission behind all 1,024 ordinary commands.
        let started = Instant::now();
        let dismiss_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"0"),
                Bytes::new(),
                Duration::ZERO,
                Some(started + Duration::from_millis(75)),
                None,
            )
            .expect("1025th command (dismissal) accepted");

        // Must expire promptly at ~75 ms WITHOUT draining the active 2 MiB write!
        let ack = dismiss_rx
            .recv_timeout(Duration::from_millis(350))
            .expect("accepted dismissal behind 1,024 ordinary commands must expire promptly");
        assert!(!ack.text_written);
        assert!(ack.write_seq.is_none());
        assert_eq!(ack.result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        // Shut down cleanly (and ensure active_rx resolves).
        handle.shutdown();
        let _ = active_rx.recv_timeout(Duration::from_secs(1));
        drop(peer);
    }

    #[test]
    fn held_data_queue_mutex_cannot_delay_active_byte_zero_past_deadline() {
        // Repro for R3 P2 #4: Holding `data_queue` mutex across the submission
        // deadline while `before_text()` runs must NOT cause the actor to write
        // byte 0 after the deadline (the pre-write deadline check is lock-free
        // and runs immediately before `write()`).
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        let (entered_tx, entered_rx) = std_mpsc::channel::<()>();
        let (release_guard_tx, release_guard_rx) = std_mpsc::channel::<()>();
        let release_guard_rx = Mutex::new(release_guard_rx);

        let started = Instant::now();
        let deadline = started + Duration::from_millis(60);
        let write_observed_at = Arc::new(Mutex::new(None::<Instant>));
        let write_observed_hook = Arc::clone(&write_observed_at);

        let ack_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"TIMELY"),
                Bytes::new(),
                Duration::ZERO,
                Some(deadline),
                Some(super::super::SubmissionGuard {
                    before_text: Some(Arc::new(move || {
                        let _ = entered_tx.send(());
                        release_guard_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(2))
                            .is_ok()
                    })),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        *write_observed_hook.lock().unwrap() = Some(Instant::now());
                    })),
                    occupant_unchanged: Arc::new(|| true),
                    watch: None,
                }),
            )
            .expect("queue submission");

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("actor entered before_text");

        // Lock `data_queue` on another thread and hold it WELL PAST `deadline` (150ms).
        let queue_lock = Arc::clone(&handle.data_queue);
        let (locked_tx, locked_rx) = std_mpsc::channel::<()>();
        let (unlock_tx, unlock_rx) = std_mpsc::channel::<()>();
        let locker = std::thread::spawn(move || {
            let _guard = queue_lock.lock().unwrap();
            let _ = locked_tx.send(());
            let _ = unlock_rx.recv_timeout(Duration::from_secs(2));
        });
        locked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("data_queue mutex locked");

        // Release `before_text` while `data_queue` is still held; byte 0 must
        // write BEFORE `deadline` without blocking on `data_queue`!
        release_guard_tx.send(()).unwrap();
        let ack = ack_rx
            .recv_timeout(Duration::from_millis(200))
            .expect("submission must not stall on held data_queue mutex");
        ack.result.expect("submission wrote before deadline");
        let wrote_at = write_observed_at
            .lock()
            .unwrap()
            .expect("on_first_byte_written fired");
        assert!(
            wrote_at < deadline,
            "byte 0 must write strictly before deadline without blocking on data_queue mutex"
        );
        let mut buf = [0u8; 16];
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let n = peer.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"TIMELY");

        let _ = unlock_tx.send(());
        locker.join().unwrap();
        handle.shutdown();
    }

    #[test]
    fn queued_deadline_scan_fast_paths_when_no_deadline_due_and_mutates_in_place() {
        // Repro for R3 P3 #13: Scanning `data_queue` when no queued deadline is
        // due skips allocation/iteration; when a deadline expires, it mutates
        // `VecDeque` in place preserving FIFO order and updating `earliest_deadline`.
        let (handle, _peer, _read_rx) = actor_with_socket_pair(false);
        let now = Instant::now();
        let past_deadline = now - Duration::from_millis(10);
        let future_deadline = now + Duration::from_secs(60);

        {
            let mut queue = handle.data_queue.lock().unwrap();
            let (tx1, _rx1) = std_mpsc::channel();
            queue.note_deadline(Some(future_deadline));
            queue.commands.push_back(PtyIoDataCommand::SubmitUserInput {
                text: Bytes::from_static(b"future"),
                enter: Bytes::new(),
                delay: Duration::ZERO,
                deadline: Some(future_deadline),
                guard: None,
                reply: tx1,
            });
            assert_eq!(queue.earliest_deadline, Some(future_deadline));
        }

        // Now push an expired command behind a future command + ordinary write
        // and verify earliest_deadline updates to the past deadline and expires it.
        let expired_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"expired"),
                Bytes::new(),
                Duration::ZERO,
                Some(past_deadline),
                None,
            )
            .expect("queue expired submission");
        let ack = expired_rx
            .recv_timeout(Duration::from_millis(300))
            .expect("expired submission timed out promptly");
        assert!(!ack.text_written);
        assert_eq!(ack.result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        handle.shutdown();
    }

    #[test]
    fn withheld_delayed_enter_immediately_admits_next_queued_submission_before_deadline() {
        // Repro for R4 P2 #6: Submission 1 writes text and waits for its submit
        // delay. While waiting, submission 2 (with a 150ms deadline) is queued
        // and its wake is consumed by the actor while submission 1 is still
        // active. When submission 1's Enter guard refuses and clears
        // `active_submission` in `schedule_submission_enter()`, the actor MUST
        // set `submission_finished = true` and immediately admit submission 2
        // instead of polling until submission 2's deadline expires.
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let (text1_written_tx, text1_written_rx) = std_mpsc::channel::<()>();
        let ack1_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"FIRST"),
                Bytes::from_static(b"\r"),
                Duration::from_millis(40),
                None,
                Some(crate::pty::actor::SubmissionGuard {
                    before_text: None,
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        let _ = text1_written_tx.send(());
                    })),
                    occupant_unchanged: Arc::new(|| false),
                    watch: None,
                }),
            )
            .expect("queue submission 1");

        text1_written_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("submission 1 wrote text and entered WaitingUntil");
        let mut buf = [0u8; 32];
        let n = peer.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"FIRST");

        // Queue submission 2 while submission 1 is still in WaitingUntil (so
        // submission 2's wake is drained immediately while active_submission is Some).
        let deadline2 = Instant::now() + Duration::from_millis(150);
        let ack2_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"SECOND"),
                Bytes::new(),
                Duration::ZERO,
                Some(deadline2),
                None,
            )
            .expect("queue submission 2");

        let ack1 = ack1_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("submission 1 withheld");
        assert!(ack1.text_written);
        assert_eq!(
            ack1.result.unwrap_err().kind(),
            std::io::ErrorKind::Interrupted
        );

        let ack2 = ack2_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("submission 2 must complete promptly after submission 1 is withheld");
        assert!(
            ack2.text_written && ack2.result.is_ok(),
            "submission 2 must NOT strand until its deadline expires: {ack2:?}"
        );
        let n2 = peer.read(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"SECOND");

        handle.shutdown();
    }

    /// The Enter guard must hold at the first Enter byte: a guard that passed
    /// when the submit delay elapsed but fails while the Enter write is
    /// blocked (`WouldBlock`) must withhold Enter.
    #[test]
    fn blocked_unix_writer_rechecks_enter_guard_right_before_first_enter_byte() {
        let (actor_socket, mut peer) = UnixStream::pair().expect("socket pair");
        actor_socket
            .set_nonblocking(true)
            .expect("actor socket nonblocking");
        // Same socket as the actor's PTY end: writing here fills the buffer
        // the actor's Enter write needs.
        let mut filler_end = actor_socket.try_clone().expect("clone actor socket");
        let owned = unsafe { OwnedFd::from_raw_fd(actor_socket.into_raw_fd()) };
        let handle = PtyIoActor::spawn(PtyIoActorConfig {
            pane_id: 1,
            master_fd: owned,
            initially_quiesced: false,
            on_read: Box::new(|_| PtyReadResult::empty()),
            on_reader_exit: None,
        })
        .expect("actor spawn");

        let allowed = Arc::new(AtomicBool::new(true));
        let guard_flag = Arc::clone(&allowed);
        let reply_rx = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"T"),
                Bytes::from_static(b"\r"),
                Duration::from_millis(150),
                None,
                Some(super::super::SubmissionGuard {
                    before_text: None,
                    on_first_byte_written: None,
                    occupant_unchanged: Arc::new(move || guard_flag.load(Ordering::SeqCst)),
                    watch: None,
                }),
            )
            .expect("queue submission");

        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut text = [0u8; 1];
        peer.read_exact(&mut text).expect("peer reads text");
        assert_eq!(&text, b"T");

        // Fill the socket during the submit delay, so the Enter write blocks.
        let chunk = [b'X'; 4096];
        let mut total_filler = 0usize;
        loop {
            match filler_end.write(&chunk) {
                Ok(n) => total_filler += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("filler write error: {e}"),
            }
        }
        // The delay elapses (guard still true) and the Enter write blocks.
        std::thread::sleep(Duration::from_millis(300));
        allowed.store(false, Ordering::SeqCst);

        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break
                }
                Err(e) => panic!("peer read error: {e}"),
            }
        }

        let ack = reply_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reply");
        assert!(
            !received.contains(&b'\r'),
            "Enter must not be written once its guard fails while blocked"
        );
        assert_eq!(received.len(), total_filler);
        assert!(ack.text_written);
        assert_eq!(
            ack.result.unwrap_err().kind(),
            std::io::ErrorKind::Interrupted
        );
        handle.shutdown();
    }

    #[test]
    fn unix_actor_terminal_event_does_not_advance_latest_write_seq() {
        let (handle, mut peer, _read_rx) = actor_with_socket_pair(false);
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let ack = handle
            .queue_user_input_submission_guarded(
                Bytes::from_static(b"PROMPT"),
                Bytes::from_static(b"\r"),
                Duration::ZERO,
                None,
                None,
            )
            .expect("queue submission")
            .recv_timeout(Duration::from_secs(2))
            .expect("submission ack");
        assert!(ack.text_written && ack.result.is_ok());
        let seq_a = ack.write_seq.expect("submission write_seq");
        assert_eq!(handle.latest_write_seq(), seq_a);

        // Drain submission bytes from peer.
        let mut received = Vec::new();
        let mut buf = [0u8; 32];
        while received.len() < b"PROMPT\r".len() {
            let n = peer.read(&mut buf).unwrap();
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, b"PROMPT\r");

        // Send focus-out + focus-in terminal events through the Unix actor.
        handle
            .try_write_terminal_event(Bytes::from_static(b"\x1b[O"))
            .expect("focus out");
        handle
            .try_write_terminal_event(Bytes::from_static(b"\x1b[I"))
            .expect("focus in");
        let mut focus_received = Vec::new();
        while focus_received.len() < b"\x1b[O\x1b[I".len() {
            let n = peer.read(&mut buf).unwrap();
            focus_received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(focus_received, b"\x1b[O\x1b[I");
        assert_eq!(
            handle.latest_write_seq(),
            seq_a,
            "terminal events must NOT advance latest_write_seq"
        );

        // Control: a genuine user input write MUST still advance latest_write_seq.
        handle
            .try_write_user_input(Bytes::from_static(b"x"))
            .expect("user input");
        let n = peer.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"x");
        assert!(
            handle.latest_write_seq() > seq_a,
            "ordinary user input must still advance latest_write_seq"
        );

        handle.shutdown();
    }
}
