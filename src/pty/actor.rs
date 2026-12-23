use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

pub(crate) const SUBMISSION_TEXT_UNWRITTEN: std::io::ErrorKind = std::io::ErrorKind::NotConnected;

static PTY_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Monotonic write sequence assigned synchronously by the serialized PTY writer
/// at byte 0 of a committed submission write (and advanced by direct main-loop
/// writes) so attribution commits are strictly ordered and stale events cannot
/// overwrite newer writes.
pub(crate) fn next_pty_write_seq() -> u64 {
    PTY_WRITE_SEQ.fetch_add(1, AtomicOrdering::AcqRel)
}

pub(crate) fn submission_text_unwritten(source: &std::io::Error) -> std::io::Error {
    std::io::Error::new(SUBMISSION_TEXT_UNWRITTEN, source.to_string())
}

pub(crate) fn input_submission_timed_out() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "agent prompt timed out before input submission",
    )
}

/// Explicit write-progress acknowledgement returned by the serialized PTY writer.
/// Callers must consult `text_written` and `write_seq` directly instead of
/// inferring write progress from `io::ErrorKind`.
#[derive(Debug)]
pub struct SubmissionAck {
    /// True once byte 0 of `text` was written to the PTY. Remains `true` even
    /// if a later error occurs during partial text write or Enter. Strictly
    /// `false` when zero bytes of `text` were written (guard refusal, timeout,
    /// or shutdown before byte 0).
    pub text_written: bool,
    /// Monotonic write sequence assigned synchronously at byte 0 when
    /// `text_written` becomes `true`; `None` when `text_written` is `false`.
    pub write_seq: Option<u64>,
    /// Final I/O outcome of the submission.
    pub result: std::io::Result<()>,
}

impl SubmissionAck {
    pub(crate) fn unwritten(err: std::io::Error) -> Self {
        Self {
            text_written: false,
            write_seq: None,
            result: Err(err),
        }
    }
}

pub(crate) struct SubmissionGuard {
    /// Checked at the serialized PTY writer right before writing byte 0 of
    /// `text` (including every retry after `WouldBlock` while `written == 0`).
    /// When this returns `false`, zero bytes are written and the submission
    /// completes with `text_written: false` and [`SUBMISSION_TEXT_UNWRITTEN`].
    pub(crate) before_text: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Invoked synchronously inside the serialized PTY writer the instant byte 0
    /// of `text` is written, receiving `(write_seq, order_seq)` where `order_seq`
    /// was stamped before the byte-0 write became visible to the PTY consumer.
    pub(crate) on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
    /// Checked at the serialized PTY actor write boundary before writing `enter`
    /// after the paste delay.
    pub(crate) occupant_unchanged: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    pub(crate) watch: Option<std::sync::Arc<crate::terminal::PromptSubmitWatch>>,
}

impl std::fmt::Debug for SubmissionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionGuard")
            .field("before_text", &self.before_text.is_some())
            .field(
                "on_first_byte_written",
                &self.on_first_byte_written.is_some(),
            )
            .field("watch", &self.watch.is_some())
            .finish()
    }
}

#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(any(windows, test))]
mod sync_writer {
    use std::io::Write;
    use std::sync::{mpsc as std_mpsc, Arc};
    use std::time::Instant;

    use bytes::Bytes;
    use tokio::sync::oneshot;

    #[derive(Debug)]
    pub(super) struct SubmissionPartAck {
        pub(super) written: bool,
        pub(super) write_seq: Option<u64>,
        pub(super) result: std::io::Result<()>,
    }

    pub(super) enum PtyIoWriteCommand {
        Write {
            bytes: Bytes,
            is_user_input: bool,
            on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
        },
        SubmissionPart {
            bytes: Bytes,
            deadline: Option<Instant>,
            before_write: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
            on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
            is_text: bool,
            reply: oneshot::Sender<SubmissionPartAck>,
            enter_completion: Option<std_mpsc::Sender<()>>,
        },
    }

    fn write_and_flush_with_hook(
        writer: &mut impl Write,
        bytes: &[u8],
        is_user_input: bool,
        on_first_byte_written: &mut Option<Box<dyn FnOnce(u64, u64) + Send>>,
        latest_write_seq: Option<&super::AtomicU64>,
    ) -> std::io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut offset = 0usize;
        let mut written = false;
        while offset < bytes.len() {
            let pre_write_order_seq =
                (!written && is_user_input && on_first_byte_written.is_some())
                    .then(crate::events::next_app_event_order_seq);
            match writer.write(&bytes[offset..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "windows pty writer wrote zero bytes",
                    ));
                }
                Ok(n) => {
                    if !written {
                        written = true;
                        if is_user_input {
                            let seq = super::next_pty_write_seq();
                            if let Some(latest) = latest_write_seq {
                                latest.store(seq, super::AtomicOrdering::Release);
                            }
                            if let Some(hook) = on_first_byte_written.take() {
                                let order_seq = pre_write_order_seq
                                    .unwrap_or_else(crate::events::next_app_event_order_seq);
                                hook(seq, order_seq);
                            }
                        }
                    }
                    offset += n;
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
        writer.flush()
    }

    #[cfg(test)]
    pub(super) fn run_writer(
        writer: &mut impl Write,
        write_rx: std_mpsc::Receiver<PtyIoWriteCommand>,
    ) {
        run_writer_with_seq(writer, write_rx, None);
    }

    pub(super) fn run_writer_with_seq(
        writer: &mut impl Write,
        write_rx: std_mpsc::Receiver<PtyIoWriteCommand>,
        latest_write_seq: Option<&super::AtomicU64>,
    ) {
        for command in write_rx {
            let result = match command {
                PtyIoWriteCommand::Write {
                    bytes,
                    is_user_input,
                    mut on_first_byte_written,
                } => write_and_flush_with_hook(
                    writer,
                    &bytes,
                    is_user_input,
                    &mut on_first_byte_written,
                    latest_write_seq,
                ),
                PtyIoWriteCommand::SubmissionPart {
                    bytes,
                    deadline,
                    before_write,
                    mut on_first_byte_written,
                    is_text,
                    reply,
                    enter_completion,
                } => {
                    let ack = if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        SubmissionPartAck {
                            written: false,
                            write_seq: None,
                            result: Err(super::input_submission_timed_out()),
                        }
                    } else if before_write.as_ref().is_some_and(|check| !check()) {
                        tracing::warn!(
                            event = "pty.submission.text_withheld",
                            subsystem = "pty",
                            "PTY input text withheld at writer boundary: pre-write guard failed"
                        );
                        SubmissionPartAck {
                            written: false,
                            write_seq: None,
                            result: Err(super::submission_text_unwritten(&std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "pane state changed before prompt text write",
                            ))),
                        }
                    } else if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                        SubmissionPartAck {
                            written: false,
                            write_seq: None,
                            result: Err(super::input_submission_timed_out()),
                        }
                    } else if bytes.is_empty() {
                        SubmissionPartAck {
                            written: false,
                            write_seq: None,
                            result: Ok(()),
                        }
                    } else {
                        let mut offset = 0usize;
                        let mut written = false;
                        let mut write_seq = None;
                        let mut io_result = Ok(());
                        while offset < bytes.len() {
                            let pre_write_order_seq =
                                (!written && is_text && on_first_byte_written.is_some())
                                    .then(crate::events::next_app_event_order_seq);
                            match writer.write(&bytes[offset..]) {
                                Ok(0) => {
                                    io_result = Err(std::io::Error::new(
                                        std::io::ErrorKind::WriteZero,
                                        "windows pty writer wrote zero bytes",
                                    ));
                                    break;
                                }
                                Ok(n) => {
                                    if !written {
                                        written = true;
                                        if is_text {
                                            let seq = super::next_pty_write_seq();
                                            if let Some(latest) = latest_write_seq {
                                                latest.store(seq, super::AtomicOrdering::Release);
                                            }
                                            write_seq = Some(seq);
                                            if let Some(hook) = on_first_byte_written.take() {
                                                let order_seq = pre_write_order_seq.unwrap_or_else(
                                                    crate::events::next_app_event_order_seq,
                                                );
                                                hook(seq, order_seq);
                                            }
                                        }
                                    }
                                    offset += n;
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                                    if !written {
                                        if deadline
                                            .is_some_and(|deadline| Instant::now() >= deadline)
                                        {
                                            io_result = Err(super::input_submission_timed_out());
                                            break;
                                        }
                                        if before_write.as_ref().is_some_and(|check| !check()) {
                                            io_result = Err(super::submission_text_unwritten(
                                                &std::io::Error::new(
                                                    std::io::ErrorKind::Interrupted,
                                                    "pane state changed before prompt text write",
                                                ),
                                            ));
                                            break;
                                        }
                                        if deadline
                                            .is_some_and(|deadline| Instant::now() >= deadline)
                                        {
                                            io_result = Err(super::input_submission_timed_out());
                                            break;
                                        }
                                    }
                                }
                                Err(err) => {
                                    io_result = Err(err);
                                    break;
                                }
                            }
                        }
                        if io_result.is_ok() {
                            io_result = writer.flush();
                        }
                        SubmissionPartAck {
                            written,
                            write_seq,
                            result: io_result,
                        }
                    };
                    let failed = ack.result.as_ref().is_err_and(|err| {
                        let withheld =
                            err.kind() == super::SUBMISSION_TEXT_UNWRITTEN && !ack.written;
                        err.kind() != std::io::ErrorKind::TimedOut && !withheld
                    });
                    // Wake synchronous shutdown directly; it may be blocking the executor
                    // worker that would otherwise receive the async acknowledgement.
                    drop(enter_completion);
                    let _ = reply.send(ack);
                    if failed {
                        break;
                    }
                    continue;
                }
            };
            if result.is_err() {
                break;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        struct GateableWriter {
            writes: Vec<Vec<u8>>,
            block_first_write: Option<(std_mpsc::Sender<()>, std_mpsc::Receiver<()>)>,
            interrupt_once: bool,
        }

        impl Write for GateableWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some((entered_tx, release_rx)) = self.block_first_write.take() {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                }
                if self.interrupt_once {
                    self.interrupt_once = false;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "simulated EINTR before byte 0",
                    ));
                }
                self.writes.push(buf.to_vec());
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        #[test]
        fn windows_writer_rechecks_deadline_after_before_write_guard_returns() {
            let mut writer = GateableWriter {
                writes: Vec::new(),
                block_first_write: None,
                interrupt_once: false,
            };
            let (write_tx, write_rx) = std_mpsc::channel();
            let (reply, mut completion) = oneshot::channel();
            let hook_fired = Arc::new(AtomicBool::new(false));
            let hook_flag = Arc::clone(&hook_fired);
            let deadline = Instant::now() + Duration::from_millis(35);

            write_tx
                .send(PtyIoWriteCommand::SubmissionPart {
                    bytes: Bytes::from_static(b"0"),
                    deadline: Some(deadline),
                    before_write: Some(Arc::new(|| {
                        std::thread::sleep(Duration::from_millis(70));
                        true
                    })),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    is_text: true,
                    reply,
                    enter_completion: None,
                })
                .unwrap();
            drop(write_tx);

            run_writer(&mut writer, write_rx);

            let ack = completion.try_recv().expect("writer replies");
            assert!(!ack.written);
            assert!(ack.write_seq.is_none());
            assert!(!hook_fired.load(Ordering::SeqCst));
            assert_eq!(ack.result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            assert!(writer.writes.is_empty());
        }

        #[test]
        fn windows_writer_rechecks_deadline_after_before_write_on_interrupted_retry() {
            let mut writer = GateableWriter {
                writes: Vec::new(),
                block_first_write: None,
                interrupt_once: true,
            };
            let (write_tx, write_rx) = std_mpsc::channel();
            let (reply, mut completion) = oneshot::channel();
            let calls = Arc::new(AtomicUsize::new(0));
            let guard_calls = Arc::clone(&calls);
            let deadline = Instant::now() + Duration::from_millis(45);

            write_tx
                .send(PtyIoWriteCommand::SubmissionPart {
                    bytes: Bytes::from_static(b"0"),
                    deadline: Some(deadline),
                    before_write: Some(Arc::new(move || {
                        let call = guard_calls.fetch_add(1, Ordering::SeqCst);
                        if call >= 1 {
                            std::thread::sleep(Duration::from_millis(80));
                        }
                        true
                    })),
                    on_first_byte_written: None,
                    is_text: true,
                    reply,
                    enter_completion: None,
                })
                .unwrap();
            drop(write_tx);

            run_writer(&mut writer, write_rx);

            assert_eq!(calls.load(Ordering::SeqCst), 2);
            let ack = completion.try_recv().expect("writer replies");
            assert!(!ack.written);
            assert!(ack.write_seq.is_none());
            assert_eq!(ack.result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            assert!(writer.writes.is_empty());
        }

        #[test]
        fn windows_writer_withholds_submission_when_guard_invalidated_during_preceding_blocked_write(
        ) {
            let (entered_tx, entered_rx) = std_mpsc::channel();
            let (release_tx, release_rx) = std_mpsc::channel();
            let mut writer = GateableWriter {
                writes: Vec::new(),
                block_first_write: Some((entered_tx, release_rx)),
                interrupt_once: false,
            };
            let (write_tx, write_rx) = std_mpsc::channel();
            let guard_ok = Arc::new(AtomicBool::new(true));
            let guard_check = Arc::clone(&guard_ok);
            let hook_fired = Arc::new(AtomicBool::new(false));
            let hook_flag = Arc::clone(&hook_fired);
            let (reply, mut completion) = oneshot::channel();

            let writer_thread = std::thread::spawn(move || {
                run_writer(&mut writer, write_rx);
                writer
            });

            write_tx
                .send(PtyIoWriteCommand::Write {
                    bytes: Bytes::from_static(b"preceding"),
                    is_user_input: true,
                    on_first_byte_written: None,
                })
                .unwrap();
            entered_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("preceding write enters writer");

            write_tx
                .send(PtyIoWriteCommand::SubmissionPart {
                    bytes: Bytes::from_static(b"must-not-write"),
                    deadline: None,
                    before_write: Some(Arc::new(move || guard_check.load(Ordering::SeqCst))),
                    on_first_byte_written: Some(Box::new(move |_, _| {
                        hook_flag.store(true, Ordering::SeqCst);
                    })),
                    is_text: true,
                    reply,
                    enter_completion: None,
                })
                .unwrap();

            // Invalidate the guard while the preceding write is still blocked.
            guard_ok.store(false, Ordering::SeqCst);
            release_tx.send(()).unwrap();
            drop(write_tx);

            let writer = writer_thread.join().expect("writer thread finishes");
            let ack = completion.try_recv().expect("submission replies");
            assert!(!ack.written);
            assert!(ack.write_seq.is_none());
            assert!(!hook_fired.load(Ordering::SeqCst));
            assert_eq!(
                ack.result.unwrap_err().kind(),
                super::super::SUBMISSION_TEXT_UNWRITTEN
            );
            assert_eq!(writer.writes, vec![b"preceding".to_vec()]);
        }

        #[test]
        fn windows_writer_orders_ordinary_write_seq_after_preceding_submission() {
            let mut writer = GateableWriter {
                writes: Vec::new(),
                block_first_write: None,
                interrupt_once: false,
            };
            let (write_tx, write_rx) = std_mpsc::channel();
            let (sub_seq_tx, sub_seq_rx) = std_mpsc::channel();
            let (ord_seq_tx, ord_seq_rx) = std_mpsc::channel();
            let (reply, mut completion) = oneshot::channel();

            write_tx
                .send(PtyIoWriteCommand::SubmissionPart {
                    bytes: Bytes::from_static(b"PROMPT_A"),
                    deadline: None,
                    before_write: Some(Arc::new(|| true)),
                    on_first_byte_written: Some(Box::new(move |seq, _| {
                        let _ = sub_seq_tx.send(seq);
                    })),
                    is_text: true,
                    reply,
                    enter_completion: None,
                })
                .unwrap();
            write_tx
                .send(PtyIoWriteCommand::Write {
                    bytes: Bytes::from_static(b"USER_B"),
                    is_user_input: true,
                    on_first_byte_written: Some(Box::new(move |seq, _| {
                        let _ = ord_seq_tx.send(seq);
                    })),
                })
                .unwrap();
            drop(write_tx);

            run_writer(&mut writer, write_rx);

            let ack = completion.try_recv().expect("submission replies");
            let sub_seq = sub_seq_rx.try_recv().expect("submission byte-0 hook");
            let ord_seq = ord_seq_rx.try_recv().expect("ordinary write byte-0 hook");
            assert_eq!(ack.write_seq, Some(sub_seq));
            assert!(
                sub_seq < ord_seq,
                "ordinary write behind submission must get higher write_seq ({sub_seq} < {ord_seq})"
            );
            assert_eq!(
                writer.writes,
                vec![b"PROMPT_A".to_vec(), b"USER_B".to_vec()]
            );
        }
    }
}

#[cfg(windows)]
mod windows {
    #[cfg(test)]
    use super::sync_writer::run_writer;
    use super::sync_writer::{PtyIoWriteCommand, SubmissionPartAck};
    use super::{SubmissionAck, SubmissionGuard};
    use std::io::Read;
    use std::sync::{mpsc as std_mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use portable_pty::{MasterPty, PtySize};
    use tokio::sync::{mpsc, oneshot};
    use tracing::{debug, warn};

    pub(crate) struct PtyReadResult {
        pub terminal_responses: Vec<Bytes>,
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

    struct PtyResizeRequest {
        resize: PtyResize,
        terminal_responses: Vec<Bytes>,
    }

    pub(crate) struct PtyIoActorConfig {
        pub pane_id: u32,
        pub master: Box<dyn MasterPty + Send>,
        pub initially_quiesced: bool,
        pub on_read: ReadCallback,
        pub on_reader_exit: Option<ReaderExitCallback>,
    }

    enum PtyIoDataCommand {
        WriteUserInput {
            bytes: Bytes,
            on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
        },
        WriteTerminalEvent(Bytes),
        SubmitUserInput {
            text: Bytes,
            enter: Bytes,
            delay: Duration,
            deadline: Option<Instant>,
            guard: Option<SubmissionGuard>,
            reply: std_mpsc::Sender<SubmissionAck>,
        },
    }

    struct InputAcceptance {
        accepting: bool,
        enter_completion: Option<std_mpsc::Receiver<()>>,
    }

    enum PtyIoControlCommand {
        Resize(PtyResizeRequest),
        Shutdown,
    }

    #[derive(Clone)]
    pub(crate) struct PtyIoActorHandle {
        data_tx: mpsc::Sender<PtyIoDataCommand>,
        control_tx: std_mpsc::Sender<PtyIoControlCommand>,
        write_tx: std_mpsc::Sender<PtyIoWriteCommand>,
        response_order: Arc<Mutex<()>>,
        accepting: Arc<Mutex<InputAcceptance>>,
        latest_write_seq: Arc<super::AtomicU64>,
    }

    impl PtyIoActorHandle {
        pub(crate) fn latest_write_seq(&self) -> u64 {
            self.latest_write_seq.load(super::AtomicOrdering::Acquire)
        }

        pub(crate) fn try_write_user_input_with_hook(
            &self,
            bytes: Bytes,
            on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
        ) -> Result<(), mpsc::error::TrySendError<Bytes>> {
            if !self
                .accepting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .accepting
            {
                return Err(mpsc::error::TrySendError::Closed(bytes));
            }
            self.data_tx
                .try_send(PtyIoDataCommand::WriteUserInput {
                    bytes,
                    on_first_byte_written,
                })
                .map_err(|err| match err {
                    mpsc::error::TrySendError::Full(command) => {
                        let PtyIoDataCommand::WriteUserInput { bytes, .. } = command else {
                            unreachable!("queued write returned another command")
                        };
                        mpsc::error::TrySendError::Full(bytes)
                    }
                    mpsc::error::TrySendError::Closed(command) => {
                        let PtyIoDataCommand::WriteUserInput { bytes, .. } = command else {
                            unreachable!("queued write returned another command")
                        };
                        mpsc::error::TrySendError::Closed(bytes)
                    }
                })
        }

        pub(crate) fn try_write_terminal_event(
            &self,
            bytes: Bytes,
        ) -> Result<(), mpsc::error::TrySendError<Bytes>> {
            if !self
                .accepting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .accepting
            {
                return Err(mpsc::error::TrySendError::Closed(bytes));
            }
            self.data_tx
                .try_send(PtyIoDataCommand::WriteTerminalEvent(bytes))
                .map_err(|err| match err {
                    mpsc::error::TrySendError::Full(command) => {
                        let PtyIoDataCommand::WriteTerminalEvent(bytes) = command else {
                            unreachable!("queued terminal event returned another command")
                        };
                        mpsc::error::TrySendError::Full(bytes)
                    }
                    mpsc::error::TrySendError::Closed(command) => {
                        let PtyIoDataCommand::WriteTerminalEvent(bytes) = command else {
                            unreachable!("queued terminal event returned another command")
                        };
                        mpsc::error::TrySendError::Closed(bytes)
                    }
                })
        }

        pub(crate) fn queue_user_input_submission_guarded(
            &self,
            text: Bytes,
            enter: Bytes,
            delay: Duration,
            deadline: Option<Instant>,
            guard: Option<SubmissionGuard>,
        ) -> std::io::Result<std_mpsc::Receiver<SubmissionAck>> {
            let accepting = self
                .accepting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !accepting.accepting {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "pty actor closed",
                ));
            }
            let (reply_tx, reply_rx) = std_mpsc::channel();
            self.data_tx
                .try_send(PtyIoDataCommand::SubmitUserInput {
                    text,
                    enter,
                    delay,
                    deadline,
                    reply: reply_tx,
                    guard,
                })
                .map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "pty input queue is full",
                    ),
                    mpsc::error::TrySendError::Closed(_) => {
                        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty actor closed")
                    }
                })?;
            Ok(reply_rx)
        }

        pub(crate) fn write_terminal_response(&self, response: impl FnOnce() -> Option<Bytes>) {
            let _order = self
                .response_order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(bytes) = response().filter(|bytes| !bytes.is_empty()) {
                let _ = self.write_tx.send(PtyIoWriteCommand::Write {
                    bytes,
                    is_user_input: false,
                    on_first_byte_written: None,
                });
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
            let _ = self
                .control_tx
                .send(PtyIoControlCommand::Resize(PtyResizeRequest {
                    resize: PtyResize {
                        rows,
                        cols,
                        cell_width_px,
                        cell_height_px,
                    },
                    terminal_responses,
                }));
        }

        pub(crate) fn shutdown(&self) {
            let mut accepting = self
                .accepting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Give a queued Enter the same grace as process termination. A blocked
            // pipe writer must not prevent teardown from terminating the child.
            if let Some(completion) = accepting.enter_completion.take() {
                let _ = completion.recv_timeout(Duration::from_millis(250));
            }
            accepting.accepting = false;
            drop(accepting);
            let _ = self.control_tx.send(PtyIoControlCommand::Shutdown);
        }
    }

    pub(crate) struct PtyIoActor;

    impl PtyIoActor {
        pub(crate) fn spawn(config: PtyIoActorConfig) -> std::io::Result<PtyIoActorHandle> {
            let PtyIoActorConfig {
                pane_id,
                master,
                initially_quiesced,
                mut on_read,
                on_reader_exit,
            } = config;

            let mut reader = master
                .try_clone_reader()
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            let mut writer = master
                .take_writer()
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            let (data_tx, mut data_rx) = mpsc::channel::<PtyIoDataCommand>(1024);
            let (control_tx, control_rx) = std_mpsc::channel::<PtyIoControlCommand>();
            let (write_tx, write_rx) = std_mpsc::channel::<PtyIoWriteCommand>();
            let response_order = Arc::new(Mutex::new(()));
            let accepting = Arc::new(Mutex::new(InputAcceptance {
                accepting: !initially_quiesced,
                enter_completion: None,
            }));
            let latest_write_seq = Arc::new(super::AtomicU64::new(0));

            {
                let latest_write_seq = Arc::clone(&latest_write_seq);
                crate::thread_spawn::spawn_named("herdr-pty-writer", move || {
                    super::sync_writer::run_writer_with_seq(
                        &mut writer,
                        write_rx,
                        Some(&latest_write_seq),
                    );
                    debug!(pane_id, "windows pty writer thread exiting");
                })?;
            }

            {
                let write_tx = write_tx.clone();
                let accepting = Arc::clone(&accepting);
                tokio::spawn(async move {
                    run_input_forwarder(&mut data_rx, write_tx, accepting).await;
                    debug!(pane_id, "windows pty input task exiting");
                });
            }

            {
                let write_tx = write_tx.clone();
                let response_order = Arc::clone(&response_order);
                let accepting = Arc::clone(&accepting);
                crate::thread_spawn::spawn_named("herdr-pty-reader", move || {
                    let mut buf = [0u8; 8192];
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let _order = response_order
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                let result = on_read(&buf[..n]);
                                if result.terminal_responses.into_iter().any(|response| {
                                    write_tx
                                        .send(PtyIoWriteCommand::Write {
                                            bytes: response,
                                            is_user_input: false,
                                            on_first_byte_written: None,
                                        })
                                        .is_err()
                                }) {
                                    break;
                                }
                            }
                            Err(err) => {
                                debug!(pane_id, err = %err, "windows pty reader failed");
                                break;
                            }
                        }
                    }
                    accepting
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .accepting = false;
                    if let Some(on_reader_exit) = on_reader_exit {
                        on_reader_exit();
                    }
                    debug!(pane_id, "windows pty reader thread exiting");
                })?;
            }

            {
                let write_tx = write_tx.clone();
                crate::thread_spawn::spawn_named("herdr-pty-control", move || {
                    for command in control_rx {
                        match command {
                            PtyIoControlCommand::Resize(request) => {
                                let size = request.resize;
                                if let Err(err) = master.resize(PtySize {
                                    rows: size.rows,
                                    cols: size.cols,
                                    pixel_width: size.cell_width_px.min(u16::MAX as u32) as u16,
                                    pixel_height: size.cell_height_px.min(u16::MAX as u32) as u16,
                                }) {
                                    warn!(pane_id, err = %err, "windows pty resize failed");
                                }
                                if request.terminal_responses.into_iter().any(|response| {
                                    write_tx
                                        .send(PtyIoWriteCommand::Write {
                                            bytes: response,
                                            is_user_input: false,
                                            on_first_byte_written: None,
                                        })
                                        .is_err()
                                }) {
                                    break;
                                }
                            }
                            PtyIoControlCommand::Shutdown => break,
                        }
                    }
                    debug!(pane_id, "windows pty control thread exiting");
                })?;
            }

            Ok(PtyIoActorHandle {
                data_tx,
                control_tx,
                write_tx,
                response_order,
                accepting,
                latest_write_seq,
            })
        }
    }

    async fn run_input_forwarder(
        data_rx: &mut mpsc::Receiver<PtyIoDataCommand>,
        write_tx: std_mpsc::Sender<PtyIoWriteCommand>,
        accepting: Arc<Mutex<InputAcceptance>>,
    ) {
        while let Some(command) = data_rx.recv().await {
            match command {
                PtyIoDataCommand::WriteUserInput {
                    bytes,
                    on_first_byte_written,
                } => {
                    if write_tx
                        .send(PtyIoWriteCommand::Write {
                            bytes,
                            is_user_input: true,
                            on_first_byte_written,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                PtyIoDataCommand::WriteTerminalEvent(bytes) => {
                    if !bytes.is_empty()
                        && write_tx
                            .send(PtyIoWriteCommand::Write {
                                bytes,
                                is_user_input: false,
                                on_first_byte_written: None,
                            })
                            .is_err()
                    {
                        break;
                    }
                }
                PtyIoDataCommand::SubmitUserInput {
                    text,
                    enter,
                    delay,
                    deadline,
                    reply,
                    mut guard,
                } => {
                    let before_text = guard.as_mut().and_then(|g| g.before_text.take());
                    let on_first_byte = guard.as_mut().and_then(|g| g.on_first_byte_written.take());
                    let ack = if deadline.is_some_and(|deadline| {
                        deadline.saturating_duration_since(Instant::now()) <= delay
                    }) {
                        SubmissionAck::unwritten(super::input_submission_timed_out())
                    } else {
                        let text_deadline =
                            deadline.and_then(|deadline| deadline.checked_sub(delay));
                        let text_ack = write_submission_part(
                            &write_tx,
                            text,
                            text_deadline,
                            before_text,
                            on_first_byte,
                            true,
                            None,
                        )
                        .await;
                        let text_written = text_ack.written;
                        let write_seq = text_ack.write_seq;
                        if let Err(err) = text_ack.result {
                            SubmissionAck {
                                text_written,
                                write_seq,
                                result: Err(err),
                            }
                        } else if enter.is_empty() && delay.is_zero() {
                            SubmissionAck {
                                text_written,
                                write_seq,
                                result: Ok(()),
                            }
                        } else {
                            // A started text write is committed. Finish Enter even if the caller
                            // stops waiting so a timeout cannot leave a partial prompt.
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let enter_result = if !accepting
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .accepting
                            {
                                Err(pty_actor_closed())
                            } else if guard
                                .as_ref()
                                .is_some_and(|guard| !(guard.occupant_unchanged)())
                            {
                                tracing::warn!(
                                    event = "pty.submission.withheld",
                                    subsystem = "pty",
                                    "delayed PTY input withheld: pane occupant changed during the submit delay"
                                );
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::Interrupted,
                                    "pane occupant changed before prompt submission",
                                ))
                            } else if enter.is_empty() {
                                Ok(())
                            } else {
                                // Recheck the Enter guard at the writer boundary,
                                // right before the first Enter byte: writes queued
                                // ahead of Enter can outlast the check above.
                                let enter_guard = guard
                                    .as_ref()
                                    .map(|guard| Arc::clone(&guard.occupant_unchanged));
                                let written = write_submission_part(
                                    &write_tx,
                                    enter,
                                    None,
                                    enter_guard,
                                    None,
                                    false,
                                    Some(&accepting),
                                )
                                .await
                                .result
                                .map_err(|err| {
                                    if err.kind() == super::SUBMISSION_TEXT_UNWRITTEN {
                                        tracing::warn!(
                                            event = "pty.submission.withheld",
                                            subsystem = "pty",
                                            "delayed PTY input withheld: Enter guard failed at the writer boundary"
                                        );
                                        std::io::Error::new(
                                            std::io::ErrorKind::Interrupted,
                                            "pane occupant changed before prompt submission",
                                        )
                                    } else {
                                        err
                                    }
                                });
                                if written.is_ok() {
                                    if let Some(watch) =
                                        guard.as_ref().and_then(|guard| guard.watch.as_ref())
                                    {
                                        watch
                                            .submitted
                                            .store(true, std::sync::atomic::Ordering::SeqCst);
                                    }
                                }
                                written
                            };
                            SubmissionAck {
                                text_written,
                                write_seq,
                                result: enter_result,
                            }
                        }
                    };
                    if ack.result.is_err() {
                        if let Some(watch) = guard.as_ref().and_then(|guard| guard.watch.as_ref()) {
                            watch
                                .abandoned
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    let failed = ack.result.as_ref().is_err_and(|err| {
                        let withheld =
                            err.kind() == super::SUBMISSION_TEXT_UNWRITTEN && !ack.text_written;
                        !matches!(
                            err.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted
                        ) && !withheld
                    });
                    let _ = reply.send(ack);
                    if failed {
                        break;
                    }
                }
            }
        }
    }

    async fn write_submission_part(
        write_tx: &std_mpsc::Sender<PtyIoWriteCommand>,
        bytes: Bytes,
        deadline: Option<Instant>,
        before_write: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        on_first_byte_written: Option<Box<dyn FnOnce(u64, u64) + Send>>,
        is_text: bool,
        accepting: Option<&Arc<Mutex<InputAcceptance>>>,
    ) -> SubmissionPartAck {
        let completion = {
            let (reply, completion) = oneshot::channel();
            let mut accepting = accepting.map(|accepting| {
                accepting
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
            });
            let enter_completion = if let Some(accepting) = accepting.as_mut() {
                if !accepting.accepting {
                    return SubmissionPartAck {
                        written: false,
                        write_seq: None,
                        result: Err(pty_actor_closed()),
                    };
                }
                let (done, completion) = std_mpsc::channel();
                accepting.enter_completion = Some(completion);
                Some(done)
            } else {
                None
            };
            if write_tx
                .send(PtyIoWriteCommand::SubmissionPart {
                    bytes,
                    deadline,
                    before_write,
                    on_first_byte_written,
                    is_text,
                    reply,
                    enter_completion,
                })
                .is_err()
            {
                return SubmissionPartAck {
                    written: false,
                    write_seq: None,
                    result: Err(pty_actor_closed()),
                };
            }
            completion
        };
        completion.await.unwrap_or_else(|_| SubmissionPartAck {
            written: false,
            write_seq: None,
            result: Err(pty_actor_closed()),
        })
    }

    fn pty_actor_closed() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty actor closed")
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;

        fn input_acceptance(accepting: bool) -> Arc<Mutex<InputAcceptance>> {
            Arc::new(Mutex::new(InputAcceptance {
                accepting,
                enter_completion: None,
            }))
        }

        fn test_runtime() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        }

        async fn next_write_command(
            receiver: &std_mpsc::Receiver<PtyIoWriteCommand>,
        ) -> PtyIoWriteCommand {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match receiver.try_recv() {
                        Ok(command) => return command,
                        Err(std_mpsc::TryRecvError::Empty) => tokio::task::yield_now().await,
                        Err(err) => panic!("writer disconnected: {err}"),
                    }
                }
            })
            .await
            .expect("async forwarder queues writer command")
        }

        struct RecordingWriter {
            writes: Vec<(Vec<u8>, Instant)>,
            flushes: Vec<Instant>,
            fail_after: Option<usize>,
            flushed: std_mpsc::Sender<()>,
        }

        impl Write for RecordingWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.fail_after == Some(self.writes.len()) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "writer closed",
                    ));
                }
                self.writes.push((bytes.to_vec(), Instant::now()));
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.flushes.push(Instant::now());
                let _ = self.flushed.send(());
                Ok(())
            }
        }

        fn run_recorded_submission(
            fail_after: Option<usize>,
            delay: Duration,
            deadline: Option<Instant>,
            during_delay: impl FnOnce(
                &std_mpsc::Sender<PtyIoWriteCommand>,
                &Arc<Mutex<InputAcceptance>>,
            ),
        ) -> (RecordingWriter, SubmissionAck) {
            let (flushed_tx, flushed_rx) = std_mpsc::channel();
            let mut writer = RecordingWriter {
                writes: Vec::new(),
                flushes: Vec::new(),
                fail_after,
                flushed: flushed_tx,
            };
            let (data_tx, mut data_rx) = mpsc::channel(2);
            let (write_tx, write_rx) = std_mpsc::channel();
            let (reply_tx, reply_rx) = std_mpsc::channel();
            let accepting = input_acceptance(true);
            data_tx
                .try_send(PtyIoDataCommand::SubmitUserInput {
                    text: Bytes::from_static(b"prompt"),
                    enter: Bytes::from_static(b"\r"),
                    delay,
                    deadline,
                    guard: None,
                    reply: reply_tx,
                })
                .unwrap();
            data_tx
                .try_send(PtyIoDataCommand::WriteUserInput {
                    bytes: Bytes::from_static(b"user"),
                    on_first_byte_written: None,
                })
                .unwrap();
            let writer_thread = std::thread::spawn(move || {
                run_writer(&mut writer, write_rx);
                writer
            });
            let input_write_tx = write_tx.clone();
            let input_accepting = Arc::clone(&accepting);
            let runtime = test_runtime();
            let input_task = runtime.spawn(async move {
                run_input_forwarder(&mut data_rx, input_write_tx, input_accepting).await
            });
            flushed_rx.recv().expect("prompt was flushed");
            during_delay(&write_tx, &accepting);
            let result = reply_rx.recv().expect("writer reports submission");
            drop(data_tx);
            runtime.block_on(input_task).expect("input task joins");
            drop(write_tx);
            (writer_thread.join().expect("writer thread joins"), result)
        }

        #[test]
        fn submission_sequences_user_input_but_allows_terminal_responses() {
            let delay = Duration::from_millis(30);
            let (writer, result) = run_recorded_submission(None, delay, None, |write_tx, _| {
                write_tx
                    .send(PtyIoWriteCommand::Write {
                        bytes: Bytes::from_static(b"response"),
                        is_user_input: false,
                        on_first_byte_written: None,
                    })
                    .unwrap();
            });
            result.result.expect("submission succeeds");
            assert!(result.text_written);
            assert!(result.write_seq.is_some());

            assert_eq!(writer.writes[0].0, b"prompt");
            assert_eq!(writer.writes[1].0, b"response");
            assert_eq!(writer.writes[2].0, b"\r");
            assert_eq!(writer.writes[3].0, b"user");
            assert!(writer.writes[2].1.duration_since(writer.flushes[0]) >= delay);
        }

        #[test]
        fn submission_returns_enter_write_failure() {
            let (_writer, result) =
                run_recorded_submission(Some(1), Duration::ZERO, None, |_, _| {});
            let err = result.result.expect_err("enter failure reaches caller");
            assert!(result.text_written);

            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        }

        #[test]
        fn shutdown_during_submission_delay_cancels_enter() {
            let (writer, result) =
                run_recorded_submission(None, Duration::from_millis(30), None, |_, accepting| {
                    accepting.lock().unwrap().accepting = false;
                });
            let err = result.result.expect_err("shutdown cancels enter");
            assert!(result.text_written);
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert_eq!(
                writer
                    .writes
                    .iter()
                    .map(|write| write.0.as_slice())
                    .collect::<Vec<_>>(),
                vec![b"prompt"]
            );
        }

        #[test]
        fn withheld_submission_keeps_forwarding_later_input() {
            let (flushed_tx, _flushed_rx) = std_mpsc::channel();
            let mut writer = RecordingWriter {
                writes: Vec::new(),
                flushes: Vec::new(),
                fail_after: None,
                flushed: flushed_tx,
            };
            let (data_tx, mut data_rx) = mpsc::channel(2);
            let (write_tx, write_rx) = std_mpsc::channel();
            let (reply_tx, reply_rx) = std_mpsc::channel();
            let watch = Arc::new(crate::terminal::PromptSubmitWatch::default());
            let accepting = input_acceptance(true);
            data_tx
                .try_send(PtyIoDataCommand::SubmitUserInput {
                    text: Bytes::from_static(b"prompt"),
                    enter: Bytes::from_static(b"\r"),
                    delay: Duration::ZERO,
                    deadline: None,
                    guard: Some(SubmissionGuard {
                        before_text: None,
                        on_first_byte_written: None,
                        occupant_unchanged: Arc::new(|| false),
                        watch: Some(Arc::clone(&watch)),
                    }),
                    reply: reply_tx,
                })
                .unwrap();
            data_tx
                .try_send(PtyIoDataCommand::WriteUserInput {
                    bytes: Bytes::from_static(b"user"),
                    on_first_byte_written: None,
                })
                .unwrap();

            let writer_thread = std::thread::spawn(move || {
                run_writer(&mut writer, write_rx);
                writer
            });
            let input_write_tx = write_tx.clone();
            let runtime = test_runtime();
            let input_task = runtime.spawn(async move {
                run_input_forwarder(&mut data_rx, input_write_tx, accepting).await
            });
            let ack = reply_rx.recv().unwrap();
            assert!(ack.text_written);
            let err = ack.result.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
            assert!(watch.abandoned.load(std::sync::atomic::Ordering::SeqCst));

            drop(data_tx);
            runtime.block_on(input_task).unwrap();
            drop(write_tx);
            let writer = writer_thread.join().unwrap();
            assert_eq!(
                writer
                    .writes
                    .iter()
                    .map(|write| write.0.as_slice())
                    .collect::<Vec<_>>(),
                vec![b"prompt".as_slice(), b"user".as_slice()]
            );
        }

        #[test]
        fn windows_expired_queued_submission_is_not_written() {
            let (flushed_tx, _flushed_rx) = std_mpsc::channel();
            let mut writer = RecordingWriter {
                writes: Vec::new(),
                flushes: Vec::new(),
                fail_after: None,
                flushed: flushed_tx,
            };
            let (data_tx, mut data_rx) = mpsc::channel(2);
            let (write_tx, write_rx) = std_mpsc::channel();
            let (first_reply_tx, first_reply_rx) = std_mpsc::channel();
            let (expired_reply_tx, expired_reply_rx) = std_mpsc::channel();
            let accepting = input_acceptance(true);
            data_tx
                .try_send(PtyIoDataCommand::SubmitUserInput {
                    text: Bytes::from_static(b"first"),
                    enter: Bytes::from_static(b"\r"),
                    delay: Duration::from_millis(30),
                    deadline: None,
                    guard: None,
                    reply: first_reply_tx,
                })
                .unwrap();
            data_tx
                .try_send(PtyIoDataCommand::SubmitUserInput {
                    text: Bytes::from_static(b"expired"),
                    enter: Bytes::from_static(b"\r"),
                    delay: Duration::ZERO,
                    deadline: Some(Instant::now() + Duration::from_millis(10)),
                    guard: None,
                    reply: expired_reply_tx,
                })
                .unwrap();

            let writer_thread = std::thread::spawn(move || {
                run_writer(&mut writer, write_rx);
                writer
            });
            let input_write_tx = write_tx.clone();
            let runtime = test_runtime();
            let input_task = runtime.spawn(async move {
                run_input_forwarder(&mut data_rx, input_write_tx, accepting).await
            });
            first_reply_rx.recv().unwrap().result.unwrap();
            let expired_ack = expired_reply_rx.recv().unwrap();
            assert!(!expired_ack.text_written);
            assert!(expired_ack.write_seq.is_none());
            let err = expired_ack.result.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

            drop(data_tx);
            runtime.block_on(input_task).unwrap();
            drop(write_tx);
            let writer = writer_thread.join().unwrap();
            assert_eq!(
                writer
                    .writes
                    .iter()
                    .map(|write| write.0.as_slice())
                    .collect::<Vec<_>>(),
                vec![b"first".as_slice(), b"\r".as_slice()]
            );
        }

        struct ChunkedWriter {
            bytes: Vec<u8>,
            flushes: usize,
            max_chunk: usize,
        }

        impl Write for ChunkedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let written = bytes.len().min(self.max_chunk);
                self.bytes.extend_from_slice(&bytes[..written]);
                Ok(written)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }

        fn test_handle(
            data_tx: mpsc::Sender<PtyIoDataCommand>,
            accepting: Arc<Mutex<InputAcceptance>>,
        ) -> PtyIoActorHandle {
            let (control_tx, _control_rx) = std_mpsc::channel();
            let (write_tx, _write_rx) = std_mpsc::channel();
            PtyIoActorHandle {
                data_tx,
                control_tx,
                write_tx,
                response_order: Arc::new(Mutex::new(())),
                accepting,
                latest_write_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            }
        }

        /// A ConPTY writer may accept fewer bytes than offered. Acknowledging before
        /// the tail is written would report a prompt as delivered while part of it
        /// never reached the child.
        #[test]
        fn submission_part_completes_partial_writes_before_acknowledging() {
            let mut writer = ChunkedWriter {
                bytes: Vec::new(),
                flushes: 0,
                max_chunk: 3,
            };
            let (write_tx, write_rx) = std_mpsc::channel();
            let (reply, mut completion) = oneshot::channel();
            write_tx
                .send(PtyIoWriteCommand::SubmissionPart {
                    bytes: Bytes::from_static(b"complete partial batch"),
                    deadline: None,
                    before_write: None,
                    on_first_byte_written: None,
                    is_text: true,
                    reply,
                    enter_completion: None,
                })
                .unwrap();
            drop(write_tx);

            run_writer(&mut writer, write_rx);

            let ack = completion
                .try_recv()
                .expect("the writer reports the submission part");
            assert!(ack.written);
            assert!(ack.write_seq.is_some());
            ack.result
                .expect("partial writes complete before acknowledgement");
            assert_eq!(writer.bytes, b"complete partial batch");
            assert_eq!(writer.flushes, 1);
        }

        /// Refusing a submission must be observable: a dropped submission would leave
        /// text stranded in a composer after the caller was told it was accepted.
        #[test]
        fn queued_submission_reports_backpressure_and_a_closed_actor() {
            let (data_tx, _data_rx) = mpsc::channel(1);
            let accepting = input_acceptance(true);
            let handle = test_handle(data_tx, Arc::clone(&accepting));
            handle
                .queue_user_input_submission_guarded(
                    Bytes::from_static(b"first"),
                    Bytes::from_static(b"\r"),
                    Duration::ZERO,
                    None,
                    None,
                )
                .expect("the first submission is queued");

            let full = handle
                .queue_user_input_submission_guarded(
                    Bytes::from_static(b"second"),
                    Bytes::from_static(b"\r"),
                    Duration::ZERO,
                    None,
                    None,
                )
                .expect_err("a full input queue must not silently drop a submission");
            assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);

            let (closed_tx, closed_rx) = mpsc::channel(1);
            drop(closed_rx);
            let closed = test_handle(closed_tx, accepting)
                .queue_user_input_submission_guarded(
                    Bytes::from_static(b"prompt"),
                    Bytes::from_static(b"\r"),
                    Duration::ZERO,
                    None,
                    None,
                )
                .expect_err("an exited actor must reject a queued submission");
            assert_eq!(closed.kind(), std::io::ErrorKind::BrokenPipe);
        }

        #[tokio::test]
        async fn abandoned_committed_submission_finishes_without_blocking_executor() {
            let (data_tx, mut data_rx) = mpsc::channel(2);
            let (write_tx, write_rx) = std_mpsc::channel();
            let (reply_tx, reply_rx) = std_mpsc::channel();
            let deadline = Instant::now() + Duration::from_millis(50);
            data_tx
                .try_send(PtyIoDataCommand::SubmitUserInput {
                    text: Bytes::from_static(b"committed"),
                    enter: Bytes::from_static(b"\r"),
                    delay: Duration::from_millis(20),
                    deadline: Some(deadline),
                    guard: None,
                    reply: reply_tx,
                })
                .unwrap();
            data_tx
                .try_send(PtyIoDataCommand::WriteUserInput {
                    bytes: Bytes::from_static(b"after"),
                    on_first_byte_written: None,
                })
                .unwrap();
            drop(data_tx);
            let forwarder = tokio::spawn(async move {
                run_input_forwarder(&mut data_rx, write_tx, input_acceptance(true)).await
            });

            let PtyIoWriteCommand::SubmissionPart { bytes, reply, .. } =
                next_write_command(&write_rx).await
            else {
                panic!("text must be first");
            };
            assert_eq!(bytes, b"committed".as_slice());
            assert!(reply_rx.try_recv().is_err(), "completion waits for flush");
            // A text write can finish after the caller's deadline. Its acknowledgement
            // must still be consumed, and Enter must follow even after the caller leaves.
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            drop(reply_rx);
            reply
                .send(SubmissionPartAck {
                    written: true,
                    write_seq: Some(1),
                    result: Ok(()),
                })
                .unwrap();
            let PtyIoWriteCommand::SubmissionPart {
                bytes,
                deadline,
                reply,
                enter_completion,
                ..
            } = next_write_command(&write_rx).await
            else {
                panic!("queued user input cannot overtake Enter");
            };
            assert_eq!(bytes, b"\r".as_slice());
            assert!(deadline.is_none(), "committed Enter cannot expire");
            assert!(
                write_rx.try_recv().is_err(),
                "user input waits for Enter flush"
            );
            drop(enter_completion);
            reply
                .send(SubmissionPartAck {
                    written: true,
                    write_seq: None,
                    result: Ok(()),
                })
                .unwrap();
            forwarder.await.unwrap();
            let PtyIoWriteCommand::Write { bytes, .. } = write_rx.try_recv().unwrap() else {
                panic!("ordinary user input follows Enter");
            };
            assert_eq!(bytes, b"after".as_slice());
        }

        #[test]
        fn shutdown_gives_queued_enter_a_bounded_grace() {
            for outcome in ["flushed", "failed", "disconnected", "stalled"] {
                let runtime = test_runtime();
                let accepting = input_acceptance(true);
                let (data_tx, _data_rx) = mpsc::channel(1);
                let (control_tx, control_rx) = std_mpsc::channel();
                let (write_tx, write_rx) = std_mpsc::channel();
                let handle = PtyIoActorHandle {
                    data_tx,
                    control_tx,
                    write_tx: write_tx.clone(),
                    response_order: Arc::new(Mutex::new(())),
                    accepting: Arc::clone(&accepting),
                    latest_write_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                };
                let input_accepting = Arc::clone(&accepting);
                let input_task = runtime.spawn(async move {
                    write_submission_part(
                        &write_tx,
                        Bytes::from_static(b"\r"),
                        None,
                        None,
                        None,
                        false,
                        Some(&input_accepting),
                    )
                    .await
                    .result
                });
                let command = write_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                let (shutdown_done_tx, shutdown_done_rx) = std_mpsc::channel();
                let shutdown = std::thread::spawn(move || {
                    handle.shutdown();
                    shutdown_done_tx.send(()).unwrap();
                });
                if outcome == "stalled" {
                    // Keep the queued Enter and its completion sender alive until
                    // shutdown returns, as a blocked pipe writer would do.
                    let result = shutdown_done_rx.recv_timeout(Duration::from_secs(2));
                    drop(command);
                    shutdown.join().unwrap();
                    assert!(result.is_ok(), "stalled Enter cannot prevent teardown");
                    assert!(matches!(
                        control_rx.try_recv(),
                        Ok(PtyIoControlCommand::Shutdown)
                    ));
                    assert!(!accepting.lock().unwrap().accepting);
                    assert!(runtime.block_on(input_task).unwrap().is_err());
                    continue;
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                while accepting.try_lock().is_ok() {
                    assert!(Instant::now() < deadline, "shutdown takes acceptance lock");
                    std::thread::yield_now();
                }
                assert!(
                    shutdown_done_rx.try_recv().is_err(),
                    "shutdown waits for Enter"
                );
                assert!(
                    control_rx.try_recv().is_err(),
                    "master stays open until Enter finishes"
                );

                let (flushed_tx, _flushed_rx) = std_mpsc::channel();
                let mut writer = RecordingWriter {
                    writes: vec![],
                    flushes: vec![],
                    fail_after: (outcome == "failed").then_some(0),
                    flushed: flushed_tx,
                };
                // Shutdown cannot rely on the async receiver running. Writer completion,
                // write failure, and discarded queued commands must all release it.
                if outcome == "disconnected" {
                    drop(command);
                } else {
                    let (writer_tx, writer_rx) = std_mpsc::channel();
                    writer_tx.send(command).unwrap();
                    drop(writer_tx);
                    run_writer(&mut writer, writer_rx);
                }
                shutdown_done_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap();
                shutdown.join().unwrap();
                let result = runtime.block_on(input_task).unwrap();
                assert_eq!(result.is_err(), outcome != "flushed");
                assert_eq!(writer.flushes.len(), usize::from(outcome == "flushed"));
                assert!(!accepting.lock().unwrap().accepting);
            }
        }

        #[tokio::test]
        async fn enter_rejects_quiesced_actor_and_failed_enqueue_releases_shutdown_wait() {
            let (write_tx, write_rx) = std_mpsc::channel();
            let accepting = input_acceptance(false);
            let error = write_submission_part(
                &write_tx,
                Bytes::from_static(b"\r"),
                None,
                None,
                None,
                false,
                Some(&accepting),
            )
            .await
            .result
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(write_rx.try_recv().is_err());
            accepting.lock().unwrap().accepting = true;
            drop(write_rx);
            let error = write_submission_part(
                &write_tx,
                Bytes::from_static(b"\r"),
                None,
                None,
                None,
                false,
                Some(&accepting),
            )
            .await
            .result
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            let completion = accepting.lock().unwrap().enter_completion.take().unwrap();
            assert!(matches!(
                completion.try_recv(),
                Err(std_mpsc::TryRecvError::Disconnected)
            ));
        }
    }
}

#[cfg(windows)]
pub(crate) use windows::*;
