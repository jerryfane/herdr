//! Persistent, ordered, client→daemon input channel (`pane.input.stream`).
//!
//! The write-side mirror of `pane.stream` (which is the persistent read
//! firehose). A client opens one held-open connection per attached pane and
//! writes newline-delimited input frames. A text frame (raw terminal bytes — the
//! client's keystroke stream) is dispatched as `pane.send_text` so control bytes
//! reach the PTY RAW; a frame carrying named `keys` is dispatched as
//! `pane.send_input` for its key encoding. Both inherit the composer/turn-abort
//! bookkeeping. (Routing text through `send_input` would bracketed-paste-wrap it
//! and break control keys under DECSET 2004 — see the dispatch in `serve_frames`.)
//!
//! This removes the per-keystroke remote process and connection setup that
//! dominates felt typing latency on the iPad hardware-keyboard path (issue #62):
//! keystrokes become socket writes on one long-lived ordered channel, which also
//! preserves order by construction.
//!
//! The line-framing read machinery lives in `stream_read`, shared with
//! `gram_upload_stream.rs`; only this channel's own byte cap and deadlines are
//! set here.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::api::input_registry::{DirectInputRegistry, DirectSendError, GuardedDirectSendError};
use crate::api::schema::{
    ErrorBody, ErrorResponse, Method, PaneInputStreamParams, PaneSendInputParams,
    PaneSendTextParams, Request, ResponseResult, SuccessResponse,
};
use crate::api::{ApiRequestSender, ApiStream};
use crate::ipc::is_connection_closed_error;

use super::stream_read::{
    begin_channel_reads, end_channel_reads, stream_is_running, LineReader,
    SMALL_LINE_READ_CHUNK_BYTES,
};
use super::{
    api_response_outcome, dispatch_to_app_with_timeout, write_json_line,
    write_json_line_allow_disconnect, write_text_line_allow_disconnect, APP_RESPONSE_TIMEOUT,
};

// A whole input frame (incl. JSON encoding of pasted text) is one line. Large
// pastes are split client-side; a frame past this cap is a protocol error.
const MAX_INPUT_FRAME_BYTES: usize = 1024 * 1024;
// Keystroke frames are tiny and near-instant to enqueue, but the channel is held
// open for a human's whole session, so idle waits between frames are unbounded by
// design — only a mid-frame stall (a partially written line) is deadlined.
const INPUT_FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const INPUT_FRAME_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// One inbound input frame. A text-only frame dispatches as `pane.send_text`
/// (raw bytes); a frame carrying named `keys` dispatches as `pane.send_input`.
#[derive(serde::Deserialize)]
struct InputFrame {
    seq: u64,
    #[serde(default)]
    text: String,
    #[serde(default)]
    keys: Vec<String>,
    /// When true, the server replies with an `{"seq":N,"ok":true}` line after the
    /// frame is accepted. Default false (fire-and-forget) — the real confirmation
    /// for a human is the echo on `pane.stream`.
    #[serde(default)]
    ack: bool,
}

#[derive(serde::Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
struct InputAck {
    seq: u64,
    ok: bool,
}

#[derive(serde::Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
struct InputFrameError {
    seq: u64,
    error: ErrorBody,
}

/// `fenced` is the caller's mount namespace when the caller is inside a pane
/// fence: the open and every frame then go through the own-pane check, so a
/// stream cannot outlive the caller's ownership of the pane.
#[allow(clippy::too_many_arguments)]
pub(super) fn serve(
    mut stream: ApiStream,
    request_id: String,
    params: PaneInputStreamParams,
    fenced: Option<u64>,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    direct_input: Option<&Arc<DirectInputRegistry>>,
) -> std::io::Result<()> {
    serve_with_open_timeout(
        &mut stream,
        request_id,
        params,
        fenced,
        api_tx,
        running,
        APP_RESPONSE_TIMEOUT,
        None,
        direct_input,
    )
}

/// The owner gate's check on a live input stream: the line that ends it, or
/// `None` while it may go on. With `true` it checks everything now; with
/// `false` (the read loop's idle wakes) it may throttle its slower checks.
pub(super) type StreamGuard<'a> = &'a mut dyn FnMut(bool) -> Option<String>;

/// [`serve`] for the owner gate: `guard` is asked, on the thread that reads
/// the stream, on every wake of the frame read (about every 100 ms while
/// idle) and in full before every frame is written. When it returns a line,
/// that line is sent and the stream ends, so a removed, expired or narrowed
/// grant cannot type another key. Unix only, like the owner gate.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(super) fn serve_guarded(
    stream: &mut ApiStream,
    request_id: String,
    params: PaneInputStreamParams,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    guard: StreamGuard<'_>,
    direct_input: Option<&Arc<DirectInputRegistry>>,
) -> std::io::Result<()> {
    serve_with_open_timeout(
        stream,
        request_id,
        params,
        None,
        api_tx,
        running,
        APP_RESPONSE_TIMEOUT,
        Some(guard),
        direct_input,
    )
}

/// Wrap a request for a fenced caller so the app checks it targets the caller's pane.
fn scoped(method: Method, fenced: Option<u64>) -> Method {
    match fenced {
        Some(mount_namespace) => Method::FenceScoped(crate::api::schema::FenceScopedParams {
            mount_namespace,
            method: Box::new(method),
        }),
        None => method,
    }
}

struct AttachmentReservation<'a> {
    registry: &'a DirectInputRegistry,
    id: u64,
    active: bool,
}

impl<'a> AttachmentReservation<'a> {
    fn new(registry: &'a DirectInputRegistry) -> Self {
        Self {
            registry,
            id: registry.reserve_attachment(),
            active: true,
        }
    }

    fn take(mut self) -> Option<Arc<crate::api::input_registry::DirectInputTarget>> {
        self.active = false;
        self.registry.take_attachment(self.id)
    }
}

impl Drop for AttachmentReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            self.registry.remove_attachment(self.id);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_with_open_timeout(
    stream: &mut ApiStream,
    request_id: String,
    mut params: PaneInputStreamParams,
    fenced: Option<u64>,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    open_timeout: Duration,
    guard: Option<StreamGuard<'_>>,
    direct_input: Option<&Arc<DirectInputRegistry>>,
) -> std::io::Result<()> {
    let input_source = params.input_source;
    let stream_active = Arc::new(AtomicBool::new(true));
    let attachment = if fenced.is_none() {
        direct_input.map(|registry| AttachmentReservation::new(registry))
    } else {
        None
    };
    params.stream_attachment_id = attachment.as_ref().map(|reservation| reservation.id);

    // Open handshake: validate the pane exists (and reject an unknown pane) before
    // upgrading the connection into a held-open frame loop.
    // For a fenced caller the open also checks that the pane is the caller's own.
    let open_method = scoped(Method::PaneInputStreamOpen(params), fenced);
    let open_response = dispatch_to_app_with_timeout(
        Request {
            id: request_id.clone(),
            method: open_method,
        },
        api_tx,
        Some(open_timeout),
    );
    if api_response_outcome(&open_response) != "ok" {
        drop(attachment);
        stream_active.store(false, Ordering::Release);
        return write_text_line_allow_disconnect(stream, &open_response);
    }

    let resolved_pane_id = match serde_json::from_str::<SuccessResponse>(&open_response) {
        Ok(SuccessResponse {
            result: ResponseResult::PaneInputStreamOpened { pane_id },
            ..
        }) => pane_id,
        _ => {
            drop(attachment);
            stream_active.store(false, Ordering::Release);
            return write_json_line_allow_disconnect(
                stream,
                &ErrorResponse {
                    id: request_id,
                    error: ErrorBody {
                        code: "internal_error".into(),
                        message:
                            "pane.input.stream open handshake did not return a resolved pane_id"
                                .into(),
                    },
                },
            );
        }
    };
    let direct_target = attachment.and_then(AttachmentReservation::take);

    if let Err(err) = write_json_line(
        stream,
        &SuccessResponse {
            id: request_id.clone(),
            result: ResponseResult::Ok {},
        },
    ) {
        stream_active.store(false, Ordering::Release);
        if is_connection_closed_error(&err) {
            return Ok(());
        }
        return Err(err);
    }

    let result = serve_frames(
        stream,
        &request_id,
        &resolved_pane_id,
        input_source,
        fenced,
        api_tx,
        running,
        &stream_active,
        guard,
        direct_target,
        direct_input,
    );
    stream_active.store(false, Ordering::Release);
    result
}

#[allow(clippy::too_many_arguments)]
fn serve_frames(
    stream: &mut ApiStream,
    request_id: &str,
    pane_id: &str,
    input_source: Option<crate::api::schema::InputSource>,
    fenced: Option<u64>,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    stream_active: &Arc<AtomicBool>,
    mut guard: Option<StreamGuard<'_>>,
    mut direct_target: Option<Arc<crate::api::input_registry::DirectInputTarget>>,
    direct_input: Option<&Arc<DirectInputRegistry>>,
) -> std::io::Result<()> {
    let read_mode = begin_channel_reads(stream)?;
    let result = serve_frames_buffered(
        stream,
        read_mode,
        request_id,
        pane_id,
        input_source,
        fenced,
        api_tx,
        running,
        stream_active,
        &mut guard,
        &mut direct_target,
        direct_input,
    );
    end_channel_reads(stream, read_mode);
    result
}

#[allow(clippy::too_many_arguments)]
fn serve_frames_buffered(
    stream: &mut ApiStream,
    read_mode: super::stream_read::ChannelReadMode,
    request_id: &str,
    pane_id: &str,
    input_source: Option<crate::api::schema::InputSource>,
    fenced: Option<u64>,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    stream_active: &Arc<AtomicBool>,
    guard: &mut Option<StreamGuard<'_>>,
    direct_target: &mut Option<Arc<crate::api::input_registry::DirectInputTarget>>,
    direct_input: Option<&Arc<DirectInputRegistry>>,
) -> std::io::Result<()> {
    let mut reader = LineReader::with_chunk_size(SMALL_LINE_READ_CHUNK_BYTES);
    let mut last_seq: Option<u64> = None;
    let mut target_terminal_id = direct_target
        .as_ref()
        .map(|target| target.terminal_id().clone());
    while stream_is_running(running, stream_active) {
        let mut ended = None;
        let read = reader.read_line_guarded(
            stream,
            read_mode,
            running,
            stream_active,
            MAX_INPUT_FRAME_BYTES,
            INPUT_FRAME_IDLE_TIMEOUT,
            INPUT_FRAME_TOTAL_TIMEOUT,
            None,
            "input frame",
            &mut || {
                ended = guard.as_mut().and_then(|guard| guard(false));
                ended.is_none()
            },
        )?;
        if let Some(line) = ended {
            return write_text_line_allow_disconnect(stream, &line);
        }
        let Some(line) = read else {
            return Ok(());
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let frame = match serde_json::from_str::<InputFrame>(line) {
            Ok(frame) => frame,
            Err(err) => {
                write_json_line_allow_disconnect(
                    stream,
                    &ErrorResponse {
                        id: request_id.to_string(),
                        error: ErrorBody {
                            code: "invalid_frame".into(),
                            message: format!("invalid input frame: {err}"),
                        },
                    },
                )?;
                return Ok(());
            }
        };

        // Strictly increasing seq is a cheap ordering tripwire: a gap, a repeat,
        // or a decrease means a client bug or a reordered channel — fail loudly.
        if last_seq.is_some_and(|prev| frame.seq <= prev) {
            write_json_line_allow_disconnect(
                stream,
                &InputFrameError {
                    seq: frame.seq,
                    error: ErrorBody {
                        code: "invalid_sequence".into(),
                        message: "seq must be strictly increasing".into(),
                    },
                },
            )?;
            return Ok(());
        }
        last_seq = Some(frame.seq);

        let ack = frame.ack;
        let seq = frame.seq;

        // Direct fast path: unfenced raw text frames push straight to the pane's
        // PTY actor without waiting on the single-threaded HeadlessServer loop.
        // `send_text_guarded` runs the full grant check once before the initial
        // enqueue attempt and again before every backpressured retry, avoiding a
        // duplicate check on every raw frame while still ensuring a revoked or
        // narrowed grant can never outlive its authorization.
        if frame.keys.is_empty() && fenced.is_none() {
            if let Some(target) = direct_target.as_ref().filter(|target| target.is_alive()) {
                let mut retry_guard = || guard.as_mut().and_then(|check| check(true));
                match target.send_text_guarded(
                    &frame.text,
                    input_source,
                    Some(running),
                    Some(stream_active),
                    Some(&mut retry_guard),
                ) {
                    Ok(()) => {
                        if ack {
                            write_json_line_allow_disconnect(stream, &InputAck { seq, ok: true })?;
                        }
                        continue;
                    }
                    Err(GuardedDirectSendError::Guard(line)) => {
                        return write_text_line_allow_disconnect(stream, &line);
                    }
                    Err(GuardedDirectSendError::Send(DirectSendError::Cancelled)) => return Ok(()),
                    Err(GuardedDirectSendError::Send(DirectSendError::Full)) => {
                        write_json_line_allow_disconnect(
                            stream,
                            &InputFrameError {
                                seq,
                                error: ErrorBody {
                                    code: "pane_send_failed".into(),
                                    message: "pty input queue is full".into(),
                                },
                            },
                        )?;
                        return Ok(());
                    }
                    Err(GuardedDirectSendError::Send(DirectSendError::Closed)) => {
                        *direct_target = None;
                    }
                }
            } else if direct_target.is_some() {
                *direct_target = None;
            }
        }

        // In full, on this thread, before app dispatch (named-key frames,
        // fenced streams, or fallback after a closed direct target): a grant
        // removed a moment ago never gets this frame through.
        if let Some(line) = guard.as_mut().and_then(|guard| guard(true)) {
            return write_text_line_allow_disconnect(stream, &line);
        }

        // Raw terminal bytes (the client's keystroke stream) go through send_text
        // so control bytes — backspace, ctrl-c, shift+tab, arrows — reach the PTY
        // RAW. send_input would run them through encode_api_text, which
        // bracketed-paste-wraps (\x1b[200~…\x1b[201~) whenever the pane has DECSET
        // 2004 on (interactive shells, editors, Claude Code), turning a control
        // byte into inert paste content instead of a key action (issue #62). Only
        // frames that carry named `keys` need the send_input encoding path.
        let is_raw_text = frame.keys.is_empty();
        let method = if is_raw_text {
            Method::PaneSendText(PaneSendTextParams {
                pane_id: pane_id.to_string(),
                text: frame.text,
                input_source,
                bracketed: false,
            })
        } else {
            Method::PaneSendInput(PaneSendInputParams {
                pane_id: pane_id.to_string(),
                text: frame.text,
                keys: frame.keys,
                input_source,
            })
        };
        let response = dispatch_to_app_with_timeout(
            Request {
                id: format!("{request_id}:frame:{seq}"),
                method: scoped(method, fenced),
            },
            api_tx,
            Some(APP_RESPONSE_TIMEOUT),
        );

        if api_response_outcome(&response) == "ok" {
            if is_raw_text && fenced.is_none() && direct_target.is_none() {
                *direct_target = direct_input.and_then(|registry| {
                    target_terminal_id
                        .as_ref()
                        .and_then(|tid| registry.lookup_terminal(tid))
                        .or_else(|| registry.lookup_pane(pane_id))
                });
                if target_terminal_id.is_none() {
                    target_terminal_id = direct_target
                        .as_ref()
                        .map(|target| target.terminal_id().clone());
                }
            }
            if ack {
                write_json_line_allow_disconnect(stream, &InputAck { seq, ok: true })?;
            }
        } else {
            // A dispatch failure (pane gone, backpressure timeout, invalid key) is
            // terminal for the channel: surface it and close.
            let error = serde_json::from_str::<ErrorResponse>(&response)
                .map(|parsed| parsed.error)
                .unwrap_or_else(|_| ErrorBody {
                    code: "pane_send_failed".into(),
                    message: "input frame was not accepted".into(),
                });
            write_json_line_allow_disconnect(stream, &InputFrameError { seq, error })?;
            return Ok(());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    // The socket-driven tests and their helpers are unix-only; the frame-default test
    // runs everywhere.
    #[cfg(unix)]
    use crate::api::schema::{ErrorResponse, Method, ResponseResult, SuccessResponse};
    #[cfg(unix)]
    use crate::api::ApiRequestMessage;
    #[cfg(unix)]
    use crate::api::EventHub;
    #[cfg(unix)]
    use crate::ipc::LocalStream;
    #[cfg(unix)]
    use interprocess::local_socket::traits::{Listener as _, Stream as _};
    #[cfg(unix)]
    use std::io::{BufRead, BufReader, Write};
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use tokio::sync::mpsc;

    #[cfg(unix)]
    static NEXT_LOCAL_STREAM_ID: AtomicU64 = AtomicU64::new(1);

    #[cfg(unix)]
    fn local_stream_pair() -> (LocalStream, LocalStream, PathBuf) {
        let unique = format!(
            "hpi-{}-{}.sock",
            std::process::id(),
            NEXT_LOCAL_STREAM_ID.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        let listener = crate::ipc::bind_local_listener(&path).unwrap();
        let client = crate::ipc::connect_local_stream(&path).unwrap();
        let server = listener.accept().unwrap();
        (client, server, path)
    }

    #[cfg(unix)]
    fn read_response_line(stream: &mut LocalStream) -> String {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line
    }

    #[cfg(unix)]
    fn respond_ok(message: ApiRequestMessage) {
        let response = serde_json::to_string(&SuccessResponse {
            id: message.request.id,
            result: ResponseResult::Ok {},
        })
        .unwrap();
        message.respond_to.send(response).unwrap();
    }

    #[cfg(unix)]
    fn respond_opened(message: ApiRequestMessage, pane_id: &str) {
        let response = serde_json::to_string(&SuccessResponse {
            id: message.request.id,
            result: ResponseResult::PaneInputStreamOpened {
                pane_id: pane_id.into(),
            },
        })
        .unwrap();
        message.respond_to.send(response).unwrap();
    }

    #[cfg(unix)]
    fn respond_error(message: ApiRequestMessage, code: &str, msg: &str) {
        let response = serde_json::to_string(&ErrorResponse {
            id: message.request.id,
            error: ErrorBody {
                code: code.into(),
                message: msg.into(),
            },
        })
        .unwrap();
        message.respond_to.send(response).unwrap();
    }

    /// Drive the open handshake: write the open line, answer the app's
    /// `PaneInputStreamOpen` with ok, and consume the success ack line.
    #[cfg(unix)]
    fn open_ok(
        client: &mut LocalStream,
        api_rx: &mut mpsc::UnboundedReceiver<ApiRequestMessage>,
        pane_id: &str,
    ) {
        client
            .write_all(
                format!(
                    r#"{{"id":"in_1","method":"pane.input.stream","params":{{"pane_id":"{pane_id}"}}}}"#
                )
                .as_bytes(),
            )
            .unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();

        let open = api_rx.blocking_recv().unwrap();
        match &open.request.method {
            Method::PaneInputStreamOpen(params) => assert_eq!(params.pane_id, pane_id),
            other => panic!("unexpected open request: {other:?}"),
        }
        respond_opened(open, pane_id);

        let ack: SuccessResponse = serde_json::from_str(&read_response_line(client)).unwrap();
        assert_eq!(ack.id, "in_1");
        assert_eq!(ack.result, ResponseResult::Ok {});
    }

    #[cfg(unix)]
    #[test]
    fn dispatches_text_as_send_text_keys_as_send_input_with_sparse_acks() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let event_hub = EventHub::default();
        let server_thread = std::thread::spawn(move || {
            super::super::handle_connection(server, &api_tx, &event_hub, &server_running, None)
        });

        open_ok(&mut client, &mut api_rx, "pane_1");

        // Fire-and-forget TEXT frame: dispatched as pane.send_text (RAW bytes, so
        // control keys are NOT bracketed-paste-wrapped), no reply line.
        client.write_all(br#"{"seq":1,"text":"a"}"#).unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();
        let frame1 = api_rx.blocking_recv().unwrap();
        match &frame1.request.method {
            Method::PaneSendText(params) => {
                assert_eq!(params.pane_id, "pane_1");
                assert_eq!(params.text, "a");
            }
            other => panic!("unexpected frame request: {other:?}"),
        }
        respond_ok(frame1);

        // Acked frame: dispatched, then a `{seq, ok:true}` line comes back.
        client
            .write_all(br#"{"seq":2,"keys":["enter"],"ack":true}"#)
            .unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();
        let frame2 = api_rx.blocking_recv().unwrap();
        match &frame2.request.method {
            Method::PaneSendInput(params) => {
                assert_eq!(params.pane_id, "pane_1");
                assert!(params.text.is_empty());
                assert_eq!(params.keys, vec!["enter".to_string()]);
            }
            other => panic!("unexpected frame request: {other:?}"),
        }
        respond_ok(frame2);

        let ack: InputAck = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(ack.seq, 2);
        assert!(ack.ok);

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn reports_open_error_before_ack_for_unknown_pane() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let event_hub = EventHub::default();
        let server_thread = std::thread::spawn(move || {
            super::super::handle_connection(server, &api_tx, &event_hub, &server_running, None)
        });

        client
            .write_all(
                br#"{"id":"in_1","method":"pane.input.stream","params":{"pane_id":"ghost"}}"#,
            )
            .unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();

        let open = api_rx.blocking_recv().unwrap();
        respond_error(open, "pane_not_found", "no such pane");

        let err: ErrorResponse = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(err.id, "in_1");
        assert_eq!(err.error.code, "pane_not_found");

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_increasing_seq_and_closes() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let event_hub = EventHub::default();
        let server_thread = std::thread::spawn(move || {
            super::super::handle_connection(server, &api_tx, &event_hub, &server_running, None)
        });

        open_ok(&mut client, &mut api_rx, "pane_1");

        client.write_all(br#"{"seq":5,"text":"a"}"#).unwrap();
        client.write_all(b"\n").unwrap();
        client.write_all(br#"{"seq":5,"text":"b"}"#).unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();

        // First frame dispatches normally.
        respond_ok(api_rx.blocking_recv().unwrap());

        // Second frame repeats seq 5 -> rejected, channel closes.
        let err: InputFrameError = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(err.seq, 5);
        assert_eq!(err.error.code, "invalid_sequence");

        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
        assert!(
            api_rx.try_recv().is_err(),
            "no dispatch for the rejected frame"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_malformed_frame_and_closes() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let event_hub = EventHub::default();
        let server_thread = std::thread::spawn(move || {
            super::super::handle_connection(server, &api_tx, &event_hub, &server_running, None)
        });

        open_ok(&mut client, &mut api_rx, "pane_1");

        client.write_all(b"not a json frame\n").unwrap();
        client.flush().unwrap();

        let err: ErrorResponse = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(err.error.code, "invalid_frame");

        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
        assert!(
            api_rx.try_recv().is_err(),
            "no dispatch for the malformed frame"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fenced_stream_open_and_frames_are_own_pane_scoped_without_writing() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_thread = std::thread::spawn(move || {
            serve(
                ApiStream::Local(server),
                "in_1".into(),
                PaneInputStreamParams {
                    pane_id: "w1:p2".into(),
                    input_source: None,
                    stream_attachment_id: None,
                },
                Some(42),
                &api_tx,
                &server_running,
                None,
            )
        });

        // The open is the real open handshake, wrapped for the own-pane check; it
        // must not be a write to the pane.
        let open = api_rx.blocking_recv().unwrap();
        match &open.request.method {
            Method::FenceScoped(scoped) => {
                assert_eq!(scoped.mount_namespace, 42);
                assert!(
                    matches!(scoped.method.as_ref(), Method::PaneInputStreamOpen(p) if p.pane_id == "w1:p2"),
                    "{:?}",
                    scoped.method
                );
            }
            other => panic!("expected a scoped open, got {other:?}"),
        }
        respond_opened(open, "w1:p2");
        let _ack = read_response_line(&mut client);

        // Every frame is scoped too.
        client.write_all(br#"{"seq":1,"text":"ls"}"#).unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();
        let frame = api_rx.blocking_recv().unwrap();
        assert!(
            matches!(&frame.request.method, Method::FenceScoped(s) if s.mount_namespace == 42),
            "{:?}",
            frame.request.method
        );
        respond_ok(frame);

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[test]
    fn input_frame_defaults_are_send_input_compatible() {
        let frame: InputFrame = serde_json::from_str(r#"{"seq":7,"text":"x"}"#).unwrap();
        assert_eq!(frame.seq, 7);
        assert_eq!(frame.text, "x");
        assert!(frame.keys.is_empty());
        assert!(!frame.ack);

        let keys_only: InputFrame =
            serde_json::from_str(r#"{"seq":8,"keys":["ctrl+c"],"ack":true}"#).unwrap();
        assert_eq!(keys_only.seq, 8);
        assert!(keys_only.text.is_empty());
        assert_eq!(keys_only.keys, vec!["ctrl+c".to_string()]);
        assert!(keys_only.ack);
    }

    #[cfg(unix)]
    #[test]
    fn direct_fast_path_delivers_pipelined_frames_while_app_loop_is_blocked() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (pty_tx, mut pty_rx) = mpsc::channel::<bytes::Bytes>(32);
        let (event_tx, mut event_rx) = crate::events::app_event_channel(8);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        let target = crate::api::input_registry::DirectInputTarget::new(
            crate::terminal::TerminalId::from_persisted("t1".into()),
            crate::pane::DirectInputHandle::test_from_channel(pty_tx, Arc::clone(&alive)),
            event_tx,
            meta_queue,
        );

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);
        let server_thread = std::thread::spawn(move || {
            serve(
                ApiStream::Local(server),
                "in_direct".into(),
                PaneInputStreamParams {
                    pane_id: "w1:p1".into(),
                    input_source: Some(crate::api::schema::InputSource::App),
                    stream_attachment_id: None,
                },
                None,
                &api_tx,
                &server_running,
                Some(&server_registry),
            )
        });

        // Answer ONLY the open handshake (binding the attachment target), then
        // stop polling `api_rx` completely to simulate a stalled main loop.
        let open = api_rx.blocking_recv().unwrap();
        let attachment_id = match &open.request.method {
            Method::PaneInputStreamOpen(params) => params
                .stream_attachment_id
                .expect("direct input open must mint attachment id"),
            other => panic!("unexpected open request: {other:?}"),
        };
        registry.register_attachment(attachment_id, Arc::clone(&target));
        respond_opened(open, "w1:p1");
        let ack: SuccessResponse = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(ack.id, "in_direct");

        // Pipeline 20 raw text frames in a single write while `api_rx` is never polled.
        let mut burst = String::new();
        for seq in 1..=20 {
            let ack_flag = if seq == 20 { r#","ack":true"# } else { "" };
            burst.push_str(&format!(r#"{{"seq":{seq},"text":"k{seq}"{ack_flag}}}"#));
            burst.push('\n');
        }
        let started = std::time::Instant::now();
        client.write_all(burst.as_bytes()).unwrap();
        client.flush().unwrap();

        let ack: InputAck = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(ack.seq, 20);
        assert!(ack.ok);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "direct fast-path burst should not wait on main loop: {:?}",
            started.elapsed()
        );

        let mut received = Vec::new();
        while let Ok(bytes) = pty_rx.try_recv() {
            received.push(String::from_utf8(bytes.to_vec()).unwrap());
        }
        let expected: Vec<String> = (1..=20).map(|seq| format!("k{seq}")).collect();
        assert_eq!(received, expected);
        assert!(
            api_rx.try_recv().is_err(),
            "raw text frames must bypass the blocked app loop"
        );
        assert!(
            matches!(
                event_rx.try_recv(),
                Ok(crate::events::AppEvent::DirectInputMeta { .. }
                    | crate::events::AppEvent::ByteZeroAttributionWake { .. })
            ),
            "direct input must emit coalesced metadata event"
        );
        assert!(
            event_rx.try_recv().is_err(),
            "contiguous direct input frames must coalesce into a single wake event"
        );

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn direct_fast_path_waits_on_full_pty_channel_instead_of_dropping_stream() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (pty_tx, mut pty_rx) = mpsc::channel::<bytes::Bytes>(1);
        let (event_tx, _event_rx) = crate::events::app_event_channel(4);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        // Pre-fill the single slot so the first direct write hits Full.
        pty_tx
            .try_send(bytes::Bytes::from_static(b"prefill"))
            .unwrap();

        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        let target = crate::api::input_registry::DirectInputTarget::new(
            crate::terminal::TerminalId::from_persisted("t1".into()),
            crate::pane::DirectInputHandle::test_from_channel(pty_tx, Arc::clone(&alive)),
            event_tx,
            meta_queue,
        );

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);
        let server_thread = std::thread::spawn(move || {
            serve(
                ApiStream::Local(server),
                "in_bp".into(),
                PaneInputStreamParams {
                    pane_id: "w1:p1".into(),
                    input_source: None,
                    stream_attachment_id: None,
                },
                None,
                &api_tx,
                &server_running,
                Some(&server_registry),
            )
        });

        let open = api_rx.blocking_recv().unwrap();
        let attachment_id = match &open.request.method {
            Method::PaneInputStreamOpen(params) => params.stream_attachment_id.unwrap(),
            other => panic!("unexpected open request: {other:?}"),
        };
        registry.register_attachment(attachment_id, Arc::clone(&target));
        respond_opened(open, "w1:p1");
        let _open_ack = read_response_line(&mut client);

        let drainer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let mut got = Vec::new();
            for _ in 0..3 {
                got.push(String::from_utf8(pty_rx.blocking_recv().unwrap().to_vec()).unwrap());
            }
            got
        });

        client
            .write_all(b"{\"seq\":1,\"text\":\"a\"}\n{\"seq\":2,\"text\":\"b\",\"ack\":true}\n")
            .unwrap();
        client.flush().unwrap();

        let ack: InputAck = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(ack.seq, 2);
        assert!(ack.ok);
        assert_eq!(drainer.join().unwrap(), vec!["prefill", "a", "b"]);

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn direct_fast_path_send_text_bypasses_blocked_app_loop_for_raw_text_only() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (pty_tx, mut pty_rx) = mpsc::channel::<bytes::Bytes>(8);
        let (event_tx, _event_rx) = crate::events::app_event_channel(8);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        registry.register_pane(
            "w1:p1".into(),
            crate::api::input_registry::DirectInputTarget::new(
                crate::terminal::TerminalId::from_persisted("t1".into()),
                crate::pane::DirectInputHandle::test_from_channel(pty_tx, Arc::clone(&alive)),
                event_tx,
                meta_queue,
            ),
        );

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let event_hub = EventHub::default();
        let server_registry = Arc::clone(&registry);
        let server_api_tx = api_tx.clone();
        let server_thread = std::thread::spawn(move || {
            super::super::handle_principal_connection_with_input(
                ApiStream::Local(server),
                &server_api_tx,
                &event_hub,
                &server_running,
                None,
                None,
                super::super::ConnectionPrincipal::Owner,
                &std::collections::HashMap::new(),
                None,
                Some(&server_registry),
            )
        });

        // Raw `pane.send_text` succeeds immediately even though nobody drains `api_rx`.
        client
            .write_all(
                br#"{"id":"st_1","method":"pane.send_text","params":{"pane_id":"w1:p1","text":"hi"}}"#,
            )
            .unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();

        let ack: SuccessResponse = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(ack.id, "st_1");
        assert_eq!(ack.result, ResponseResult::Ok {});
        assert_eq!(pty_rx.try_recv().unwrap(), bytes::Bytes::from_static(b"hi"));
        assert!(api_rx.try_recv().is_err());
        assert!(server_thread.join().unwrap().is_ok());

        // Bracketed `pane.send_text` must still go to `api_rx` for DECSET 2004 check.
        let (mut client2, server2, _path2) = local_stream_pair();
        let server_running2 = Arc::clone(&running);
        let event_hub2 = EventHub::default();
        let server_registry2 = Arc::clone(&registry);
        let server_thread2 = std::thread::spawn(move || {
            super::super::handle_principal_connection_with_input(
                ApiStream::Local(server2),
                &api_tx,
                &event_hub2,
                &server_running2,
                None,
                None,
                super::super::ConnectionPrincipal::Owner,
                &std::collections::HashMap::new(),
                None,
                Some(&server_registry2),
            )
        });
        client2
            .write_all(
                br#"{"id":"st_2","method":"pane.send_text","params":{"pane_id":"w1:p1","text":"paste","bracketed":true}}"#,
            )
            .unwrap();
        client2.write_all(b"\n").unwrap();
        client2.flush().unwrap();
        let req = api_rx.blocking_recv().unwrap();
        assert!(matches!(
            req.request.method,
            Method::PaneSendText(ref p) if p.bracketed && p.text == "paste"
        ));
        respond_ok(req);
        let ack2: SuccessResponse =
            serde_json::from_str(&read_response_line(&mut client2)).unwrap();
        assert_eq!(ack2.id, "st_2");
        assert!(server_thread2.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn buffered_reader_handles_pipelined_multi_frame_burst_across_chunk_boundary() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let event_hub = EventHub::default();
        let server_thread = std::thread::spawn(move || {
            super::super::handle_connection(server, &api_tx, &event_hub, &server_running, None)
        });

        open_ok(&mut client, &mut api_rx, "pane_1");

        // Include a 12 KiB frame that crosses the 8 KiB buffered read chunk
        // boundary alongside small pipelined frames in one socket write.
        let large_text = "x".repeat(12 * 1024);
        let mut payload = String::new();
        for seq in 1..=10 {
            let text = if seq == 5 { large_text.as_str() } else { "a" };
            let ack = if seq == 10 { r#","ack":true"# } else { "" };
            payload.push_str(&format!(r#"{{"seq":{seq},"text":"{text}"{ack}}}"#));
            payload.push('\n');
        }
        client.write_all(payload.as_bytes()).unwrap();
        client.flush().unwrap();

        for seq in 1..=10 {
            let msg = api_rx.blocking_recv().unwrap();
            match &msg.request.method {
                Method::PaneSendText(params) => {
                    let expected_len = if seq == 5 { 12 * 1024 } else { 1 };
                    assert_eq!(params.text.len(), expected_len, "seq {seq}");
                }
                other => panic!("unexpected request for seq {seq}: {other:?}"),
            }
            respond_ok(msg);
        }

        let ack: InputAck = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(ack.seq, 10);
        assert!(ack.ok);

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn guarded_direct_input_stream_rejects_backpressured_frame_when_grant_revoked() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (pty_tx, mut pty_rx) = mpsc::channel::<bytes::Bytes>(1);
        let (event_tx, _event_rx) = crate::events::app_event_channel(4);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        pty_tx
            .try_send(bytes::Bytes::from_static(b"prefill"))
            .unwrap();

        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        let target = crate::api::input_registry::DirectInputTarget::new(
            crate::terminal::TerminalId::from_persisted("t_guarded".into()),
            crate::pane::DirectInputHandle::test_from_channel(pty_tx, Arc::clone(&alive)),
            event_tx,
            meta_queue,
        );

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);
        let revoked = Arc::new(AtomicBool::new(false));
        let guard_revoked = Arc::clone(&revoked);
        let full_checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guard_checks = Arc::clone(&full_checks);

        let server_thread = std::thread::spawn(move || {
            let mut stream = ApiStream::Local(server);
            let mut guard = |now: bool| {
                if now {
                    guard_checks.fetch_add(1, Ordering::AcqRel);
                }
                guard_revoked.load(Ordering::Acquire).then(|| {
                    r#"{"id":"in_guard","error":{"code":"owner_not_granted","message":"revoked"}}"#
                        .to_string()
                })
            };
            serve_guarded(
                &mut stream,
                "in_guard".into(),
                PaneInputStreamParams {
                    pane_id: "w1:p1".into(),
                    input_source: Some(crate::api::schema::InputSource::App),
                    stream_attachment_id: None,
                },
                &api_tx,
                &server_running,
                &mut guard,
                Some(&server_registry),
            )
        });

        let open = api_rx.blocking_recv().unwrap();
        let attachment_id = match &open.request.method {
            Method::PaneInputStreamOpen(params) => params.stream_attachment_id.unwrap(),
            other => panic!("unexpected open request: {other:?}"),
        };
        registry.register_attachment(attachment_id, Arc::clone(&target));
        respond_opened(open, "w1:p1");
        let _open_ack = read_response_line(&mut client);

        client
            .write_all(b"{\"seq\":1,\"text\":\"secret\",\"ack\":true}\n")
            .unwrap();
        client.flush().unwrap();

        // Wait until the frame passed the initial check and entered the backpressure retry loop.
        assert!(
            target.wait_for_backpressure_attempt(1, Duration::from_secs(2)),
            "expected stream frame to enter backpressure retry loop"
        );
        assert!(full_checks.load(Ordering::Acquire) >= 1);

        // Revoke the grant BEFORE freeing a slot in the PTY channel and verify
        // the stream rejects the frame while the PTY channel is still full.
        revoked.store(true, Ordering::Release);
        let reply_line = read_response_line(&mut client);
        let reply: serde_json::Value = serde_json::from_str(&reply_line).unwrap();
        assert_eq!(
            reply["error"]["code"], "owner_not_granted",
            "revoked grant during backpressure retry must abort the stream: {reply}"
        );

        assert_eq!(
            pty_rx.try_recv().unwrap(),
            bytes::Bytes::from_static(b"prefill")
        );
        assert!(
            pty_rx.try_recv().is_err(),
            "revoked frame must never be enqueued when PTY queue space opens"
        );

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn timed_out_open_does_not_leak_abandoned_attachment() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (pty_tx, _pty_rx) = mpsc::channel::<bytes::Bytes>(4);
        let (event_tx, _event_rx) = crate::events::app_event_channel(4);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        let target = crate::api::input_registry::DirectInputTarget::new(
            crate::terminal::TerminalId::from_persisted("t_leak".into()),
            crate::pane::DirectInputHandle::test_from_channel(pty_tx, Arc::clone(&alive)),
            event_tx,
            meta_queue,
        );

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);

        let server_thread = std::thread::spawn(move || {
            let mut stream = ApiStream::Local(server);
            serve_with_open_timeout(
                &mut stream,
                "in_timeout".into(),
                PaneInputStreamParams {
                    pane_id: "w1:p1".into(),
                    input_source: None,
                    stream_attachment_id: None,
                },
                None,
                &api_tx,
                &server_running,
                Duration::from_millis(30),
                None,
                Some(&server_registry),
            )
        });

        // Do not answer `open` until after the client receives the timeout error.
        let open = api_rx.blocking_recv().unwrap();
        let attachment_id = match &open.request.method {
            Method::PaneInputStreamOpen(params) => params.stream_attachment_id.unwrap(),
            other => panic!("unexpected open request: {other:?}"),
        };
        let timeout_reply: ErrorResponse =
            serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(timeout_reply.error.code, "server_unavailable");
        assert!(server_thread.join().unwrap().is_ok());

        // Simulate the app processing the queued open request AFTER timeout cleanup ran.
        assert!(
            !registry.register_attachment(attachment_id, Arc::clone(&target)),
            "late open after timeout must not publish into an abandoned reservation"
        );
        let _ = open.respond_to.send(
            serde_json::to_string(&SuccessResponse {
                id: open.request.id,
                result: ResponseResult::Ok {},
            })
            .unwrap(),
        );

        assert_eq!(registry.attachment_count_for_test(), 0);
        assert!(registry.take_attachment(attachment_id).is_none());
        assert_eq!(
            Arc::strong_count(&target),
            1,
            "registry must not retain a strong ref to an abandoned target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn positional_input_stream_stays_bound_to_original_pane_after_workspace_reorder() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();

        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let mut app = crate::app::App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            mpsc::unbounded_channel().1,
            EventHub::default(),
        );
        let ws1 = crate::workspace::Workspace::test_new("ws-one");
        let ws2 = crate::workspace::Workspace::test_new("ws-two");
        let pane1 = ws1.tabs[0].root_pane;
        let pane2 = ws2.tabs[0].root_pane;
        app.state.workspaces = vec![ws1, ws2];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;

        let term1 = app.state.workspaces[0]
            .pane_state(pane1)
            .unwrap()
            .attached_terminal_id
            .clone();
        let term2 = app.state.workspaces[1]
            .pane_state(pane2)
            .unwrap()
            .attached_terminal_id
            .clone();
        let (runtime1, mut pty_rx_1) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 16);
        let (runtime2, mut pty_rx_2) =
            crate::terminal::TerminalRuntime::test_with_channel_capacity(80, 24, 16);
        app.terminal_runtimes.insert(term1, runtime1);
        app.terminal_runtimes.insert(term2, runtime2);

        let registry = DirectInputRegistry::new();
        app.set_direct_input_registry(Arc::clone(&registry));

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);

        let server_thread = std::thread::spawn(move || {
            serve(
                ApiStream::Local(server),
                "in_reorder".into(),
                PaneInputStreamParams {
                    pane_id: "1-1".into(),
                    input_source: Some(crate::api::schema::InputSource::App),
                    stream_attachment_id: None,
                },
                None,
                &api_tx,
                &server_running,
                Some(&server_registry),
            )
        });

        // Service the initial open handshake for positional pane "1-1" (ws1 / pane1).
        let open = api_rx.blocking_recv().unwrap();
        let open_reply = app.handle_api_request(open.request);
        let _ = open.respond_to.send(open_reply);
        let open_ack: SuccessResponse =
            serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(open_ack.result, ResponseResult::Ok {});

        // Reorder workspaces so ws2 (pane2) now occupies positional "1-1".
        assert!(app.state.move_workspace(1, 0));
        assert_eq!(app.parse_pane_id("1-1"), Some((0, pane2)));

        // Send a raw text frame (direct fast path) and a named-key frame (app dispatch).
        client
            .write_all(
                b"{\"seq\":1,\"text\":\"raw\",\"ack\":true}\n{\"seq\":2,\"keys\":[\"Enter\"],\"ack\":true}\n",
            )
            .unwrap();
        client.flush().unwrap();

        // Service the named-key frame dispatched to App.
        let key_req = api_rx.blocking_recv().unwrap();
        let key_reply = app.handle_api_request(key_req.request);
        let _ = key_req.respond_to.send(key_reply);

        let mut client_reader = BufReader::new(client);
        let mut ack1_line = String::new();
        client_reader.read_line(&mut ack1_line).unwrap();
        let mut ack2_line = String::new();
        client_reader.read_line(&mut ack2_line).unwrap();
        let ack1: InputAck = serde_json::from_str(&ack1_line).unwrap();
        let ack2: InputAck = serde_json::from_str(&ack2_line).unwrap();
        assert_eq!((ack1.seq, ack1.ok), (1, true));
        assert_eq!((ack2.seq, ack2.ok), (2, true));

        drop(client_reader);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());

        // Both frames MUST land on the originally opened pane (pane1), never pane2.
        assert_eq!(
            pty_rx_1.try_recv().ok(),
            Some(bytes::Bytes::from_static(b"raw")),
            "raw frame must reach the originally opened pane"
        );
        assert_eq!(
            pty_rx_1.try_recv().ok(),
            Some(bytes::Bytes::from_static(b"\r")),
            "named-key frame must stay bound to the originally opened pane after workspace reorder"
        );
        assert!(
            pty_rx_2.try_recv().is_err(),
            "reordered workspace pane now at 1-1 must not receive input from an earlier stream"
        );
    }

    #[cfg(unix)]
    #[test]
    fn guarded_raw_frame_runs_full_grant_check_once() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let (pty_tx, mut pty_rx) = mpsc::channel::<bytes::Bytes>(4);
        let (event_tx, _event_rx) = crate::events::app_event_channel(4);
        let meta_queue = crate::api::input_registry::DirectInputMetaQueue::new();
        let alive = Arc::new(AtomicBool::new(true));
        let registry = DirectInputRegistry::new();
        let target = crate::api::input_registry::DirectInputTarget::new(
            crate::terminal::TerminalId::from_persisted("t_single_check".into()),
            crate::pane::DirectInputHandle::test_from_channel(pty_tx, alive),
            event_tx,
            meta_queue,
        );
        registry.register_pane("w1:p1".into(), Arc::clone(&target));

        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);
        let full_checks = Arc::new(AtomicU64::new(0));
        let guard_checks = Arc::clone(&full_checks);

        let server_thread = std::thread::spawn(move || {
            let mut stream = ApiStream::Local(server);
            let mut guard = |now: bool| -> Option<String> {
                if now {
                    guard_checks.fetch_add(1, Ordering::AcqRel);
                }
                None
            };
            serve_guarded(
                &mut stream,
                "in_single_guard".into(),
                PaneInputStreamParams {
                    pane_id: "w1:p1".into(),
                    input_source: Some(crate::api::schema::InputSource::App),
                    stream_attachment_id: None,
                },
                &api_tx,
                &server_running,
                &mut guard,
                Some(&server_registry),
            )
        });

        let open = api_rx.blocking_recv().unwrap();
        let attachment_id = match &open.request.method {
            Method::PaneInputStreamOpen(params) => params.stream_attachment_id.unwrap(),
            other => panic!("unexpected open request: {other:?}"),
        };
        registry.register_attachment(attachment_id, Arc::clone(&target));
        respond_opened(open, "w1:p1");
        let _open_ack = read_response_line(&mut client);

        client
            .write_all(b"{\"seq\":1,\"text\":\"a\",\"ack\":true}\n")
            .unwrap();
        client.flush().unwrap();

        let ack: InputAck = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!((ack.seq, ack.ok), (1, true));
        assert_eq!(pty_rx.try_recv().unwrap(), bytes::Bytes::from_static(b"a"));
        assert_eq!(
            full_checks.load(Ordering::Acquire),
            1,
            "a non-backpressured raw frame must run the full grant check once, not twice"
        );

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn open_handshake_rejects_plain_ok_without_resolved_pane_id() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<ApiRequestMessage>();
        let registry = DirectInputRegistry::new();
        let (mut client, server, _path) = local_stream_pair();
        client
            .set_recv_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server_registry = Arc::clone(&registry);

        let server_thread = std::thread::spawn(move || {
            serve(
                ApiStream::Local(server),
                "in_bad_open".into(),
                PaneInputStreamParams {
                    pane_id: "1-1".into(),
                    input_source: None,
                    stream_attachment_id: None,
                },
                None,
                &api_tx,
                &server_running,
                Some(&server_registry),
            )
        });

        let open = api_rx.blocking_recv().unwrap();
        respond_ok(open);

        let reply: ErrorResponse = serde_json::from_str(&read_response_line(&mut client)).unwrap();
        assert_eq!(reply.id, "in_bad_open");
        assert_eq!(reply.error.code, "internal_error");
        assert_eq!(registry.attachment_count_for_test(), 0);

        drop(client);
        running.store(false, Ordering::Relaxed);
        assert!(server_thread.join().unwrap().is_ok());
    }
}
