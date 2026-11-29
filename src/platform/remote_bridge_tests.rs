use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_millis(300);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const IO_SLICE_TIMEOUT: Duration = Duration::from_millis(200);
const IO_RETRY_SLEEP: Duration = Duration::from_millis(5);

fn retry_delay(attempt_started: Instant, deadline: Instant) -> Option<Duration> {
    let remaining = deadline.checked_duration_since(Instant::now())?;
    if remaining.is_zero() {
        return None;
    }
    if attempt_started.elapsed() < IO_RETRY_SLEEP {
        Some(IO_RETRY_SLEEP.min(remaining))
    } else {
        Some(Duration::ZERO)
    }
}

fn read_to_end_until(stream: &mut UnixStream, timeout: Duration) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut output = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let attempt = Instant::now();
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(output),
            Ok(read) => output.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                let Some(sleep_for) = retry_delay(attempt, deadline) else {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!(
                            "timed out waiting for EOF after {} bytes: {error}",
                            output.len()
                        ),
                    ));
                };
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn read_exact_until(
    stream: &mut UnixStream,
    buf: &mut [u8],
    timeout: Duration,
) -> std::io::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut offset = 0;
    while offset < buf.len() {
        let attempt = Instant::now();
        match stream.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("unexpected EOF after {offset}/{} bytes", buf.len()),
                ));
            }
            Ok(read) => offset += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                let Some(sleep_for) = retry_delay(attempt, deadline) else {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!("timed out reading {offset}/{} bytes: {error}", buf.len()),
                    ));
                };
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all_until(
    stream: &mut UnixStream,
    mut data: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    let deadline = Instant::now() + timeout;
    while !data.is_empty() {
        let attempt = Instant::now();
        match stream.write(data) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(written) => data = &data[written..],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                let Some(sleep_for) = retry_delay(attempt, deadline) else {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!("timed out writing remaining {} bytes: {error}", data.len()),
                    ));
                };
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[test]
fn bridge_child() {
    let Some(path) = std::env::var_os("HERDR_BRIDGE_TEST_SOCKET") else {
        return;
    };
    let stream = crate::ipc::connect_local_stream(&PathBuf::from(path)).unwrap();
    let timeout = (std::env::var_os("HERDR_BRIDGE_TEST_LEGACY").is_none()).then_some(TIMEOUT);
    super::unix_common::forward_remote_bridge_stdio_with_timeout(stream, timeout).unwrap();
}

struct Bridge {
    child: Child,
    stream: UnixStream,
    path: PathBuf,
}

impl Bridge {
    fn start(legacy: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "hbl-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "platform::remote_bridge_tests::bridge_child",
                "--nocapture",
            ])
            .env("HERDR_BRIDGE_TEST_SOCKET", &path)
            .env_remove("HERDR_BRIDGE_TEST_LEGACY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if legacy {
            command.env("HERDR_BRIDGE_TEST_LEGACY", "1");
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + IO_TIMEOUT;
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(IO_RETRY_SLEEP);
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&path);
                    panic!("bridge did not connect: {error}");
                }
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(IO_SLICE_TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(IO_SLICE_TIMEOUT)).unwrap();
        Self {
            child,
            stream,
            path,
        }
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "bridge did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn finish(&mut self) -> String {
        drop(self.child.stdin.take());
        let _input = read_to_end_until(&mut self.stream, IO_TIMEOUT).unwrap();
        write_all_until(
            &mut self.stream,
            b"final-output-after-stdin-eof",
            IO_TIMEOUT,
        )
        .unwrap();
        self.stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(self.wait().success());
        let mut output = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut output)
            .unwrap();
        output
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}

#[test]
fn bridge_expires_when_silent_or_stdout_is_blocked() {
    for blocked in [false, true] {
        let mut bridge = Bridge::start(false);
        if blocked {
            bridge
                .stream
                .set_write_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let buffer = vec![b'x'; 64 * 1024];
            let deadline = Instant::now() + Duration::from_secs(2);
            while bridge.stream.write_all(&buffer).is_ok() {
                assert!(Instant::now() < deadline, "failed to fill bridge stdout");
            }
        }
        assert_eq!(bridge.wait().code(), Some(1));
    }
}

#[test]
fn bridge_preserves_one_way_progress_and_drains_after_stdin_eof() {
    for upload in [false, true] {
        let mut bridge = Bridge::start(false);
        for _ in 0..12 {
            if upload {
                bridge
                    .child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"ping")
                    .unwrap();
                read_exact_until(&mut bridge.stream, &mut [0; 4], IO_TIMEOUT).unwrap();
            } else {
                write_all_until(&mut bridge.stream, b"output", IO_TIMEOUT).unwrap();
            }
            std::thread::sleep(Duration::from_millis(60));
            assert!(bridge.child.try_wait().unwrap().is_none());
        }
        assert!(bridge.finish().contains("final-output-after-stdin-eof"));
    }
}

#[test]
fn legacy_bridge_has_no_idle_deadline() {
    let mut bridge = Bridge::start(true);
    std::thread::sleep(TIMEOUT * 2);
    assert!(bridge.child.try_wait().unwrap().is_none());
    assert!(bridge.finish().contains("final-output-after-stdin-eof"));
}

#[test]
fn socket_io_helpers_retry_nonblocking_would_block_until_deadline() {
    let (mut reader, mut writer) = UnixStream::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    writer.set_nonblocking(true).unwrap();

    let writer_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        write_all_until(&mut writer, b"ping", Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        write_all_until(&mut writer, b"tail", Duration::from_secs(2)).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
    });

    let mut head = [0_u8; 4];
    read_exact_until(&mut reader, &mut head, Duration::from_secs(2)).unwrap();
    assert_eq!(&head, b"ping");
    let rest = read_to_end_until(&mut reader, Duration::from_secs(2)).unwrap();
    assert_eq!(rest, b"tail");
    writer_thread.join().unwrap();

    let (mut idle_reader, _idle_writer) = UnixStream::pair().unwrap();
    idle_reader.set_nonblocking(true).unwrap();
    let err = read_to_end_until(&mut idle_reader, Duration::from_millis(30)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
}
