//! `server.update_apply` end to end: a real server started from a copy of the
//! test binary (the "installed" herdr), a loopback origin serving a signed
//! manifest whose asset is another copy of the test binary, and the real
//! update guard. Everything lives in a temp dir; nothing touches an installed
//! herdr or its config.
//!
//! Linux only, like the live handoff tests (macOS CI skips those): the guard
//! identifies the serving binary through `/proc/<pid>/exe`.
//!
//! The `*_systemd_*` tests run the server as a transient unit of the calling
//! user's systemd manager (`systemd-run --user`), with the same temp tree and
//! its own sockets; they skip when there is no user manager to reach.
#![cfg(target_os = "linux")]

pub mod support;

#[path = "../src/update/test_signing.rs"]
mod test_signing;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use sha2::Digest as _;
use test_signing::TestSigner;

const RELEASE_ROOT: &str = "https://github.com/jerryfane/herdr/releases/download/";
/// Far beyond any real commit time, so the test build is always older.
const NEWER_COMMIT_TIME: i64 = 4_000_000_000;
/// Long enough for a download, the switch and the 180 s observation window.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(300);

type Routes = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// A loopback HTTP origin for `HERDR_UPDATE_TEST_ORIGIN`.
struct Origin {
    port: u16,
    routes: Routes,
}

impl Origin {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes: Routes = Arc::default();
        let served = Arc::clone(&routes);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let routes = Arc::clone(&served);
                thread::spawn(move || serve(stream, &routes));
            }
        });
        Self { port, routes }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn publish(&self, path: &str, body: Vec<u8>) {
        self.routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(path.to_string(), body);
    }
}

fn serve(mut stream: std::net::TcpStream, routes: &Routes) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) | Err(_) => break,
            Ok(_) if header == "\r\n" || header == "\n" => break,
            Ok(_) => {}
        }
    }
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let body = routes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
        .cloned();
    let _ = match body {
        Some(body) => stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .and_then(|()| stream.write_all(&body)),
        None => stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    };
}

struct SpawnedServer {
    _master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
}

impl Drop for SpawnedServer {
    fn drop(&mut self) {
        let pid = self.child.process_id();
        support::stop_spawned_herdr(&mut *self.child);
        support::unregister_spawned_herdr_pid(pid);
    }
}

/// One test's temp tree: config and runtime dirs, the "installed" binary,
/// the origin and the server running from that binary.
struct Fixture {
    base: PathBuf,
    config_home: PathBuf,
    api_socket: PathBuf,
    install: PathBuf,
    origin: Origin,
    signer: TestSigner,
    server: Option<SpawnedServer>,
    unit: Option<Unit>,
}

/// A transient `systemd-run --user` service the test's server runs in.
struct Unit {
    name: String,
}

impl Unit {
    fn show(&self, property: &str) -> String {
        let output = std::process::Command::new("systemctl")
            .args(["--user", "show", "--value", "-p", property, &self.name])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    fn main_pid(&self) -> u32 {
        self.show("MainPID").parse().unwrap()
    }

    /// `systemctl --user stop`: the unit's `KillMode=` stops every process in it.
    fn stop(&self) {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "stop", &self.name])
            .status();
    }

    /// Whether `pid` belongs to this unit's control group.
    fn contains(&self, pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|cgroup| {
            cgroup
                .lines()
                .any(|line| line.ends_with(&format!("/{}", self.name)))
        })
    }

    /// Every process in this unit's control group now.
    fn pids(&self) -> Vec<u32> {
        let procs = format!("/sys/fs/cgroup{}/cgroup.procs", self.show("ControlGroup"));
        fs::read_to_string(&procs)
            .unwrap_or_else(|err| panic!("{procs}: {err}"))
            .lines()
            .map(|pid| pid.parse().unwrap())
            .collect()
    }
}

impl Drop for Unit {
    fn drop(&mut self) {
        self.stop();
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "reset-failed", &self.name])
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// Whether this user's systemd manager starts transient units. The skip is
/// printed, so a run without one does not pass silently.
fn user_systemd_available() -> bool {
    let available = std::process::Command::new("systemd-run")
        .args(["--user", "--quiet", "--wait", "--collect", "--", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !available {
        eprintln!(
            "SKIPPED (did not run): `systemd-run --user` is unavailable, so this systemd \
             unit test passes without testing anything"
        );
    }
    available
}

impl Fixture {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = PathBuf::from(format!("/tmp/hsu-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let config_home = base.join("config");
        let runtime_dir = base.join("runtime");
        fs::create_dir_all(config_home.join("herdr-dev")).unwrap();
        fs::write(
            config_home.join("herdr-dev/config.toml"),
            "onboarding = false\n",
        )
        .unwrap();
        support::register_runtime_dir(&runtime_dir);
        let install = base.join("bin/herdr");
        fs::create_dir_all(install.parent().unwrap()).unwrap();
        fs::copy(env!("CARGO_BIN_EXE_herdr"), &install).unwrap();
        fs::set_permissions(&install, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            api_socket: runtime_dir.join("herdr.sock"),
            base,
            config_home,
            install,
            origin: Origin::start(),
            signer: TestSigner::new(7),
            server: None,
            unit: None,
        }
    }

    fn unit(&self) -> &Unit {
        self.unit.as_ref().expect("the server runs in a unit")
    }

    /// Start the server as a transient user unit with the same overrides as
    /// [`Self::start_server`], in a scratch HOME. `properties` are the unit's
    /// (`Type=`, `NotifyAccess=`); systemd-run returns once the start job is
    /// done, which for `Type=notify` means the server sent `READY=1`.
    fn start_server_in_unit(&mut self, properties: &[&str], extra_env: &[(&str, &str)]) {
        let runtime_dir = self.base.join("runtime");
        let home = self.base.join("home");
        fs::create_dir_all(&home).unwrap();
        let name = format!(
            "herdr-update-test-{}.service",
            self.base.file_name().unwrap().to_string_lossy()
        );
        let mut env = vec![
            ("HOME".to_string(), home.display().to_string()),
            (
                "XDG_CONFIG_HOME".to_string(),
                self.config_home.display().to_string(),
            ),
            (
                "XDG_RUNTIME_DIR".to_string(),
                runtime_dir.display().to_string(),
            ),
            (
                "HERDR_SOCKET_PATH".to_string(),
                self.api_socket.display().to_string(),
            ),
            (
                "HERDR_CLIENT_SOCKET_PATH".to_string(),
                runtime_dir.join("herdr-client.sock").display().to_string(),
            ),
            ("SHELL".to_string(), "/bin/sh".to_string()),
            ("HERDR_UPDATE_TEST_ORIGIN".to_string(), self.origin.url()),
            (
                "HERDR_UPDATE_TEST_PUBLIC_KEY".to_string(),
                self.signer.public_key().to_string(),
            ),
            (
                "HERDR_UPDATE_TEST_RUNNING_COMMIT".to_string(),
                "0000000".to_string(),
            ),
        ];
        env.extend(
            extra_env
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string())),
        );
        let mut command = std::process::Command::new("systemd-run");
        command.args(["--user", "--quiet", "--collect", "--unit", &name]);
        command.args(["-p", "TimeoutStartSec=30"]);
        command.arg(format!("--working-directory={}", self.base.display()));
        for property in properties {
            command.args(["-p", property]);
        }
        for (key, value) in &env {
            command.arg(format!("--setenv={key}={value}"));
        }
        command.arg("--").arg(&self.install).arg("server");
        // Owned from here, so a failed start is still stopped and reset.
        self.unit = Some(Unit { name });
        let status = command.status().unwrap();
        assert!(
            status.success(),
            "systemd-run failed to start {}",
            self.unit().name
        );
        support::wait_for_socket(&self.api_socket, Duration::from_secs(20));
    }

    fn updates(&self) -> PathBuf {
        self.config_home.join("herdr-dev/updates")
    }

    /// Start the server from the installed copy with the debug-only update
    /// overrides: the loopback origin, the test key, and a running commit
    /// that differs from the one the manifest names.
    fn start_server(&mut self, extra_env: &[(&str, &str)]) {
        let runtime_dir = self.base.join("runtime");
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut cmd = CommandBuilder::new(&self.install);
        support::isolate_herdr_test_process(&mut cmd);
        cmd.arg("server");
        cmd.env("XDG_CONFIG_HOME", &self.config_home);
        cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
        cmd.env("HERDR_SOCKET_PATH", &self.api_socket);
        cmd.env(
            "HERDR_CLIENT_SOCKET_PATH",
            runtime_dir.join("herdr-client.sock"),
        );
        cmd.env("SHELL", "/bin/sh");
        cmd.env("HERDR_UPDATE_TEST_ORIGIN", self.origin.url());
        cmd.env("HERDR_UPDATE_TEST_PUBLIC_KEY", self.signer.public_key());
        cmd.env("HERDR_UPDATE_TEST_RUNNING_COMMIT", "0000000");
        cmd.env_remove("HERDR_UPDATE_TEST_GUARD_FAULT");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        let child = pair.slave.spawn_command(cmd).unwrap();
        support::register_spawned_herdr_pid(child.process_id());
        self.server = Some(SpawnedServer {
            _master: pair.master,
            child,
        });
        support::wait_for_socket(&self.api_socket, Duration::from_secs(20));
    }

    fn request(&self, method: &str, params: serde_json::Value) -> serde_json::Value {
        try_request(&self.api_socket, method, params)
            .unwrap_or_else(|err| panic!("{method}: {err}"))
    }

    /// Publish a signed manifest for a copy of the test binary and return it.
    /// `protocol` is the one the manifest promises; the handoff checks it.
    fn publish_build(&self, protocol: u64) -> Build {
        self.publish_build_with(protocol, serde_json::Value::Null)
    }

    /// `publish_build` with the manifest's `companions` part.
    fn publish_build_with(&self, protocol: u64, companions: serde_json::Value) -> Build {
        let version_line = run_version(&self.install);
        let commit = version_line
            .trim()
            .rsplit_once(" (")
            .and_then(|(_, commit)| commit.strip_suffix(')'))
            .unwrap_or_else(|| panic!("the test binary has no commit: {version_line:?}"))
            .to_string();
        let full_commit = format!("{commit:0<40}");
        let build_id = format!("2099-01-01-{}", &full_commit[..12]);

        // Trailing bytes make the asset's hash differ from the installed
        // binary's while it still runs: the loader ignores them.
        let mut asset = fs::read(env!("CARGO_BIN_EXE_herdr")).unwrap();
        asset.extend_from_slice(b"\0herdr-update-test-asset\0");
        let sha256 = hex(&sha2::Sha256::digest(&asset));
        let key = format!("linux-{}", std::env::consts::ARCH);
        let asset_path = format!("/releases/download/preview-{build_id}/herdr-{key}");
        let mut manifest = serde_json::json!({
            "schema_version": 2,
            "channel": "preview",
            "base_version": env!("CARGO_PKG_VERSION"),
            "build_id": build_id,
            "commit": full_commit,
            "commit_time": NEWER_COMMIT_TIME,
            "built_at": "2099-01-01T00:00:00Z",
            "protocol": protocol,
            "endpoint_generation": support::CURRENT_ENDPOINT_PROTOCOL_GENERATION,
            "notes": "Test build",
            "assets": {},
            "companions": companions
        });
        manifest["assets"][&key] = serde_json::json!({
            "url": format!("{RELEASE_ROOT}preview-{build_id}/herdr-{key}"),
            "sha256": sha256,
            "size": asset.len()
        });
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let signature = self
            .signer
            .sign(&bytes, &format!("herdr-preview {build_id} {full_commit}"));
        self.origin.publish("/distribution/preview.json", bytes);
        self.origin
            .publish("/distribution/preview.json.minisig", signature.into_bytes());
        self.origin.publish(&asset_path, asset);
        Build { build_id, sha256 }
    }

    /// Poll `server.update_status` until the attempt has an outcome. The
    /// switch drops connections, so failed reads are retried.
    fn wait_for_outcome(&self, attempt_id: &str) -> serde_json::Value {
        let deadline = Instant::now() + ATTEMPT_TIMEOUT;
        let mut last = serde_json::Value::Null;
        while Instant::now() < deadline {
            if let Ok(response) = try_request(
                &self.api_socket,
                "server.update_status",
                serde_json::json!({}),
            ) {
                let attempt = response["result"]["attempt"].clone();
                if attempt["attempt_id"] == attempt_id && attempt.get("outcome").is_some() {
                    return attempt;
                }
                last = response;
            }
            thread::sleep(Duration::from_millis(250));
        }
        let log = fs::read_to_string(self.updates().join("guard.log")).unwrap_or_default();
        panic!("attempt {attempt_id} did not finish; last status {last}; guard log:\n{log}");
    }

    fn guard_log(&self) -> String {
        fs::read_to_string(self.updates().join("guard.log")).unwrap_or_default()
    }

    /// Whether an attempt holds the update lock (an exclusive `flock` on
    /// `updates/lock`; the file itself stays).
    fn lock_held(&self) -> bool {
        use std::os::fd::AsRawFd as _;
        let Ok(file) = fs::File::open(self.updates().join("lock")) else {
            return false;
        };
        // SAFETY: `file` owns an open descriptor; the shared lock is dropped
        // with it.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
    }

    /// Wait until the guard has given up the lock, so it has finished writing.
    fn wait_for_guard_exit(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.lock_held() {
            assert!(Instant::now() < deadline, "the guard kept the update lock");
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn apply(&self, params: serde_json::Value) -> String {
        let applied = self.request("server.update_apply", params);
        assert_eq!(applied["result"]["type"], "update_apply", "{applied}");
        applied["result"]["attempt_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no attempt id: {applied}"))
            .to_string()
    }

    /// Start one more server from the install, as `start_server` does, and
    /// wait for it to exit: with the sockets taken it must give up.
    fn start_duplicate_server(&self, extra_env: &[(&str, &str)]) -> portable_pty::ExitStatus {
        let runtime_dir = self.base.join("runtime");
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut cmd = CommandBuilder::new(&self.install);
        support::isolate_herdr_test_process(&mut cmd);
        cmd.arg("server");
        cmd.env("XDG_CONFIG_HOME", &self.config_home);
        cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
        cmd.env("HERDR_SOCKET_PATH", &self.api_socket);
        cmd.env(
            "HERDR_CLIENT_SOCKET_PATH",
            runtime_dir.join("herdr-client.sock"),
        );
        cmd.env("SHELL", "/bin/sh");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        support::register_spawned_herdr_pid(child.process_id());
        drop(pair.slave);
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                support::stop_spawned_herdr(&mut *child);
                panic!("a second server kept running beside the first");
            }
            thread::sleep(Duration::from_millis(100));
        };
        support::unregister_spawned_herdr_pid(child.process_id());
        status
    }

    /// Stop the serving server and wait until its socket refuses connections.
    fn stop_server(&mut self) {
        let _ = try_request(&self.api_socket, "server.stop", serde_json::json!({}));
        let deadline = Instant::now() + Duration::from_secs(10);
        while UnixStream::connect(&self.api_socket).is_ok() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        self.server.take();
    }

    /// The outcome `state.json` records for the newest attempt.
    fn recorded_outcome(&self) -> serde_json::Value {
        let bytes = fs::read(self.updates().join("state.json")).unwrap();
        let state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        state["attempt"]["outcome"].clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Whichever server serves now was started by this test.
        self.stop_server();
        self.unit.take();
        support::cleanup_test_base(&self.base);
    }
}

struct Build {
    build_id: String,
    sha256: String,
}

fn try_request(
    socket: &Path,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let mut stream = UnixStream::connect(socket).map_err(|err| err.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|err| err.to_string())?;
    let line = serde_json::json!({"id": "test", "method": method, "params": params});
    stream
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|err| err.to_string())?;
    let mut reply = String::new();
    BufReader::new(stream)
        .read_line(&mut reply)
        .map_err(|err| err.to_string())?;
    serde_json::from_str(&reply).map_err(|err| format!("{err}: {reply:?}"))
}

fn run_version(exe: &Path) -> String {
    let output = std::process::Command::new(exe)
        .arg("--version")
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn file_sha256(path: &Path) -> String {
    let mut file = fs::File::open(path).unwrap();
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer).unwrap();
        if read == 0 {
            return hex(&hasher.finalize());
        }
        hasher.update(&buffer[..read]);
    }
}

fn serving_pid(socket: &Path) -> u32 {
    let stream = UnixStream::connect(socket).unwrap();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&stream),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "SO_PEERCRED failed");
    cred.pid as u32
}

fn alive(pid: u32) -> bool {
    let state = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| {
            stat.rfind(')')
                .and_then(|end| stat[end + 2..].chars().next())
        });
    matches!(state, Some(state) if state != 'Z')
}

/// A pane running a shell loop; returns its pane id and the shell's pid.
fn open_pane(fixture: &Fixture) -> (String, u32) {
    let created = fixture.request(
        "workspace.create",
        serde_json::json!({"cwd": "/tmp", "focus": true}),
    );
    let pane_id = created["result"]["root_pane"]["pane_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no pane: {created}"))
        .to_string();
    let marker = fixture.base.join("pane.pid");
    let command = format!(
        "sh -c 'echo READY $$ > {}; while read line; do echo got:$line; done'",
        marker.display()
    );
    let sent = fixture.request(
        "pane.send_input",
        serde_json::json!({"pane_id": pane_id, "text": command, "keys": ["Enter"]}),
    );
    assert!(sent.get("result").is_some(), "{sent}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(pid) = fs::read_to_string(&marker)
            .ok()
            .filter(|text| text.ends_with('\n'))
            .and_then(|text| text.split_whitespace().last()?.parse().ok())
        {
            return (pane_id, pid);
        }
        assert!(Instant::now() < deadline, "the pane's shell never started");
        thread::sleep(Duration::from_millis(50));
    }
}

fn pane_ids(fixture: &Fixture) -> Vec<String> {
    let snapshot = fixture.request("session.snapshot", serde_json::json!({}));
    snapshot["result"]["snapshot"]["panes"]
        .as_array()
        .unwrap_or_else(|| panic!("no snapshot: {snapshot}"))
        .iter()
        .filter_map(|pane| pane["pane_id"].as_str().map(str::to_string))
        .collect()
}

fn protocol(fixture: &Fixture) -> u64 {
    let pong = fixture.request("ping", serde_json::json!({}));
    pong["result"]["protocol"]
        .as_u64()
        .unwrap_or_else(|| panic!("no protocol: {pong}"))
}

struct InstallIdentity {
    inode: u64,
    sha256: String,
}

fn install_identity(path: &Path) -> InstallIdentity {
    InstallIdentity {
        inode: fs::metadata(path).unwrap().ino(),
        sha256: file_sha256(path),
    }
}

#[test]
fn update_apply_switches_live_and_installs_only_after_the_guard_passes() {
    let mut fixture = Fixture::new();
    // An older Gitmoot that herdr installed; the new build comes with another.
    let state_home = fixture.base.join("state");
    let gitmoot = fixture.install.with_file_name("gitmoot");
    let marker = state_home.join("herdr-dev/gitmoot.sha256");
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(&gitmoot, b"old gitmoot").unwrap();
    fs::write(&marker, format!("{}\n", file_sha256(&gitmoot))).unwrap();
    fixture.start_server(&[("XDG_STATE_HOME", state_home.to_str().unwrap())]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let new_gitmoot = b"new gitmoot".to_vec();
    let mut companions = serde_json::json!({"gitmoot": {"version": "v9.9.9", "assets": {}}});
    companions["gitmoot"]["assets"][format!("linux-{}", std::env::consts::ARCH)] = serde_json::json!({
        "url": "https://github.com/gitmoot/gitmoot/releases/download/v9.9.9/gitmoot_linux",
        "sha256": hex(&sha2::Sha256::digest(&new_gitmoot)),
        "size": new_gitmoot.len()
    });
    fixture.origin.publish(
        "/gitmoot/releases/download/v9.9.9/gitmoot_linux",
        new_gitmoot.clone(),
    );
    let build = fixture.publish_build_with(protocol(&fixture), companions);
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let check = fixture.request("server.update_check", serde_json::json!({}));
    assert_eq!(check["result"]["update_available"], true, "{check}");
    assert_eq!(check["result"]["mode"], "live", "{check}");
    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "updated",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    assert_eq!(attempt["phase"], "installing", "{attempt}");
    assert_eq!(attempt["bytes_done"], attempt["bytes_total"], "{attempt}");
    assert!(attempt["panes"].as_u64().unwrap_or(0) >= 1, "{attempt}");
    let new_pid = serving_pid(&fixture.api_socket);
    assert_ne!(new_pid, old_pid, "the old server still serves");
    assert!(!alive(old_pid), "the old server did not exit");
    assert_eq!(
        file_sha256(Path::new(&format!("/proc/{new_pid}/exe"))),
        build.sha256
    );
    assert!(
        alive(shell_pid),
        "the pane's shell did not survive the switch"
    );
    assert!(
        pane_ids(&fixture).contains(&pane_id),
        "pane {pane_id} is gone"
    );
    let after = install_identity(&fixture.install);
    assert_eq!(
        after.sha256, build.sha256,
        "the installed binary is not the new build"
    );
    assert_ne!(after.inode, before.inode);
    assert_eq!(
        fs::read(&gitmoot).unwrap(),
        new_gitmoot,
        "{}",
        fixture.guard_log()
    );
    assert_eq!(
        fs::read_link(fixture.install.with_file_name("herdrup")).unwrap(),
        Path::new("herdr")
    );
    assert!(fixture
        .updates()
        .join(&build.build_id)
        .join("herdr")
        .exists());
    assert!(!fixture
        .updates()
        .join(&build.build_id)
        .join("rollback-started")
        .exists());
}

#[test]
fn update_apply_changes_nothing_when_the_new_build_refuses_the_switch() {
    let mut fixture = Fixture::new();
    fixture.start_server(&[]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    // The new build's handoff import refuses a protocol it does not speak,
    // so it never becomes ready and the old server restores its sockets.
    let build = fixture.publish_build(protocol(&fixture) + 1000);
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "failed_no_change",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    assert_eq!(serving_pid(&fixture.api_socket), old_pid);
    assert!(alive(shell_pid));
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
    // Not a rollback: the same build may be tried again.
    let check = fixture.request("server.update_check", serde_json::json!({}));
    assert_eq!(check["result"]["update_available"], true, "{check}");
}

#[test]
fn update_guard_hands_back_once_and_leaves_the_install_when_a_check_fails() {
    let mut fixture = Fixture::new();
    fixture.start_server(&[("HERDR_UPDATE_TEST_GUARD_FAULT", "forward_checks")]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    let log = fixture.guard_log();
    assert_eq!(attempt["outcome"], "rolled_back", "{attempt}\n{log}");
    assert_eq!(
        log.matches("live handoff to").count(),
        2,
        "expected the switch and exactly one handoff back:\n{log}"
    );
    let back_pid = serving_pid(&fixture.api_socket);
    assert_ne!(back_pid, old_pid);
    assert_eq!(
        file_sha256(Path::new(&format!("/proc/{back_pid}/exe"))),
        before.sha256,
        "the previous build does not serve"
    );
    assert!(
        alive(shell_pid),
        "the pane's shell did not survive both switches"
    );
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
    assert!(fixture.updates().join("previous").join("herdr").exists());

    // The build that failed here is neither offered nor applied again.
    let check = fixture.request("server.update_check", serde_json::json!({}));
    assert_eq!(check["result"]["update_available"], false, "{check}");
    let again = fixture.request(
        "server.update_apply",
        serde_json::json!({"build_id": build.build_id}),
    );
    assert_eq!(again["error"]["code"], "update_not_available", "{again}");
}

#[test]
fn update_guard_needs_attention_and_kills_nothing_when_the_handoff_back_fails() {
    let mut fixture = Fixture::new();
    fixture.start_server(&[("HERDR_UPDATE_TEST_GUARD_FAULT", "rollback_handoff")]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    let log = fixture.guard_log();
    assert_eq!(attempt["outcome"], "needs_attention", "{attempt}\n{log}");
    assert_eq!(log.matches("live handoff to").count(), 2, "{log}");
    // The new build keeps serving: nothing was stopped to force a state.
    let pid = serving_pid(&fixture.api_socket);
    assert_eq!(
        file_sha256(Path::new(&format!("/proc/{pid}/exe"))),
        build.sha256
    );
    assert!(alive(shell_pid));
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
    assert!(fixture
        .updates()
        .join(&build.build_id)
        .join("rollback-started")
        .exists());
}

#[test]
fn update_apply_restart_later_installs_on_disk_without_touching_the_server() {
    let mut fixture = Fixture::new();
    fixture.start_server(&[]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let old_pid = serving_pid(&fixture.api_socket);

    let attempt_id = fixture.apply(serde_json::json!({
        "build_id": build.build_id,
        "restart_later": true
    }));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "downloaded_restart_required",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    assert_eq!(attempt["restart_later"], true);
    assert_eq!(serving_pid(&fixture.api_socket), old_pid);
    assert!(alive(shell_pid));
    assert!(pane_ids(&fixture).contains(&pane_id));
    assert_eq!(file_sha256(&fixture.install), build.sha256);
    assert!(!fixture.guard_log().contains("live handoff to"));
}

#[test]
fn restart_later_settles_only_once_its_build_actually_serves() {
    let mut fixture = Fixture::new();
    fixture.start_server(&[]);
    let build = fixture.publish_build(protocol(&fixture));
    let attempt_id = fixture.apply(serde_json::json!({
        "build_id": build.build_id,
        "restart_later": true
    }));
    fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();
    assert_eq!(fixture.recorded_outcome(), "downloaded_restart_required");

    // The downloaded build starts while the old server still holds the
    // sockets: it never serves, so the attempt is still pending.
    let running_build = [(
        "HERDR_UPDATE_TEST_RUNNING_BUILD_ID",
        build.build_id.as_str(),
    )];
    let status = fixture.start_duplicate_server(&running_build);
    assert!(!status.success(), "a duplicate server start must fail");
    assert_eq!(fixture.recorded_outcome(), "downloaded_restart_required");

    // Once it does serve, the attempt is settled.
    fixture.stop_server();
    fixture.start_server(&running_build);
    let deadline = Instant::now() + Duration::from_secs(20);
    while fixture.recorded_outcome() != "updated" {
        assert!(
            Instant::now() < deadline,
            "the serving build never settled its attempt: {}",
            fixture.recorded_outcome()
        );
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn update_apply_refuses_a_build_the_owner_did_not_confirm() {
    let mut fixture = Fixture::new();
    fixture.start_server(&[]);
    fixture.publish_build(protocol(&fixture));

    let refused = fixture.request(
        "server.update_apply",
        serde_json::json!({"build_id": "2098-12-31-000000000000"}),
    );

    assert_eq!(
        refused["error"]["code"], "update_build_mismatch",
        "{refused}"
    );
    let status = fixture.request("server.update_status", serde_json::json!({}));
    assert!(status["result"]["attempt"].is_null(), "{status}");
    assert!(!fixture.lock_held());
}

/// Wait until `pid` is gone, for a stop the test asked for.
fn wait_gone(pid: u32, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while alive(pid) {
        assert!(
            Instant::now() < deadline,
            "{what} (pid {pid}) is still running"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// The owner's setup: herdr as the main process of a `Type=notify` user unit.
/// The switch moves the unit's main pid to the new server before the old one
/// exits, so the unit stays up in the same activation and the pane's process
/// is never touched. A real stop afterwards still stops every pane.
#[test]
fn update_apply_switches_live_inside_a_systemd_notify_unit() {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(&["Type=notify", "NotifyAccess=all"], &[]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let unit = fixture.unit();
    let invocation = unit.show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);
    assert_eq!(
        unit.main_pid(),
        old_pid,
        "the server is not the unit's main process"
    );
    assert!(
        unit.contains(shell_pid),
        "the pane does not run in the unit"
    );

    let check = fixture.request("server.update_check", serde_json::json!({}));
    assert_eq!(check["result"]["mode"], "live", "{check}");
    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "updated",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    let unit = fixture.unit();
    let new_pid = serving_pid(&fixture.api_socket);
    assert_ne!(new_pid, old_pid, "the old server still serves");
    assert!(!alive(old_pid), "the old server did not exit");
    assert_eq!(unit.show("ActiveState"), "active");
    assert_eq!(
        unit.main_pid(),
        new_pid,
        "systemd does not follow the new server"
    );
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    assert_eq!(
        file_sha256(Path::new(&format!("/proc/{new_pid}/exe"))),
        build.sha256
    );
    assert!(
        alive(shell_pid),
        "the pane's process did not survive the switch"
    );
    assert!(unit.contains(shell_pid));
    assert!(
        pane_ids(&fixture).contains(&pane_id),
        "pane {pane_id} is gone"
    );

    unit.stop();
    wait_gone(new_pid, "the new server after the unit stopped");
    wait_gone(shell_pid, "the pane's process after the unit stopped");
}

/// The guard's handoff back runs on the new server, which is the unit's main
/// process by then: it moves the main pid on to the previous build the same
/// way. `NotifyAccess=main` is enough, since only main processes notify.
#[test]
fn update_guard_hands_back_inside_a_systemd_notify_unit() {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(
        &["Type=notify", "NotifyAccess=main"],
        &[("HERDR_UPDATE_TEST_GUARD_FAULT", "forward_checks")],
    );
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let invocation = fixture.unit().show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    let log = fixture.guard_log();
    assert_eq!(attempt["outcome"], "rolled_back", "{attempt}\n{log}");
    assert_eq!(log.matches("live handoff to").count(), 2, "{log}");
    let unit = fixture.unit();
    let back_pid = serving_pid(&fixture.api_socket);
    assert_ne!(back_pid, old_pid);
    assert_eq!(
        file_sha256(Path::new(&format!("/proc/{back_pid}/exe"))),
        before.sha256,
        "the previous build does not serve"
    );
    assert_eq!(unit.show("ActiveState"), "active");
    assert_eq!(
        unit.main_pid(),
        back_pid,
        "systemd does not follow the handoff back"
    );
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    assert!(
        alive(shell_pid),
        "the pane's process did not survive both switches"
    );
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
}

/// The manager processes `MAINPID=<new server>` but keeps the old server as its
/// main process (a test fault drops that one notification, so the manager never
/// takes it). The old server aborts before the commit: it keeps serving the same
/// pane as the main process of the same activation, the new server is stopped,
/// and nothing is installed.
#[test]
fn update_apply_aborts_inside_a_systemd_notify_unit_when_the_manager_refuses_the_new_server() {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(
        &["Type=notify", "NotifyAccess=all"],
        &[("HERDR_TEST_SYSTEMD_HANDOVER_FAIL", "refused")],
    );
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let invocation = fixture.unit().show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "failed_no_change",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    let unit = fixture.unit();
    assert_eq!(serving_pid(&fixture.api_socket), old_pid);
    assert_eq!(unit.show("ActiveState"), "active");
    assert_eq!(
        unit.main_pid(),
        old_pid,
        "systemd does not follow the old server"
    );
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    // Whatever else runs in the unit (the pane's shell loop) is not the new build.
    // Read each exe whole, so a short-lived pane process that exits is skipped.
    let new_build_runs = unit.pids().into_iter().any(|pid| {
        fs::read(format!("/proc/{pid}/exe"))
            .is_ok_and(|exe| hex(&sha2::Sha256::digest(&exe)) == build.sha256)
    });
    assert!(!new_build_runs, "the new server still runs in the unit");
    assert!(alive(shell_pid), "the pane's process did not survive");
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
}

/// The manager takes `MAINPID=<new server>` but stops answering who its main
/// process is (a test fault), with the unit's `NotifyAccess=` given. The old
/// server sends no other `MAINPID=`, so the new server is the unit's main process
/// and stopping it would end the unit. The switch commits: the new server keeps
/// serving the pane in the same activation and the old one exits.
fn the_new_server_stays_when_the_manager_stops_answering(notify_access: &str) {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(
        &["Type=notify", notify_access],
        &[("HERDR_TEST_SYSTEMD_HANDOVER_FAIL", "unknown")],
    );
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let invocation = fixture.unit().show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "updated",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    let unit = fixture.unit();
    assert_eq!(unit.show("ActiveState"), "active");
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    let new_pid = serving_pid(&fixture.api_socket);
    assert_ne!(new_pid, old_pid, "the old server still serves");
    assert!(!alive(old_pid), "the old server did not exit");
    assert_eq!(
        unit.main_pid(),
        new_pid,
        "systemd does not follow the new server"
    );
    assert_eq!(
        file_sha256(Path::new(&format!("/proc/{new_pid}/exe"))),
        build.sha256
    );
    assert!(alive(shell_pid), "the pane's process did not survive");
    assert!(unit.contains(shell_pid));
    assert!(pane_ids(&fixture).contains(&pane_id));
}

/// Under `NotifyAccess=main` the old server could not even take the main pid back.
#[test]
fn update_apply_keeps_the_new_server_when_the_manager_stops_answering_inside_a_systemd_notify_unit()
{
    the_new_server_stays_when_the_manager_stops_answering("NotifyAccess=main");
}

/// Under `NotifyAccess=all` a `MAINPID=<old server>` sent after an unanswered
/// read-back would be taken, and the old server's exit would then end the unit.
#[test]
fn update_apply_keeps_the_new_server_when_the_manager_stops_answering_with_notify_access_all() {
    the_new_server_stays_when_the_manager_stops_answering("NotifyAccess=all");
}

/// The new server became the unit's main process, then the commit write to it
/// fails (a test fault). Under `NotifyAccess=main` the old server can't take the
/// main pid back, and it still owns the panes, so the new server must not exit
/// as the main process: it names the old server main again first. The unit stays
/// up in the same activation, the old server serves the pane as the main process,
/// and nothing is installed.
#[test]
fn update_apply_keeps_the_old_server_main_when_the_commit_is_lost_inside_a_systemd_notify_unit() {
    the_old_server_stays_main_when_the_new_server_never_takes_the_panes((
        "HERDR_TEST_HANDOFF_COMMIT_FAIL",
        "1",
    ));
}

/// 2026-11-24, 130 panes: the commit reached the new server, which gave the panes up
/// without reading it (a signal had cut its wait short; here a test fault drops it),
/// and the old server, its commit written, exited too. The unit stopped and every pane
/// died. The old server must keep the panes until the new server says it owns them,
/// so this ends like a commit write that failed.
#[test]
fn update_apply_keeps_the_old_server_main_when_the_new_server_drops_the_commit_inside_a_systemd_notify_unit(
) {
    the_old_server_stays_main_when_the_new_server_never_takes_the_panes((
        "HERDR_TEST_HANDOFF_IMPORT_FAIL",
        "commit_unread",
    ));
}

fn the_old_server_stays_main_when_the_new_server_never_takes_the_panes(fault: (&str, &str)) {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(&["Type=notify", "NotifyAccess=main"], &[fault]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let invocation = fixture.unit().show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    assert_eq!(
        attempt["outcome"],
        "failed_no_change",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    let unit = fixture.unit();
    // The new server hands the main pid back and exits on its own.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let new_build_runs = unit.pids().into_iter().any(|pid| {
            fs::read(format!("/proc/{pid}/exe"))
                .is_ok_and(|exe| hex(&sha2::Sha256::digest(&exe)) == build.sha256)
        });
        if !new_build_runs {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the new server still runs in the unit"
        );
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(unit.show("ActiveState"), "active", "the unit went down");
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    assert_eq!(
        unit.main_pid(),
        old_pid,
        "systemd does not follow the old server"
    );
    assert_eq!(serving_pid(&fixture.api_socket), old_pid);
    assert!(alive(shell_pid), "the pane's process did not survive");
    assert!(unit.contains(shell_pid));
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
}

/// 2026-11-24, 130 panes: a signal reached the new server while it waited for the
/// commit, and it took the interrupted read for a lost commit. It gave the panes up
/// while the old server, its commit written, exited: the unit stopped and every pane
/// died. The server catches SIGHUP and keeps running, so SIGHUP sent to the new server
/// all the while it waits changes nothing: the switch completes in the same activation
/// and the pane's process lives.
#[test]
fn update_apply_switches_live_inside_a_systemd_notify_unit_while_the_new_server_gets_sighup() {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(&["Type=notify", "NotifyAccess=main"], &[]);
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let invocation = fixture.unit().show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);

    let hangups = thread::spawn(move || hang_up_the_import_server_of(old_pid));
    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();
    let hangups = hangups.join().unwrap();

    assert!(hangups > 0, "no SIGHUP reached the new server");
    assert_eq!(
        attempt["outcome"],
        "updated",
        "{attempt}\n{}",
        fixture.guard_log()
    );
    let unit = fixture.unit();
    assert_eq!(unit.show("ActiveState"), "active", "the unit went down");
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    let new_pid = serving_pid(&fixture.api_socket);
    assert_ne!(new_pid, old_pid, "the old server still serves");
    assert_eq!(
        unit.main_pid(),
        new_pid,
        "systemd does not follow the new server"
    );
    assert!(alive(shell_pid), "the pane's process did not survive");
    assert!(pane_ids(&fixture).contains(&pane_id));
}

/// SIGHUP, every millisecond, to the import server `old_pid` spawns, from when it
/// catches SIGHUP (before that SIGHUP kills it, a different failure) until one of the
/// two is gone. Returns how many were sent.
fn hang_up_the_import_server_of(old_pid: u32) -> usize {
    let deadline = Instant::now() + ATTEMPT_TIMEOUT;
    let mut import_pid = None;
    let mut sent = 0;
    while alive(old_pid) && Instant::now() < deadline {
        let Some(pid) = import_pid.or_else(|| import_server_of(old_pid)) else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        if !alive(pid) {
            break;
        }
        import_pid = Some(pid);
        if catches_sighup(pid) && unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) } == 0 {
            sent += 1;
        }
        thread::sleep(Duration::from_millis(1));
    }
    sent
}

/// The `server --handoff-import` child of `parent`.
fn import_server_of(parent: u32) -> Option<u32> {
    fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .find(|pid| {
            let ppid = fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    let (_, fields) = stat.rsplit_once(") ")?;
                    fields.split_whitespace().nth(1)?.parse::<u32>().ok()
                });
            ppid == Some(parent)
                && fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| {
                    cmdline
                        .split(|byte| *byte == 0)
                        .any(|arg| arg == b"--handoff-import")
                })
        })
}

fn catches_sighup(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix("SigCgt:"))?;
            u64::from_str_radix(mask.trim(), 16).ok()
        })
        .is_some_and(|mask| mask & (1 << (libc::SIGHUP - 1)) != 0)
}

/// The new build can't hand the unit's main pid back after a lost commit (a test
/// fault makes it answer `ready` like an older build). Under systemd the old server
/// must not give it the main pid, so it refuses the switch before sending any
/// `MAINPID=`: the old server keeps serving as the main process of the same
/// activation, and nothing is installed.
#[test]
fn update_apply_refuses_a_new_build_that_cannot_hand_the_main_pid_back_inside_a_systemd_notify_unit(
) {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(
        &["Type=notify", "NotifyAccess=main"],
        &[("HERDR_TEST_HANDOFF_NO_MAIN_PID_RECOVERY", "1")],
    );
    let (pane_id, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let invocation = fixture.unit().show("InvocationID");
    let old_pid = serving_pid(&fixture.api_socket);
    let before = install_identity(&fixture.install);

    let attempt_id = fixture.apply(serde_json::json!({"build_id": build.build_id}));
    let attempt = fixture.wait_for_outcome(&attempt_id);
    fixture.wait_for_guard_exit();

    let log = fixture.guard_log();
    assert_eq!(attempt["outcome"], "failed_no_change", "{attempt}\n{log}");
    assert!(
        attempt["message"]
            .as_str()
            .is_some_and(|message| message.contains("can't take over safely under systemd")),
        "{attempt}"
    );
    let unit = fixture.unit();
    assert_eq!(unit.show("ActiveState"), "active", "the unit went down");
    assert_eq!(unit.show("InvocationID"), invocation, "the unit restarted");
    assert_eq!(
        unit.main_pid(),
        old_pid,
        "systemd does not follow the old server"
    );
    assert_eq!(serving_pid(&fixture.api_socket), old_pid);
    let new_build_runs = unit.pids().into_iter().any(|pid| {
        fs::read(format!("/proc/{pid}/exe"))
            .is_ok_and(|exe| hex(&sha2::Sha256::digest(&exe)) == build.sha256)
    });
    assert!(!new_build_runs, "the new server still runs in the unit");
    assert!(alive(shell_pid), "the pane's process did not survive");
    assert!(pane_ids(&fixture).contains(&pane_id));
    let after = install_identity(&fixture.install);
    assert_eq!((after.inode, after.sha256), (before.inode, before.sha256));
}

/// A `Type=simple` unit can't follow a new main process, so the update is
/// refused before anything is touched, as before, and so is a plain handoff.
#[test]
fn update_apply_still_refuses_a_live_switch_in_a_simple_systemd_unit() {
    if !user_systemd_available() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.start_server_in_unit(&["Type=simple"], &[]);
    let (_, shell_pid) = open_pane(&fixture);
    let build = fixture.publish_build(protocol(&fixture));
    let old_pid = serving_pid(&fixture.api_socket);

    let check = fixture.request("server.update_check", serde_json::json!({}));
    assert_eq!(check["result"]["mode"], "restart_required", "{check}");
    assert_eq!(check["result"]["reason"], "systemd_main_process", "{check}");
    let refused = fixture.request(
        "server.update_apply",
        serde_json::json!({"build_id": build.build_id}),
    );
    assert_eq!(
        refused["error"]["code"], "update_restart_required",
        "{refused}"
    );
    let handoff = fixture.request("server.live_handoff", serde_json::json!({}));
    assert_eq!(
        handoff["error"]["code"], "handoff_refused_supervised",
        "{handoff}"
    );

    assert_eq!(serving_pid(&fixture.api_socket), old_pid);
    assert_eq!(fixture.unit().show("ActiveState"), "active");
    assert!(alive(shell_pid));
}
