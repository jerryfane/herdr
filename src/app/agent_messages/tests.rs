use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use super::worker::{first_program, Order, Pace, Worker};
use crate::api::schema::{AgentMessagesState, AgentMessagesStatus};

const DEADLINE: Duration = Duration::from_secs(20);

/// Answers like gitmoot; files next to it say what it finds, and `calls` is
/// what it was asked.
const FAKE: &str = r#"#!/bin/sh
here=$(dirname "$0")
echo "$*" >> "$here/calls"
case "$*" in
"mailbox capabilities --json")
  if [ -e "$here/old" ]; then echo 'unknown command "mailbox"' >&2; exit 2; fi
  echo '{"mailbox":1,"version":"v0.11.0","home":"/home/me/.gitmoot"}' ;;
"daemon status")
  if [ -e "$here/daemon" ]; then echo "daemon running pid 7"; else echo "daemon stopped"; fi ;;
"daemon start")
  if [ -e "$here/daemon" ]; then echo "daemon already running with pid 7" >&2; exit 1; fi
  touch "$here/daemon" ;;
*) exit 9 ;;
esac
"#;

struct Fake(PathBuf);

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Fake {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("herdr-agent-messages-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn installed(tag: &str) -> Self {
        let fake = Self::new(tag);
        install(&fake.0);
        fake
    }

    fn set(&self, flag: &str) {
        std::fs::write(self.0.join(flag), "").unwrap();
    }

    fn calls(&self, call: &str) -> usize {
        std::fs::read_to_string(self.0.join("calls"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with(call))
            .count()
    }

    fn wait_for_calls(&self, call: &str, count: usize) {
        let deadline = Instant::now() + DEADLINE;
        while self.calls(call) < count {
            assert!(Instant::now() < deadline, "no {count} calls of {call}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn worker(&self, pace: Pace) -> Running {
        let dir = self.0.clone();
        let (orders, inbox) = channel();
        let (report, statuses) = channel();
        let worker = Worker::new(
            move || first_program([dir.clone()].into_iter()),
            move |status| {
                let _ = report.send(status);
            },
            pace,
        );
        std::thread::spawn(move || worker.run(inbox));
        orders.send(Order::Enabled(true)).unwrap();
        Running { orders, statuses }
    }
}

fn install(dir: &Path) {
    let program = dir.join("gitmoot.new");
    std::fs::write(&program, FAKE).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(program, dir.join("gitmoot")).unwrap();
}

struct Running {
    orders: Sender<Order>,
    statuses: Receiver<AgentMessagesStatus>,
}

impl Running {
    fn wait_for(&self, state: AgentMessagesState) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.statuses.recv_timeout(left) {
                Ok(status) if status.status == state => return,
                Ok(_) => {}
                Err(error) => panic!("never {state:?}: {error}"),
            }
        }
    }
}

fn quick() -> Pace {
    Pace {
        look: Duration::from_millis(20),
        first_pause: Duration::from_millis(20),
        longest_pause: Duration::from_millis(50),
    }
}

#[test]
fn a_gitmoot_installed_later_is_found_and_its_daemon_started() {
    let fake = Fake::new("later");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::Missing);

    install(&fake.0);
    running.wait_for(AgentMessagesState::On);
    assert_eq!(fake.calls("daemon start"), 1);
}

#[test]
fn a_gitmoot_without_mailboxes_is_asked_less_and_less_and_gets_no_daemon() {
    let fake = Fake::installed("old");
    fake.set("old");
    let running = fake.worker(Pace {
        look: Duration::from_millis(20),
        first_pause: Duration::from_millis(100),
        longest_pause: Duration::from_secs(60),
    });
    running.wait_for(AgentMessagesState::TooOld);

    // Looks at 0, 100, 300 and 700 ms; a fixed pause would make ten of them.
    std::thread::sleep(Duration::from_secs(1));
    let looks = fake.calls("mailbox capabilities");
    assert!((2..=5).contains(&looks), "{looks} looks");
    assert_eq!(fake.calls("daemon"), 0);
}

#[test]
fn a_running_daemon_is_only_looked_at() {
    let fake = Fake::installed("running");
    fake.set("daemon");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::On);

    fake.wait_for_calls("daemon status", 4);
    assert_eq!(fake.calls("daemon"), fake.calls("daemon status"));
}

#[test]
fn a_daemon_that_died_is_started_again_once() {
    let fake = Fake::installed("died");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::On);

    std::fs::remove_file(fake.0.join("daemon")).unwrap();
    running.wait_for(AgentMessagesState::Starting);
    running.wait_for(AgentMessagesState::On);
    let looks = fake.calls("daemon status");
    fake.wait_for_calls("daemon status", looks + 3);
    assert_eq!(fake.calls("daemon start"), 2);
}

#[test]
fn turned_off_gitmoot_is_left_alone() {
    let fake = Fake::installed("off");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::On);

    running.orders.send(Order::Enabled(false)).unwrap();
    running.wait_for(AgentMessagesState::Off);
    let calls = fake.calls("");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(fake.calls(""), calls);
}

#[test]
fn the_first_folder_with_a_gitmoot_that_can_run_wins() {
    let fake = Fake::new("order");
    let folder = |name: &str| {
        let dir = fake.0.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };
    let (text, directory, first, second) = (
        folder("text"),
        folder("directory"),
        folder("first"),
        folder("second"),
    );
    std::fs::write(text.join("gitmoot"), "not a program").unwrap();
    std::fs::create_dir(directory.join("gitmoot")).unwrap();
    install(&first);
    install(&second);

    let found = first_program([text, directory, first.clone(), second].into_iter());
    assert_eq!(found, Some(first.join("gitmoot")));
}
