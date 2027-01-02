use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use super::mailboxes::{Mailbox, Presence};
use super::worker::{first_program, Order, Pace, Server, Worker};
use super::{remember, Waiting};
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
"plugin path omp")
  echo "$here/add-on.ts" ;;
"plugin install omp")
  printf '%s\n' "$PI_CODING_AGENT_DIR" >> "$here/omp-dirs"
  if [ -e "$here/changed" ]; then echo "contains local changes" >&2; exit 1; fi
  touch "$here/add-on.ts" ;;
"mailbox sync --json")
  cat > "$here/list"
  if [ -p "$here/gate" ]; then read -r _ < "$here/gate"; rm "$here/gate"; fi
  if [ -e "$here/full" ]; then echo "disk full" >&2; exit 1; fi
  echo '{"v":1,"mailboxes":[{"id":"term_a","waiting":2,"inbox":"unregistered"},{"id":"term_b","waiting":0}]}'
  echo answered >> "$here/calls" ;;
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
        self.worker_that(true, pace)
    }

    fn worker_that(&self, manage: bool, pace: Pace) -> Running {
        let dir = self.0.clone();
        let omp = self.0.join("omp");
        let (orders, inbox) = channel();
        let (report, statuses) = channel();
        let (new, new_add_ons) = channel();
        let waiting = Waiting::default();
        let worker = Worker::new(
            move || first_program("gitmoot", [dir.clone()].into_iter()),
            move || omp.exists(),
            move |status| {
                let _ = report.send(status);
            },
            move || {
                let _ = new.send(());
            },
            pace,
            Server {
                host: "machine_1".into(),
                socket: "/run/herdr.sock".into(),
                seen_file: self.0.join("seen.json"),
            },
            waiting.clone(),
        );
        std::thread::spawn(move || worker.run(inbox));
        orders
            .send(Order::Configure {
                enabled: true,
                manage,
            })
            .unwrap();
        Running {
            orders,
            statuses,
            new_add_ons,
            waiting,
        }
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
    new_add_ons: Receiver<()>,
    waiting: Waiting,
}

impl Running {
    fn turn_off(&self) {
        self.orders
            .send(Order::Configure {
                enabled: false,
                manage: true,
            })
            .unwrap();
    }

    fn list(&self, name: &str) {
        self.list_kind(name, "claude");
    }

    fn list_kind(&self, name: &str, kind: &str) {
        self.orders
            .send(Order::Agents(vec![Mailbox {
                id: "term_a".into(),
                session: "3".into(),
                name: name.into(),
                kind: kind.into(),
                pane: "w1:p1".into(),
                state: Presence::Live,
                owner_ms: 7,
            }]))
            .unwrap();
    }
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

    running.turn_off();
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

    let found = first_program(
        "gitmoot",
        [text, directory, first.clone(), second].into_iter(),
    );
    assert_eq!(found, Some(first.join("gitmoot")));
}

/// A pace at which nothing is looked at again while a test runs.
fn patient() -> Pace {
    Pace {
        look: Duration::from_secs(600),
        ..quick()
    }
}

#[test]
fn gitmoot_gets_the_agents_and_says_who_has_a_message_waiting() {
    let fake = Fake::installed("sync");
    let running = fake.worker(patient());
    running.wait_for(AgentMessagesState::On);
    running.waiting.note("term_b", true);
    running.list("designer");
    fake.wait_for_calls("answered", 1);
    // The next order is taken only after the answer.
    running.turn_off();
    running.wait_for(AgentMessagesState::Off);
    assert!(running.waiting.has("term_a"));
    assert!(!running.waiting.has("term_b"));

    let list: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fake.0.join("list")).unwrap()).unwrap();
    assert_eq!(
        list,
        serde_json::json!({
            "v": 1, "host": "machine_1", "socket": "/run/herdr.sock",
            "agents": [{
                "id": "term_a", "session": "3", "name": "designer", "kind": "claude",
                "pane": "w1:p1", "state": "live", "owner_ms": 7,
            }],
        })
    );
}

#[test]
fn of_the_lists_that_come_during_a_call_only_the_newest_is_sent() {
    let fake = Fake::installed("newest");
    let gate = fake.0.join("gate");
    assert!(std::process::Command::new("mkfifo")
        .arg(&gate)
        .status()
        .unwrap()
        .success());
    let running = fake.worker(patient());
    running.list("first");
    fake.wait_for_calls("mailbox sync", 1);
    running.list("second");
    running.list("third");
    // Returns once the first call reads it, so that call goes on only now.
    std::fs::write(&gate, "go\n").unwrap();
    fake.wait_for_calls("answered", 2);
    running.turn_off();
    running.wait_for(AgentMessagesState::Off);

    assert_eq!(fake.calls("mailbox sync"), 2);
    let list = std::fs::read_to_string(fake.0.join("list")).unwrap();
    assert!(list.contains("third"), "{list}");
}

#[test]
fn a_list_gitmoot_refused_is_sent_again_until_it_is_taken() {
    let fake = Fake::installed("refused");
    fake.set("full");
    let running = fake.worker(patient());
    running.list("designer");
    running.wait_for(AgentMessagesState::Failing);
    fake.wait_for_calls("mailbox sync", 3);

    std::fs::remove_file(fake.0.join("full")).unwrap();
    running.wait_for(AgentMessagesState::On);
    assert!(running.waiting.has("term_a"));
}

#[test]
fn a_gitmoot_that_was_away_gets_the_agents_again() {
    let fake = Fake::installed("away");
    let running = fake.worker(quick());
    running.list("designer");
    fake.wait_for_calls("answered", 1);

    std::fs::remove_file(fake.0.join("gitmoot")).unwrap();
    running.wait_for(AgentMessagesState::Missing);
    assert_eq!(fake.calls("mailbox sync"), 1);
    install(&fake.0);
    fake.wait_for_calls("answered", 2);
}

#[test]
fn a_restart_expects_messages_to_work_until_gitmoot_is_gone() {
    use AgentMessagesState::{Failing, Missing, On, Starting, TooOld};
    let file = std::env::temp_dir().join(format!(
        "herdr-agent-messages-worked-{}",
        std::process::id()
    ));
    for (status, expected) in [
        (Starting, false),
        (Missing, false),
        (On, true),
        (Failing, true),
        (Starting, true),
        (TooOld, false),
    ] {
        remember(status, &file);
        assert_eq!(file.exists(), expected, "{status:?}");
    }
}

#[test]
fn omp_gets_the_add_on_that_takes_messages_once() {
    let fake = Fake::installed("add-on");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::On);
    fake.wait_for_calls("daemon status", 4);
    assert_eq!(fake.calls("plugin install omp"), 0, "there is no omp");

    fake.set("omp");
    fake.wait_for_calls("plugin install omp", 1);
    let looks = fake.calls("daemon status");
    fake.wait_for_calls("daemon status", looks + 4);
    assert_eq!(fake.calls("plugin install omp"), 1);
}

#[test]
fn an_add_on_gitmoot_will_not_replace_does_not_stop_the_messages() {
    let fake = Fake::installed("add-on-changed");
    fake.set("omp");
    fake.set("changed");
    let running = fake.worker(quick());
    running.list("builder");
    running.wait_for(AgentMessagesState::On);
    fake.wait_for_calls("mailbox sync", 1);

    std::fs::remove_file(fake.0.join("changed")).unwrap();
    let tries = fake.calls("plugin install omp");
    fake.wait_for_calls("plugin install omp", tries + 1);
}

/// An omp that starts before the add-on is there goes without it.
#[test]
fn omp_gets_its_add_on_before_the_daemon_starts() {
    let fake = Fake::installed("add-on-first");
    fake.set("omp");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::On);
    let calls = std::fs::read_to_string(fake.0.join("calls")).unwrap();
    let place = |call: &str| calls.lines().position(|line| line == call);
    assert!(place("plugin install omp").is_some(), "{calls}");
    assert!(
        place("plugin install omp") < place("daemon start"),
        "{calls}"
    );
}

#[test]
fn only_the_first_add_on_is_news_for_the_omps_that_run() {
    let fake = Fake::installed("add-on-news");
    // The omp herdr sees in a pane need not be on its `PATH`. It gets the
    // add-on without waiting for the next look.
    let running = fake.worker(patient());
    running.wait_for(AgentMessagesState::On);
    running.list_kind("builder", "omp");
    running.new_add_ons.recv_timeout(DEADLINE).unwrap();

    std::fs::remove_file(fake.0.join("calls")).unwrap();
    fake.set("omp");
    let again = fake.worker(quick());
    again.wait_for(AgentMessagesState::On);
    assert_eq!(fake.calls("plugin install omp"), 1);
    assert!(again.new_add_ons.try_recv().is_err());
}

#[test]
fn a_gitmoot_someone_else_looks_after_is_used_but_never_changed() {
    let fake = Fake::installed("unmanaged");
    fake.set("omp");
    let running = fake.worker_that(false, quick());
    running.list_kind("builder", "omp");
    running.wait_for(AgentMessagesState::Failing);

    fake.set("daemon");
    running.wait_for(AgentMessagesState::On);
    fake.wait_for_calls("answered", 1);

    // Its owner replaces it: herdr waits until it is back.
    std::fs::remove_file(fake.0.join("daemon")).unwrap();
    install(&fake.0);
    running.wait_for(AgentMessagesState::Failing);
    fake.set("daemon");
    running.wait_for(AgentMessagesState::On);
    assert_eq!(fake.calls("daemon start"), 0);
    assert_eq!(fake.calls("plugin"), 0);
}

#[test]
fn a_list_with_an_omp_makes_no_extra_look_at_a_gitmoot_someone_else_looks_after() {
    let fake = Fake::installed("unmanaged-lists");
    fake.set("daemon");
    let running = fake.worker_that(false, patient());
    running.wait_for(AgentMessagesState::On);
    for count in 1..=3 {
        running.list_kind(&format!("builder{count}"), "omp");
        fake.wait_for_calls("answered", count);
    }
    running.turn_off();
    running.wait_for(AgentMessagesState::Off);
    assert_eq!(fake.calls("daemon status"), 1);
}

struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);

impl EnvRestore {
    fn save(keys: &[&'static str]) -> Self {
        Self(
            keys.iter()
                .map(|&key| (key, std::env::var_os(key)))
                .collect(),
        )
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[test]
fn omp_add_on_uses_herdr_omp_config_dir() {
    let _guard = crate::config::test_config_env_lock().lock().unwrap();
    let _restore = EnvRestore::save(&["HOME", "PI_CODING_AGENT_DIR", "PI_CONFIG_DIR"]);
    let fake = Fake::installed("add-on-piconfig");
    fake.set("omp");
    std::env::set_var("HOME", &fake.0);
    std::env::remove_var("PI_CODING_AGENT_DIR");
    std::env::set_var("PI_CONFIG_DIR", ".myomp");

    let running = fake.worker(quick());
    fake.wait_for_calls("plugin install omp", 1);
    running.turn_off();
    running.wait_for(AgentMessagesState::Off);

    let recorded = std::fs::read_to_string(fake.0.join("omp-dirs")).unwrap();
    assert_eq!(
        recorded.trim(),
        fake.0.join(".myomp/agent").display().to_string()
    );
}

#[test]
fn omp_installed_by_bun_is_found_with_short_path() {
    let _guard = crate::config::test_config_env_lock().lock().unwrap();
    let _restore = EnvRestore::save(&["HOME", "PATH"]);
    let fake = Fake::new("bun-omp");
    let bun_bin = fake.0.join(".bun/bin");
    let empty_bin = fake.0.join("empty-bin");
    std::fs::create_dir_all(&bun_bin).unwrap();
    std::fs::create_dir_all(&empty_bin).unwrap();
    let omp = bun_bin.join("omp");
    std::fs::write(&omp, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&omp, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::env::set_var("HOME", &fake.0);
    std::env::set_var("PATH", &empty_bin);
    assert!(super::worker::has_omp());
}

#[test]
fn updated_gitmoot_installs_its_omp_add_on_on_the_next_look() {
    let fake = Fake::installed("add-on-updated");
    fake.set("omp");
    let running = fake.worker(quick());
    running.wait_for(AgentMessagesState::On);
    fake.wait_for_calls("plugin install omp", 1);
    let looks = fake.calls("daemon status");
    fake.wait_for_calls("daemon status", looks + 3);
    assert_eq!(fake.calls("plugin install omp"), 1);

    // Replace gitmoot in place with a new binary (new inode and size).
    let program = fake.0.join("gitmoot.v2");
    std::fs::write(&program, format!("{FAKE}\n# v2\n")).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(program, fake.0.join("gitmoot")).unwrap();

    fake.wait_for_calls("plugin install omp", 2);
    let looks = fake.calls("daemon status");
    fake.wait_for_calls("daemon status", looks + 3);
    assert_eq!(fake.calls("plugin install omp"), 2);
}
