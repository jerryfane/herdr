//! herdr's own `/reload keep` with a real program in the terminal. Linux only:
//! the pretend omp needs a copy of a shell under another name.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::mailbox_tests::{Herdr, OMP_INPUT};
use crate::events::AppEvent;
use crate::terminal::{TerminalId, TerminalRuntime};

const SCRIPT: &str = "lib/node_modules/@oh-my-pi/pi-coding-agent/dist/cli.js";

/// An omp from a package, run by a pretend bun. It has the command `command`,
/// and writes down what is typed into it. With a file `slow` it does not
/// answer what it has.
fn omp_text(state: &Path, command: &str) -> String {
    format!(
        r#"state='{}'
case "$*" in *"--mode rpc"*)
  [ -e "$state/slow" ] && exec sleep 60
  echo '{{"type":"response","id":"commands","success":true,"data":{{"commands":[{{"name":"{command}"}}]}}}}'
  echo '{{"type":"response","id":"models","success":true,"data":{{"models":[]}}}}'
  cat >/dev/null
  exit ;;
esac
printf '{}'
while read -r line; do echo "$line" >> "$state/typed"; done
"#,
        state.display(),
        OMP_INPUT.replace('\n', "\\n"),
    )
}

struct LateOmp {
    dir: PathBuf,
    herdr: Herdr,
}

impl Drop for LateOmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl LateOmp {
    /// An omp that has `command` and waits for a prompt in a pane.
    async fn with(tag: &str, command: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("herdr-late-omp-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (state, script, bun) = (dir.join("state"), dir.join(SCRIPT), dir.join("bun"));
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, omp_text(&state, command)).unwrap();
        std::fs::copy("/bin/bash", &bun).unwrap();
        // Files as new as the process could have been written after it started.
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let mut herdr = Herdr::with_agents(1);
        herdr.runs_omp(0, OMP_INPUT);
        let pane_id = herdr.app.state.workspaces[0].tabs[0].root_pane;
        let argv = [
            "/bin/bash",
            "-c",
            r#"exec -a bun "$0" "$1""#,
            bun.to_str().unwrap(),
            script.to_str().unwrap(),
        ]
        .map(String::from);
        let runtime = TerminalRuntime::spawn_argv_command(
            pane_id,
            24,
            80,
            dir.clone(),
            &argv,
            &crate::pane::PaneLaunchEnv::default(),
            crate::pane::AgentDetection::Disabled,
            0,
            crate::terminal_theme::TerminalTheme::default(),
            None,
            herdr.app.event_tx.clone(),
            herdr.app.render_notify.clone(),
            herdr.app.render_dirty.clone(),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !runtime.detection_text().contains("╰─") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the omp shows its input line");
        herdr.app.state.workspaces[0].test_runtimes.clear();
        let id = TerminalId::from_persisted(herdr.id(0));
        herdr.app.terminal_runtimes.insert(id, runtime);
        Self { dir, herdr }
    }

    /// The add-on comes; whether herdr will try this omp again afterwards.
    async fn add_on_installed(&mut self) -> bool {
        let app = &mut self.herdr.app;
        app.handle_internal_event(AppEvent::OmpAddOnInstalled);
        app.reload_late_omps(Instant::now());
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                let event = app.event_rx.recv().await.expect("event channel is open");
                if let AppEvent::OmpReloadEnded { try_again, .. } = event {
                    return try_again;
                }
            }
        })
        .await
        .expect("herdr is done with the omp")
    }

    fn typed(&self) -> String {
        std::fs::read_to_string(self.dir.join("state/typed")).unwrap_or_default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_omp_whose_files_are_its_own_is_told_to_reload() {
    let mut omp = LateOmp::with("same", "reload").await;
    assert!(!omp.add_on_installed().await);
    // The omp writes down what it reads after herdr has typed it.
    let _ = tokio::time::timeout(Duration::from_secs(20), async {
        while omp.typed().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(omp.typed(), "/reload keep\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_omp_replaced_on_disk_since_it_started_gets_nothing_typed() {
    let mut omp = LateOmp::with("replaced", "plan").await;
    let next = omp.dir.join("state/next");
    std::fs::write(&next, omp_text(&omp.dir.join("state"), "reload")).unwrap();
    std::fs::rename(next, omp.dir.join(SCRIPT)).unwrap();

    assert!(!omp.add_on_installed().await, "this run never gets it");
    assert_eq!(omp.typed(), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_omp_too_slow_to_say_what_it_has_is_tried_again() {
    let mut omp = LateOmp::with("slow", "reload").await;
    std::fs::write(omp.dir.join("state/slow"), "").unwrap();
    assert!(omp.add_on_installed().await);
    assert_eq!(omp.typed(), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_omp_without_the_command_is_not_tried_again() {
    let mut omp = LateOmp::with("without", "plan").await;
    assert!(!omp.add_on_installed().await);
    assert_eq!(omp.typed(), "");
}
