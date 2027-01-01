use std::cell::Cell;

use super::*;

fn catalog(models: &[&str]) -> Catalog {
    let models: Vec<_> = models
        .iter()
        .map(|id| serde_json::json!({ "provider": "pretend", "id": id, "name": id }))
        .collect();
    Catalog::new(
        serde_json::from_value(serde_json::json!({ "commands": [] })).unwrap(),
        serde_json::from_value(serde_json::json!({ "models": models })).unwrap(),
    )
}

fn minutes_later(slot: &Slot, minutes: u64) {
    if let Some(kept) = slot.0.lock().unwrap().as_mut() {
        kept.at -= Duration::from_secs(60 * minutes);
    }
}

#[test]
fn a_sign_in_shows_soon_and_a_list_is_kept_for_minutes() {
    let asked = Cell::new(0);
    let slot = Slot::default();
    let get = |models: &[&str]| {
        slot.get(MaxAge::Fresh, || {
            asked.set(asked.get() + 1);
            Ok(catalog(models))
        })
        .unwrap()
        .models
        .len()
    };
    assert_eq!(get(&[]), 0);
    minutes_later(&slot, 1);
    assert_eq!(get(&["big-1"]), 1, "signed in meanwhile");
    minutes_later(&slot, 1);
    assert_eq!(get(&["big-1", "small-1"]), 1, "kept");
    assert_eq!(asked.get(), 2);
    minutes_later(&slot, 10);
    assert_eq!(get(&["big-1", "small-1"]), 2);
}

#[test]
fn an_omp_without_a_sign_in_still_lists_its_commands() {
    // Like omp 19.8: no model to use ends it, a named one does not.
    let script = r#"case "$*" in *--model*) ;; *) exit 1;; esac
        echo '{"type":"response","id":"commands","success":true,"data":{"commands":[{"name":"plan"}]}}'
        echo '{"type":"response","id":"models","success":true,"data":{"models":[]}}'
        cat >/dev/null"#;
    let omp = Omp {
        key: Key {
            program: "/bin/sh".into(),
            modified: None,
            args: vec!["-c".into(), script.into(), "omp".into()],
            env: 0,
            folder: "/".into(),
        },
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
    };
    let catalog = omp.ask().unwrap();
    assert!(catalog.find("/plan").is_some());
    assert!(catalog.models.is_empty());
}

#[test]
fn the_agents_profile_and_script_reach_the_second_omp() {
    let argv = |args: &[&str]| -> Vec<String> { args.iter().map(|arg| (*arg).into()).collect() };
    assert_eq!(
        own_args(
            Path::new("/usr/bin/omp"),
            &argv(&["omp", "--resume", "x.jsonl", "--profile", "work"])
        ),
        Some((vec!["--profile".into(), "work".into()], None))
    );
    assert_eq!(
        own_args(
            Path::new("/usr/bin/bun"),
            &argv(&["bun", "run", "/opt/omp/cli.js", "--profile=work"])
        ),
        Some((
            vec!["--profile=work".into()],
            Some(PathBuf::from("/opt/omp/cli.js"))
        ))
    );
}

#[test]
fn the_second_omp_does_not_report_as_the_agents_pane() {
    let env = agent_env(b"HOME=/home/a\0HERDR_PANE_ID=w1:p1\0KEY=a=b\0");
    let expected: Vec<(OsString, OsString)> = vec![
        ("HOME".into(), "/home/a".into()),
        ("KEY".into(), "a=b".into()),
    ];
    assert_eq!(env, expected);
}

#[test]
fn two_accounts_in_one_home_do_not_share_a_list() {
    let hash = |environ: &[u8]| env_hash(&agent_env(environ));
    let work = hash(b"HOME=/home/a\0PI_CODING_AGENT_DIR=/home/a/work\0SHLVL=1\0");
    assert_ne!(
        work,
        hash(b"HOME=/home/a\0PI_CODING_AGENT_DIR=/home/a/own\0SHLVL=1\0")
    );
    assert_eq!(
        work,
        hash(b"SHLVL=2\0PI_CODING_AGENT_DIR=/home/a/work\0HOME=/home/a\0HERDR_PANE_ID=w1:p2\0")
    );
}
