use super::*;

// Codex is only a registry key here; behavior tests supply synthetic rules.
fn remote_manifest(version: &str, state: &str, contains: &str) -> String {
    format!(
        r#"
id = "codex"
version = "{version}"
min_engine_version = 1
updated_at = "2026-06-10T12:00:00Z"

[[rules]]
id = "test"
state = "{state}"
contains = ["{contains}"]
"#
    )
}

fn local_manifest(state: &str, contains: &str) -> String {
    format!(
        r#"
id = "codex"

[[rules]]
id = "test"
state = "{state}"
contains = ["{contains}"]
"#
    )
}

fn rules_manifest(rules: &str) -> String {
    format!(
        r#"
id = "codex"

{rules}
"#
    )
}

fn with_manifest_dirs<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let _guard = crate::config::test_config_env_lock().lock().unwrap();
    let old_config = std::env::var_os("XDG_CONFIG_HOME");
    let old_state = std::env::var_os("XDG_STATE_HOME");
    let base = std::env::temp_dir().join(format!(
        "herdr-manifest-loader-{name}-{}",
        std::process::id()
    ));
    let config_dir = base.join("config");
    let state_dir = base.join("state");
    let _ = std::fs::remove_dir_all(&base);
    std::env::set_var("XDG_CONFIG_HOME", &config_dir);
    std::env::set_var("XDG_STATE_HOME", &state_dir);
    reload_manifests();
    let result = f();
    match old_config {
        Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
        None => std::env::remove_var("XDG_CONFIG_HOME"),
    }
    match old_state {
        Some(value) => std::env::set_var("XDG_STATE_HOME", value),
        None => std::env::remove_var("XDG_STATE_HOME"),
    }
    reload_manifests();
    let _ = std::fs::remove_dir_all(&base);
    result
}

fn write_remote_codex(content: &str) {
    let path = crate::detect::manifest_update::remote_manifest_path(Agent::Codex);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    reload_manifests();
}

fn write_remote_codex_without_reload(content: &str) {
    let path = crate::detect::manifest_update::remote_manifest_path(Agent::Codex);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn write_local_codex(content: &str) {
    let path = override_path(Agent::Codex).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    reload_manifests();
}

#[test]
fn submission_verification_reports_the_effective_manifest() {
    with_manifest_dirs("composer-support", || {
        let summaries = manifest_summaries();
        assert!(
            summaries
                .iter()
                .find(|summary| summary.agent == Agent::Claude)
                .unwrap()
                .submission_verification_supported
        );
        assert!(
            !summaries
                .iter()
                .find(|summary| summary.agent == Agent::Codex)
                .unwrap()
                .submission_verification_supported
        );
        assert!(submission_verification_supported(Agent::Claude));
        assert!(!submission_verification_supported(Agent::Codex));

        write_local_codex(&format!(
            "{}\n[composer]\nregion = \"prompt_box_body\"\n",
            local_manifest("working", "active-marker")
        ));
        assert!(
            manifest_summaries()
                .iter()
                .find(|summary| summary.agent == Agent::Codex)
                .unwrap()
                .submission_verification_supported
        );
        assert!(submission_verification_supported(Agent::Codex));
    });
}

#[test]
fn known_agent_no_match_defaults_to_idle_fallback() {
    with_manifest_dirs("no-match", || {
        write_local_codex(&local_manifest("working", "active-marker"));
        let explain = explain(Agent::Codex, "unmatched-marker");

        assert_eq!(explain.state, AgentState::Idle);
        assert!(!explain.visible_idle);
        assert_eq!(
            explain.fallback_reason.as_deref(),
            Some(DEFAULT_KNOWN_AGENT_IDLE_FALLBACK)
        );
    });
}

#[test]
fn rule_semantics_apply_gates_priority_and_line_regex() {
    with_manifest_dirs("rule-semantics", || {
        write_local_codex(&rules_manifest(
            r#"
[[rules]]
id = "low_contains"
state = "idle"
priority = 1
contains = ["match"]

[[rules]]
id = "high_nested_gates"
state = "working"
priority = 10
contains = ["match"]
all = [
  { any = [{ regex = ["w[io]n"] }, { contains = ["fallback"] }] },
]
not = [
  { contains = ["blocked"] },
]

[[rules]]
id = "line_regex"
state = "blocked"
priority = 20
line_regex = ["^exact line$"]
"#,
        ));

        let high = explain(Agent::Codex, "match win");
        assert_eq!(high.state, AgentState::Working);
        assert_eq!(
            high.matched_rule.as_ref().map(|rule| rule.id.as_str()),
            Some("high_nested_gates")
        );

        let not_gate = explain(Agent::Codex, "match win blocked");
        assert_eq!(not_gate.state, AgentState::Idle);
        assert_eq!(
            not_gate.matched_rule.as_ref().map(|rule| rule.id.as_str()),
            Some("low_contains")
        );

        let line = explain(Agent::Codex, "before\nexact line\nafter");
        assert_eq!(line.state, AgentState::Blocked);
        assert_eq!(
            line.matched_rule.as_ref().map(|rule| rule.id.as_str()),
            Some("line_regex")
        );
    });
}

// A synthetic terminal protocol: live controls may precede a named divider
// and an optional panel, but a newer prompt/output makes them historical.
#[test]
fn end_anchored_footer_gates_allow_only_auxiliary_tail() {
    with_manifest_dirs("footer-tail", || {
        write_local_codex(&rules_manifest(
            r#"
[[rules]]
id = "live_controls"
state = "blocked"
region = "whole_recent"
regex = ['(?i)(?:^|\n)controls:\s+(?:confirm-marker|select-marker\s+navigate-marker)\s+cancel-marker[ \t]*\n---[^\n]*(?:\npanel: \d+(?:\nrow: [^\n]+)+(?:\n… \+\d+ pending)?)?(?:\n[ \t]*)*\z']
"#,
        ));
        let footer = "controls: select-marker navigate-marker cancel-marker";
        for tail in [
            "--- name",
            "--- name\npanel: 5\nrow: active\nrow: pending\nrow: pending\nrow: pending\nrow: done\n",
            "--- name\npanel: 5\nrow: active\nrow: done\n… +3 pending",
        ] {
            let live = format!("old output\n{footer}\n{tail}");
            assert_eq!(explain(Agent::Codex, &live).state, AgentState::Blocked);
            for later in [
                "new output",
                "prompt:",
                "--- next\nprompt:",
                "prompt: continue…",
                "working: processing…",
                "…ordinary output",
                "finished…",
                "… +2 arbitrary words",
            ] {
                assert_eq!(
                    explain(Agent::Codex, &format!("{live}\n{later}")).state,
                    AgentState::Idle
                );
            }
        }
        for tail in [
            "--- name\n… +2 pending",
            "--- name\nrow: active",
            "--- name\npanel: 5",
            "--- name\npanel: 5\nrow: active\n  working: processing…",
            "--- name\npanel: 5\nrow: active\n  prompt: continue…",
        ] {
            assert_eq!(
                explain(Agent::Codex, &format!("{footer}\n{tail}")).state,
                AgentState::Idle
            );
        }
        for controls in [
            "controls: confirm-marker cancel-marker",
            "controls: select-marker\nnavigate-marker cancel-marker",
            "controls:\nselect-marker\nnavigate-marker\ncancel-marker",
        ] {
            assert_eq!(
                explain(Agent::Codex, &format!("{controls}\n--- name")).state,
                AgentState::Blocked
            );
        }
        for controls in [
            "controls: select-marker cancel-marker",
            "controls: navigate-marker cancel-marker",
            "controls: confirm-marker",
            "controls: select-marker unrelated navigate-marker cancel-marker",
            "controls: select-marker\nprompt: navigate-marker cancel-marker",
        ] {
            assert_eq!(
                explain(
                    Agent::Codex,
                    &format!("confirm-marker navigate-marker\n{controls}\n--- name")
                )
                .state,
                AgentState::Idle
            );
        }
    });
}

#[test]
fn paired_alternatives_require_complete_gates_at_bottom_buffer() {
    with_manifest_dirs("paired-alternatives", || {
        write_local_codex(&rules_manifest(
            r#"
[[rules]]
id = "paired"
state = "blocked"
region = "bottom_non_empty_lines(3)"
visible_blocker = true
any = [
  { all = [
    { contains = ["alpha heading"] },
    { regex = ['alpha\s+control\s*\z'] },
  ] },
  { all = [
    { contains = ["beta heading"] },
    { regex = ['beta\s+control\s*\z'] },
  ] },
]
"#,
        ));
        for text in [
            "alpha heading\nalpha control",
            "beta heading\nbeta\ncontrol",
        ] {
            let result = explain(Agent::Codex, text);
            assert_eq!(result.state, AgentState::Blocked);
            assert!(result.visible_blocker);
        }
        for text in [
            "alpha heading\nbeta control",
            "beta heading\nalpha control",
            "beta control",
            "beta heading",
            "beta heading\nbeta control\nnewer content",
            "beta heading\nfiller one\nfiller two\nbeta control",
        ] {
            let result = explain(Agent::Codex, text);
            assert!(result.matched_rule.is_none(), "{text}");
            assert!(!result.visible_blocker, "{text}");
        }
    });
}

#[test]
fn remote_manifest_loads_between_local_override_and_bundled() {
    with_manifest_dirs("remote-source", || {
        write_remote_codex(&remote_manifest("9999.01.01.1", "blocked", "remote-ready"));

        let explain = explain(Agent::Codex, "remote-ready");

        assert_eq!(explain.state, AgentState::Blocked);
        assert!(matches!(
            explain.source,
            Some(ManifestSource::Remote { .. })
        ));
        assert_eq!(explain.manifest_version.as_deref(), Some("9999.01.01.1"));
        assert_eq!(
            explain.cached_remote_version.as_deref(),
            Some("9999.01.01.1")
        );
    });
}

#[test]
fn fallback_explain_preserves_active_manifest_version() {
    with_manifest_dirs("fallback-version", || {
        write_remote_codex(&remote_manifest("9999.01.01.1", "blocked", "remote-ready"));

        let explain = explain(Agent::Codex, "ordinary prompt text");

        assert_eq!(explain.state, AgentState::Idle);
        assert_eq!(
            explain.fallback_reason.as_deref(),
            Some(DEFAULT_KNOWN_AGENT_IDLE_FALLBACK)
        );
        assert_eq!(explain.manifest_version.as_deref(), Some("9999.01.01.1"));
        assert!(matches!(
            explain.source,
            Some(ManifestSource::Remote { .. })
        ));
    });
}

#[test]
fn older_cached_remote_manifest_does_not_shadow_newer_bundled_manifest() {
    with_manifest_dirs("older-remote-bundled-fallback", || {
        write_remote_codex(&remote_manifest("2026.06.10.0", "blocked", "remote-ready"));

        let explain = explain(Agent::Codex, "remote-ready");

        assert!(matches!(explain.source, Some(ManifestSource::Bundled)));
        assert_eq!(
            explain.cached_remote_version.as_deref(),
            Some("2026.06.10.0")
        );
        assert!(explain
            .warning
            .as_deref()
            .is_some_and(|warning| warning.contains("older than bundled")));
    });
}

#[test]
fn local_override_shadows_cached_remote_manifest() {
    with_manifest_dirs("local-shadows-remote", || {
        write_remote_codex(&remote_manifest("9999.01.01.1", "blocked", "remote-ready"));
        write_local_codex(&local_manifest("idle", "local-ready"));

        let explain = explain(Agent::Codex, "local-ready");

        assert_eq!(explain.state, AgentState::Idle);
        assert!(matches!(explain.source, Some(ManifestSource::Override(_))));
        assert!(explain.local_override_shadowing_remote);
        assert_eq!(
            explain.cached_remote_version.as_deref(),
            Some("9999.01.01.1")
        );
    });
}

#[test]
fn invalid_local_override_falls_back_to_cached_remote_manifest() {
    with_manifest_dirs("invalid-local-remote-fallback", || {
        write_remote_codex(&remote_manifest("9999.01.01.1", "blocked", "remote-ready"));
        write_local_codex("id = ");

        let explain = explain(Agent::Codex, "remote-ready");

        assert_eq!(explain.state, AgentState::Blocked);
        assert!(matches!(
            explain.source,
            Some(ManifestSource::Remote { .. })
        ));
        assert!(explain.warning.is_some());
    });
}

#[test]
fn detection_uses_cached_manifest_until_explicit_reload() {
    with_manifest_dirs("cache-boundary", || {
        write_remote_codex(&remote_manifest("9999.01.01.1", "blocked", "cached-ready"));

        let cached = explain(Agent::Codex, "cached-ready");
        assert_eq!(cached.state, AgentState::Blocked);
        assert!(matches!(cached.source, Some(ManifestSource::Remote { .. })));
        assert_eq!(
            cached.matched_rule.as_ref().map(|rule| rule.id.as_str()),
            Some("test")
        );

        write_remote_codex_without_reload(&remote_manifest("9999.01.01.2", "working", "new-ready"));

        let unchanged = explain(Agent::Codex, "new-ready");
        assert_eq!(unchanged.state, AgentState::Idle);
        assert_eq!(
            unchanged.fallback_reason.as_deref(),
            Some(DEFAULT_KNOWN_AGENT_IDLE_FALLBACK)
        );
        assert_eq!(
            unchanged.cached_remote_version.as_deref(),
            Some("9999.01.01.1")
        );

        reload_manifests();

        let reloaded = explain(Agent::Codex, "new-ready");
        assert_eq!(reloaded.state, AgentState::Working);
        assert_eq!(
            reloaded.cached_remote_version.as_deref(),
            Some("9999.01.01.2")
        );
        assert_eq!(
            reloaded.matched_rule.as_ref().map(|rule| rule.id.as_str()),
            Some("test")
        );
    });
}

#[test]
fn compiled_rules_are_shared_until_manifest_reload() {
    with_manifest_dirs("shared-compiled-rules", || {
        write_remote_codex(&format!(
            "{}\nregex = ['^cached-[a-z]+$']\n",
            remote_manifest("9999.01.01.1", "blocked", "cached-ready")
        ));
        let first = load_manifest(Agent::Codex).unwrap();
        let second = load_manifest(Agent::Codex).unwrap();
        assert!(!first.compiled_rules.is_empty());
        assert_eq!(
            first.compiled_rules.as_ptr(),
            second.compiled_rules.as_ptr(),
            "cached loads must retain the same compiled rules and regex search caches"
        );

        write_remote_codex_without_reload(&format!(
            "{}\nregex = ['^new-[a-z]+$']\n",
            remote_manifest("9999.01.01.2", "working", "new-ready")
        ));
        let unchanged = load_manifest(Agent::Codex).unwrap();
        assert_eq!(
            first.compiled_rules.as_ptr(),
            unchanged.compiled_rules.as_ptr()
        );

        reload_manifests_for_agents(&[Agent::Codex]);
        let reloaded = load_manifest(Agent::Codex).unwrap();
        let shared_reload = load_manifest(Agent::Codex).unwrap();
        assert_ne!(
            first.compiled_rules.as_ptr(),
            reloaded.compiled_rules.as_ptr()
        );
        assert_eq!(
            reloaded.compiled_rules.as_ptr(),
            shared_reload.compiled_rules.as_ptr()
        );
        assert!(compiled_rule_matches(
            &first.compiled_rules[0],
            "cached-ready"
        ));
        assert!(!compiled_rule_matches(
            &first.compiled_rules[0],
            "new-ready"
        ));
        assert_eq!(
            explain(Agent::Codex, "new-ready").state,
            AgentState::Working
        );

        std::thread::scope(|scope| {
            for _ in 0..4 {
                let reloaded = &reloaded;
                scope.spawn(move || {
                    let loaded = load_manifest(Agent::Codex).unwrap();
                    assert_eq!(
                        loaded.compiled_rules.as_ptr(),
                        reloaded.compiled_rules.as_ptr()
                    );
                    for _ in 0..8 {
                        assert_eq!(detect(Agent::Codex, "new-ready").state, AgentState::Working);
                    }
                });
            }
        });
    });
}

#[test]
fn osc_regions_use_separate_inputs_and_share_rule_priority() {
    with_manifest_dirs("osc-regions", || {
        write_local_codex(&rules_manifest(
            r#"
[[rules]]
id = "screen"
state = "idle"
priority = 10
region = "whole_recent"
visible_idle = true
contains = ["screen-marker"]

[[rules]]
id = "title"
state = "working"
priority = 20
region = "osc_title"
visible_working = true
regex = ['^title-marker$']

[[rules]]
id = "progress"
state = "blocked"
priority = 30
region = "osc_progress"
visible_blocker = true
regex = ['^progress-marker$']
"#,
        ));
        for (screen, title, progress, state, rule) in [
            ("screen-marker", "", "", AgentState::Idle, "screen"),
            (
                "screen-marker",
                "title-marker",
                "",
                AgentState::Working,
                "title",
            ),
            (
                "screen-marker",
                "title-marker",
                "progress-marker",
                AgentState::Blocked,
                "progress",
            ),
            (
                "screen-marker title-marker progress-marker",
                "",
                "",
                AgentState::Idle,
                "screen",
            ),
        ] {
            let input = DetectionInput {
                screen,
                osc_title: title,
                osc_progress: progress,
            };
            let result = explain_with_input(Agent::Codex, input);
            assert_eq!(result.state, state);
            assert_eq!(
                result
                    .matched_rule
                    .as_ref()
                    .map(|matched| matched.id.as_str()),
                Some(rule)
            );
            let detection =
                crate::detect::detect_agent_with_osc(Some(Agent::Codex), screen, title, progress);
            assert_eq!(detection.state, state);
            assert_eq!(detection.visible_idle, state == AgentState::Idle);
            assert_eq!(detection.visible_working, state == AgentState::Working);
            assert_eq!(detection.visible_blocker, state == AgentState::Blocked);
        }
        let swapped = explain_with_input(
            Agent::Codex,
            DetectionInput {
                screen: "",
                osc_title: "progress-marker",
                osc_progress: "title-marker",
            },
        );
        assert!(swapped.matched_rule.is_none());
    });
}

#[test]
fn skip_rule_suppresses_state_update_without_visible_state_evidence() {
    with_manifest_dirs("skip-rule", || {
        write_local_codex(&rules_manifest(
            r#"
[[rules]]
id = "activity"
state = "working"
priority = 10
visible_working = true
contains = ["activity-marker"]

[[rules]]
id = "overlay"
state = "unknown"
priority = 20
skip_state_update = true
contains = ["overlay-marker"]
"#,
        ));
        let screen = "activity-marker overlay-marker";
        let result = explain(Agent::Codex, screen);
        assert_eq!(result.state, AgentState::Unknown);
        assert!(result.skip_state_update);
        assert_eq!(
            result.skipped_update_reason.as_deref(),
            Some("matched_rule:overlay")
        );
        assert!(!result.visible_idle);
        assert!(!result.visible_working);
        assert!(!result.visible_blocker);
        assert!(detect(Agent::Codex, screen).skip_state_update);
    });
}

#[test]
fn screen_regions_extract_structure_without_classifying_agent_state() {
    for (screen, spec, expected) in [
        ("old\n\nnew\n", "bottom_lines(2)", "\nnew\n"),
        (
            "before\n› input\nafter\n",
            "after_last_prompt_marker",
            "after\n",
        ),
        (
            "before\n› input\nafter\n",
            "before_current_prompt_marker",
            "before\n",
        ),
        (
            "before\n› input\nafter\n",
            "whole_recent_without_current_prompt_marker",
            "",
        ),
        (
            "no marker\n",
            "whole_recent_without_current_prompt_marker",
            "no marker\n",
        ),
        (
            "• old\n■ latest\n› input\n",
            "current_prompt_block_marker",
            "■ latest",
        ),
        (
            "• old\n■ latest\n› input\n",
            "after_current_prompt_block_marker",
            "■ latest\n› input\n",
        ),
        ("› old\n• new\n", "current_prompt_block_marker", ""),
        (
            "above\n\n───\nbody\n───\nfooter\n",
            "above_prompt_box",
            "above\n\n",
        ),
        (
            "above\n\n───\nbody\n───\nfooter\n",
            "last_non_empty_above_prompt_box",
            "above",
        ),
        (
            "above\n───\nbody\n───\nfooter\n",
            "prompt_box_body",
            "body\n",
        ),
        (
            "above\n───\nbody\n───\nfooter\n",
            "after_last_horizontal_rule",
            "footer\n",
        ),
    ] {
        assert_eq!(
            region(
                DetectionInput {
                    screen,
                    osc_title: "",
                    osc_progress: ""
                },
                spec
            ),
            expected,
            "region={spec}"
        );
    }
}

#[test]
fn all_bundled_manifests_parse_and_validate() {
    for agent in Agent::SCREEN_MANIFEST_AGENTS {
        assert!(
            bundled_manifest(agent).is_some(),
            "missing bundled manifest for {}",
            agent_label(agent)
        );
    }
}

#[test]
fn claude_rewind_checkpoint_picker_sets_select_without_changing_lifecycle() {
    let screen = "Restore the code and/or conversation to this checkpoint?\n\
        Enter to continue · Esc to cancel\n";
    let explain = explain(Agent::Claude, screen);

    assert_eq!(explain.state, AgentState::Idle);
    assert_eq!(
        explain.fallback_reason.as_deref(),
        Some(DEFAULT_KNOWN_AGENT_IDLE_FALLBACK)
    );
    assert!(explain.input_pending);
    assert_eq!(explain.input_prompt_kind, Some(InputPromptKind::Select));
    assert_eq!(
        explain
            .matched_input_rule
            .as_ref()
            .map(|rule| rule.id.as_str()),
        Some("rewind_checkpoint_picker")
    );
}

#[test]
fn claude_dynamic_workflow_dialog_sets_confirm_with_blocked_lifecycle() {
    let screen = "Run a dynamic workflow?\n\
        This workflow can make changes while it runs.\n\
        Esc to cancel\n";
    let explain = explain(Agent::Claude, screen);

    assert_eq!(explain.state, AgentState::Blocked);
    assert!(explain.visible_blocker);
    assert_eq!(
        explain.matched_rule.as_ref().map(|rule| rule.id.as_str()),
        Some("dynamic_workflow_prompt")
    );
    assert!(explain.input_pending);
    assert_eq!(explain.input_prompt_kind, Some(InputPromptKind::Confirm));
    assert_eq!(
        explain
            .matched_input_rule
            .as_ref()
            .map(|rule| rule.id.as_str()),
        Some("dynamic_workflow_confirm")
    );
}

#[test]
fn claude_enumerated_select_matches_captured_switch_model_dialog() {
    let screen = "Switch model?\nYour next response will be slower and use more tokens\n\nThis conversation is cached for the current model.\n\n❯ 1. Yes, switch to Sonnet 5\n  2. No, go back\n";
    let explain = explain(Agent::Claude, screen);

    assert!(explain.input_pending);
    assert_eq!(explain.input_prompt_kind, Some(InputPromptKind::Select));
    assert_eq!(
        explain
            .matched_input_rule
            .as_ref()
            .map(|rule| rule.id.as_str()),
        Some("claude_enumerated_select")
    );
    let selected = explain
        .evaluated_input_rules
        .iter()
        .find(|rule| rule.id == "claude_enumerated_select")
        .expect("enumerated rule");
    assert!(selected.matched);
}

#[test]
fn claude_enumerated_select_matches_later_rewind_restore_options() {
    let screen = "Rewind\nChoose what to restore from this checkpoint\n\n❯ 1. Restore code and conversation\n  2. Restore conversation only\n  3. Cancel\n";
    let explain = explain(Agent::Claude, screen);

    assert_eq!(explain.state, AgentState::Idle);
    assert!(explain.input_pending);
    assert_eq!(explain.input_prompt_kind, Some(InputPromptKind::Select));
    assert_eq!(
        explain
            .matched_input_rule
            .as_ref()
            .map(|rule| rule.id.as_str()),
        Some("claude_enumerated_select")
    );
}

#[test]
fn claude_enumerated_select_rejects_composer_numbered_lists() {
    let prompt_box = |body: &str| {
        format!(
            "previous output\n\
             ────────────────────────────────────────\n\
             {body}\n\
             ────────────────────────────────────────\n"
        )
    };
    for screen in [
        prompt_box("❯"),
        prompt_box("❯ 1. summarize this file"),
        prompt_box("❯ 1. fix the parser\n  2. add tests"),
        format!(
            "  2. the second approach\n{}",
            prompt_box("❯ 1. go with that")
        ),
    ] {
        let explain = explain(Agent::Claude, &screen);
        assert!(
            !explain.input_pending,
            "composer screen matched {:?}",
            explain.matched_input_rule
        );
    }
}

#[test]
fn claude_dialog_copy_in_transcript_is_not_live_input() {
    let screen = "Earlier transcript:\n❯ 1. Yes, switch model\n  2. No, go back\n────────────────────────────────────────\n❯ continue with the implementation\n────────────────────────────────────────\n";
    let explain = explain(Agent::Claude, screen);

    assert!(!explain.input_pending);
}

#[test]
fn rewind_copy_outside_live_bottom_region_is_not_input() {
    let screen = "Restore the code and/or conversation to this checkpoint?\n\
        Enter to continue · Esc to cancel\n\
        one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\n";
    let explain = explain(Agent::Claude, screen);

    assert!(!explain.input_pending);
}

#[test]
fn per_agent_input_rule_beats_shared_fallback_and_shared_unknown_is_typed() {
    let rewind = explain(
        Agent::Claude,
        "Restore the code and/or conversation to this checkpoint?\n\
         Enter to continue · Esc to cancel\n",
    );
    assert_eq!(
        rewind
            .matched_input_rule
            .as_ref()
            .map(|rule| (rule.id.as_str(), rule.shared, rule.kind)),
        Some(("rewind_checkpoint_picker", false, InputPromptKind::Select))
    );

    let generic = explain(
        Agent::Claude,
        "Provide a value\nPress Enter to continue\nEsc to cancel\n",
    );
    assert_eq!(
        generic
            .matched_input_rule
            .as_ref()
            .map(|rule| (rule.id.as_str(), rule.shared, rule.kind)),
        Some(("shared_enter_escape_footer", true, InputPromptKind::Unknown))
    );
}

#[test]
fn equal_priority_per_agent_input_rule_beats_shared_fallback() {
    let manifest = parse_manifest(
        r#"
id = "claude"

[[input_rules]]
id = "agent_enter_escape_confirm"
priority = 100
region = "bottom_non_empty_lines(5)"
kind = "confirm"
all = [
  { line_regex = ['(?i)\benter\b.+$'] },
  { line_regex = ['(?i)\besc(?:ape)?\s+to\s+cancel\b'] },
]
"#,
    )
    .expect("parse equal-priority agent rule");
    let loaded = loaded_manifest(manifest, ManifestSource::Bundled, None, None, false)
        .expect("load equal-priority agent rule");

    let input = DetectionInput {
        screen: "Confirm deployment\nEnter to continue\nEsc to cancel\n",
        osc_title: "",
        osc_progress: "",
    };
    let shared = shared_input_manifest();
    let mut winner = None;
    let mut evaluated_rules = Vec::new();
    evaluate_input_rule_set(
        &shared.manifest.input_rules,
        &shared.compiled_input_rules,
        input,
        true,
        &mut winner,
        &mut evaluated_rules,
    );
    assert_eq!(
        winner
            .as_ref()
            .map(|rule| (rule.id.as_str(), rule.priority, rule.shared)),
        Some(("shared_enter_escape_footer", 100, true)),
        "precondition: the shared rule wins first at the same priority"
    );
    evaluate_input_rule_set(
        &loaded.manifest.input_rules,
        &loaded.compiled_input_rules,
        input,
        false,
        &mut winner,
        &mut evaluated_rules,
    );

    assert_eq!(
        winner
            .as_ref()
            .map(|rule| (rule.id.as_str(), rule.shared, rule.kind)),
        Some((
            "agent_enter_escape_confirm",
            false,
            InputPromptKind::Confirm
        ))
    );
}

#[test]
fn ordinary_claude_composer_is_not_free_text_input() {
    let screen = "────────────────────────────────────────\n\
        ❯ explain the parser without changing it\n\
        ────────────────────────────────────────\n";
    let explain = explain(Agent::Claude, screen);

    assert!(!explain.input_pending);
    assert_ne!(explain.input_prompt_kind, Some(InputPromptKind::FreeText));
}

#[test]
fn claude_enumerated_rule_has_no_phrase_literals() {
    fn matcher_text(gate: &ManifestGate, values: &mut Vec<String>) {
        values.extend(gate.contains.iter().cloned());
        values.extend(gate.regex.iter().cloned());
        values.extend(gate.line_regex.iter().cloned());
        for nested in gate.all.iter().chain(&gate.any).chain(&gate.not_gate) {
            matcher_text(nested, values);
        }
    }

    let manifest = bundled_manifest(Agent::Claude).expect("Claude manifest");
    let rule = manifest
        .input_rules
        .iter()
        .find(|rule| rule.id == "claude_enumerated_select")
        .expect("enumerated select rule");
    let mut values = Vec::new();
    matcher_text(&manifest_gate_from_input_rule(rule), &mut values);
    let matcher_text = values.join("\n");
    for forbidden in ["switch model", "yes", "no", "restore", "enter", "esc"] {
        let forbidden = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(forbidden))).unwrap();
        assert!(
            !forbidden.is_match(&matcher_text),
            "found forbidden phrase in matcher gates: {forbidden}"
        );
    }
}

#[test]
fn composer_visual_evidence_uses_cursor_without_text_equality() {
    let screen = "────────────────────────────────────────\n\
❯ [Pasted text #6]\n\
────────────────────────────────────────\n";
    let observation = composer_visual_observation(
        Agent::Claude,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 18,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        7,
    );
    assert_eq!(
        observation.region,
        crate::terminal::ComposerRegionObservation::Text
    );
    assert_eq!(
        observation.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );
}

#[test]
fn composer_visual_evidence_distinguishes_suggestion_right_of_cursor() {
    let screen = "────────────────────────────────────────\n\
❯  suggestion\n\
────────────────────────────────────────\n";
    let observation = composer_visual_observation(
        Agent::Claude,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        7,
    );
    assert_eq!(
        observation.cursor,
        crate::terminal::ComposerCursorObservation::Suggestion
    );
}

#[test]
fn missing_composer_region_is_explicit() {
    let observation = composer_visual_observation(Agent::Claude, "no prompt box", None, true, 7);
    assert_eq!(
        observation.region,
        crate::terminal::ComposerRegionObservation::Missing
    );
}

#[test]
fn devin_manifest_detects_idle_working_and_blocked_states() {
    let idle = explain(
        Agent::Devin,
        "─────────────────────────────────────────────────────\n❭ Ask Devin to build features, fix bugs, or work on\n  your code\n─────────────────────────────────────────────────────\nSWE-1.6               Context: 16k / 200k tokens (7%)",
    );
    assert_eq!(idle.state, AgentState::Idle);
    assert!(idle.visible_idle);

    let live_footer_idle = explain(
        Agent::Devin,
        "Done.\n\n────────────────────────────────────────────────── (bypass permissions on) ─\n❭\n────────────────────────────────────────────────────────────────────────────\nClaude Opus 4.6 Thinking                                    Context: 38k / 200k tokens (18%)",
    );
    assert_eq!(live_footer_idle.state, AgentState::Idle);
    assert_eq!(
        live_footer_idle
            .matched_rule
            .as_ref()
            .map(|rule| rule.id.as_str()),
        Some("live_prompt_footer")
    );
    assert!(live_footer_idle.visible_idle);

    let welcome_footer_idle = explain(
        Agent::Devin,
        "⠀⠀⠀⠀⠀⣴⣾⣶⡄⠀⠀⠀⠀\n⠀⣴⣾⣶⡾⠛⠿⠟⠃⣴⣾⣶⡄  Devin CLI\n⠀⠛⠿⠟⠃⣴⣾⣶⡾⠛⠿⠟⠃  v2026.5.26-8\n⠀⣤⣶⣦⡄⠻⢿⠿⢷⣤⣶⣦⡄\n⠀⠻⢿⠿⢷⣤⣶⣦⡄⠻⢿⠿⠃  Hybrid\n⠀⠀⠀⠀⠀⠻⢿⠿⠃⠀⠀⠀⠀\n\n───────────────────────────\n❭ Ask Devin to build\n  features, fix bugs, or\n  work on your code\n───────────────────────────\nClaude Opus Looking for\n4.6 Thinkingplan mode? /\n            plan",
    );
    assert_eq!(welcome_footer_idle.state, AgentState::Idle);
    assert_eq!(
        welcome_footer_idle
            .matched_rule
            .as_ref()
            .map(|rule| rule.id.as_str()),
        Some("welcome_prompt_footer")
    );
    assert!(welcome_footer_idle.visible_idle);

    let working = explain(
        Agent::Devin,
        "◔ Reading shell 91b655\n  │ Timeout: 35s\n\n⠀⡆ Running tools · 27s (esc to interrupt)\n─────────────────────────────────────────────────────\n❭ Guide Devin while it works",
    );
    assert_eq!(working.state, AgentState::Working);
    assert!(working.visible_working);

    let trust_prompt = explain(
        Agent::Devin,
        "Do you trust the authors of this directory?\nFor security, devin should not be run in directories\nwith untrusted content.\n❭ 1 Yes, trust /private/tmp/devin-hook-probe\n· 2 No, exit",
    );
    assert_eq!(trust_prompt.state, AgentState::Blocked);
    assert!(trust_prompt.visible_blocker);

    let permission_prompt = explain(
        Agent::Devin,
        "⏺ Running command\n  └ $ sleep 30\n\n❭ 1 Yes  (Approve once)\n· 2 Yes, allow `sleep` commands\n· 3 Yes, always allow `sleep` commands\n· 4 No\n↑↓ select · ↵ confirm · esc cancel",
    );
    assert_eq!(permission_prompt.state, AgentState::Blocked);
    assert!(permission_prompt.visible_blocker);
}

#[test]
fn antigravity_manifest_detects_background_tasks_without_prompt_false_positives() {
    let narrow_tray = explain(
        Agent::Antigravity,
        "Waiting for completion.\n\n────────────────────────────────────────────────────\n>\n────────────────────────────────────────────────────\n  ● [07:44:58] ssh -o ConnectTimeout=8 -o... running\n────────────────────────────────────────────────────\n? for shortcuts                 Gemini 4 Neon · high",
    );
    assert_eq!(narrow_tray.state, AgentState::Working);
    assert!(narrow_tray.visible_working);
    assert_eq!(
        narrow_tray.matched_rule.as_ref().map(|r| r.id.as_str()),
        Some("background_task_tray_working")
    );

    let wide_footer_tasks = explain(
        Agent::Antigravity,
        "────────────────────────────────────────────────────\n>\n────────────────────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high · 1 task(s) · /tasks",
    );
    assert_eq!(wide_footer_tasks.state, AgentState::Working);
    assert!(wide_footer_tasks.visible_working);
    assert_eq!(
        wide_footer_tasks
            .matched_rule
            .as_ref()
            .map(|r| r.id.as_str()),
        Some("background_task_footer_working")
    );

    let wide_footer_subagents = explain(
        Agent::Antigravity,
        "────────────────────────────────────────────────────\n>\n────────────────────────────────────────────────────\n? for shortcuts        Gemini 4 Neon · high · 2 subagent(s)",
    );
    assert_eq!(wide_footer_subagents.state, AgentState::Working);
    assert!(wide_footer_subagents.visible_working);

    let idle_with_prose_above = explain(
        Agent::Antigravity,
        "  ● [07:44:58] ssh -o ConnectTimeout=8 -o... running\nDone.\n────────────────────────────────────────────────────\n>\n────────────────────────────────────────────────────\n? for shortcuts                 Gemini 4 Neon · high",
    );
    assert_eq!(idle_with_prose_above.state, AgentState::Idle);
    assert!(!idle_with_prose_above.visible_working);

    let idle_with_pasted_draft_in_prompt = explain(
        Agent::Antigravity,
        "────────────────────────────────────────────────────\n> check this:\n  ● [07:44:58] ssh -o ConnectTimeout=8 -o... running\n────────────────────────────────────────────────────\n? for shortcuts                 Gemini 4 Neon · high",
    );
    assert_eq!(idle_with_pasted_draft_in_prompt.state, AgentState::Idle);
    assert!(!idle_with_pasted_draft_in_prompt.visible_working);

    let blocked_beats_background = explain(
        Agent::Antigravity,
        "  ● [07:44:58] ssh -o ConnectTimeout=8 -o... running\n────────────────────────────────────────────────────\n↑/↓ Navigate · enter Select · esc Skip\n? for shortcuts · 1 task(s)",
    );
    assert_eq!(blocked_beats_background.state, AgentState::Blocked);
    assert!(blocked_beats_background.visible_blocker);
}

#[test]
fn agy_working_footer_with_enter_prose_is_not_input_pending() {
    for screen in [
        "⠋ Fixing paste→Enter delay in src/app/api/agents.rs\n────────────────────────────────────────────────────\n> \n────────────────────────────────────────────────────\nesc to cancel                 Gemini 4 Neon · high",
        "Checking whether Enter was sent to the PTY\n────────────────────────────────────────────────────\n> \n────────────────────────────────────────────────────\nesc to cancel                 Gemini 4 Neon · high",
        "⠋ Reviewing \"Press Enter to continue after setup\" in README.md\n────────────────────────────────────────────────────\n> \n────────────────────────────────────────────────────\nesc to cancel                 Gemini 4 Neon · high",
        "⠋ Working on prompt\n────────────────────────────────────────────────────\n> press enter to continue\n────────────────────────────────────────────────────\nesc to cancel                 Gemini 4 Neon · high",
        "README: enter the project path; press Esc to cancel the installer.\n────────────────────────────────────────────────────\n> \n────────────────────────────────────────────────────\nesc to cancel                 Gemini 4 Neon · high",
    ] {
        let explain = explain(Agent::Antigravity, screen);
        assert_eq!(explain.state, AgentState::Working, "screen: {screen}");
        assert!(
            !explain.input_pending,
            "normal working screen falsely tripped {:?}: {screen}",
            explain.matched_input_rule
        );
    }

    let standalone_prose = explain(
        Agent::Claude,
        "README: enter the project path; press Esc to cancel the installer.\n",
    );
    assert!(
        !standalone_prose.input_pending,
        "prose sentence must not trip {:?}: {standalone_prose:?}",
        standalone_prose.matched_input_rule
    );
}

#[test]
fn shared_enter_escape_footer_matches_punctuation_and_split_dialog_footers() {
    for screen in [
        "Apply this change?\nEnter = accept · Esc to cancel\n",
        "Confirm action?\n↑/↓ Navigate · enter Confirm\nEsc to cancel\n",
        "Confirm action?\nEnter Confirm\nEsc to cancel\n",
    ] {
        let dialog = explain(Agent::Antigravity, screen);
        assert!(
            dialog.input_pending,
            "dialog footer must be input_pending: {screen}"
        );
        assert_eq!(
            dialog.matched_input_rule.as_ref().map(|rule| (
                rule.id.as_str(),
                rule.shared,
                rule.kind
            )),
            Some(("shared_enter_escape_footer", true, InputPromptKind::Unknown)),
            "screen: {screen}"
        );
    }
}

#[test]
fn manifest_validation_rejects_unknown_fields_empty_rules_invalid_regions_and_regexes() {
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "typo"
state = "working"
contain = ["Working"]
"#
    )
    .is_err());
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "empty"
state = "working"
"#
    )
    .is_err());
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "bad_region"
state = "working"
region = "after_last_promt_marker"
contains = ["Working"]
"#
    )
    .is_err());
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "bad_regex"
state = "working"
regex = ["["]
"#
    )
    .is_err());
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "bad_nested_regex"
state = "working"
any = [{ line_regex = ["["] }]
"#
    )
    .is_err());
}

#[test]
fn manifest_validation_keeps_skip_rules_neutral() {
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "bad_skip_state"
state = "idle"
skip_state_update = true
contains = ["menu"]
"#
    )
    .is_err());
    assert!(parse_manifest(
        r#"
id = "codex"

[[rules]]
id = "bad_skip_visible"
state = "unknown"
skip_state_update = true
visible_blocker = true
contains = ["menu"]
"#
    )
    .is_err());
}

#[test]
fn manifest_validation_rejects_excessive_rule_count() {
    let mut manifest = String::from(
        r#"
id = "codex"
"#,
    );
    for index in 0..129 {
        manifest.push_str(&format!(
            r#"
[[rules]]
id = "rule_{index}"
state = "idle"
contains = ["ready"]
"#
        ));
    }
    assert!(parse_manifest(&manifest).is_err());
}

#[test]
fn manifest_validation_rejects_excessive_gate_depth() {
    let manifest = r#"
id = "codex"

[[rules]]
id = "deep"
state = "idle"
contains = ["ready"]
all = [
  { contains = ["1"], all = [
    { contains = ["2"], all = [
      { contains = ["3"], all = [
        { contains = ["4"], all = [
          { contains = ["5"], all = [
            { contains = ["6"], all = [
              { contains = ["7"], all = [
                { contains = ["8"], all = [
                  { contains = ["9"] },
                ] },
              ] },
            ] },
          ] },
        ] },
      ] },
    ] },
  ] },
]
"#;
    assert!(parse_manifest(manifest).is_err());
}

#[test]
fn manifest_validation_rejects_excessive_matchers() {
    let matchers = (0..33)
        .map(|index| format!(r#""m{index}""#))
        .collect::<Vec<_>>()
        .join(", ");
    let manifest = format!(
        r#"
id = "codex"

[[rules]]
id = "many"
state = "idle"
contains = [{matchers}]
"#
    );
    assert!(parse_manifest(&manifest).is_err());
}

#[test]
fn bottom_non_empty_lines_uses_bottom_occurrence_for_repeated_text() {
    let content = "marker\nold\n\nmiddle\nmarker\nnew\n";
    assert_eq!(
        region(
            DetectionInput {
                screen: content,
                osc_title: "",
                osc_progress: ""
            },
            "bottom_non_empty_lines(2)"
        ),
        "marker\nnew\n"
    );
}

#[test]
fn top_non_empty_lines_uses_top_occurrence_for_repeated_text() {
    let content = "\nmarker\nold\n\nmiddle\nmarker\nnew\n";
    assert_eq!(
        region(
            DetectionInput {
                screen: content,
                osc_title: "",
                osc_progress: ""
            },
            "top_non_empty_lines(2)"
        ),
        "\nmarker\nold\n"
    );
}

#[test]
fn top_non_empty_lines_requires_a_canonical_positive_bounded_count() {
    let name = "top_non_empty_lines";
    assert!(validate_region_name(&format!("{name}(1)")).is_ok());
    assert!(validate_region_name(&format!("{name}({})", u16::MAX)).is_ok());
    for count in ["0", "01", "+1", "65536", "999999999999999999999999"] {
        assert!(
            validate_region_name(&format!("{name}({count})")).is_err(),
            "{name} accepted invalid count {count}"
        );
    }
}

#[test]
fn top_non_empty_lines_requires_engine_three_when_declared() {
    let manifest = r#"
id = "codex"
version = "1"
min_engine_version = 2

[[rules]]
id = "background"
state = "working"
region = " top_non_empty_lines(1) "
contains = ["active"]
"#;
    assert!(parse_manifest(manifest).is_err());
}

#[test]
fn agy_composer_submission_verification_and_fixtures() {
    assert!(
        submission_verification_supported(Agent::Antigravity),
        "Antigravity manifest must declare [composer] for submission verification"
    );

    // Normal empty idle composer (`>`)
    let empty_idle = "\
Done.
────────────────────────────────────────────────────
>
────────────────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        empty_idle,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 2,
            visible: true,
            shape: 0,
        }),
        true,
        10,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Empty
    );

    // Empty idle composer with placeholder text (cursor at col 2 on 'A')
    let placeholder = "\
────────────────────────────────────────────────────
> Accept-edits mode: file edits auto-approved (shift+tab to cycle)
────────────────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        placeholder,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        10,
    );
    assert_ne!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft,
        "placeholder text at/right of cursor must not look like an unsent draft"
    );

    // Prompt still trapped in composer (`> check @Cargo.lock`, cursor at end)
    let trapped = "\
────────────────────────────────────────────────────
> check @Cargo.lock
────────────────────────────────────────────────────
                                accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        trapped,
        Some(crate::pane::TerminalCursorState {
            x: 19,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        11,
    );
    assert_eq!(obs.region, crate::terminal::ComposerRegionObservation::Text);
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );

    // Prompt submitted & cleared while working spinner is active
    let working_cleared = "\
⠋ Thinking about the diff
────────────────────────────────────────────────────
>
────────────────────────────────────────────────────
esc to cancel                   accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        working_cleared,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 2,
            visible: true,
            shape: 0,
        }),
        true,
        12,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Empty
    );

    // 3rd horizontal rule ABOVE composer (e.g. `· 3 tasks` panel above composer)
    let three_rules_above_draft = "\
────────────────────────────────────────────────────
  · 3 tasks (1 running, 2 done)
────────────────────────────────────────────────────
> stranded draft text
────────────────────────────────────────────────────
? for shortcuts                 Gemini 4 Neon · high · 3 task(s)
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        three_rules_above_draft,
        Some(crate::pane::TerminalCursorState {
            x: 21,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        13,
    );
    assert_eq!(obs.region, crate::terminal::ComposerRegionObservation::Text);
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );

    let three_rules_above_empty = "\
────────────────────────────────────────────────────
  · 3 tasks (1 running, 2 done)
────────────────────────────────────────────────────
>
────────────────────────────────────────────────────
? for shortcuts                 Gemini 4 Neon · high · 3 task(s)
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        three_rules_above_empty,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        14,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Empty
    );

    // 3rd horizontal rule BELOW composer (narrow active-items tray below composer)
    let three_rules_below_empty = "\
Waiting for completion.

────────────────────────────────────────────────────
>
────────────────────────────────────────────────────
  ● [07:44:58] ssh -o ConnectTimeout=8 -o... running
────────────────────────────────────────────────────
? for shortcuts                 Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        three_rules_below_empty,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        15,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Empty,
        "tray below composer must not be mistaken for composer text"
    );

    // Proactive feedback survey replaces the composer -> Missing
    let survey = "\
? Finished turn.

 How's the CLI experience so far? Help us improve:
 [1] Good  [2] Fine  [3] Bad  [0] Skip

esc to cancel                                              accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(Agent::Antigravity, survey, None, true, 16);
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Missing
    );
}

#[test]
fn agy_composer_normal_placeholder_classifies_as_empty_for_submission_verification() {
    let placeholder = "\
────────────────────────────────────────────────────
> Accept-edits mode: file edits auto-approved (shift+tab to cycle)
────────────────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        placeholder,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        20,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Empty,
        "verified agy placeholder must classify as Empty so --wait can confirm clearance: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Unavailable
    );

    // Narrow-pane truncated placeholder (exact clipped width) and other verified
    // mode placeholders also classify as Empty.
    for (rule_width, narrow_or_mode) in [
        (41usize, "> Accept-edits mode: file edits auto-a..."),
        (24usize, "> Plan mode: research &…"),
        (
            76usize,
            "> Plan mode: research & plan only (shift+tab to cycle)",
        ),
        (
            76usize,
            "> Auto mode: edits & safe commands auto-approved (shift+tab to cycle)",
        ),
        (
            76usize,
            "> Best-of-N mode: parallel arms, /model to pick models (shift+tab to cycle)",
        ),
    ] {
        let rule = "─".repeat(rule_width);
        let screen = format!("{rule}\n{narrow_or_mode}\n{rule}\n? for shortcuts\n");
        let obs = composer_visual_observation(
            Agent::Antigravity,
            &screen,
            Some(crate::pane::TerminalCursorState {
                x: 2,
                y: 1,
                visible: true,
                shape: 0,
            }),
            true,
            20,
        );
        assert_eq!(
            obs.region,
            crate::terminal::ComposerRegionObservation::Empty,
            "placeholder {narrow_or_mode:?} must classify as Empty: {obs:?}"
        );
        assert_eq!(
            obs.cursor,
            crate::terminal::ComposerCursorObservation::Unavailable
        );
    }

    // If the user actually typed the placeholder text (cursor at end), it is Text/Draft.
    let obs_typed_placeholder = composer_visual_observation(
        Agent::Antigravity,
        placeholder,
        Some(crate::pane::TerminalCursorState {
            x: 66,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        20,
    );
    assert_eq!(
        obs_typed_placeholder.region,
        crate::terminal::ComposerRegionObservation::Text
    );
    assert_eq!(
        obs_typed_placeholder.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );

    // Arbitrary user text with cursor at col 2 must still classify as Text, never Empty.
    let arbitrary_at_col2 = "\
────────────────────────────────────────────────────
> hello world
────────────────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let obs_text = composer_visual_observation(
        Agent::Antigravity,
        arbitrary_at_col2,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        21,
    );
    assert_eq!(
        obs_text.region,
        crate::terminal::ComposerRegionObservation::Text,
        "arbitrary draft text at col 2 must remain Text: {obs_text:?}"
    );
    assert_eq!(
        obs_text.cursor,
        crate::terminal::ComposerCursorObservation::Conflict
    );
}

#[test]
fn agy_composer_draft_containing_your_answer_is_not_vetoed_as_modal() {
    let draft_with_your_answer = "\
────────────────────────────────────────────────────
> Translate this UI copy:
Your answer: type here
────────────────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        draft_with_your_answer,
        Some(crate::pane::TerminalCursorState {
            x: 22,
            y: 2,
            visible: true,
            shape: 0,
        }),
        true,
        22,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "bordered draft containing 'Your answer:' must not be vetoed as a modal: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );

    // Even a bordered draft quoting both a highlighted option row and `Your answer:`
    // stays Text/Draft because it is inside the bordered composer.
    let draft_quoting_write_in = "\
────────────────────────────────────────────────────
> Please check this UI copy:
> 3. Write-in...
Your answer: type here
────────────────────────────────────────────────────
? for shortcuts
";
    let obs_quoted = composer_visual_observation(
        Agent::Antigravity,
        draft_quoting_write_in,
        Some(crate::pane::TerminalCursorState {
            x: 22,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        23,
    );
    assert_eq!(
        obs_quoted.region,
        crate::terminal::ComposerRegionObservation::Text
    );
    assert_eq!(
        obs_quoted.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );

    // An actual active write-in dialog below a scrollback horizontal rule MUST return Missing.
    let write_in_below_scrollback_box = "\
────────────────────────────────────────────────────
> earlier prompt in scrollback
────────────────────────────────────────────────────
> 3. Write-in...
Your answer:
> custom
esc to cancel
";
    let obs_modal = composer_visual_observation(
        Agent::Antigravity,
        write_in_below_scrollback_box,
        None,
        true,
        24,
    );
    assert_eq!(
        obs_modal.region,
        crate::terminal::ComposerRegionObservation::Missing,
        "active write-in dialog outside composer must return Missing: {obs_modal:?}"
    );
}

#[test]
fn agy_composer_multiline_draft_with_horizontal_rule_and_task_tray_below() {
    // 4-rule screen: top border, horizontal-rule divider inside multiline draft,
    // composer bottom border, active-items task tray, tray bottom border.
    let four_rules = "\
────────────────────────────────────────────────────
> Here is the report:
────────────────────────────────────────────────────
second paragraph
────────────────────────────────────────────────────
  ● [07:44:58] cargo test ... running
────────────────────────────────────────────────────
? for shortcuts                 Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        four_rules,
        Some(crate::pane::TerminalCursorState {
            x: 16,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        25,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "4-rule multiline draft with internal divider + task tray must detect Text: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );

    // Same multiline draft with an internal horizontal rule and NO task tray below.
    let three_rules_internal_divider = "\
────────────────────────────────────────────────────
> Here is the report:
────────────────────────────────────────────────────
second paragraph
────────────────────────────────────────────────────
? for shortcuts                 Gemini 4 Neon · high
";
    let obs_no_tray = composer_visual_observation(
        Agent::Antigravity,
        three_rules_internal_divider,
        Some(crate::pane::TerminalCursorState {
            x: 16,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        26,
    );
    assert_eq!(
        obs_no_tray.region,
        crate::terminal::ComposerRegionObservation::Text,
        "3-rule multiline draft with internal divider must detect Text: {obs_no_tray:?}"
    );
    assert_eq!(
        obs_no_tray.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );
}

#[test]
fn skip_state_update_rule_preserves_state_without_marking_blocker_or_working() {
    with_manifest_dirs("skip-state-update", || {
        write_local_codex(&rules_manifest(
            r#"
[[rules]]
id = "overlay"
state = "unknown"
priority = 200
region = "bottom_non_empty_lines(4)"
skip_state_update = true
contains = ["overlay banner"]

[[rules]]
id = "working"
state = "working"
priority = 100
region = "bottom_non_empty_lines(4)"
visible_working = true
contains = ["esc to cancel"]
"#,
        ));

        let overlay_explain = explain(Agent::Codex, "overlay banner\nesc to cancel\n");
        assert!(overlay_explain.skip_state_update);
        assert_eq!(overlay_explain.state, AgentState::Unknown);
        assert!(!overlay_explain.visible_working);
        assert!(!overlay_explain.visible_blocker);

        let working_explain = explain(Agent::Codex, "normal output\nesc to cancel\n");
        assert!(!working_explain.skip_state_update);
        assert_eq!(working_explain.state, AgentState::Working);
        assert!(working_explain.visible_working);
    });
}

#[test]
fn agy_manifest_marks_active_proactive_feedback_survey_as_overlay_without_matching_scrollback() {
    let live_survey = "\
? All 4 PRs are now green.

 How's the CLI experience so far? Help us improve:
 [1] Good  [2] Fine  [3] Bad  [0] Skip

esc to cancel                                              accept-edits · Gemini 4 Neon · high
";
    let explain_live = explain(Agent::Antigravity, live_survey);
    // The open question above the survey wins over the overlay.
    assert_eq!(explain_live.state, AgentState::Blocked);
    assert!(explain_live.visible_blocker);
    let survey_only = live_survey.replace("? All 4 PRs are now green.\n", "");
    let explain_survey = explain(
        Agent::Antigravity,
        survey_only.split("esc to cancel").next().unwrap(),
    );
    assert!(
        explain_survey.skip_state_update,
        "active survey should skip state update: {explain_survey:?}"
    );
    assert_eq!(explain_survey.state, AgentState::Unknown);
    assert!(!explain_survey.visible_blocker);
    assert!(!explain_survey.visible_working);

    // An earlier single-line quote starting directly with `How's ... [0] Skip`
    // MUST NOT veto a genuine active multi-line survey immediately below it (#776).
    let quote_above_live_survey = "\
How's the CLI experience so far? [1] Good [2] Fine [3] Bad [0] Skip
 How's the CLI experience so far? Help us improve:
 [1] Good  [2] Fine  [3] Bad  [0] Skip

esc to cancel                                              accept-edits · Gemini 4 Neon · high
";
    let explain_quoted_above = explain(Agent::Antigravity, quote_above_live_survey);
    assert_eq!(
        explain_quoted_above.state,
        AgentState::Working,
        "earlier How's-prefixed single-line quote must not veto a genuine active survey below it: {explain_quoted_above:?}"
    );
    assert!(
        crate::detect::agy_screen::screen_has_proactive_feedback_survey(quote_above_live_survey)
    );

    // Bordered two-line surveys (light `│` and heavy `┃` borders) must match
    // identically in both the bundled manifest and `agy_screen`.
    for bordered_survey in [
        "\
│ How's the CLI experience so far? Help us improve: │
│ [1] Good  [2] Fine  [3] Bad  [0] Skip             │
",
        "\
┃ How's the CLI experience so far? Help us improve: ┃
┃ [1] Good  [2] Fine  [3] Bad  [0] Skip             ┃
",
    ] {
        let explain_bordered = explain(Agent::Antigravity, bordered_survey);
        assert!(
            explain_bordered.skip_state_update,
            "bordered two-line survey must skip_state_update in manifest: {explain_bordered:?}"
        );
        assert!(
            crate::detect::agy_screen::screen_has_proactive_feedback_survey(bordered_survey),
            "bordered two-line survey must match in agy_screen"
        );
    }

    // A single-line survey at the bottom (not multi-line) must NOT match.
    let single_line_only = "\
How's the CLI experience so far? Help us improve: [1] Good [2] Fine [3] Bad [0] Skip
esc to cancel
";
    let explain_single = explain(Agent::Antigravity, single_line_only);
    assert!(!explain_single.skip_state_update);
    assert!(!crate::detect::agy_screen::screen_has_proactive_feedback_survey(single_line_only));

    // Survey in old scrollback above normal composer must NOT match.
    let scrollback_survey = "\
 How's the CLI experience so far? Help us improve:
 [1] Good  [2] Fine  [3] Bad  [0] Skip

────────────────────────────────────────────────────
>
────────────────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let explain_sb = explain(Agent::Antigravity, scrollback_survey);
    assert!(!explain_sb.skip_state_update);
    assert_eq!(explain_sb.state, AgentState::Idle);
}

/// The survey can stay up while turns run, questions open and turns end below it.
/// Its footer decides, unless a dialog above it also explains "esc to cancel".
#[test]
fn agy_survey_reports_footer_state_and_open_question_but_never_hides_a_dialog() {
    let screen = |above: &str, footer: &str| {
        format!(
            "{above}\n How's the CLI experience so far? Help us improve:\n \
             [1] Good  [2] Fine  [3] Bad  [0] Skip\n\n{footer}\n"
        )
    };
    let todo = "     ● PR, L3 review, merge, and batch build omp\n     ○ Install new omp";
    let meta = "accept-edits · Gemini Neon · high";
    let state = |screen: &str| {
        let explained = explain(Agent::Antigravity, screen);
        (explained.state, explained.skip_state_update)
    };

    for footer in [
        format!("esc to cancel      {meta} · 2 task(s) · /tasks"),
        format!("esc to cancel      {meta}"),
        format!("? for shortcuts    {meta} · 1 subagent(s)"),
    ] {
        assert_eq!(
            state(&screen(todo, &footer)),
            (AgentState::Working, false),
            "{footer}"
        );
    }
    assert_eq!(
        state(&screen(todo, &format!("? for shortcuts    {meta}"))),
        (AgentState::Idle, false)
    );

    let cancel = format!("esc to cancel      {meta}");
    for question in [
        "? All 4 PRs are now green.\n  Merge them?\n",
        "? for which branch?\n",
        "Question 1/2: All 4 PRs are green. Merge?\n",
        "Question 1/2: Merge?\n> 1. Yes\n  2. No\n",
        "? Merge all\nfour PRs now?\n  1\n  2\n  3\n  4\n  5\n  6\n  7\n  8\n  9\n  10\n",
    ] {
        let explained = explain(Agent::Antigravity, &screen(question, &cancel));
        assert_eq!(
            (explained.state, explained.visible_blocker),
            (AgentState::Blocked, true),
            "{question}"
        );
    }
    // Once answered, the turn goes on. An old footer row is not a question.
    for running in [
        "? Merge them?\n> Yes\n\n  Merging.\n",
        "? for shortcuts    accept-edits\n\n  Merging.\n",
    ] {
        assert_eq!(
            state(&screen(running, &cancel)),
            (AgentState::Working, false),
            "{running}"
        );
    }
    // The agent's own prose is indented and stays a running turn.
    assert_eq!(
        state(&screen("  ? Which redesign should we build?\n", &cancel)),
        (AgentState::Working, false)
    );
    for dialog in [
        "Requesting permission for: Bash\n",
        "Bash(ls)\nDo you want to proceed?\n",
        "  ls -la\n\n↑/↓ Navigate · tab Amend · f full diff\n",
        "Do you trust the contents of this project?\n  Yes, I trust this folder\n",
    ] {
        assert_eq!(
            state(&screen(dialog, &cancel)),
            (AgentState::Unknown, true),
            "{dialog}"
        );
    }
}

#[test]
fn agy_composer_and_survey_detector_seeded_fuzz_500_cases() {
    use crate::terminal::{ComposerCursorObservation, ComposerRegionObservation};

    let mut seed: u64 = 0x5A67_C0DE_2026_1209;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let rule = "────────────────────────────────────────────────────";
    let footers = [
        "? for shortcuts                 accept-edits · Gemini 4 Neon · high",
        "esc to cancel                   accept-edits · Gemini 4 Neon · high",
        "? for shortcuts        Gemini 4 Neon · high · 3 task(s) · /tasks",
        "                                accept-edits · Gemini 4 Neon · high",
    ];
    let drafts = [
        "hello world",
        ">",
        "a > b",
        "check @AGENTS.md ",
        "hello \\ ",
        "日本語テスト",
        "[Pasted text #2]",
        "line one\n  line two",
    ];

    for case in 0..500usize {
        let mode = next_u64() % 8;
        let footer = footers[(next_u64() as usize) % footers.len()];
        let prefix_lines = (next_u64() % 5) as usize;
        let mut lines: Vec<String> = (0..prefix_lines)
            .map(|i| format!("transcript output line {case}-{i}"))
            .collect();

        // Randomly inject old horizontal rules or old survey text in scrollback.
        if next_u64() % 3 == 0 {
            lines.push(rule.to_string());
            lines.push("markdown table header | value".to_string());
            lines.push(rule.to_string());
        }
        if next_u64() % 3 == 0 {
            lines.push(" How's the CLI experience so far? Help us improve:".to_string());
            lines.push(" [1] Good  [2] Fine  [3] Bad  [0] Skip".to_string());
            lines.push(String::new());
        }

        match mode {
            // Mode 0: Empty composer (with optional 3rd rule ABOVE `· N tasks` panel)
            0 => {
                if next_u64() % 2 == 0 {
                    lines.push(rule.to_string());
                    lines.push(format!("  · {} tasks (1 running)", 1 + (next_u64() % 5)));
                }
                lines.push(rule.to_string());
                let prompt_row = lines.len();
                lines.push(if next_u64() % 2 == 0 { ">" } else { ">   " }.to_string());
                lines.push(rule.to_string());
                lines.push(footer.to_string());
                let screen = lines.join("\n") + "\n";
                assert!(
                    !crate::detect::agy_screen::screen_has_proactive_feedback_survey(&screen),
                    "case {case}: scrollback survey above empty composer must not match"
                );
                let obs = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    Some(crate::pane::TerminalCursorState {
                        x: 2,
                        y: prompt_row as u16,
                        visible: true,
                        shape: 0,
                    }),
                    true,
                    case as u64 + 1,
                );
                assert_eq!(obs.region, ComposerRegionObservation::Empty, "case {case}");
            }
            // Mode 1: Draft composer (with optional 3rd rule ABOVE OR `@` dropdown BELOW)
            1 => {
                if next_u64() % 2 == 0 {
                    lines.push(rule.to_string());
                    lines.push("  · 2 tasks (1 running)".to_string());
                }
                lines.push(rule.to_string());
                let prompt_row = lines.len();
                let draft = drafts[(next_u64() as usize) % drafts.len()];
                let draft_lines: Vec<&str> = draft.lines().collect();
                lines.push(format!("> {}", draft_lines[0]));
                for cont in &draft_lines[1..] {
                    lines.push((*cont).to_string());
                }
                let last_row = lines.len() - 1;
                let last_col = unicode_width::UnicodeWidthStr::width(lines[last_row].as_str());
                lines.push(rule.to_string());
                if next_u64() % 2 == 0 {
                    lines.push("> Cargo.lock    File".to_string());
                    lines.push("  Cargo.toml    File".to_string());
                    lines.push("  ↑/↓ Navigate · enter Select · tab Complete".to_string());
                }
                lines.push(footer.to_string());
                let screen = lines.join("\n") + "\n";
                let obs = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    Some(crate::pane::TerminalCursorState {
                        x: last_col as u16,
                        y: last_row as u16,
                        visible: true,
                        shape: 0,
                    }),
                    true,
                    case as u64 + 1,
                );
                assert_eq!(
                    obs.region,
                    ComposerRegionObservation::Text,
                    "case {case} prompt_row={prompt_row}"
                );
                assert_eq!(
                    obs.cursor,
                    ComposerCursorObservation::Draft,
                    "case {case} screen:\n{screen}"
                );
            }
            // Mode 2: 3rd horizontal rule BELOW composer (background task tray)
            2 => {
                let has_draft = next_u64() % 2 == 0;
                lines.push(rule.to_string());
                let prompt_row = lines.len();
                if has_draft {
                    lines.push("> stranded prompt".to_string());
                } else {
                    lines.push(">".to_string());
                }
                lines.push(rule.to_string());
                let tray_items = 1 + (next_u64() % 3) as usize;
                for t in 0..tray_items {
                    lines.push(format!("  ● [07:44:5{t}] cargo test ... running"));
                }
                lines.push(rule.to_string());
                lines.push(footer.to_string());
                let screen = lines.join("\n") + "\n";
                let cursor_x = if has_draft { 17 } else { 2 };
                let obs = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    Some(crate::pane::TerminalCursorState {
                        x: cursor_x,
                        y: prompt_row as u16,
                        visible: true,
                        shape: 0,
                    }),
                    true,
                    case as u64 + 1,
                );
                if has_draft {
                    assert_eq!(obs.region, ComposerRegionObservation::Text, "case {case}");
                    assert_eq!(obs.cursor, ComposerCursorObservation::Draft, "case {case}");
                } else {
                    assert_eq!(obs.region, ComposerRegionObservation::Empty, "case {case}");
                }
            }
            // Mode 3: Verified placeholder text at cursor col 2 -> Empty/Unavailable
            3 => {
                lines.push(rule.to_string());
                let prompt_row = lines.len();
                lines.push(
                    "> Accept-edits mode: file edits auto-approved (shift+tab to cycle)"
                        .to_string(),
                );
                lines.push(rule.to_string());
                lines.push(footer.to_string());
                let screen = lines.join("\n") + "\n";
                let obs = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    Some(crate::pane::TerminalCursorState {
                        x: 2,
                        y: prompt_row as u16,
                        visible: true,
                        shape: 0,
                    }),
                    true,
                    case as u64 + 1,
                );
                assert_eq!(
                    obs.region,
                    ComposerRegionObservation::Empty,
                    "case {case}: verified placeholder at cursor col 2 must be Empty"
                );
                assert_eq!(
                    obs.cursor,
                    ComposerCursorObservation::Unavailable,
                    "case {case}: verified placeholder must have Unavailable cursor"
                );
            }
            // Mode 4: Active proactive feedback survey (normal or narrow-wrapped)
            4 => {
                let with_subtitle = next_u64() % 2 == 0;
                let with_cancel = next_u64() % 2 == 0;
                let narrow = next_u64() % 2 == 0;
                if narrow {
                    lines.push("How's the CLI".to_string());
                    lines.push(if with_subtitle {
                        "experience so far? Help us improve:".to_string()
                    } else {
                        "experience so far?".to_string()
                    });
                    lines.push("[1] Good  [2] Fine".to_string());
                    lines.push("[3] Bad  [0] Skip".to_string());
                } else {
                    lines.push(if with_subtitle {
                        " How's the CLI experience so far? Help us improve:".to_string()
                    } else {
                        " How's the CLI experience so far?".to_string()
                    });
                    lines.push(" [1] Good  [2] Fine  [3] Bad  [0] Skip".to_string());
                }
                if with_cancel {
                    lines.push(String::new());
                    lines.push(
                        "esc to cancel                           accept-edits · Gemini 4 Neon"
                            .to_string(),
                    );
                }
                let screen = lines.join("\n") + "\n";
                assert!(
                    crate::detect::agy_screen::screen_has_proactive_feedback_survey(&screen),
                    "case {case}: active survey must match:\n{screen}"
                );
                let obs = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    None,
                    true,
                    case as u64 + 1,
                );
                assert_eq!(
                    obs.region,
                    ComposerRegionObservation::Missing,
                    "case {case}: active survey must report Missing composer"
                );
                let exp = explain(Agent::Antigravity, &screen);
                assert!(
                    exp.skip_state_update || (with_cancel && exp.state == AgentState::Working),
                    "case {case}: active survey must skip_state_update or read its footer: {exp:?}"
                );
            }
            // Mode 5: Modal blockers (permission / question / trust / write-in) -> Missing
            5 => {
                match next_u64() % 4 {
                    0 => {
                        lines.push("Allow Bash?".to_string());
                        lines.push(
                            "↑/↓ Navigate · tab Amend · ctrl+g edit/expand command".to_string(),
                        );
                        lines.push("esc to cancel".to_string());
                    }
                    1 => {
                        lines.push("> 1. Option A".to_string());
                        lines.push("↑/↓ Navigate · enter Select · esc Skip".to_string());
                        lines.push("esc to cancel".to_string());
                    }
                    2 => {
                        lines.push("Do you trust the contents of this project?".to_string());
                        lines.push("> Yes, I trust this folder".to_string());
                        lines.push("↑/↓ Navigate · enter Confirm".to_string());
                    }
                    _ => {
                        lines.push("> 3. Write-in...".to_string());
                        lines.push("Your answer:".to_string());
                        lines.push("> custom".to_string());
                        lines.push("esc to cancel".to_string());
                    }
                }
                let screen = lines.join("\n") + "\n";
                let obs = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    None,
                    true,
                    case as u64 + 1,
                );
                assert_eq!(
                    obs.region,
                    ComposerRegionObservation::Missing,
                    "case {case}: modal blocker must report Missing composer"
                );
            }
            // Mode 6: Malformed / blank-separated / single-line survey -> NEVER matches survey
            6 => {
                match next_u64() % 3 {
                    0 => {
                        lines.push("How's the CLI experience so far?".to_string());
                        lines.push(String::new());
                        lines.push("[1] Good  [2] Fine  [3] Bad  [0] Skip".to_string());
                    }
                    1 => {
                        lines.push("How's the CLI experience so far? Help us improve: [1] Good [2] Fine [3] Bad [0] Skip".to_string());
                    }
                    _ => {
                        lines.push("Quoted: How's the CLI experience so far?".to_string());
                        lines.push("[1] Good  [2] Fine  [3] Bad  [0] Skip".to_string());
                    }
                }
                let screen = lines.join("\n") + "\n";
                assert!(
                    !crate::detect::agy_screen::screen_has_proactive_feedback_survey(&screen),
                    "case {case}: malformed survey must not match:\n{screen}"
                );
                let exp = explain(Agent::Antigravity, &screen);
                assert!(
                    !exp.skip_state_update,
                    "case {case}: malformed survey must not skip_state_update: {exp:?}"
                );
            }
            // Mode 7: Random stress lines (no panics, bounded runtime)
            _ => {
                let extra = (next_u64() % 12) as usize;
                let chunks = [
                    rule,
                    ">",
                    "> text",
                    "  ● [12:00:00] job running",
                    "How's the CLI experience so far?",
                    "[1] Good  [2] Fine  [3] Bad  [0] Skip",
                    "esc to cancel",
                    "? for shortcuts",
                    "   ",
                    "plain prose",
                ];
                for _ in 0..extra {
                    lines.push(chunks[(next_u64() as usize) % chunks.len()].to_string());
                }
                let screen = lines.join("\n");
                let _ = composer_visual_observation(
                    Agent::Antigravity,
                    &screen,
                    Some(crate::pane::TerminalCursorState {
                        x: (next_u64() % 80) as u16,
                        y: (next_u64() % 24) as u16,
                        visible: next_u64() % 2 == 0,
                        shape: 0,
                    }),
                    next_u64() % 2 == 0,
                    case as u64 + 1,
                );
                let _ = explain(Agent::Antigravity, &screen);
                let _ = crate::detect::agy_screen::screen_has_proactive_feedback_survey(&screen);
            }
        }
    }
}

#[test]
fn agy_composer_wide_pane_literal_plan_mode_ellipsis_is_text_not_placeholder() {
    for rule_width in [80usize, 40usize] {
        let rule = "─".repeat(rule_width);
        let screen = format!("{rule}\n> Plan mode: …\n{rule}\n? for shortcuts\n");
        let obs = composer_visual_observation(
            Agent::Antigravity,
            &screen,
            Some(crate::pane::TerminalCursorState {
                x: 2,
                y: 1,
                visible: true,
                shape: 0,
            }),
            true,
            101,
        );
        assert_eq!(
            obs.region,
            crate::terminal::ComposerRegionObservation::Text,
            "rule_width={rule_width}: literal 'Plan mode: …' must classify as Text, not Empty: {obs:?}"
        );
        assert_eq!(
            obs.cursor,
            crate::terminal::ComposerCursorObservation::Conflict
        );
    }
}

#[test]
fn agy_composer_narrow_12_col_clipped_task_tray_is_not_absorbed() {
    let screen = "\
────────────
>
────────────
● [07:44:5…
────────────
? for short
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        102,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Empty,
        "12-col clipped task tray must not be absorbed into composer: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Unavailable
    );
}

#[test]
fn agy_write_in_answer_with_divider_prefix_stays_vetoed() {
    for screen in [
        "\
────────────────────────────────────────
> previous prompt
────────────────────────────────────────
Question 1/1: Details?
  1. Option A
> 2. Write-in...
Your answer:
> first line
─── details
",
        "\
────────────────────────────────────────
> previous prompt
────────────────────────────────────────
> 2. Write-in...
Your answer:
> first line
────────────────────────────────────────
details
",
    ] {
        assert!(
            crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
            "wrapped answer containing divider-shaped text must NOT bypass write-in veto:\n{screen}"
        );
        let obs = composer_visual_observation(Agent::Antigravity, screen, None, true, 103);
        assert_eq!(
            obs.region,
            crate::terminal::ComposerRegionObservation::Missing,
            "active write-in with divider-shaped answer must return Missing: {obs:?}"
        );
    }
}

#[test]
fn agy_write_in_answer_with_two_pure_dividers_stays_vetoed() {
    let screen = "\
────────────────────────────────────────
> previous prompt
────────────────────────────────────────
> 2. Write-in...
Your answer:
────────────────────────────────────────
details
────────────────────────────────────────
esc to cancel
";
    assert!(
        crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
        "two pure divider rows inside a write-in answer must NOT bypass write-in veto"
    );
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 7,
            y: 6,
            visible: true,
            shape: 0,
        }),
        true,
        104,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Missing,
        "two-divider write-in answer with cursor in details must return Missing, not Text/Draft: {obs:?}"
    );
}

#[test]
fn agy_wide_pane_draft_with_bare_clock_prefix_is_not_task_tray() {
    let screen = "\
──────────────────────────────────────────────────────────────────────
> 
──────────────────────────────────────────────────────────────────────
● [07
──────────────────────────────────────────────────────────────────────
? for shortcuts
";
    let obs_suggestion = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        105,
    );
    assert_eq!(
        obs_suggestion.region,
        crate::terminal::ComposerRegionObservation::Text,
        "70-col multiline draft containing `● [07` must NOT shrink composer into Empty: {obs_suggestion:?}"
    );
    assert_eq!(
        obs_suggestion.cursor,
        crate::terminal::ComposerCursorObservation::Suggestion,
        "cursor before `● [07` on 70-col pane must stay Suggestion, not Unavailable: {obs_suggestion:?}"
    );
}

#[test]
fn agy_wrapped_four_line_heavy_bordered_survey_matches_manifest_and_screen_identically() {
    let screen = "\
┃ How's the CLI experience ┃
┃ so far? Help us improve: ┃
┃ [1] Good  [2] Fine       ┃
┃ [3] Bad   [0] Skip       ┃
";
    assert!(
        crate::detect::agy_screen::screen_has_proactive_feedback_survey(screen),
        "agy_screen must recognize wrapped four-line heavy-bordered survey"
    );
    let explained = explain(Agent::Antigravity, screen);
    assert_eq!(
        explained.matched_rule.as_ref().map(|r| r.id.as_str()),
        Some("proactive_feedback_survey"),
        "antigravity.toml must match wrapped four-line heavy-bordered survey identically to agy_screen"
    );
    assert!(explained.skip_state_update);
}

#[test]
fn agy_composer_accepts_numbered_draft_with_normal_shortcuts_footer() {
    let screen = "\
────────────────────────────────────────
> 1. Update the integration docs
────────────────────────────────────────
? for shortcuts                 accept-edits · Gemini 4 Neon · high
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 32,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        106,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "numbered prompt inside bordered composer must remain observable as Text: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft,
        "cursor in numbered prompt must report Draft: {obs:?}"
    );
}

#[test]
fn agy_composer_accepts_multiline_draft_quoting_write_in_dialog_and_divider() {
    let screen = "\
────────────────────────────────────────
> Please inspect this modal capture:
> 2. Write-in...
Your answer:
────────────────────────────────────────
details
────────────────────────────────────────
? for shortcuts
";
    assert!(
        !crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
        "quoted write-in dialog inside normal composer with shortcuts footer must NOT trigger write_in veto"
    );
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 7,
            y: 5,
            visible: true,
            shape: 0,
        }),
        true,
        107,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "multiline draft quoting write-in dialog + divider must remain Text: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft,
        "cursor inside quoted draft must report Draft: {obs:?}"
    );
}

#[test]
fn agy_composer_keeps_draft_observable_with_numbered_completion_picker_row() {
    let screen = "\
────────────────────────────────────────
> check @1
────────────────────────────────────────
> 1. report.txt     File
  2. summary.txt    File
↑/↓ Navigate · enter Select · tab Complete
";
    assert!(
        crate::detect::agy_screen::screen_has_active_completion_picker(screen),
        "completion picker readiness check must still detect active picker"
    );
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 10,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        108,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "numbered completion result below composer must NOT hide underlying draft as Missing: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft
    );
}

#[test]
fn agy_narrow_pane_literal_clipped_status_text_is_not_absorbed_as_task_tray() {
    let screen = "\
────────────────────────
> 
────────────────────────
● work…
────────────────────────
? for shortcuts
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        109,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "24-col literal `● work…` with spare columns must stay Text, NOT Empty: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Suggestion,
        "cursor before literal `● work…` must stay Suggestion, NOT Unavailable: {obs:?}"
    );
}

#[test]
fn agy_four_row_crlf_and_mixed_border_surveys_match_manifest_and_screen() {
    let crlf_four_row = "│ How's the CLI experience │\r\n│ so far? Help us improve: │\r\n│ [1] Good  [2] Fine       │\r\n│ [3] Bad   [0] Skip       │\r\n";
    let mixed_edge_four_row = "\
┃ How's the CLI experience │
┃ so far? Help us improve: │
┃ [1] Good  [2] Fine       │
┃ [3] Bad   [0] Skip       │
";
    for (label, screen) in [
        ("4-row CRLF", crlf_four_row),
        ("4-row mixed-edge border", mixed_edge_four_row),
    ] {
        assert!(
            crate::detect::agy_screen::screen_has_proactive_feedback_survey(screen),
            "{label}: agy_screen must recognize survey"
        );
        let explained = explain(Agent::Antigravity, screen);
        assert_eq!(
            explained.state,
            AgentState::Unknown,
            "{label}: lifecycle state must remain unknown/preserved: {explained:?}"
        );
        assert!(
            explained.skip_state_update,
            "{label}: skip_state_update must be true: {explained:?}"
        );
        assert_eq!(
            explained.matched_rule.as_ref().map(|r| r.id.as_str()),
            Some("proactive_feedback_survey"),
            "{label}: must match proactive_feedback_survey rule"
        );
        let survey_eval = explained
            .evaluated_rules
            .iter()
            .find(|r| r.id == "proactive_feedback_survey")
            .expect("proactive_feedback_survey evaluated rule present");
        assert_eq!(
            survey_eval.evidence.builtin.as_deref(),
            Some("agy_proactive_feedback_survey"),
            "{label}: explain evidence must expose builtin matcher name"
        );
        let explained_json = explain_to_json_value(&explained);
        let json_eval = explained_json["evaluated_rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"].as_str() == Some("proactive_feedback_survey"))
            .unwrap();
        assert_eq!(
            json_eval["evidence"]["builtin"].as_str(),
            Some("agy_proactive_feedback_survey"),
            "{label}: JSON explain evidence must include builtin matcher name"
        );
    }
}

#[test]
fn custom_manifest_override_named_proactive_feedback_survey_uses_its_own_matcher_and_builtin_requires_engine_6(
) {
    // Repro for R3 P2 #9:
    // 1. A custom agy override defining `id = "proactive_feedback_survey"` WITHOUT
    //    `builtin = "agy_proactive_feedback_survey"` must run its own matcher
    //    normally (e.g. a localized survey banner) instead of silently forcing
    //    the bundled English parser.
    with_manifest_dirs("agy-custom-survey-id", || {
        let path = override_path(Agent::Antigravity).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            r#"
id = "agy"

[[rules]]
id = "proactive_feedback_survey"
state = "unknown"
priority = 310
region = "bottom_non_empty_lines(4)"
skip_state_update = true
contains = ["wie gefällt dir die cli"]
"#,
        )
        .unwrap();
        reload_manifests();

        let localized = "Wie gefällt dir die CLI?\n[1] Gut  [0] Überspringen\n";
        let explained = explain(Agent::Antigravity, localized);
        assert_eq!(
            explained.matched_rule.as_ref().map(|r| r.id.as_str()),
            Some("proactive_feedback_survey"),
            "custom override without `builtin` must match via its own `contains` gate: {explained:?}"
        );
        assert!(explained.skip_state_update);
    });

    // 2. Explicit `builtin = "agy_proactive_feedback_survey"` MUST reject
    //    `min_engine_version = 5` and accept `min_engine_version = 6`.
    let too_old = r#"
id = "agy"
version = "2026.12.10.1"
min_engine_version = 5

[[rules]]
id = "proactive_feedback_survey"
state = "unknown"
priority = 310
region = "whole_recent"
skip_state_update = true
builtin = "agy_proactive_feedback_survey"
"#;
    let err = parse_remote_manifest_for_agent(Agent::Antigravity, too_old)
        .expect_err("builtin matcher must require min_engine_version >= 6");
    assert!(
        err.contains("min_engine_version is below 6"),
        "expected min_engine_version 6 error, got: {err}"
    );

    let engine_6 = too_old.replace("min_engine_version = 5", "min_engine_version = 6");
    parse_remote_manifest_for_agent(Agent::Antigravity, &engine_6)
        .expect("builtin matcher must parse cleanly under min_engine_version = 6");
}

#[test]
fn agy_working_footer_bordered_draft_quoting_write_in_stays_text_draft() {
    // Repro for R3 P2 #10: With normal working footer (`esc to cancel`), a
    // bordered draft quoting `> 2. Write-in...` and `Your answer:` (cursor in
    // draft, no internal divider) must stay Text/Draft & write_in=false.
    let screen = "\
────────────────────────────────────────
> Please inspect this modal capture:
> 2. Write-in...
Your answer:
────────────────────────────────────────
esc to cancel
";
    assert!(
        !crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
        "working-footer bordered draft quoting write-in must NOT trigger write_in veto"
    );
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 12,
            y: 3,
            visible: true,
            shape: 0,
        }),
        true,
        110,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "working-footer bordered draft quoting write-in must remain Text: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft,
        "cursor inside working-footer bordered draft must report Draft: {obs:?}"
    );
}

#[test]
fn agy_12_col_composer_with_10_col_literal_status_ellipsis_retains_draft() {
    // Repro for R3 P2 #11: On a 12-column composer, literal `   ● work…`
    // occupies 10 columns (leaving 2 spare columns — room for the next char!).
    // It must NOT be absorbed as clipped task tray chrome.
    let screen = "\
────────────
> 
────────────
   ● work…
────────────
? for short
";
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        111,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "12-col composer with 10-col literal `   ● work…` (2 spare cols) must retain Text, NOT Empty: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Suggestion,
        "cursor before literal `   ● work…` must remain Suggestion: {obs:?}"
    );
}

#[test]
fn agy_attachment_picker_with_your_answer_filename_preserves_composer_bounds() {
    // Repro for R3 P2 #12: An attachment picker with verified completion chrome
    // (`Navigate/Enter Select/Tab Complete`) and a result row starting with
    // `Your answer: notes.txt  File` must preserve underlying composer bounds
    // while still reporting an active completion picker.
    let screen = "\
────────────────────────────────────────
> attach @notes
────────────────────────────────────────
> report.txt               File
  Your answer: notes.txt   File
↑/↓ Navigate · enter Select · tab Complete
";
    assert!(
        crate::detect::agy_screen::screen_has_active_completion_picker(screen),
        "active completion picker must still be recognized"
    );
    assert!(
        !crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
        "completion filename `Your answer: notes.txt` inside picker must NOT trigger write-in veto"
    );
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 15,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        112,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "attachment picker with `Your answer: notes.txt  File` must preserve Text composer bounds: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft,
        "cursor inside underlying composer must report Draft: {obs:?}"
    );
}

#[test]
fn agy_write_in_answer_containing_loading_or_esc_cancel_substring_stays_vetoed() {
    // Repro for R4 P1 #2: A loose loading substring (`Fetching matches for`)
    // or bare `esc cancel` inside a write-in answer below a scrollback box must
    // NOT disable the write-in guard and mistake the scrollback box for the
    // active composer.
    let fetching_in_answer = "\
────────────────────────────────────────────────────
> earlier prompt in scrollback
────────────────────────────────────────────────────
> 3. Write-in...
Your answer:
> Fetching matches for PR #796
esc to cancel
";
    let esc_cancel_in_answer = "\
────────────────────────────────────────────────────
> earlier prompt in scrollback
────────────────────────────────────────────────────
> 3. Write-in...
Your answer:
esc cancel
esc to cancel
";
    for (label, screen) in [
        ("fetching matches substring", fetching_in_answer),
        ("esc cancel line", esc_cancel_in_answer),
    ] {
        assert!(
            crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
            "{label}: active write-in dialog below scrollback box must remain vetoed"
        );
        let obs = composer_visual_observation(Agent::Antigravity, screen, None, true, 113);
        assert_eq!(
            obs.region,
            crate::terminal::ComposerRegionObservation::Missing,
            "{label}: must NOT mistake scrollback box for active composer: {obs:?}"
        );
    }
}

#[test]
fn agy_working_footer_bordered_draft_with_internal_divider_and_quoted_write_in_stays_text_draft() {
    // Repro for R4 P2 #3: With a normal working footer (`esc to cancel`), an
    // internal divider inside a genuine bordered draft quoting `> 2. Write-in...`
    // and `Your answer:` must NOT count as independent modal evidence.
    let screen = "\
────────────────────────────────────────
> Please inspect this modal capture:
> 2. Write-in...
Your answer:
────────────────────────────────────────
details
────────────────────────────────────────
esc to cancel
";
    let lines: Vec<&str> = screen.lines().collect();
    let bounds = crate::detect::agy_screen::agy_composer_box_bounds(&lines, Some(5))
        .expect("working bordered draft with internal divider must preserve bounds");
    assert_eq!((bounds.start_row, bounds.end_row), (1, 6));
    assert!(
        !crate::detect::agy_screen::screen_has_active_write_in_dialog(screen),
        "working-footer bordered draft with internal divider must NOT trigger write-in veto"
    );
    let obs = composer_visual_observation(
        Agent::Antigravity,
        screen,
        Some(crate::pane::TerminalCursorState {
            x: 7,
            y: 5,
            visible: true,
            shape: 0,
        }),
        true,
        114,
    );
    assert_eq!(
        obs.region,
        crate::terminal::ComposerRegionObservation::Text,
        "working-footer draft quoting write-in + internal divider must stay Text: {obs:?}"
    );
    assert_eq!(
        obs.cursor,
        crate::terminal::ComposerCursorObservation::Draft,
        "cursor inside working-footer draft must stay Draft: {obs:?}"
    );
}

#[test]
fn agy_narrow_pane_impossible_clipped_clock_prefix_is_not_absorbed_as_task_tray() {
    // Repro for R4 P2 #8: Impossible clock digits (`29:99…`, `24:00…`, `07:6…`,
    // `07:44:9…`) filling a narrow pane must NOT be absorbed as clipped tray
    // clock chrome and hide literal draft text.
    for (label, line) in [
        ("invalid hours 29", "  ● [29:99…"),
        ("invalid hours 24", "  ● [24:00…"),
        ("invalid minute tens 6", "   ● [07:6…"),
        ("invalid second tens 9", "● [07:44:9…"),
    ] {
        let screen = format!(
            "\
───────────
> 
───────────
{line}
───────────
? for short
"
        );
        let obs = composer_visual_observation(
            Agent::Antigravity,
            &screen,
            Some(crate::pane::TerminalCursorState {
                x: 2,
                y: 1,
                visible: true,
                shape: 0,
            }),
            true,
            115,
        );
        assert_eq!(
            obs.region,
            crate::terminal::ComposerRegionObservation::Text,
            "{label}: impossible clipped clock prefix must stay Text, NOT Empty: {obs:?}"
        );
        assert_eq!(
            obs.cursor,
            crate::terminal::ComposerCursorObservation::Suggestion,
            "{label}: cursor before literal draft must stay Suggestion: {obs:?}"
        );
    }

    // Valid clipped clock prefix (`● [07:44:5…`) filling rule_width still matches tray!
    let valid_tray = "\
───────────
> 
───────────
● [07:44:5…
───────────
? for short
";
    let obs_valid = composer_visual_observation(
        Agent::Antigravity,
        valid_tray,
        Some(crate::pane::TerminalCursorState {
            x: 2,
            y: 1,
            visible: true,
            shape: 0,
        }),
        true,
        116,
    );
    assert_eq!(
        obs_valid.region,
        crate::terminal::ComposerRegionObservation::Empty,
        "valid clipped clock tray `● [07:44:5…` must still be recognized as task tray: {obs_valid:?}"
    );
}
