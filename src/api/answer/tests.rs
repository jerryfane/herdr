use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::*;
use crate::api::schema::AgentSessionInfo;

const FAST: Timing = Timing {
    selector_pause: Duration::ZERO,
    resize_settle: Duration::ZERO,
    lease_timeout: Duration::from_secs(2),
    confirm_poll: Duration::from_millis(5),
    confirm_timeout: Duration::from_millis(150),
    dismiss_timeout: Duration::from_millis(2_000),
};

fn tall_lease_noop_json(pane_id: &str) -> Value {
    json!({
        "type": "pane_pty_size",
        "pane_id": pane_id,
        "cols": 120,
        "rows": 40,
        "locked": false,
    })
}

/// An omp pane behind the app: a boxed ask dialog that arrows move through
/// (clamped at the ends, like omp 18.10.4) and Enter submits by appending the
/// ask's tool result to the session file.
struct FakeOmp {
    options: Vec<String>,
    rows: Vec<String>,
    highlighted: usize,
    session: PathBuf,
    ask_id: String,
    arrows_land: bool,
    records_answer: bool,
    keys: Vec<String>,
}

impl FakeOmp {
    fn screen(&self) -> String {
        let mut screen = String::from("╭─ Ask ─────────────────────────────────────╮\n");
        screen.push_str("│ Which deploy path should I take?          │\n");
        for (index, row) in self.rows.iter().enumerate() {
            let cursor = if index == self.highlighted {
                "❯"
            } else {
                " "
            };
            screen.push_str(&format!("│ {cursor} ○ {row:<38}│\n"));
        }
        screen.push_str("╰───────────────────────────────────────────╯\n");
        screen
    }

    fn press(&mut self, key: &str) {
        self.keys.push(key.to_owned());
        match key {
            "up" if self.arrows_land => self.highlighted = self.highlighted.saturating_sub(1),
            "down" if self.arrows_land => {
                self.highlighted = (self.highlighted + 1).min(self.rows.len() - 1);
            }
            "enter" if self.records_answer => {
                let line = json!({
                    "type": "message",
                    "id": "e_result",
                    "parentId": "e_ask",
                    "message": {
                        "role": "toolResult",
                        "toolCallId": self.ask_id,
                        "toolName": "ask",
                        "details": {"selectedOptions": [self.options[self.highlighted]]},
                    },
                });
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&self.session)
                    .unwrap();
                writeln!(file, "{line}").unwrap();
            }
            // omp's Esc: the ask throws, recorded as an error result.
            "escape" if self.records_answer => self.write_cancelled(),
            _ => {}
        }
    }

    fn write_cancelled(&self) {
        let line = json!({
            "type": "message",
            "id": "e_result",
            "parentId": "e_ask",
            "message": {
                "role": "toolResult",
                "toolCallId": self.ask_id,
                "toolName": "ask",
                "isError": true,
                "content": [{"type": "text", "text": "Ask tool was cancelled by the user"}],
                "details": {},
            },
        });
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.session)
            .unwrap();
        writeln!(file, "{line}").unwrap();
    }
}

struct Harness {
    omp: Arc<Mutex<FakeOmp>>,
    agent: AgentInfo,
    pane_id: String,
    session: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.session);
    }
}

fn ask_line(id: &str, questions: Value) -> String {
    json!({
        "type": "message",
        "id": "e_ask",
        "message": {
            "role": "assistant",
            "content": [{
                "type": "toolCall",
                "id": id,
                "name": "ask",
                "arguments": {"questions": questions},
            }],
        },
    })
    .to_string()
}

fn deploy_question() -> Value {
    json!([{
        "id": "deploy",
        "question": "Which deploy path should I take?",
        "options": [
            {"label": "Ship it now"},
            {"label": "Wait for review"},
            {"label": "Abort the change"},
        ],
        "recommended": 1,
    }])
}

/// A harness whose pane and ask ids are unique, so the process-wide claim set
/// never couples two tests.
fn harness(questions: Value) -> Harness {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let pane_id = format!("w1:p{n}");
    let ask_id = format!("call_{n}");
    let session =
        std::env::temp_dir().join(format!("herdr-answer-{}-{n}.jsonl", std::process::id()));
    std::fs::write(&session, ask_line(&ask_id, questions.clone()) + "\n").unwrap();
    let question = &questions[0];
    let options: Vec<String> = question["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["label"].as_str().unwrap().to_owned())
        .collect();
    let recommended = question["recommended"].as_u64().map(|index| index as usize);
    let rows = selector::display_rows(&options, recommended);
    let omp = FakeOmp {
        options,
        rows,
        highlighted: recommended.unwrap_or(0),
        session: session.clone(),
        ask_id,
        arrows_land: true,
        records_answer: true,
        keys: Vec::new(),
    };
    let agent = AgentInfo {
        account: None,
        account_config_dir: None,
        account_unresolved: false,
        restore_error: None,
        terminal_id: "term_1".into(),
        name: None,
        agent: Some("omp".into()),
        title: None,
        terminal_title: None,
        terminal_title_stripped: None,
        display_agent: None,
        agent_status: crate::api::schema::AgentStatus::Blocked,
        input_pending: true,
        input_prompt_kind: None,
        composer: Default::default(),
        screen_detection_skipped: false,
        state_labels: Default::default(),
        tokens: Default::default(),
        agent_session: Some(AgentSessionInfo {
            source: "omp".into(),
            agent: "omp".into(),
            kind: AgentSessionRefKind::Path,
            value: session.display().to_string(),
        }),
        last_completed_turn: None,
        turn: None,
        turn_epoch: None,
        workspace_id: "w1".into(),
        tab_id: "w1:t1".into(),
        pane_id: pane_id.clone(),
        focused: true,
        launch_pending: false,
        interactive_ready: true,
        state_change_seq: 1,
        status_since_unix_ms: None,
        completion_seq: None,
        cwd: None,
        foreground_cwd: None,
        revision: 1,
        machine_id: None,
        machine_profile_id: None,
        machine_label: None,
        origin_machine_id: None,
        reachability: None,
        last_known_status: None,
        gram_reachable: None,
        archived: None,
        parked_work: Vec::new(),
        session_transfer: None,
        avatar: None,
        topic_sessions: None,
        topics_enabled: None,
        topics_switch_pending: false,
    };
    Harness {
        omp: Arc::new(Mutex::new(omp)),
        agent,
        pane_id,
        session,
    }
}

impl Harness {
    fn ask_id(&self) -> String {
        self.omp.lock().unwrap().ask_id.clone()
    }

    fn keys(&self) -> Vec<String> {
        self.omp.lock().unwrap().keys.clone()
    }

    fn params(&self, option: &str) -> AgentAnswerParams {
        AgentAnswerParams {
            target: self.pane_id.clone(),
            ask_id: self.ask_id(),
            option: option.into(),
        }
    }

    /// Run `agent.answer` against an app that serves `agent.get` with this
    /// harness's agent and pane reads/keys from the fake omp.
    fn answer(&self, params: &AgentAnswerParams) -> Value {
        self.run(|api_tx| answer_response("req".into(), params, api_tx, FAST))
    }

    fn dismiss(&self, ask_id: &str) -> Value {
        let params = AgentDismissAskParams {
            target: self.pane_id.clone(),
            ask_id: ask_id.into(),
        };
        self.run(|api_tx| dismiss_response("req".into(), &params, api_tx, FAST))
    }

    fn run(&self, call: impl FnOnce(&ApiRequestSender) -> String) -> Value {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let omp = Arc::clone(&self.omp);
        let agent = self.agent.clone();
        let app = std::thread::spawn(move || {
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                let result = match message.request.method {
                    Method::AgentGet(_) => json!({"type": "agent_info", "agent": agent}),
                    Method::PaneAskLeaseAcquire(params) => tall_lease_noop_json(&params.pane_id),
                    Method::PaneRead(read) => {
                        let text = omp.lock().unwrap().screen();
                        json!({"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }})
                    }
                    Method::PaneSendKeys(keys) => {
                        let mut omp = omp.lock().unwrap();
                        for key in &keys.keys {
                            omp.press(key);
                        }
                        json!({"type": "ok"})
                    }
                    other => panic!("unexpected app request: {other:?}"),
                };
                let _ = message
                    .respond_to
                    .send(json!({"id": id, "result": result}).to_string());
            }
        });
        let response = call(&api_tx);
        drop(api_tx);
        app.join().unwrap();
        serde_json::from_str(&response).unwrap()
    }
}

#[test]
fn dismiss_refuses_another_ask_id_and_sends_nothing() {
    let harness = harness(deploy_question());
    let response = harness.dismiss("call_stale");
    assert_eq!(error_code(&response), "ask_mismatch");
    assert!(harness.keys().is_empty());
}

#[test]
fn dismiss_refuses_when_no_ask_is_pending() {
    let harness = harness(deploy_question());
    let ask_id = harness.ask_id();
    assert_eq!(
        harness.answer(&harness.params("Ship it now"))["result"]["status"],
        "answered"
    );
    let keys = harness.keys();
    let response = harness.dismiss(&ask_id);
    assert_eq!(error_code(&response), "ask_not_pending");
    assert_eq!(harness.keys(), keys, "no key after the ask ended");
}

#[test]
fn dismiss_sends_esc_once_and_confirms_cancelled() {
    let harness = harness(deploy_question());
    let ask_id = harness.ask_id();
    let response = harness.dismiss(&ask_id);
    assert_eq!(
        response["result"],
        json!({"type": "ask_dismissed", "dismissed": true})
    );
    assert_eq!(harness.keys(), ["escape"]);
    assert_eq!(
        crate::agent_transcript::ask_cancelled(&harness.session, &ask_id).unwrap(),
        Some(true)
    );
    // A repeat tap is refused without a second Esc.
    assert_eq!(error_code(&harness.dismiss(&ask_id)), "ask_not_pending");
    assert_eq!(harness.keys(), ["escape"]);
}

#[test]
fn dismiss_without_a_cancelled_result_times_out() {
    let harness = harness(deploy_question());
    harness.omp.lock().unwrap().records_answer = false;
    let response = harness.dismiss(&harness.ask_id());
    assert_eq!(error_code(&response), "timeout");
    assert_eq!(harness.keys(), ["escape"]);
}

/// omp's Esc aborts the whole turn and writes the cancelled result only once
/// that settles, seconds after an answer would have confirmed.
#[test]
fn dismiss_waits_for_a_cancelled_result_that_lands_after_the_answer_wait() {
    let harness = harness(deploy_question());
    harness.omp.lock().unwrap().records_answer = false;
    let omp = Arc::clone(&harness.omp);
    let late = std::thread::spawn(move || {
        std::thread::sleep(FAST.confirm_timeout * 2);
        omp.lock().unwrap().write_cancelled();
    });
    let response = harness.dismiss(&harness.ask_id());
    late.join().unwrap();
    assert_eq!(
        response["result"],
        json!({"type": "ask_dismissed", "dismissed": true})
    );
    assert_eq!(harness.keys(), ["escape"]);
}

fn error_code(response: &Value) -> &str {
    response["error"]["code"].as_str().unwrap_or_else(|| {
        panic!("expected an error, got {response}");
    })
}

#[test]
fn answers_by_moving_from_the_recommended_row_and_confirms_from_the_session() {
    let harness = harness(deploy_question());
    let response = harness.answer(&harness.params("Ship it now"));
    assert_eq!(
        response["result"],
        json!({"type": "agent_answer", "status": "answered"})
    );
    assert_eq!(harness.keys(), ["up", "enter"]);
    assert_eq!(
        crate::agent_transcript::ask_result(&harness.session, &harness.ask_id()).unwrap(),
        Some(vec!["Ship it now".to_owned()])
    );
}

#[test]
fn recommended_option_is_submitted_without_arrows() {
    let harness = harness(deploy_question());
    let response = harness.answer(&harness.params("Wait for review"));
    assert_eq!(response["result"]["status"], "answered");
    assert_eq!(harness.keys(), ["enter"]);
}

#[test]
fn highlight_that_does_not_land_never_sends_enter() {
    let harness = harness(deploy_question());
    harness.omp.lock().unwrap().arrows_land = false;
    let response = harness.answer(&harness.params("Abort the change"));
    assert_eq!(error_code(&response), "selection_mismatch");
    assert_eq!(harness.keys(), ["down"]);
    // Nothing was sent, so the claim is released and a retry is allowed.
    harness.omp.lock().unwrap().arrows_land = true;
    let retry = harness.answer(&harness.params("Abort the change"));
    assert_eq!(retry["result"]["status"], "answered");
}

#[test]
fn second_answer_to_the_same_ask_presses_nothing() {
    let harness = harness(deploy_question());
    // omp has not written its tool result yet: the ask still looks pending.
    harness.omp.lock().unwrap().records_answer = false;
    let first = harness.answer(&harness.params("Ship it now"));
    assert_eq!(first["result"]["status"], "sent_unconfirmed");
    assert_eq!(harness.keys(), ["up", "enter"]);
    let second = harness.answer(&harness.params("Abort the change"));
    assert_eq!(error_code(&second), "ask_not_pending");
    assert_eq!(
        harness.keys(),
        ["up", "enter"],
        "no key after the first Enter"
    );
}

#[test]
fn answered_ask_is_not_pending() {
    let harness = harness(deploy_question());
    let first = harness.answer(&harness.params("Ship it now"));
    assert_eq!(first["result"]["status"], "answered");
    super::CLAIMS.lock().unwrap().clear();
    let again = harness.answer(&harness.params("Ship it now"));
    assert_eq!(error_code(&again), "ask_not_pending");
    assert_eq!(harness.keys(), ["up", "enter"]);
}

#[test]
fn stale_ask_id_is_not_pending() {
    let harness = harness(deploy_question());
    let mut params = harness.params("Ship it now");
    params.ask_id = "call_older".into();
    assert_eq!(error_code(&harness.answer(&params)), "ask_not_pending");
    assert!(harness.keys().is_empty());
}

#[test]
fn option_that_is_not_a_label_is_invalid() {
    let harness = harness(deploy_question());
    for option in [
        "Wait for review (Recommended)",
        "Other (type your own)",
        "ship it now",
    ] {
        let response = harness.answer(&harness.params(option));
        assert_eq!(error_code(&response), "invalid_request", "{option}");
    }
    assert!(harness.keys().is_empty());
}

#[test]
fn multi_select_and_non_omp_agents_are_unsupported() {
    let multi = harness(json!([{
        "id": "q", "question": "Which?", "multi": true,
        "options": [{"label": "A"}, {"label": "B"}],
    }]));
    assert_eq!(
        error_code(&multi.answer(&multi.params("A"))),
        "ask_unsupported"
    );
    assert!(multi.keys().is_empty());

    let mut claude = harness(deploy_question());
    claude.agent.agent = Some("claude".into());
    assert_eq!(
        error_code(&claude.answer(&claude.params("Ship it now"))),
        "ask_unsupported"
    );
    let mut by_id = harness(deploy_question());
    by_id.agent.agent_session.as_mut().unwrap().kind = AgentSessionRefKind::Id;
    assert_eq!(
        error_code(&by_id.answer(&by_id.params("Ship it now"))),
        "ask_unsupported"
    );
    assert!(claude.keys().is_empty() && by_id.keys().is_empty());
}

const FORM_HTML: &str = r#"<form><fieldset><legend>Database</legend>
<label><input type="radio" name="db" value="pg" checked> Postgres</label>
<label><input type="radio" name="db" value="my"> MySQL</label></fieldset>
<fieldset><legend>Tools</legend>
<label><input type="checkbox" name="tools" value="ci" checked> CI</label>
<label><input type="checkbox" name="tools" value="tf"> Terraform</label></fieldset></form>"#;

/// omp's terminal form for [`FORM_HTML`], written independently of
/// `form.rs`: stops db:pg, db:my, db:Other, tools:ci, tools:tf, tools:Other,
/// Submit; keys behave as in omp's dialog.ts. Enter on Submit appends the
/// result omp would record.
struct FakeForm {
    session: PathBuf,
    ask_id: String,
    focus: usize,
    db: Option<usize>,
    db_other: String,
    tools: [bool; 2],
    tools_other: String,
    /// Someone already moved the focus in the terminal.
    touched: bool,
    /// Enter on Submit does nothing (omp stalled; no result is written).
    stalls_submit: bool,
    keys: Vec<String>,
}

const FIELD_OF_STOP: [Option<usize>; 7] =
    [Some(0), Some(0), Some(0), Some(1), Some(1), Some(1), None];
const DB: [(&str, &str); 2] = [("pg", "Postgres"), ("my", "MySQL")];
const TOOLS: [(&str, &str); 2] = [("ci", "CI"), ("tf", "Terraform")];

impl FakeForm {
    fn screen(&self) -> String {
        let cursor = |stop: usize| if self.focus == stop { "❯ " } else { "  " };
        let other = |text: &str| {
            if text.is_empty() {
                "type your own".to_owned()
            } else {
                text.to_owned()
            }
        };
        let mut screen = String::from("agent: two picks\n╭─ Ask ─╮\n Database\n");
        for (index, (_, label)) in DB.iter().enumerate() {
            let marker = if self.db == Some(index) { "◉" } else { "○" };
            screen.push_str(&format!("│ {}{marker} {label}\n", cursor(index)));
        }
        let db_other = if self.db.is_none() && !self.db_other.is_empty() {
            "◉"
        } else {
            "○"
        };
        screen.push_str(&format!(
            "│ {}{db_other} Other: {}\n Tools\n",
            cursor(2),
            other(&self.db_other)
        ));
        for (index, (_, label)) in TOOLS.iter().enumerate() {
            let marker = if self.tools[index] { "☑" } else { "☐" };
            screen.push_str(&format!("│ {}{marker} {label}\n", cursor(3 + index)));
        }
        let tools_other = if self.tools_other.is_empty() {
            "☐"
        } else {
            "☑"
        };
        screen.push_str(&format!(
            "│ {}{tools_other} Other: {}\n",
            cursor(5),
            other(&self.tools_other)
        ));
        screen.push_str(&format!("│ {}Submit\n╰───────╯\n", cursor(6)));
        screen
    }

    fn move_field(&mut self) {
        let field = FIELD_OF_STOP[self.focus];
        while self.focus + 1 < FIELD_OF_STOP.len() && FIELD_OF_STOP[self.focus] == field {
            self.focus += 1;
        }
    }

    fn press(&mut self, key: &str) {
        self.keys.push(key.to_owned());
        match (key, self.focus) {
            ("up", _) => self.focus = self.focus.saturating_sub(1),
            ("down", _) => self.focus = (self.focus + 1).min(6),
            ("tab", _) => self.move_field(),
            ("enter", 0 | 1) => {
                self.db = Some(self.focus);
                self.move_field();
            }
            ("enter", 2) => {
                if !self.db_other.trim().is_empty() {
                    self.db = None;
                }
                self.move_field();
            }
            ("space", 0 | 1) => self.db = Some(self.focus),
            ("space", 3 | 4) => self.tools[self.focus - 3] ^= true,
            ("ctrl+u", 2) => self.db_other.clear(),
            ("ctrl+u", 5) => self.tools_other.clear(),
            ("enter", 6) if self.stalls_submit => {}
            ("enter", 6) => self.submit(),
            _ => {}
        }
    }

    fn type_text(&mut self, text: &str) {
        self.keys.push(format!("text:{text}"));
        match self.focus {
            2 => {
                self.db_other.push_str(text);
                self.db = None;
            }
            5 => self.tools_other.push_str(text),
            _ => {}
        }
    }

    fn submit(&self) {
        let db = match self.db {
            Some(index) => DB[index].1.to_owned(),
            None => format!("Other: {}", self.db_other.trim()),
        };
        let mut tools: Vec<String> = TOOLS
            .iter()
            .zip(self.tools)
            .filter(|(_, on)| *on)
            .map(|((_, label), _)| (*label).to_owned())
            .collect();
        if !self.tools_other.trim().is_empty() {
            tools.push(format!("Other: {}", self.tools_other.trim()));
        }
        let db_value = match self.db {
            Some(index) => DB[index].0.to_owned(),
            None => self.db_other.trim().to_owned(),
        };
        let mut tools_value: Vec<String> = TOOLS
            .iter()
            .zip(self.tools)
            .filter(|(_, on)| *on)
            .map(|((value, _), _)| (*value).to_owned())
            .collect();
        if !self.tools_other.trim().is_empty() {
            tools_value.push(self.tools_other.trim().to_owned());
        }
        let data = json!({"db": db_value, "tools": tools_value});
        let line = json!({
            "type": "message", "id": "e_result", "parentId": "e_ask",
            "message": {"role": "toolResult", "toolCallId": self.ask_id, "toolName": "ask",
                "content": [{"type": "text", "text": format!("User answers:\n{data:#}")}],
                "details": {"answers": [
                    {"name": "db", "question": "Database", "answer": db},
                    {"name": "tools", "question": "Tools", "answer": tools.join(", ")},
                ]}},
        });
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.session)
            .unwrap();
        writeln!(file, "{line}").unwrap();
    }
}

/// A harness whose session holds a pending form ask, with the fake form.
fn form_harness() -> (Harness, Arc<Mutex<FakeForm>>) {
    let harness = harness(deploy_question());
    let ask_id = harness.ask_id();
    let line = json!({
        "type": "message", "id": "e_ask",
        "message": {"role": "assistant", "content": [{
            "type": "toolCall", "id": ask_id, "name": "ask", "arguments": {"html": FORM_HTML},
        }]},
    });
    std::fs::write(&harness.session, format!("{line}\n")).unwrap();
    let form = FakeForm {
        session: harness.session.clone(),
        ask_id,
        focus: 0,
        db: Some(0),
        db_other: String::new(),
        tools: [true, false],
        tools_other: String::new(),
        touched: false,
        stalls_submit: false,
        keys: Vec::new(),
    };
    (harness, Arc::new(Mutex::new(form)))
}

fn answer_form_via_app(harness: &Harness, form: &Arc<Mutex<FakeForm>>, values: Value) -> Value {
    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let fake = Arc::clone(form);
    let agent = harness.agent.clone();
    let app = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id;
            let result = match message.request.method {
                Method::AgentGet(_) => json!({"type": "agent_info", "agent": agent}),
                Method::PaneAskLeaseAcquire(params) => tall_lease_noop_json(&params.pane_id),
                Method::PaneRead(read) => {
                    let mut fake = fake.lock().unwrap();
                    if fake.touched {
                        fake.focus = 1;
                    }
                    json!({"type": "pane_read", "read": {
                        "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                        "source": "visible", "format": "text", "text": fake.screen(),
                        "revision": 1, "truncated": false,
                    }})
                }
                Method::PaneSendKeys(keys) => {
                    let mut fake = fake.lock().unwrap();
                    for key in &keys.keys {
                        fake.press(key);
                    }
                    json!({"type": "ok"})
                }
                Method::PaneSendInput(input) => {
                    fake.lock().unwrap().type_text(&input.text);
                    json!({"type": "ok"})
                }
                other => panic!("unexpected app request: {other:?}"),
            };
            let _ = message
                .respond_to
                .send(json!({"id": id, "result": result}).to_string());
        }
    });
    let params: AgentAnswerFormParams = serde_json::from_value(json!({
        "target": harness.pane_id, "ask_id": harness.ask_id(), "values": values,
    }))
    .unwrap();
    let response = answer_form_response("req".into(), &params, &api_tx, FAST);
    drop(api_tx);
    app.join().unwrap();
    serde_json::from_str(&response).unwrap()
}

#[test]
fn answer_form_drives_the_terminal_form_and_confirms_the_result() {
    let (harness, form) = form_harness();
    let response = answer_form_via_app(
        &harness,
        &form,
        json!({"db": {"options": [], "other": "Mongo"}, "tools": {"options": ["tf"]}}),
    );
    assert_eq!(
        response["result"]["type"], "ask_form_answered",
        "{response}"
    );
    assert_eq!(response["result"]["status"], "answered", "{response}");
    assert_eq!(
        response["result"]["answers"],
        json!([
            {"name": "db", "question": "Database", "answer": "Other: Mongo"},
            {"name": "tools", "question": "Tools", "answer": "Terraform"},
        ])
    );
    // A second call finds the ask answered.
    let again = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(error_code(&again), "ask_not_pending");
}

#[test]
fn answer_form_accepts_the_recommendations_with_empty_values() {
    let (harness, form) = form_harness();
    let response = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(response["result"]["status"], "answered", "{response}");
    // Every field is set outright: Other emptied, the default picked, each
    // checkbox read and kept.
    assert_eq!(
        form.lock().unwrap().keys,
        [
            "up", "down", "down", "ctrl+e", "ctrl+u", "up", "up", "space", "tab", "down", "down",
            "ctrl+e", "ctrl+u", "up", "up", "down", "tab", "enter"
        ]
    );
    assert_eq!(response["result"]["answers"][1]["answer"], "CI");
}

#[test]
fn answer_form_refuses_a_form_someone_is_answering_in_the_terminal() {
    let (harness, form) = form_harness();
    form.lock().unwrap().touched = true;
    let response = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(error_code(&response), "ask_form_moved", "{response}");
    assert!(form.lock().unwrap().keys.is_empty(), "nothing is sent");
    // The failed attempt released the claim: a retry may try again.
    form.lock().unwrap().touched = false;
    form.lock().unwrap().focus = 0;
    let response = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(response["result"]["status"], "answered", "{response}");
}

#[test]
fn answer_form_rejects_invalid_values_before_any_key() {
    let (harness, form) = form_harness();
    let response = answer_form_via_app(&harness, &form, json!({"db": {"options": ["nope"]}}));
    assert_eq!(error_code(&response), "ask_form_invalid");
    assert_eq!(response["error"]["message"], "db: unknown option \"nope\"");
    assert!(form.lock().unwrap().keys.is_empty());
}

#[test]
fn answer_form_refuses_a_questions_ask() {
    let harness = harness(deploy_question());
    let form = Arc::new(Mutex::new(FakeForm {
        session: harness.session.clone(),
        ask_id: harness.ask_id(),
        focus: 0,
        db: Some(0),
        db_other: String::new(),
        tools: [true, false],
        tools_other: String::new(),
        touched: false,
        stalls_submit: false,
        keys: Vec::new(),
    }));
    let response = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(error_code(&response), "ask_unsupported");
}

/// A form with a `<textarea>` is answerable from the app.
#[test]
fn a_form_with_a_textarea_is_answerable() {
    let (harness, _form) = form_harness();
    let html = FORM_HTML.replace(
        "</form>",
        r#"<label>Notes <textarea name="notes">draft</textarea></label></form>"#,
    );
    let line = json!({
        "type": "message", "id": "e_ask",
        "message": {"role": "assistant", "content": [{
            "type": "toolCall", "id": harness.ask_id(), "name": "ask", "arguments": {"html": html},
        }]},
    });
    std::fs::write(&harness.session, format!("{line}\n")).unwrap();
    let pending = crate::agent_transcript::pending_ask(&harness.session)
        .unwrap()
        .unwrap();
    assert!(pending.form_answerable);
}

/// #396: a drive that ends without a recorded result (`sent_unconfirmed`)
/// releases its claim: once the terminal shows the form at its start again,
/// a later attempt drives it instead of being refused as `ask_not_pending`.
#[test]
fn an_unconfirmed_answer_does_not_block_a_later_attempt() {
    let (harness, form) = form_harness();
    form.lock().unwrap().stalls_submit = true;
    let response = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(
        response["result"]["status"], "sent_unconfirmed",
        "{response}"
    );
    {
        let mut fake = form.lock().unwrap();
        fake.stalls_submit = false;
        fake.focus = 0;
    }
    let response = answer_form_via_app(&harness, &form, json!({}));
    assert_eq!(response["result"]["status"], "answered", "{response}");
}

// ---------------------------------------------------------------------------
// Antigravity CLI (`agy`) AskQuestionModel end-to-end tests
// ---------------------------------------------------------------------------

struct FakeAgyQuestion {
    question: String,
    options: Vec<String>,
    multi: bool,
    cursor: usize,
    selected: Option<usize>,
    checked: Vec<bool>,
    write_in: String,
    skipped: bool,
}

/// Faithful emulator of `/root/.local/bin/agy`'s `AskQuestionModel`
/// (`third_party/jetski/cli/model/ask_question.go`): renders the real TUI layout,
/// handles `up`/`down`/`space`/`enter`/`escape` + write-in text input, and
/// settles the real SQLite `.db` with `A<n>: ...` on final submit.
struct FakeAgy {
    db_path: PathBuf,
    step_id: String,
    call_id: String,
    raw_questions: Value,
    questions: Vec<FakeAgyQuestion>,
    current: usize,
    write_in_focused: bool,
    write_in_buf: String,
    survey_covering: bool,
    survey_dismisses: bool,
    submitted: bool,
    keys: Vec<String>,
}

impl FakeAgy {
    fn new(db_path: PathBuf, step_id: &str, call_id: &str, raw_questions: Value) -> Self {
        let questions = raw_questions
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                let options: Vec<String> = q["options"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| o.as_str().unwrap().to_owned())
                    .collect();
                let checked = vec![false; options.len()];
                FakeAgyQuestion {
                    question: q["question"].as_str().unwrap().to_owned(),
                    options,
                    multi: q["is_multi_select"].as_bool().unwrap_or(false),
                    cursor: 0,
                    selected: None,
                    checked,
                    write_in: String::new(),
                    skipped: false,
                }
            })
            .collect();
        Self {
            db_path,
            step_id: step_id.to_owned(),
            call_id: call_id.to_owned(),
            raw_questions,
            questions,
            current: 0,
            write_in_focused: false,
            write_in_buf: String::new(),
            survey_covering: false,
            survey_dismisses: true,
            submitted: false,
            keys: Vec::new(),
        }
    }

    fn screen(&self) -> String {
        if self.submitted {
            return "Thinking...\n".into();
        }
        if self.survey_covering {
            let q = &self.questions[self.current];
            return format!(
                "? {}\n\n How's the CLI experience so far? Help us improve:\n [1] Good  [2] Fine  [3] Bad  [0] Skip\n\nesc to cancel                                  accept-edits · Gemini\n",
                q.question
            );
        }
        let q = &self.questions[self.current];
        let mut out = String::from("────────────────────────────────────────────\n");
        if self.questions.len() > 1 {
            out.push_str(&format!(
                "Question {}/{}: {}\n",
                self.current + 1,
                self.questions.len(),
                q.question
            ));
        } else {
            out.push_str(&format!("{}\n", q.question));
        }
        for (i, opt) in q.options.iter().enumerate() {
            let prefix = if i == q.cursor { "> " } else { "  " };
            if q.multi {
                let box_mark = if q.checked[i] { "[x] " } else { "[ ] " };
                out.push_str(&format!("{prefix}{}. {box_mark}{opt}\n", i + 1));
            } else {
                out.push_str(&format!("{prefix}{}. {opt}\n", i + 1));
            }
        }
        let wi_prefix = if q.cursor == q.options.len() {
            "> "
        } else {
            "  "
        };
        let wi_label = if q.write_in.is_empty() {
            "Write-in..."
        } else {
            q.write_in.as_str()
        };
        out.push_str(&format!("{wi_prefix}{}. {wi_label}\n", q.options.len() + 1));
        if self.write_in_focused {
            out.push_str("  Your answer:\n");
            out.push_str(&format!("  {}\n", self.write_in_buf));
        }
        out.push_str("↑/↓ Navigate · enter Submit · esc Skip\n");
        out
    }

    fn advance_or_submit(&mut self) {
        if self.current + 1 < self.questions.len() {
            self.current += 1;
            self.write_in_focused = false;
            self.write_in_buf = self.questions[self.current].write_in.clone();
            return;
        }
        self.submitted = true;
        let mut lines = vec![
            "Created At: 2026-11-29T06:00:00+01:00".to_owned(),
            "Completed At: 2026-11-29T06:00:05+01:00".to_owned(),
        ];
        for (i, q) in self.questions.iter().enumerate() {
            let num = i + 1;
            if q.skipped {
                lines.push(format!("A{num}: User Skipped"));
            } else if q.multi {
                let mut parts: Vec<String> = q
                    .options
                    .iter()
                    .enumerate()
                    .filter(|&(j, _)| q.checked[j])
                    .map(|(_, opt)| opt.clone())
                    .collect();
                if !q.write_in.is_empty() {
                    parts.push(q.write_in.clone());
                }
                if parts.is_empty() {
                    lines.push(format!("A{num}: User Skipped"));
                } else {
                    lines.push(format!("A{num}: {}", parts.join(", ")));
                }
            } else if q.selected == Some(q.options.len()) && !q.write_in.is_empty() {
                lines.push(format!("A{num}: {}", q.write_in));
            } else if let Some(idx) = q.selected.filter(|&idx| idx < q.options.len()) {
                lines.push(format!("A{num}: {}", q.options[idx]));
            } else {
                lines.push(format!("A{num}: User Skipped"));
            }
        }
        let body = lines.join("\n");
        crate::agent_transcript::agy::settle_test_ask_db(
            &self.db_path,
            &self.step_id,
            &self.call_id,
            &self.raw_questions,
            3,
            Some(&body),
        );
    }

    fn press(&mut self, key: &str) {
        self.keys.push(key.to_owned());
        if self.submitted {
            return;
        }
        if self.survey_covering {
            if key == "0" && self.survey_dismisses {
                self.survey_covering = false;
            }
            return;
        }
        if self.write_in_focused {
            match key {
                "enter" => {
                    let q = &mut self.questions[self.current];
                    q.write_in = self.write_in_buf.clone();
                    q.selected = Some(q.options.len());
                    q.skipped = false;
                    self.write_in_focused = false;
                    self.advance_or_submit();
                }
                "escape" => {
                    self.write_in_focused = false;
                    self.write_in_buf = self.questions[self.current].write_in.clone();
                }
                _ => {}
            }
            return;
        }
        match key {
            "up" => {
                let q = &mut self.questions[self.current];
                q.cursor = q.cursor.saturating_sub(1);
            }
            "down" => {
                let q = &mut self.questions[self.current];
                q.cursor = (q.cursor + 1).min(q.options.len());
            }
            "space" => {
                let q = &mut self.questions[self.current];
                if q.multi && q.cursor < q.options.len() {
                    q.checked[q.cursor] = !q.checked[q.cursor];
                }
            }
            "enter" => {
                let q = &mut self.questions[self.current];
                if q.cursor == q.options.len() {
                    self.write_in_focused = true;
                    self.write_in_buf = q.write_in.clone();
                } else if q.multi {
                    q.skipped = false;
                    self.advance_or_submit();
                } else {
                    q.selected = Some(q.cursor);
                    q.skipped = false;
                    self.advance_or_submit();
                }
            }
            "escape" => {
                let q = &mut self.questions[self.current];
                q.skipped = true;
                q.selected = None;
                q.checked.fill(false);
                q.write_in.clear();
                self.advance_or_submit();
            }
            _ => {}
        }
    }

    fn type_text(&mut self, text: &str) {
        self.keys.push(format!("text:{text}"));
        if self.write_in_focused {
            self.write_in_buf.push_str(text);
        }
    }
}

struct AgyHarness {
    dir: PathBuf,
    agent: AgentInfo,
    pane_id: String,
    ask_id: String,
    fake: Arc<Mutex<FakeAgy>>,
}

impl Drop for AgyHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn agy_harness(raw_questions: Value) -> AgyHarness {
    agy_harness_with_status(raw_questions, 2)
}

fn agy_harness_with_status(raw_questions: Value, status: i64) -> AgyHarness {
    static NEXT_AGY: AtomicU64 = AtomicU64::new(0);
    let n = NEXT_AGY.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("herdr-agy-answer-test-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cascade_id = format!("agy-conv-{n:04}");
    let db_path = dir.join(format!("{cascade_id}.db"));
    let step_id = format!("step-ask-{n}");
    let call_id = format!("call-ask-{n}");
    let ask_id = format!("{step_id}:{call_id}");
    crate::agent_transcript::agy::write_test_ask_db(
        &db_path,
        &cascade_id,
        &step_id,
        &call_id,
        &raw_questions,
    );
    if status != 2 {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE steps SET status = ?1 WHERE idx = 1",
            rusqlite::params![status],
        )
        .unwrap();
    }
    let pane_id = format!("w9:p{n}");
    let mut agent = harness(deploy_question()).agent.clone();
    agent.agent = Some("agy".into());
    agent.pane_id = pane_id.clone();
    agent.agent_session = Some(AgentSessionInfo {
        source: "herdr:antigravity_cli".into(),
        agent: "agy".into(),
        kind: AgentSessionRefKind::Path,
        value: db_path.display().to_string(),
    });
    let fake = Arc::new(Mutex::new(FakeAgy::new(
        db_path,
        &step_id,
        &call_id,
        raw_questions,
    )));
    AgyHarness {
        dir,
        agent,
        pane_id,
        ask_id,
        fake,
    }
}

fn run_agy_app<F: FnOnce(&ApiRequestSender) -> String>(harness: &AgyHarness, call: F) -> Value {
    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let agent = harness.agent.clone();
    let fake = harness.fake.clone();
    let app = std::thread::spawn(move || {
        while let Some(msg) = api_rx.blocking_recv() {
            let id = msg.request.id;
            let result = match msg.request.method {
                Method::AgentGet(_) => json!({"type": "agent_info", "agent": agent}),
                Method::PaneAskLeaseAcquire(params) => tall_lease_noop_json(&params.pane_id),
                Method::PaneRead(read) => json!({"type": "pane_read", "read": {
                    "pane_id": read.pane_id,
                    "workspace_id": "w9",
                    "tab_id": "w9:t1",
                    "source": "visible",
                    "format": "text",
                    "text": fake.lock().unwrap().screen(),
                    "revision": 1,
                    "truncated": false,
                }}),
                Method::PaneSendKeys(params) => {
                    let mut guard = fake.lock().unwrap();
                    for key in &params.keys {
                        guard.press(key);
                    }
                    json!({"type": "ok"})
                }
                Method::PaneSendInput(params) => {
                    fake.lock().unwrap().type_text(&params.text);
                    json!({"type": "ok"})
                }
                other => panic!("unexpected app method in agy answer test: {other:?}"),
            };
            let _ = msg
                .respond_to
                .send(json!({"id": id, "result": result}).to_string());
        }
    });
    let response = call(&api_tx);
    drop(api_tx);
    app.join().unwrap();
    serde_json::from_str(&response).unwrap()
}

#[test]
fn agy_answer_single_select_moves_cursor_and_confirms_in_db() {
    let h = agy_harness(json!([{
        "question": "Which branch?",
        "is_multi_select": false,
        "options": ["(Recommended) Main", "Preview", "Canary"]
    }]));
    let db_path = h.fake.lock().unwrap().db_path.clone();

    // 1-question single-select agy ask surfaces as a structured AskForm PendingAsk
    // (with `other: true` for Write-in...), while legacy `agent.answer` remains supported.
    let pending = crate::agent_transcript::agy::pending_ask(&db_path)
        .unwrap()
        .expect("pending ask");
    assert_eq!(pending.id, h.ask_id);
    let form = pending.form.as_ref().expect("single-select AskForm");
    assert_eq!(form.fields.len(), 1);
    assert!(form.fields[0].other);
    assert!(!pending.answerable);
    assert!(pending.form_answerable);
    assert!(pending.dismissable);
    assert_eq!(pending.questions[0].recommended, Some(0));

    let params = AgentAnswerParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        option: "Canary".into(),
    };
    let res = run_agy_app(&h, |tx| answer_response("r1".into(), &params, tx, FAST));
    assert_eq!(res["result"]["status"], "answered", "{res}");
    assert_eq!(h.fake.lock().unwrap().keys, ["down", "down", "enter"]);

    // Settled transcript entry is a structured AskForm with per-question Q→A and compat answer.
    let page = crate::agent_transcript::agy::read_page(
        &db_path,
        &crate::agent_transcript::PageRequest::default(),
    )
    .unwrap();
    assert!(page.pending_ask.is_none());
    assert!(matches!(
        page.entries.last(),
        Some(crate::api::schema::TranscriptEntry::Ask {
            id,
            answer: Some(ans),
            form: Some(_),
            form_answer: Some(fa),
            form_status: Some(crate::api::schema::AskFormStatus::Answered),
            ..
        }) if id == &h.ask_id
            && fa.len() == 1
            && fa[0].name == "q1"
            && fa[0].question == "Which branch?"
            && fa[0].answer == "Canary"
            && ans == &["Which branch?: Canary"]
    ));

    // Second attempt on same ask_id is refused by claim without pressing any keys.
    let before_keys = h.fake.lock().unwrap().keys.len();
    let again = run_agy_app(&h, |tx| answer_response("r2".into(), &params, tx, FAST));
    assert_eq!(error_code(&again), "ask_not_pending");
    assert_eq!(h.fake.lock().unwrap().keys.len(), before_keys);
}

#[test]
fn agy_answer_plain_single_select_exact_match_gating_and_dismiss() {
    // 1) Invalid / non-exact option labels rejected before any key, then row-0
    //    (Recommended) option submits cleanly with just Enter.
    let h = agy_harness(json!([{
        "question": "Which branch?",
        "is_multi_select": false,
        "options": ["(Recommended) Main", "Preview"]
    }]));
    for bad_opt in ["Main", "preview", "Write-in...", "Custom"] {
        let params = AgentAnswerParams {
            target: h.pane_id.clone(),
            ask_id: h.ask_id.clone(),
            option: bad_opt.into(),
        };
        let res = run_agy_app(&h, |tx| answer_response("bad".into(), &params, tx, FAST));
        assert_eq!(error_code(&res), "invalid_request", "{bad_opt}");
    }
    assert!(h.fake.lock().unwrap().keys.is_empty());

    let ok_params = AgentAnswerParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        option: "(Recommended) Main".into(),
    };
    let ok = run_agy_app(&h, |tx| answer_response("ok".into(), &ok_params, tx, FAST));
    assert_eq!(ok["result"]["status"], "answered", "{ok}");
    assert_eq!(h.fake.lock().unwrap().keys, ["enter"]);

    // 2) Single-select dismiss sends one Esc and renders cancelled AskForm entry.
    let h_dismiss = agy_harness(json!([{
        "question": "Proceed?",
        "is_multi_select": false,
        "options": ["Yes", "No"]
    }]));
    let dismiss_db = h_dismiss.fake.lock().unwrap().db_path.clone();
    let d_params = AgentDismissAskParams {
        target: h_dismiss.pane_id.clone(),
        ask_id: h_dismiss.ask_id.clone(),
    };
    let d_res = run_agy_app(&h_dismiss, |tx| {
        dismiss_response("d1".into(), &d_params, tx, FAST)
    });
    assert_eq!(d_res["result"]["dismissed"], true, "{d_res}");
    assert_eq!(h_dismiss.fake.lock().unwrap().keys, ["escape"]);
    let d_page = crate::agent_transcript::agy::read_page(
        &dismiss_db,
        &crate::agent_transcript::PageRequest::default(),
    )
    .unwrap();
    assert!(d_page.pending_ask.is_none());
    assert!(matches!(
        d_page.entries.last(),
        Some(crate::api::schema::TranscriptEntry::Ask {
            id,
            answer: None,
            form: Some(_),
            form_answer: Some(fa),
            form_status: Some(crate::api::schema::AskFormStatus::Cancelled),
            ..
        }) if id == &h_dismiss.ask_id && fa.is_empty()
    ));

    // 3) Multi-select, multi-question, and duplicate-option asks refuse agent.answer
    //    with ask_unsupported before any key.
    let h_multi = agy_harness(json!([{
        "question": "Targets?",
        "is_multi_select": true,
        "options": ["Desktop", "iOS"]
    }]));
    let multi_pending =
        crate::agent_transcript::agy::pending_ask(&h_multi.fake.lock().unwrap().db_path)
            .unwrap()
            .unwrap();
    assert!(multi_pending.form.is_some());
    assert!(multi_pending.form_answerable);
    assert!(!multi_pending.answerable);
    let p_multi = AgentAnswerParams {
        target: h_multi.pane_id.clone(),
        ask_id: h_multi.ask_id.clone(),
        option: "Desktop".into(),
    };
    assert_eq!(
        error_code(&run_agy_app(&h_multi, |tx| answer_response(
            "m1".into(),
            &p_multi,
            tx,
            FAST
        ))),
        "ask_unsupported"
    );
    assert!(h_multi.fake.lock().unwrap().keys.is_empty());

    let h_two_q = agy_harness(json!([
        {
            "question": "First?",
            "is_multi_select": false,
            "options": ["A", "B"]
        },
        {
            "question": "Second?",
            "is_multi_select": false,
            "options": ["X", "Y"]
        }
    ]));
    let two_q_pending =
        crate::agent_transcript::agy::pending_ask(&h_two_q.fake.lock().unwrap().db_path)
            .unwrap()
            .unwrap();
    assert!(two_q_pending.form.is_some());
    assert!(two_q_pending.form_answerable);
    assert!(!two_q_pending.answerable);
    let p_two_q = AgentAnswerParams {
        target: h_two_q.pane_id.clone(),
        ask_id: h_two_q.ask_id.clone(),
        option: "A".into(),
    };
    assert_eq!(
        error_code(&run_agy_app(&h_two_q, |tx| answer_response(
            "m2".into(),
            &p_two_q,
            tx,
            FAST
        ))),
        "ask_unsupported"
    );
    assert!(h_two_q.fake.lock().unwrap().keys.is_empty());

    let h_dup = agy_harness(json!([{
        "question": "Ambiguous?",
        "is_multi_select": false,
        "options": ["Same", "Same"]
    }]));
    let dup_pending =
        crate::agent_transcript::agy::pending_ask(&h_dup.fake.lock().unwrap().db_path)
            .unwrap()
            .unwrap();
    assert!(dup_pending.form.is_some());
    assert!(!dup_pending.answerable);
    assert!(!dup_pending.form_answerable);
    let p_dup = AgentAnswerParams {
        target: h_dup.pane_id.clone(),
        ask_id: h_dup.ask_id.clone(),
        option: "Same".into(),
    };
    assert_eq!(
        error_code(&run_agy_app(&h_dup, |tx| answer_response(
            "dup1".into(),
            &p_dup,
            tx,
            FAST
        ))),
        "ask_unsupported"
    );
    assert!(h_dup.fake.lock().unwrap().keys.is_empty());
}

#[test]
fn agy_answer_form_multi_select_toggles_checkboxes_and_submits() {
    let h = agy_harness(json!([{
        "question": "Which targets should ship?",
        "is_multi_select": true,
        "options": ["Desktop", "iOS", "Web"]
    }]));
    let params = AgentAnswerFormParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "options": ["Desktop", "Web"] }
        }))
        .unwrap(),
    };
    let res = run_agy_app(&h, |tx| {
        answer_form_response("rf1".into(), &params, tx, FAST)
    });
    assert_eq!(res["result"]["status"], "answered", "{res}");
    assert_eq!(
        res["result"]["answers"],
        json!([{
            "name": "q1",
            "question": "Which targets should ship?",
            "answer": "Desktop, Web"
        }])
    );
    assert_eq!(
        h.fake.lock().unwrap().keys,
        ["space", "down", "down", "space", "enter"]
    );
}

#[test]
fn agy_answer_form_write_in_other_for_single_and_multi_select() {
    // Single-select with Other write-in.
    let h1 = agy_harness(json!([{
        "question": "Preferred port?",
        "is_multi_select": false,
        "options": ["8080", "9090"]
    }]));
    let p1 = AgentAnswerFormParams {
        target: h1.pane_id.clone(),
        ask_id: h1.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "other": "3000" }
        }))
        .unwrap(),
    };
    let r1 = run_agy_app(&h1, |tx| answer_form_response("rw1".into(), &p1, tx, FAST));
    assert_eq!(r1["result"]["status"], "answered", "{r1}");
    assert_eq!(r1["result"]["answers"][0]["answer"], "3000");
    assert_eq!(
        h1.fake.lock().unwrap().keys,
        ["down", "down", "enter", "text:3000", "enter"]
    );

    // Multi-select combining checked option AND Write-in Other.
    let h2 = agy_harness(json!([{
        "question": "Pick features",
        "is_multi_select": true,
        "options": ["Subagents", "AskForm"]
    }]));
    let p2 = AgentAnswerFormParams {
        target: h2.pane_id.clone(),
        ask_id: h2.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "options": ["Subagents"], "other": "Custom theme" }
        }))
        .unwrap(),
    };
    let r2 = run_agy_app(&h2, |tx| answer_form_response("rw2".into(), &p2, tx, FAST));
    assert_eq!(r2["result"]["status"], "answered", "{r2}");
    assert_eq!(
        r2["result"]["answers"][0]["answer"],
        "Subagents, Custom theme"
    );
    assert_eq!(
        h2.fake.lock().unwrap().keys,
        [
            "space",
            "down",
            "down",
            "enter",
            "text:Custom theme",
            "enter"
        ]
    );
}

#[test]
fn agy_answer_form_multi_question_stepper_and_recommended_default() {
    let h = agy_harness(json!([
        {
            "question": "Deploy track?",
            "is_multi_select": false,
            "options": ["(Recommended) Preview", "Stable"]
        },
        {
            "question": "Platforms?",
            "is_multi_select": true,
            "options": ["macOS", "iOS", "Linux"]
        },
        {
            "question": "Release note?",
            "is_multi_select": false,
            "options": ["Auto-generate", "Skip notes"]
        }
    ]));
    // Omit q1 to verify (Recommended) default is used automatically.
    let params = AgentAnswerFormParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q2": { "options": ["iOS", "Linux"] },
            "q3": { "other": "Ship agy ChatView upgrades" }
        }))
        .unwrap(),
    };
    let res = run_agy_app(&h, |tx| {
        answer_form_response("rm1".into(), &params, tx, FAST)
    });
    assert_eq!(res["result"]["status"], "answered", "{res}");
    assert_eq!(
        res["result"]["answers"],
        json!([
            {"name": "q1", "question": "Deploy track?", "answer": "(Recommended) Preview"},
            {"name": "q2", "question": "Platforms?", "answer": "iOS, Linux"},
            {"name": "q3", "question": "Release note?", "answer": "Ship agy ChatView upgrades"}
        ])
    );
}

#[test]
fn agy_answer_form_refuses_active_write_in_wrong_question_and_invalid_values_before_keys() {
    let h = agy_harness(json!([
        {
            "question": "Step 1?",
            "is_multi_select": false,
            "options": ["A", "B"]
        },
        {
            "question": "Step 2?",
            "is_multi_select": false,
            "options": ["X", "Y"]
        }
    ]));

    // 1) Invalid value (control char in Other) rejected before any key.
    let bad = AgentAnswerFormParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "other": "line1\nline2" },
            "q2": { "options": ["X"] }
        }))
        .unwrap(),
    };
    let r_bad = run_agy_app(&h, |tx| answer_form_response("rb1".into(), &bad, tx, FAST));
    assert_eq!(error_code(&r_bad), "ask_form_invalid");
    assert!(h.fake.lock().unwrap().keys.is_empty());

    // 2) User already navigated to Question 2 in terminal -> refused before any key.
    h.fake.lock().unwrap().current = 1;
    let good = AgentAnswerFormParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "options": ["A"] },
            "q2": { "options": ["Y"] }
        }))
        .unwrap(),
    };
    let r_q2 = run_agy_app(&h, |tx| answer_form_response("rb2".into(), &good, tx, FAST));
    assert_eq!(error_code(&r_q2), "ask_ui_not_found");
    assert!(h.fake.lock().unwrap().keys.is_empty());

    // 3) User opened active Write-in editor on Q1 -> refused before any key.
    {
        let mut guard = h.fake.lock().unwrap();
        guard.current = 0;
        guard.write_in_focused = true;
    }
    let r_wi = run_agy_app(&h, |tx| answer_form_response("rb3".into(), &good, tx, FAST));
    assert_eq!(error_code(&r_wi), "ask_ui_not_found");
    assert!(h.fake.lock().unwrap().keys.is_empty());
}

#[test]
fn agy_dismiss_ask_skips_single_and_multi_question_and_refuses_active_write_in() {
    // Active write-in blocks dismiss before sending Escape.
    let h_wi = agy_harness(json!([{
        "question": "Confirm?",
        "is_multi_select": false,
        "options": ["Yes", "No"]
    }]));
    h_wi.fake.lock().unwrap().write_in_focused = true;
    let d_wi = AgentDismissAskParams {
        target: h_wi.pane_id.clone(),
        ask_id: h_wi.ask_id.clone(),
    };
    let r_wi = run_agy_app(&h_wi, |tx| dismiss_response("dw1".into(), &d_wi, tx, FAST));
    assert_eq!(error_code(&r_wi), "ask_ui_not_found");
    assert!(h_wi.fake.lock().unwrap().keys.is_empty());

    // Multi-question dismiss sends one Esc per question and confirms User Skipped in DB.
    let h_multi = agy_harness(json!([
        {
            "question": "First?",
            "is_multi_select": false,
            "options": ["One", "Two"]
        },
        {
            "question": "Second?",
            "is_multi_select": true,
            "options": ["Alpha", "Beta"]
        }
    ]));
    let d_multi = AgentDismissAskParams {
        target: h_multi.pane_id.clone(),
        ask_id: h_multi.ask_id.clone(),
    };
    let r_multi = run_agy_app(&h_multi, |tx| {
        dismiss_response("dw2".into(), &d_multi, tx, FAST)
    });
    assert_eq!(r_multi["result"]["dismissed"], true, "{r_multi}");
    assert_eq!(h_multi.fake.lock().unwrap().keys, ["escape", "escape"]);
}

#[test]
fn agy_answer_form_single_select_waiting_status_listed_option_other_and_dismiss() {
    // Real agy stores active ask_question steps with CORTEX_STEP_STATUS_WAITING = 9.
    const STATUS_WAITING: i64 = 9;

    // 1) Listed option via agent.answer_form on a 1-question single-select WAITING ask.
    let h_opt = agy_harness_with_status(
        json!([{
            "question": "Which branch?",
            "is_multi_select": false,
            "options": ["(Recommended) Main", "Preview", "Canary"]
        }]),
        STATUS_WAITING,
    );
    let opt_db = h_opt.fake.lock().unwrap().db_path.clone();
    let pending = crate::agent_transcript::agy::pending_ask(&opt_db)
        .unwrap()
        .expect("STATUS_WAITING ask_question must produce pending_ask");
    assert_eq!(pending.id, h_opt.ask_id);
    assert!(!pending.answerable);
    assert!(pending.form_answerable);
    assert!(pending.dismissable);
    let form = pending.form.as_ref().expect("AskForm present");
    assert_eq!(form.fields.len(), 1);
    assert!(!form.fields[0].multi);
    assert!(form.fields[0].other);

    let p_opt = AgentAnswerFormParams {
        target: h_opt.pane_id.clone(),
        ask_id: h_opt.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "options": ["Preview"] }
        }))
        .unwrap(),
    };
    let r_opt = run_agy_app(&h_opt, |tx| {
        answer_form_response("wopt".into(), &p_opt, tx, FAST)
    });
    assert_eq!(r_opt["result"]["status"], "answered", "{r_opt}");
    assert_eq!(
        r_opt["result"]["answers"],
        json!([{"name": "q1", "question": "Which branch?", "answer": "Preview"}])
    );
    assert_eq!(h_opt.fake.lock().unwrap().keys, ["down", "enter"]);

    // 2) Write-in "Other" via agent.answer_form on a 1-question single-select WAITING ask.
    let h_other = agy_harness_with_status(
        json!([{
            "question": "Preferred port?",
            "is_multi_select": false,
            "options": ["8080", "9090"]
        }]),
        STATUS_WAITING,
    );
    let p_other = AgentAnswerFormParams {
        target: h_other.pane_id.clone(),
        ask_id: h_other.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "other": "4040" }
        }))
        .unwrap(),
    };
    let r_other = run_agy_app(&h_other, |tx| {
        answer_form_response("wother".into(), &p_other, tx, FAST)
    });
    assert_eq!(r_other["result"]["status"], "answered", "{r_other}");
    assert_eq!(
        r_other["result"]["answers"],
        json!([{"name": "q1", "question": "Preferred port?", "answer": "4040"}])
    );
    assert_eq!(
        h_other.fake.lock().unwrap().keys,
        ["down", "down", "enter", "text:4040", "enter"]
    );

    // 3) Dismiss via agent.dismiss_ask on a 1-question single-select WAITING ask.
    let h_dismiss = agy_harness_with_status(
        json!([{
            "question": "Proceed?",
            "is_multi_select": false,
            "options": ["Yes", "No"]
        }]),
        STATUS_WAITING,
    );
    let dismiss_db = h_dismiss.fake.lock().unwrap().db_path.clone();
    let d_params = AgentDismissAskParams {
        target: h_dismiss.pane_id.clone(),
        ask_id: h_dismiss.ask_id.clone(),
    };
    let r_dismiss = run_agy_app(&h_dismiss, |tx| {
        dismiss_response("wdis".into(), &d_params, tx, FAST)
    });
    assert_eq!(r_dismiss["result"]["dismissed"], true, "{r_dismiss}");
    assert_eq!(h_dismiss.fake.lock().unwrap().keys, ["escape"]);
    let d_page = crate::agent_transcript::agy::read_page(
        &dismiss_db,
        &crate::agent_transcript::PageRequest::default(),
    )
    .unwrap();
    assert!(d_page.pending_ask.is_none());
    assert!(matches!(
        d_page.entries.last(),
        Some(crate::api::schema::TranscriptEntry::Ask {
            id,
            answer: None,
            form: Some(_),
            form_answer: Some(fa),
            form_status: Some(crate::api::schema::AskFormStatus::Cancelled),
            ..
        }) if id == &h_dismiss.ask_id && fa.is_empty()
    ));
}

#[test]
fn agy_answer_form_and_dismiss_auto_dismiss_proactive_feedback_survey_and_release_claim_if_stuck() {
    // 1) Stuck survey fails safely after one `0`, does NOT keep claim, so once
    //    the survey clears a retry submits cleanly and confirms in SQLite.
    let h = agy_harness(json!([{
        "question": "All 4 PRs are green on test/fast. How to proceed?",
        "is_multi_select": false,
        "options": [
            "(Recommended) Wait for all 4 L3 reviews before merging",
            "Merge the two already-reviewed PRs immediately",
            "Pause until the nightly batch window"
        ]
    }]));
    {
        let mut fake = h.fake.lock().unwrap();
        fake.survey_covering = true;
        fake.survey_dismisses = false;
    }
    let params = AgentAnswerFormParams {
        target: h.pane_id.clone(),
        ask_id: h.ask_id.clone(),
        values: serde_json::from_value(json!({
            "q1": { "options": ["Merge the two already-reviewed PRs immediately"] }
        }))
        .unwrap(),
    };
    let stuck = run_agy_app(&h, |tx| {
        answer_form_response("surv1".into(), &params, tx, FAST)
    });
    assert_eq!(error_code(&stuck), "ask_ui_not_found", "{stuck}");
    assert_eq!(h.fake.lock().unwrap().keys, ["0"]);

    // Now allow survey dismiss and retry the exact same ask_id -> claim was
    // released so retry sends 0, reveals the dialog, moves down, submits!
    h.fake.lock().unwrap().survey_dismisses = true;
    let recovered = run_agy_app(&h, |tx| {
        answer_form_response("surv2".into(), &params, tx, FAST)
    });
    assert_eq!(recovered["result"]["status"], "answered", "{recovered}");
    assert_eq!(
        recovered["result"]["answers"][0]["answer"],
        "Merge the two already-reviewed PRs immediately"
    );
    assert_eq!(h.fake.lock().unwrap().keys, ["0", "0", "down", "enter"]);

    // 2) Dismiss with active feedback survey sends 0 once, then escape.
    let h_dis = agy_harness(json!([{
        "question": "Proceed?",
        "is_multi_select": false,
        "options": ["Yes", "No"]
    }]));
    h_dis.fake.lock().unwrap().survey_covering = true;
    let d_params = AgentDismissAskParams {
        target: h_dis.pane_id.clone(),
        ask_id: h_dis.ask_id.clone(),
    };
    let d_res = run_agy_app(&h_dis, |tx| {
        dismiss_response("surv3".into(), &d_params, tx, FAST)
    });
    assert_eq!(d_res["result"]["dismissed"], true, "{d_res}");
    assert_eq!(h_dis.fake.lock().unwrap().keys, ["0", "escape"]);
}

fn clip_screen_to_rows(full: &str, viewport_rows: u16) -> String {
    // Mimic an 8-row pane where omp/agy's composer + status bar consume ~4 rows,
    // leaving only `viewport_rows.saturating_sub(4)` visible lines for the Ask UI
    // (on an 8-row pane only the header + question appear, clipping options/footer).
    if viewport_rows >= MIN_ASK_ROWS {
        return full.to_owned();
    }
    let ask_rows = usize::from(viewport_rows.saturating_sub(6).max(2));
    full.lines().take(ask_rows).collect::<Vec<_>>().join("\n") + "\n"
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LeaseEvent {
    Acquire(PaneAskLeaseAcquireParams),
    Release(PaneAskLeaseReleaseParams),
}

fn real_app_with_headless_pane(
    cols: u16,
    rows: u16,
) -> (
    crate::app::App,
    String,
    crate::layout::PaneId,
    crate::terminal::TerminalId,
    mpsc::Receiver<bytes::Bytes>,
) {
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut app = crate::app::App::new(
        &crate::config::Config::default(),
        crate::app::AppPolicy::TEST,
        None,
        rx,
        crate::api::EventHub::default(),
    );
    app.state.workspaces = vec![crate::workspace::Workspace::test_new("ask-lease")];
    app.state.active = Some(0);
    app.state.ensure_test_terminals();
    let pane_id = app.state.workspaces[0].tabs[0].root_pane;
    let public_pane_id = app.public_pane_id(0, pane_id).unwrap();
    let terminal_id = app.state.terminal_id_for_pane(0, pane_id).unwrap();
    let (runtime, key_rx) =
        crate::terminal::TerminalRuntime::test_with_channel_capacity(cols, rows, 64);
    app.state.insert_test_runtime(pane_id, runtime);
    (app, public_pane_id, pane_id, terminal_id, key_rx)
}

#[tokio::test]
async fn short_pane_omp_answer_acquires_viewport_lease_answers_and_restores_headless_geometry() {
    let harness = harness(deploy_question());
    let omp = Arc::clone(&harness.omp);
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);
    let read_sizes = Arc::new(Mutex::new(Vec::<(u16, u16)>::new()));
    let read_sizes_app = Arc::clone(&read_sizes);

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, cols) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    read_sizes_app.lock().unwrap().push((rows, cols));
                    let full = omp.lock().unwrap().screen();
                    let text = clip_screen_to_rows(&full, rows);
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(keys) => {
                    let mut omp = omp.lock().unwrap();
                    for key in &keys.keys {
                        omp.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let mut params = harness.params("Ship it now");
    params.target = public_pane_id.clone();
    let response: Value =
        serde_json::from_str(&answer_response("req-short".into(), &params, &api_tx, FAST)).unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(response["result"]["status"], "answered", "{response}");
    let read_sizes = read_sizes.lock().unwrap();
    assert!(!read_sizes.is_empty());
    assert!(
        read_sizes
            .iter()
            .all(|&(r, c)| r == TARGET_ASK_ROWS && c == 160),
        "screen reads during ask must see expanded 160x40 pane: {read_sizes:?}"
    );
    let final_size = real_app
        .state
        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
        .unwrap()
        .current_size();
    assert_eq!(
        final_size,
        (8, 160),
        "headless pane must restore exact pre-lease 160x8 geometry on Drop"
    );
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    assert_eq!(real_app.state.effective_pty_size(&terminal_id), None);
    real_app.state.assert_invariants_for_test();

    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2, "expected acquire + release: {events:?}");
    let LeaseEvent::Acquire(acq) = &events[0] else {
        panic!("expected acquire first: {events:?}");
    };
    let LeaseEvent::Release(rel) = &events[1] else {
        panic!("expected release second: {events:?}");
    };
    assert_eq!(acq.min_rows, MIN_ASK_ROWS);
    assert_eq!(acq.target_cols, TARGET_ASK_COLS);
    assert_eq!(acq.target_rows, TARGET_ASK_ROWS);
    assert_eq!(acq.ttl_ms, ASK_VIEWPORT_LEASE_TTL_MS);
    assert!(
        acq.ttl_ms >= 300_000,
        "backstop TTL must be at least 5 minutes for multi-field forms"
    );
    assert_eq!(rel.lease_id, acq.lease_id);
}

#[tokio::test]
async fn short_pane_early_ask_ui_not_found_restores_headless_geometry() {
    let harness = harness(deploy_question());
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(_) | Method::PaneAskLeaseRelease(_) => {
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    // Return a screen without any Ask UI so `select_and_submit`
                    // exits early with `ask_ui_not_found`.
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": "plain shell prompt $ ",
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let mut params = harness.params("Ship it now");
    params.target = public_pane_id.clone();
    let response: Value = serde_json::from_str(&answer_response(
        "req-not-found".into(),
        &params,
        &api_tx,
        FAST,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(error_code(&response), "ask_ui_not_found", "{response}");
    let final_size = real_app
        .state
        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
        .unwrap()
        .current_size();
    assert_eq!(
        final_size,
        (8, 160),
        "headless pane must restore exact 160x8 geometry after ask_ui_not_found"
    );
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    assert_eq!(real_app.state.effective_pty_size(&terminal_id), None);
    real_app.state.assert_invariants_for_test();
}

#[tokio::test]
async fn short_pane_omp_form_acquires_viewport_lease_answers_and_releases() {
    let (harness, form) = form_harness();
    let fake = Arc::clone(&form);
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, _) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    let full = fake.lock().unwrap().screen();
                    let text = clip_screen_to_rows(&full, rows);
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(keys) => {
                    let mut fake = fake.lock().unwrap();
                    for key in &keys.keys {
                        fake.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                Method::PaneSendInput(input) => {
                    fake.lock().unwrap().type_text(&input.text);
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let params: AgentAnswerFormParams = serde_json::from_value(json!({
        "target": public_pane_id,
        "ask_id": harness.ask_id(),
        "values": {"db": {"options": ["my"]}, "tools": {"options": ["tf"]}},
    }))
    .unwrap();
    let response: Value = serde_json::from_str(&answer_form_response(
        "req-form-short".into(),
        &params,
        &api_tx,
        FAST,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(response["result"]["status"], "answered", "{response}");
    let final_size = real_app
        .state
        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
        .unwrap()
        .current_size();
    assert_eq!(final_size, (8, 160));
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2, "expected acquire + release: {events:?}");
}

#[tokio::test]
async fn short_pane_releases_viewport_lease_on_drive_failure() {
    let (harness, form) = form_harness();
    form.lock().unwrap().touched = true;
    let fake = Arc::clone(&form);
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, _) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    let mut fake = fake.lock().unwrap();
                    if fake.touched {
                        fake.focus = 1;
                    }
                    let text = clip_screen_to_rows(&fake.screen(), rows);
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let params: AgentAnswerFormParams = serde_json::from_value(json!({
        "target": public_pane_id,
        "ask_id": harness.ask_id(),
        "values": {"db": {"options": ["my"]}, "tools": {"options": ["tf"]}},
    }))
    .unwrap();
    let response: Value = serde_json::from_str(&answer_form_response(
        "req-err".into(),
        &params,
        &api_tx,
        FAST,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(error_code(&response), "ask_form_moved", "{response}");
    let final_size = real_app
        .state
        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
        .unwrap()
        .current_size();
    assert_eq!(final_size, (8, 160));
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    let events = events.lock().unwrap();
    assert_eq!(
        events.len(),
        2,
        "lease must still be released on error return: {events:?}"
    );
}

#[tokio::test]
async fn tall_pane_at_threshold_does_not_acquire_viewport_lease() {
    let harness = harness(deploy_question());
    let omp = Arc::clone(&harness.omp);
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(120, MIN_ASK_ROWS);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(_) => {
                    panic!("tall pane at MIN_ASK_ROWS must not send a release");
                }
                Method::PaneRead(read) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": omp.lock().unwrap().screen(),
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(keys) => {
                    let mut omp = omp.lock().unwrap();
                    for key in &keys.keys {
                        omp.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let mut params = harness.params("Ship it now");
    params.target = public_pane_id.clone();
    let response: Value =
        serde_json::from_str(&answer_response("req-tall".into(), &params, &api_tx, FAST)).unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(response["result"]["status"], "answered", "{response}");
    let final_size = real_app
        .state
        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
        .unwrap()
        .current_size();
    assert_eq!(final_size, (MIN_ASK_ROWS, 120));
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    let events = events.lock().unwrap();
    assert_eq!(
        events.len(),
        1,
        "only the initial acquire probe should run (no release): {events:?}"
    );
}

#[tokio::test]
async fn short_pane_does_not_collide_with_external_herdr_ask_viewer_id() {
    let harness = harness(deploy_question());
    let omp = Arc::clone(&harness.omp);
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(120, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    // External viewer deliberately uses the colliding `viewer_id` `"herdr:ask:probe"` at 200x8.
    real_app.handle_api_request(Request {
        id: "ext-viewer".into(),
        method: Method::PaneSetPtySize(crate::api::schema::PaneSetPtySizeParams {
            pane_id: Some(public_pane_id.clone()),
            cols: 200,
            rows: 8,
            cell_width_px: Some(9),
            cell_height_px: Some(18),
            lock: true,
            viewer_id: Some("herdr:ask:probe".into()),
            ttl_ms: Some(60_000),
            require_stream: false,
        }),
    });
    assert_eq!(
        real_app
            .state
            .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_size(),
        (8, 200)
    );

    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);
    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, cols) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    assert_eq!((rows, cols), (TARGET_ASK_ROWS, 200));
                    let full = omp.lock().unwrap().screen();
                    let text = clip_screen_to_rows(&full, rows);
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(keys) => {
                    let mut omp = omp.lock().unwrap();
                    for key in &keys.keys {
                        omp.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    // Caller supplies `request_id = "probe"` (which previously produced `"herdr:ask:probe"`).
    let mut params = harness.params("Ship it now");
    params.target = public_pane_id.clone();
    let response: Value =
        serde_json::from_str(&answer_response("probe".into(), &params, &api_tx, FAST)).unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(response["result"]["status"], "answered", "{response}");
    assert_eq!(
        real_app
            .state
            .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_size(),
        (8, 200),
        "external viewer's 200x8 geometry must be restored intact"
    );
    assert_eq!(
        real_app.state.effective_pty_size(&terminal_id),
        Some((8, 200, 9, 18)),
        "external viewer lease herdr:ask:probe must remain intact with its cell metrics"
    );
    assert!(real_app
        .state
        .pty_width_leases
        .get(&terminal_id)
        .is_some_and(|viewers| viewers.contains_key("herdr:ask:probe")));
    assert!(real_app.state.pty_ask_leases.is_empty());
    // Single atomic acquire + single release (no 2-step cols upgrade race).
    assert_eq!(events.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn short_pane_acquire_timeout_still_releases_late_lease_on_drop() {
    let harness = harness(deploy_question());
    let omp = Arc::clone(&harness.omp);
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);
    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    // Delay longer than `lease_timeout` so the caller times out,
                    // then STILL process the acquire on the app loop (simulating
                    // a late-processed queued acquire).
                    std::thread::sleep(Duration::from_millis(80));
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(message.request);
                    let _ = message.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, _) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    let full = omp.lock().unwrap().screen();
                    let text = clip_screen_to_rows(&full, rows);
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(keys) => {
                    let mut omp = omp.lock().unwrap();
                    for key in &keys.keys {
                        omp.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let mut timing = FAST;
    timing.lease_timeout = Duration::from_millis(25);
    let mut params = harness.params("Ship it now");
    params.target = public_pane_id.clone();
    let response: Value = serde_json::from_str(&answer_response(
        "req-timeout".into(),
        &params,
        &api_tx,
        timing,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(response["result"]["status"], "answered", "{response}");
    let events = events.lock().unwrap();
    assert_eq!(
        events.len(),
        2,
        "timed-out acquire must still emit matching release on Drop: {events:?}"
    );
    let (LeaseEvent::Acquire(acq), LeaseEvent::Release(rel)) = (&events[0], &events[1]) else {
        panic!("expected acquire then release: {events:?}");
    };
    assert_eq!(rel.lease_id, acq.lease_id);
    assert_eq!(
        real_app
            .state
            .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_size(),
        (8, 160),
        "late-processed acquire must be cleaned up and headless 160x8 restored"
    );
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
}

#[test]
fn short_pane_best_effort_continues_when_acquire_fails_explicitly() {
    let harness = harness(deploy_question());
    let omp = Arc::clone(&harness.omp);
    let agent = harness.agent.clone();
    let events = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_app = Arc::clone(&events);

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id;
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(params) => {
                    events_app.lock().unwrap().push(LeaseEvent::Acquire(params));
                    let _ = message.respond_to.send(
                        json!({"id": id, "error": {"code": "pane_not_found", "message": "pane not found"}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseRelease(params) => {
                    events_app.lock().unwrap().push(LeaseEvent::Release(params));
                    panic!("explicit pane_not_found rejection must not emit a stray release");
                }
                Method::PaneRead(read) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w1", "tab_id": "w1:t1",
                            "source": "visible", "format": "text", "text": omp.lock().unwrap().screen(),
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(keys) => {
                    let mut omp = omp.lock().unwrap();
                    for key in &keys.keys {
                        omp.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
    });

    let params = harness.params("Ship it now");
    let response: Value =
        serde_json::from_str(&answer_response("req-best".into(), &params, &api_tx, FAST)).unwrap();
    drop(api_tx);
    app.join().unwrap();

    assert_eq!(response["result"]["status"], "answered", "{response}");
    let events = events.lock().unwrap();
    assert_eq!(
        events.len(),
        1,
        "explicit acquire rejection must not send a stray release: {events:?}"
    );
}

#[tokio::test]
async fn short_pane_omp_dismiss_does_not_acquire_viewport_lease() {
    let harness = harness(deploy_question());
    let omp = Arc::clone(&harness.omp);
    let (real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = harness.agent.clone();
    agent.pane_id = public_pane_id.clone();

    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(message) = api_rx.blocking_recv() {
            let id = message.request.id.clone();
            match message.request.method {
                Method::AgentGet(_) => {
                    let _ = message.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(_) | Method::PaneAskLeaseRelease(_) => {
                    panic!("dismiss_omp must not acquire or release a viewport lease");
                }
                Method::PaneSendKeys(keys) => {
                    let mut omp = omp.lock().unwrap();
                    for key in &keys.keys {
                        omp.press(key);
                    }
                    let _ = message
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app request: {other:?}"),
            }
        }
        real_app
    });

    let params = AgentDismissAskParams {
        target: public_pane_id.clone(),
        ask_id: harness.ask_id(),
    };
    let response: Value = serde_json::from_str(&dismiss_response(
        "req-dismiss-omp".into(),
        &params,
        &api_tx,
        FAST,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(response["result"]["dismissed"], true, "{response}");
    assert_eq!(
        real_app
            .state
            .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_size(),
        (8, 160)
    );
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
}

#[tokio::test]
async fn short_pane_agy_form_and_dismiss_acquire_and_release_lease() {
    // 1) agy answer_form on an 8-row clipped headless pane.
    let h_form = agy_harness(json!([{
        "question": "Preferred port?",
        "is_multi_select": false,
        "options": ["8080", "9090"]
    }]));
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = h_form.agent.clone();
    agent.pane_id = public_pane_id.clone();
    let fake = h_form.fake.clone();
    let events_form = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_form_app = Arc::clone(&events_form);
    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(msg) = api_rx.blocking_recv() {
            let id = msg.request.id.clone();
            match msg.request.method {
                Method::AgentGet(_) => {
                    let _ = msg.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_form_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(msg.request);
                    let _ = msg.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_form_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(msg.request);
                    let _ = msg.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, _) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    let full = fake.lock().unwrap().screen();
                    let text = clip_screen_to_rows(&full, rows);
                    let _ = msg.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w9", "tab_id": "w9:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(params) => {
                    let mut guard = fake.lock().unwrap();
                    for key in &params.keys {
                        guard.press(key);
                    }
                    let _ = msg
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                Method::PaneSendInput(params) => {
                    fake.lock().unwrap().type_text(&params.text);
                    let _ = msg
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app method in short agy test: {other:?}"),
            }
        }
        real_app
    });
    let form_params = AgentAnswerFormParams {
        target: public_pane_id.clone(),
        ask_id: h_form.ask_id.clone(),
        values: serde_json::from_value(json!({ "q1": { "options": ["9090"] } })).unwrap(),
    };
    let r_form: Value = serde_json::from_str(&answer_form_response(
        "agy-short-form".into(),
        &form_params,
        &api_tx,
        FAST,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(r_form["result"]["status"], "answered", "{r_form}");
    assert_eq!(
        real_app
            .state
            .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_size(),
        (8, 160)
    );
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    let form_events = events_form.lock().unwrap();
    assert_eq!(form_events.len(), 2, "{form_events:?}");
    let (LeaseEvent::Acquire(acq_form), LeaseEvent::Release(rel_form)) =
        (&form_events[0], &form_events[1])
    else {
        panic!("expected acquire + release: {form_events:?}");
    };
    assert_eq!(rel_form.lease_id, acq_form.lease_id);

    // 2) agy dismiss_ask on an 8-row clipped headless pane.
    let h_dis = agy_harness(json!([{
        "question": "Proceed?",
        "is_multi_select": false,
        "options": ["Yes", "No"]
    }]));
    let (mut real_app, public_pane_id, pane_id, terminal_id, _key_rx) =
        real_app_with_headless_pane(160, 8);
    let mut agent = h_dis.agent.clone();
    agent.pane_id = public_pane_id.clone();
    let fake = h_dis.fake.clone();
    let events_dis = Arc::new(Mutex::new(Vec::<LeaseEvent>::new()));
    let events_dis_app = Arc::clone(&events_dis);
    let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
    let app_thread = std::thread::spawn(move || {
        while let Some(msg) = api_rx.blocking_recv() {
            let id = msg.request.id.clone();
            match msg.request.method {
                Method::AgentGet(_) => {
                    let _ = msg.respond_to.send(
                        json!({"id": id, "result": {"type": "agent_info", "agent": agent}})
                            .to_string(),
                    );
                }
                Method::PaneAskLeaseAcquire(ref params) => {
                    events_dis_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Acquire(params.clone()));
                    let raw = real_app.handle_api_request(msg.request);
                    let _ = msg.respond_to.send(raw);
                }
                Method::PaneAskLeaseRelease(ref params) => {
                    events_dis_app
                        .lock()
                        .unwrap()
                        .push(LeaseEvent::Release(params.clone()));
                    let raw = real_app.handle_api_request(msg.request);
                    let _ = msg.respond_to.send(raw);
                }
                Method::PaneRead(read) => {
                    let (rows, _) = real_app
                        .state
                        .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
                        .unwrap()
                        .current_size();
                    let full = fake.lock().unwrap().screen();
                    let text = clip_screen_to_rows(&full, rows);
                    let _ = msg.respond_to.send(
                        json!({"id": id, "result": {"type": "pane_read", "read": {
                            "pane_id": read.pane_id, "workspace_id": "w9", "tab_id": "w9:t1",
                            "source": "visible", "format": "text", "text": text,
                            "revision": 1, "truncated": false,
                        }}})
                        .to_string(),
                    );
                }
                Method::PaneSendKeys(params) => {
                    let mut guard = fake.lock().unwrap();
                    for key in &params.keys {
                        guard.press(key);
                    }
                    let _ = msg
                        .respond_to
                        .send(json!({"id": id, "result": {"type": "ok"}}).to_string());
                }
                other => panic!("unexpected app method in short agy dismiss test: {other:?}"),
            }
        }
        real_app
    });
    let dis_params = AgentDismissAskParams {
        target: public_pane_id.clone(),
        ask_id: h_dis.ask_id.clone(),
    };
    let r_dis: Value = serde_json::from_str(&dismiss_response(
        "agy-short-dis".into(),
        &dis_params,
        &api_tx,
        FAST,
    ))
    .unwrap();
    drop(api_tx);
    let real_app = app_thread.join().unwrap();

    assert_eq!(r_dis["result"]["dismissed"], true, "{r_dis}");
    assert_eq!(
        real_app
            .state
            .runtime_for_pane_in_workspace(&real_app.terminal_runtimes, 0, pane_id)
            .unwrap()
            .current_size(),
        (8, 160)
    );
    assert!(!real_app.state.pty_geometry_externally_owned(&terminal_id));
    let dis_events = events_dis.lock().unwrap();
    assert_eq!(dis_events.len(), 2, "{dis_events:?}");
    let (LeaseEvent::Acquire(acq_dis), LeaseEvent::Release(rel_dis)) =
        (&dis_events[0], &dis_events[1])
    else {
        panic!("expected acquire + release: {dis_events:?}");
    };
    assert_eq!(rel_dis.lease_id, acq_dis.lease_id);
    assert_ne!(
        acq_dis.lease_id, acq_form.lease_id,
        "server-owned lease ids must be monotonic across calls"
    );
}
