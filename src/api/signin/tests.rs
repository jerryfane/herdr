//! Runs the sign-in against a script that prints what omp's login prints.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::api::schema::{AgentSigninInput, AgentSigninInputKind};

const OMP: &str = r#"#!/bin/sh
case "$*" in
"auth-broker list --json")
  echo '[{"id":"deepseek","name":"DeepSeek"},{"id":"google","name":"Google"},{"id":"snowflake","name":"Snowflake Cortex"},{"id":"new-service","name":"New"},{"id":"kimi-code","name":"Kimi"},{"id":"openai-codex-device","name":"ChatGPT"},{"id":"anthropic","name":"Anthropic"},{"id":"alibaba-token-plan","name":"QwenCloud Token Plan"}]' ;;
"config get auth.broker.url --json")
  echo "{\"key\":\"auth.broker.url\",\"value\":\"$TEST_BROKER\"}" ;;
"auth-broker login anthropic")
  printf '\nOpen this URL in your browser:\nhttps://ai.test/authorize?client_id=x&redirect_uri=http%%3A%%2F%%2Flocalhost%%3A54545%%2Fcallback&state=s\n\nWaiting for you to finish in the browser\nPaste the address from your browser (or the code it shows): '
  read -r value
  while [ "$value" = "not an address" ]; do
    printf 'Paste the address from your browser (or the code it shows): '
    read -r value
  done
  printf '111 |   throw new OAuthError(text);\n            ^\nOAuthError: token exchange failed: 400 {"code":"abcdefgh-1234","address":"%s"}\n       code: "invalid_grant"\n' "$value" >&2
  exit 1 ;;
"auth-broker login alibaba-token-plan")
  printf 'Select QwenCloud Token Plan region: 1=International (default), 2=China, 3=Custom — enter 1, 2, or 3 (1): '
  read -r region
  printf '\nOpen this URL in your browser:\nhttps://ai.test/plan\n\nPaste your QwenCloud Token Plan API key (sk-sp-...): '
  read -r key
  printf 'Optional quota reporting: reload the Token Plan page. Paste the complete Cookie value here, or press Enter to skip. (name=value; name=value; ...): '
  read -r cookie
  printf '%s|%s|%s' "$region" "$key" "$cookie" > "$TEST_DIR/received"
  [ -n "$key" ] || { echo 'Login failed: API key is required' >&2; exit 1; }
  printf '\nCredentials saved to %s\n' "$TEST_DIR/agent.db" ;;
"auth-broker login deepseek" | "login deepseek")
  printf '\nOpen this URL in your browser:\nhttps://ai.test/keys\n\nPaste your DeepSeek Code API key (sk-...): '
  read -r value
  printf '%s %s' "$1" "$value" > "$TEST_DIR/received"
  echo; echo "Credentials saved to $TEST_DIR/agent.db" ;;
"auth-broker login google")
  printf '\nPaste your Google API key: '
  read -r value
  printf '%s' "$value" > "$TEST_DIR/received"
  echo; echo "Credentials saved to $TEST_DIR/agent.db" ;;
"auth-broker login openai-codex-device")
  printf '\nOpen this URL in your browser:\nhttps://ai.test/device\nEnter code: ABCD-12345\n\nWaiting for browser authorization\n'
  while [ ! -e "$TEST_DIR/approved" ]; do sleep 0.05; done
  echo "Credentials saved to $TEST_DIR/agent.db" ;;
*) exit 2 ;;
esac
"#;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "herdr-signin-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Sign-ins replace each other, so tests that start one take turns.
static TURN: Mutex<()> = Mutex::new(());

fn login(broker: &str) -> (TestDir, Login) {
    let dir = TestDir::new();
    let program = dir.path().join("omp");
    std::fs::write(&program, OMP).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let env = vec![
        ("PATH".into(), std::env::var_os("PATH").unwrap_or_default()),
        ("TEST_DIR".into(), dir.path().into()),
        ("TEST_BROKER".into(), broker.into()),
    ];
    let login = Login {
        program,
        env,
        cwd: None,
    };
    (dir, login)
}

fn begin(login: &Login, provider: &str) -> (AgentSignin, Arc<Session>) {
    let signin = start(login, "term".to_owned(), provider.to_owned()).unwrap();
    let session = running("term", &signin.id).unwrap();
    (signin, session)
}

#[test]
fn the_usual_services_come_first_with_what_they_ask_for() {
    let (_dir, login) = login("");
    let listed: Vec<_> = login
        .providers()
        .unwrap()
        .into_iter()
        .map(|provider| (provider.id, provider.kind, provider.suggested))
        .collect();
    assert_eq!(
        listed,
        [
            ("anthropic".to_owned(), AgentSigninKind::Browser, true),
            (
                "openai-codex-device".to_owned(),
                AgentSigninKind::Code,
                true
            ),
            ("google".to_owned(), AgentSigninKind::Key, true),
            ("deepseek".to_owned(), AgentSigninKind::Key, false),
            ("snowflake".to_owned(), AgentSigninKind::Browser, false),
            ("new-service".to_owned(), AgentSigninKind::Key, false),
            ("kimi-code".to_owned(), AgentSigninKind::Code, false),
            ("alibaba-token-plan".to_owned(), AgentSigninKind::Key, false),
        ]
    );
}

#[test]
fn a_refused_address_fails_without_repeating_it() {
    let _turn = lock(&TURN);
    let (_dir, login) = login("");
    let (signin, session) = begin(&login, "anthropic");
    assert_eq!(signin.state, AgentSigninState::Waiting);
    assert_eq!(
        signin.input.map(|input| input.kind),
        Some(AgentSigninInputKind::Code)
    );
    let callback = signin.callback.unwrap();
    assert_eq!(
        (callback.port, callback.path.as_str()),
        (54545, "/callback")
    );

    // omp asks again on the same line, however often.
    for _ in 0..3 {
        let asked = session.submit("not an address").unwrap();
        assert!(asked.input.unwrap().retry);
    }

    let ended = session
        .submit("http://localhost:54545/callback?code=abcdefgh-1234&state=s")
        .unwrap();
    assert_eq!(ended.state, AgentSigninState::Failed);
    let error = ended.error.unwrap();
    assert_eq!(error.code, AgentSigninErrorCode::Rejected);
    let detail = error.detail.unwrap();
    assert!(detail.starts_with("token exchange failed: 400"), "{detail}");
    assert!(!detail.contains("abcdefgh-1234"), "{detail}");
}

#[test]
fn a_key_reaches_omp_and_nothing_else() {
    let _turn = lock(&TURN);
    // With a remote broker only `omp login` stores where the agent reads.
    for (broker, command) in [("", "auth-broker"), ("https://broker.test", "login")] {
        let (dir, login) = login(broker);
        let (signin, session) = begin(&login, "deepseek");
        assert_eq!(
            signin.input.map(|input| input.kind),
            Some(AgentSigninInputKind::Key)
        );
        let ended = session.submit(" sk-test-0123456789 ").unwrap();
        assert_eq!(ended.state, AgentSigninState::Done);
        assert!(!format!("{ended:?}").contains("sk-test"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("received")).unwrap(),
            format!("{command} sk-test-0123456789")
        );
        assert_eq!(
            session.submit("again").unwrap_err().code,
            "signin_input_not_expected"
        );
    }
}

#[test]
fn an_empty_value_reaches_omp_whatever_it_asks_for() {
    let _turn = lock(&TURN);
    let (dir, login) = login("");
    let received = || std::fs::read_to_string(dir.path().join("received")).unwrap();

    let (signin, session) = begin(&login, "alibaba-token-plan");
    assert_eq!(signin.input.unwrap().kind, AgentSigninInputKind::Text);
    let key = session.submit("").unwrap().input.unwrap();
    assert_eq!((key.kind, key.retry), (AgentSigninInputKind::Key, false));
    let cookie = session.submit("sk-sp-0123456789").unwrap().input.unwrap();
    assert_eq!(cookie.kind, AgentSigninInputKind::Text);
    assert_eq!(session.submit("").unwrap().state, AgentSigninState::Done);
    assert_eq!(received(), "|sk-sp-0123456789|");

    // omp refuses a blank that it does not allow, on the question's own line.
    let (_signin, session) = begin(&login, "alibaba-token-plan");
    session.submit("2").unwrap();
    session.submit("").unwrap();
    let ended = session.submit("").unwrap();
    assert_eq!(received(), "2||");
    assert_eq!(
        ended.error.unwrap().detail.as_deref(),
        Some("API key is required")
    );

    let (_signin, session) = begin(&login, "google");
    let ended = session
        .submit_with("", || panic!("an empty key is not checked with Google"))
        .unwrap();
    assert_eq!(ended.state, AgentSigninState::Done);
    assert_eq!(received(), "");
}

#[test]
fn a_question_that_only_names_a_key_or_code_is_text() {
    for (prompt, kind) in [
        ("Paste your Modal proxy token", AgentSigninInputKind::Key),
        (
            "Optional: Paste LM Studio API key",
            AgentSigninInputKind::Key,
        ),
        (
            "Paste the authorization code (or full redirect URL):",
            AgentSigninInputKind::Code,
        ),
        (
            "Enter the code sent to your email",
            AgentSigninInputKind::Code,
        ),
        (
            "Enter custom Token Plan base URL",
            AgentSigninInputKind::Text,
        ),
        (
            "Perplexity email address for a login code (blank for browser SSO)",
            AgentSigninInputKind::Text,
        ),
    ] {
        let screen = Screen::read("", &format!("\n{prompt}: "));
        assert_eq!(screen.input.map(|input| input.kind), Some(kind), "{prompt}");
    }
}

#[test]
fn a_device_code_is_shown_and_finishes_by_itself() {
    let _turn = lock(&TURN);
    let (dir, login) = login("");
    let (signin, session) = begin(&login, "openai-codex-device");
    assert_eq!(signin.state, AgentSigninState::Waiting);
    assert_eq!(signin.url.as_deref(), Some("https://ai.test/device"));
    assert_eq!(signin.user_code.as_deref(), Some("ABCD-12345"));
    assert_eq!(signin.input, None);

    std::fs::write(dir.path().join("approved"), "").unwrap();
    session.wait(Instant::now() + Duration::from_secs(10), |_| false);
    assert_eq!(session.view().state, AgentSigninState::Done);
}

#[test]
fn a_new_sign_in_ends_the_one_it_replaces() {
    let _turn = lock(&TURN);
    let (_dir, login) = login("");
    let (_, first) = begin(&login, "openai-codex-device");
    let (second, _) = begin(&login, "anthropic");
    assert_eq!(
        first.view().error.map(|error| error.code),
        Some(AgentSigninErrorCode::Cancelled)
    );
    assert_eq!(second.state, AgentSigninState::Waiting);
}

fn fake_curl(dir: &TestDir, response: &str) -> Command {
    let program = dir.path().join("curl");
    std::fs::write(
        &program,
        "#!/bin/sh\nprintf '%s' \"$*\" > \"$TEST_DIR/curl-argv\"\ncat > \"$TEST_DIR/curl-stdin\"\nprintf '%s' \"$TEST_CURL_RESPONSE\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = crate::noninteractive_process::command(&program);
    command
        .env("TEST_DIR", dir.path())
        .env("TEST_CURL_RESPONSE", response);
    command
}

#[test]
fn google_key_check_only_refuses_definite_rejections() {
    let invalid_key = r#"{"error":{"code":400,"message":"API key not valid.","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"API_KEY_INVALID"}]}}"#;
    let other_400 = r#"{"error":{"code":400,"message":"bad request","status":"INVALID_ARGUMENT","details":[{"reason":"BAD_REQUEST"}]}}"#;
    assert!(google_key_is_refused(400, invalid_key));
    assert!(!google_key_is_refused(400, other_400));
    assert!(!google_key_is_refused(400, ""));
    assert!(google_key_is_refused(401, ""));
    assert!(google_key_is_refused(401, r#"{"error":{"code":401}}"#));
    assert!(!google_key_is_refused(403, invalid_key));
    assert!(!google_key_is_refused(429, ""));
    assert!(!google_key_is_refused(500, ""));
    assert!(!google_key_is_refused(200, r#"{"models":[]}"#));
    assert!(!google_key_is_refused(0, ""));
}

#[test]
fn a_refused_google_key_fails_without_reaching_omp() {
    let _turn = lock(&TURN);
    let (dir, login) = login("");
    let (signin, session) = begin(&login, "google");
    assert_eq!(
        signin.input.map(|input| input.kind),
        Some(AgentSigninInputKind::Key)
    );

    let refused =
        r#"{"error":{"code":400,"details":[{"reason":"API_KEY_INVALID"}]}}"#.to_owned() + "\n400";
    let ended = session
        .submit_with(" AIza-wrong-key ", || fake_curl(&dir, &refused))
        .unwrap();
    assert_eq!(ended.state, AgentSigninState::Failed);
    assert_eq!(
        ended.error,
        Some(AgentSigninError {
            code: AgentSigninErrorCode::Rejected,
            detail: None,
        })
    );
    assert!(!format!("{ended:?}").contains("AIza-wrong-key"));
    assert!(!dir.path().join("received").exists());

    let argv = std::fs::read_to_string(dir.path().join("curl-argv")).unwrap();
    assert!(!argv.contains("AIza-wrong-key"), "{argv}");
    let stdin = std::fs::read_to_string(dir.path().join("curl-stdin")).unwrap();
    assert!(
        stdin.contains(&format!("url = \"{GOOGLE_MODELS_URL}\"")),
        "{stdin}"
    );
    assert!(
        stdin.contains("header = \"x-goog-api-key: AIza-wrong-key\""),
        "{stdin}"
    );
}

#[test]
fn an_inconclusive_google_check_still_reaches_omp() {
    let _turn = lock(&TURN);
    let (dir, login) = login("");
    let (_signin, session) = begin(&login, "google");

    let ended = session
        .submit_with(" AIza-maybe-key ", || fake_curl(&dir, "\n500"))
        .unwrap();
    assert_eq!(ended.state, AgentSigninState::Done);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("received")).unwrap(),
        "AIza-maybe-key"
    );
}

#[test]
fn multiline_kiro_menus_keep_their_heading_and_choices() {
    // Exact output from omp v19.9.1:
    // `packages/ai/src/registry/oauth/prompts/kiro-login-method.md` via
    // `packages/ai/src/registry/oauth/kiro.ts:354` and `oauth-terminal.ts:186`.
    let menu = concat!(
        "Select Kiro login method\n",
        "1. Identity Center (your AWS organization)\n",
        "2. Builder ID (a personal, free account)\n",
        "3. API key (ksk_…)\n",
        "4. Google\n",
        "5. GitHub (1): ",
    );
    let screen = Screen::read("", menu);
    assert_eq!(
        screen.input,
        Some(AgentSigninInput {
            kind: AgentSigninInputKind::Text,
            prompt: concat!(
                "Select Kiro login method\n",
                "1. Identity Center (your AWS organization)\n",
                "2. Builder ID (a personal, free account)\n",
                "3. API key (ksk_…)\n",
                "4. Google\n",
                "5. GitHub (1)",
            )
            .to_owned(),
            retry: false,
        })
    );

    // Profile selection arrives after the device-code URL and progress line
    // (`kiro.ts:176-177,218-219`, `prompts/kiro-profile-select.md`): neither
    // the URL block nor the progress line may leak into the prompt.
    let profile_after = concat!(
        "\nOpen this URL in your browser:\n",
        "https://device.sso.us-east-1.amazonaws.com/\n",
        "Confirm code ABCD-1234\n\n",
        "Waiting for device authorization...\n",
        "Select a Kiro profile:\n",
        "1. Personal (us-east-1)\n",
        "2. eu-central-1 (1): ",
    );
    let profile_screen = Screen::read("", profile_after);
    assert_eq!(
        profile_screen.url.as_deref(),
        Some("https://device.sso.us-east-1.amazonaws.com/")
    );
    assert_eq!(profile_screen.user_code.as_deref(), Some("ABCD-1234"));
    assert_eq!(
        profile_screen.input,
        Some(AgentSigninInput {
            kind: AgentSigninInputKind::Text,
            prompt: concat!(
                "Select a Kiro profile:\n",
                "1. Personal (us-east-1)\n",
                "2. eu-central-1 (1)",
            )
            .to_owned(),
            retry: false,
        })
    );
}

#[test]
fn antigravity_risk_warning_is_kept_and_later_progress_is_not() {
    // Exact output from omp v19.9.1:
    // `packages/ai/src/auth/oauth.ts:93` with `rules/auth/antigravity-cli.kdl:6,9`
    // via `oauth-terminal.ts:186`.
    let warning = concat!(
        "⚠ Antigravity CLI (Gemini, Claude, GPT-OSS): use at your own risk\n\n",
        "Google explicitly supports ACP-compatible editors, but its guidance on third-party coding agents is inconsistent. This provider uses the official agy CLI over ACP with your Antigravity login.\n\n",
        "Type \"yes\" to accept the risk and continue (yes): ",
    );
    let screen = Screen::read("", warning);
    assert_eq!(
        screen.input,
        Some(AgentSigninInput {
            kind: AgentSigninInputKind::Text,
            prompt: concat!(
                "⚠ Antigravity CLI (Gemini, Claude, GPT-OSS): use at your own risk\n\n",
                "Google explicitly supports ACP-compatible editors, but its guidance on third-party coding agents is inconsistent. This provider uses the official agy CLI over ACP with your Antigravity login.\n\n",
                "Type \"yes\" to accept the risk and continue (yes)",
            )
            .to_owned(),
            retry: false,
        })
    );

    // After accepting, `antigravity-cli.ts:156,216-222` prints progress, URL,
    // instructions, and a one-line paste prompt.
    let before = format!("{warning}\n");
    let after = concat!(
        "Preparing the Antigravity CLI...\n\n",
        "Open this URL in your browser:\n",
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=x\n",
        "Sign in with Google, then paste the authorization code or the callback URL.\n\n",
        "Paste the address from your browser (or the code it shows): ",
    );
    let next = Screen::read(&before, after);
    assert_eq!(
        next.url.as_deref(),
        Some("https://accounts.google.com/o/oauth2/v2/auth?client_id=x")
    );
    assert_eq!(
        next.input,
        Some(AgentSigninInput {
            kind: AgentSigninInputKind::Code,
            prompt: "Paste the address from your browser (or the code it shows)".to_owned(),
            retry: false,
        })
    );

    let at_once = Screen::read("", &format!("{warning}Starting...\nYour project: "));
    assert_eq!(
        at_once.input.map(|input| input.prompt).as_deref(),
        Some("Your project"),
        "an answered warning is no part of the next question"
    );
}

#[test]
fn progress_lines_before_a_one_line_question_stay_out_of_the_prompt() {
    let perplexity = concat!(
        "Fetching Perplexity CSRF token...\n",
        "Sending login code to your email...\n",
        "Enter the code sent to your email: ",
    );
    assert_eq!(
        Screen::read("", perplexity).input,
        Some(AgentSigninInput {
            kind: AgentSigninInputKind::Code,
            prompt: "Enter the code sent to your email".to_owned(),
            retry: false,
        })
    );

    let alibaba = concat!(
        "Validating API key...\n",
        "Optional quota reporting: reload the Token Plan page. Paste the complete Cookie value here, or press Enter to skip. (name=value; name=value; ...): ",
    );
    assert_eq!(
        Screen::read("", alibaba).input,
        Some(AgentSigninInput {
            kind: AgentSigninInputKind::Text,
            prompt: "Optional quota reporting: reload the Token Plan page. Paste the complete Cookie value here, or press Enter to skip. (name=value; name=value; ...)".to_owned(),
            retry: false,
        })
    );
}
