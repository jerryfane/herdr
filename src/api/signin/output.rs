//! What omp's login prints on a pipe (omp 19.9, `cli/oauth-terminal.ts`).

use crate::api::schema::{AgentSigninCallback, AgentSigninInput, AgentSigninInputKind};

const URL_HEADING: &str = "Open this URL in your browser:";
const STORED: &str = "Credentials saved to ";
/// Parts of a submitted address shorter than this are not secret.
const SECRET_PART: usize = 8;
const DETAIL_LIMIT: usize = 300;

/// What a running login shows right now.
pub(super) struct Screen {
    pub(super) url: Option<String>,
    pub(super) user_code: Option<String>,
    /// The page is the user's next step, not one that is already behind them.
    pub(super) page_is_next: bool,
    pub(super) input: Option<AgentSigninInput>,
}

impl Screen {
    /// `before` is the output up to the last submitted input, with the line
    /// break that ended it, `after` the rest.
    pub(super) fn read(before: &str, after: &str) -> Self {
        let (url, user_code) = page(after);
        let page_is_next = url.is_some() || user_code.is_some();
        let (url, user_code) = if page_is_next {
            (url, user_code)
        } else {
            page(before)
        };
        Self {
            url,
            user_code,
            page_is_next,
            input: input(after).map(|mut asked| {
                asked.retry = before
                    .strip_suffix('\n')
                    .and_then(input)
                    .is_some_and(|last| last.prompt == asked.prompt);
                asked
            }),
        }
    }
}

fn page(text: &str) -> (Option<String>, Option<String>) {
    let (mut url, mut user_code) = (None, None);
    // The last line may still be incomplete.
    let complete = text.rfind('\n').map_or("", |end| &text[..end]);
    let mut lines = complete.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if line == URL_HEADING {
            url = lines
                .next()
                .filter(|line| line.starts_with("https://") || line.starts_with("http://"))
                .map(str::to_owned);
            user_code = None;
        } else if let Some(code) = line.strip_prefix("Enter code: ") {
            user_code = Some(code.to_owned());
        } else if let Some(rest) = line.strip_prefix("Confirm code ") {
            user_code = rest.split(' ').next().map(str::to_owned);
        }
    }
    (url, user_code)
}

/// A question ends the output, without a line break.
fn input(text: &str) -> Option<AgentSigninInput> {
    let body = text.strip_suffix(": ")?;
    let lines: Vec<&str> = body.split('\n').map(str::trim).collect();
    let tail = after_auth_block(&lines);
    let last = *tail.last()?;
    // Progress lines printed before a question are free text, so only keep
    // earlier lines when they form one of omp's multi-line questions: a
    // numbered choice list (Kiro) or a `⚠ ` risk warning (Antigravity).
    let prompt = if let Some(start) = numbered_menu_start(tail).or_else(|| risk_warning_start(tail))
    {
        tail[start..].join("\n")
    } else {
        last.to_owned()
    };
    let words = prompt.to_ascii_lowercase();
    // A question may name a key or code without asking for it ("Select …
    // Token Plan region"), so only its beginning tells. Anything unclear is
    // `Text`: there the user reads omp's own wording.
    let asked = words.strip_prefix("optional: ").unwrap_or(&words);
    let paste = asked.starts_with("paste ");
    let kind = if paste && (asked.contains("key") || asked.contains("token")) {
        AgentSigninInputKind::Key
    } else if paste || asked.starts_with("enter the code") {
        AgentSigninInputKind::Code
    } else {
        AgentSigninInputKind::Text
    };
    Some(AgentSigninInput {
        kind,
        prompt,
        retry: false,
    })
}

/// Drops any `Open this URL in your browser:` block and everything before it,
/// so a URL or its instructions never become part of a question.
fn after_auth_block<'a>(lines: &'a [&'a str]) -> &'a [&'a str] {
    let Some(heading) = lines.iter().rposition(|line| *line == URL_HEADING) else {
        return lines;
    };
    let tail = &lines[heading + 1..];
    match tail.iter().position(|line| line.is_empty()) {
        Some(blank) => &tail[blank + 1..],
        // No blank line ended the URL block, so only the final line is safe.
        None => lines.last().map_or(&[], std::slice::from_ref),
    }
}

/// A numbered menu ends on item `n >= 2` preceded by `1..n` and its heading.
fn numbered_menu_start(lines: &[&str]) -> Option<usize> {
    let mut at = lines.len().checked_sub(1)?;
    let mut expected = numbered_item(lines[at])?;
    if expected < 2 {
        return None;
    }
    while expected > 1 {
        expected -= 1;
        at = at.checked_sub(1)?;
        if numbered_item(lines[at]) != Some(expected) {
            return None;
        }
    }
    if at > 0 && !lines[at - 1].is_empty() {
        at -= 1;
    }
    Some(at)
}

fn numbered_item(line: &str) -> Option<usize> {
    let (digits, rest) = line.split_once(". ")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) || rest.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// A provider's risk warning starts with `⚠ ` and ends in its own question
/// (`packages/ai/src/auth/oauth.ts`). A later question is not part of it.
fn risk_warning_start(lines: &[&str]) -> Option<usize> {
    lines
        .last()
        .filter(|line| line.starts_with("Type \"yes\""))?;
    lines.iter().rposition(|line| line.starts_with("⚠ "))
}

pub(super) fn is_stored(text: &str) -> bool {
    text.lines().any(|line| line.trim().starts_with(STORED))
}

/// Why the login failed, without anything the user submitted. omp prints an
/// error as `Login failed: …`, or uncaught as `error: …` or `OAuthError: …`
/// between lines of its own source.
pub(super) fn failure(text: &str, submitted: &[String]) -> Option<String> {
    let mut detail = text
        .lines()
        .find_map(|line| {
            let (head, rest) = line.trim().split_once(": ")?;
            let is_error = head == "Login failed"
                || (head.ends_with("rror") && head.bytes().all(|byte| byte.is_ascii_alphabetic()));
            is_error.then(|| rest.trim_end_matches('{').trim_end())
        })?
        .to_owned();
    for value in submitted {
        detail = detail.replace(value.as_str(), "…");
        for part in value.split(['?', '&', '=', '#']) {
            if part.len() >= SECRET_PART {
                detail = detail.replace(part, "…");
                detail = detail.replace(&percent_decode(part), "…");
            }
        }
    }
    Some(detail.chars().take(DETAIL_LIMIT).collect())
}

/// The local address a sign-in page returns to, from its own address.
pub(super) fn callback(url: &str) -> Option<AgentSigninCallback> {
    let (_, query) = url.split_once('?')?;
    let target = query
        .split(['&', '#'])
        .filter_map(|pair| pair.split_once('='))
        .find(|(name, _)| matches!(*name, "redirect_uri" | "callback_url"))
        .map(|(_, value)| percent_decode(value))?;
    let rest = target.strip_prefix("http://")?;
    let (host, path) = rest
        .find(['/', '?'])
        .map_or((rest, ""), |at| rest.split_at(at));
    let (host, port) = host.rsplit_once(':')?;
    if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        return None;
    }
    let path = path.split('?').next().unwrap_or_default();
    Some(AgentSigninCallback {
        port: port.parse().ok()?,
        path: if path.is_empty() { "/" } else { path }.to_owned(),
    })
}

fn percent_decode(text: &str) -> String {
    let hex = |byte: Option<&u8>| byte.and_then(|byte| char::from(*byte).to_digit(16));
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match (byte, hex(bytes.get(at + 1)), hex(bytes.get(at + 2))) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high * 16 + low) as u8);
                at += 3;
            }
            _ => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}
