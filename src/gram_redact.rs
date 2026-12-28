//! Pure credential-redaction helpers shared by server-side Gram reply previews,
//! CLI display paths and the messages agents report with their state.

use std::sync::LazyLock;

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use regex::{Captures, Regex};

/// Credential-looking token prefixes redacted from gram bodies on display and
/// persisted reply previews (issue #95). `sk-` covers OpenAI / OpenRouter
/// (`sk-or-`) / Anthropic (`sk-ant-`) / project keys. PEM private-key blocks
/// are handled separately.
pub(crate) const CREDENTIAL_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "AKIA",
    "xoxa-",
    "xoxb-",
    "xoxc-",
    "xoxd-",
    "xoxe-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "AIza",
];

/// Keys whose prefix also starts ordinary names of 20 characters and more
/// (`npm_config_user_agent`, `hf_hub_download_timeout`, `sk_test_helper_function`),
/// so the start of the key's body must have the issued form too: Stripe secret,
/// restricted and organization keys, npm and Hugging Face access tokens, Slack
/// app-level tokens.
/// refs #97
static SHAPED_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:[sr]k|sk_org)_(?:live|test)_[A-Za-z0-9]{20}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{34}|xapp-[0-9]+-A[A-Z0-9]+-[0-9]+-[A-Za-z0-9])",
    )
    .expect("static key shape regex is valid")
});

/// Tokens with dots inside, which the scan by `[A-Za-z0-9_-]` runs would split:
/// Hugging Face OAuth tokens (a JWT behind `hf_oauth_`) and Google OAuth tokens
/// (`ya29.…`, `ya29.c.…`).
static DOTTED_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:hf_oauth_eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*|ya29\.(?:[a-z]\.)?[A-Za-z0-9_-]{20,})",
    )
    .expect("static dotted token regex is valid")
});

/// User and password in a URL.
static URL_USERINFO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"://(?:\[redacted [^\]]*\]|[^\s/@])+@").expect("static URL userinfo regex is valid")
});

/// Labels that always name a secret, unlike a bare "key" or "token". Except for "API key",
/// they must be written as one name: `refresh_token: …` labels a value, but an error reason
/// can follow the same words in a sentence (`Failed to refresh token: invalid_grant`).
const SECRET_LABEL: &str = "api[ _-]?(?:key|token)|(?:access|secret|private|auth|refresh|session|signing|encryption)[_-]?(?:key|token)|secret|password";

/// A value without quotes. A credential that [`redact_credentials`] replaced can be a part
/// of it. It does not start with a sign that [`labelled_value_re`] allows in front of it,
/// or that sign alone could be taken for the value.
const BARE_VALUE: &str = r#"(?:\[redacted (?:credential|private key), [0-9]+ chars\]|[^\s"'&,=>\\*_`])(?:\[redacted (?:credential|private key), [0-9]+ chars\]|[^\s"'&,])*"#;

/// The value on the same line behind a [`SECRET_LABEL`] (`password=…`,
/// `"api_key": "…"`, `API key provided: …`), of any length and form. A value in quotes
/// ends at the closing quote; the opening one is the group `double` or `single`.
static SECRET_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    let value = format!(r#"(?P<double>")[^"\n]+|(?P<single>')[^'\n]+|{BARE_VALUE}"#);
    labelled_value_re(SECRET_LABEL, r" \t", &value)
});

/// The value on a later line than its [`SECRET_LABEL`]. Ordinary text can follow there
/// too (`Enter your API key:`, then `Open …`), so [`redact_agent_message`] hides only a
/// value that mixes letters and digits.
static SECRET_LABEL_ABOVE_RE: LazyLock<Regex> =
    LazyLock::new(|| labelled_value_re(SECRET_LABEL, r"\s", &value_or_link()));

/// The value behind "authorization", behind any label that ends in "key", "token", "secret"
/// or "password", or behind a longer name that starts with a [`SECRET_LABEL`]
/// (`SECRET_KEY_BASE`). These also label ordinary text (`Duplicate key: email`), so
/// [`redact_agent_message`] hides only a value that [`looks_like_key`], or that
/// [`looks_like_auth_value`] behind a scheme.
static KEY_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    let label = format!("(?:{SECRET_LABEL})_[a-z0-9_]+|authorization|key|token|secret|password");
    labelled_value_re(&label, r"\s", &value_or_link())
});

/// The group `value` with the signs in front of it. A link is not a value: the match ends
/// at its `://`, so that a label inside the link (`?key=…`) is still found.
fn value_or_link() -> String {
    format!(r#"[=>\\"'*_`\s]*(?:https?://|(?P<value>{BARE_VALUE}))"#)
}

/// Matches a label, its separator and `value`, with the quotes and Markdown signs around
/// them (`**Password:** …`, `` `api_key` => … ``). `space` holds the characters of a regex
/// class that may stand between them. All in front of `value`, with an auth scheme if there
/// is one (`X-Api-Key: Basic …`), is the group `shown`.
fn labelled_value_re(label: &str, space: &str, value: &str) -> Regex {
    Regex::new(&format!(
        r#"(?i)(?P<shown>(?:{label})(?:[{space}]+provided)?[\\"'*_`]*[{space}]*[:=][=>\\*_`{space}]*(?P<scheme>["']*(?:bearer|basic)[{space}][=>\\*_`{space}]*)?)(?:{value})"#
    ))
    .expect("static labelled value regex is valid")
}

/// `Bearer …` and `Basic …` values. "basic" is also an ordinary word
/// (`a basic TypeScript project`), so without a label in front [`redact_agent_message`]
/// hides only a value that [`looks_like_key`] or [`is_basic_login`]. Behind "bearer", a
/// value that [`looks_like_auth_value`] is enough.
static AUTH_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i:\b(?:(?P<bearer>bearer)|basic))\s["'\s]*(?P<value>[^\s"'&,]{8,})"#)
        .expect("static auth scheme regex is valid")
});

/// Text that no label marks but may be a key: base64url of a JSON object (a JWT), or
/// a long unbroken run, which [`redact_agent_message`] checks further. The hash in a Nix
/// store path is not a key, so it matches apart, as `nix_hash`.
static UNLABELLED_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<nix_hash>/nix/store/[0-9a-z]{32}-)|\beyJ[A-Za-z0-9_.-]{8,}|[A-Za-z0-9]{24,}")
        .expect("static unlabelled key regex is valid")
});

/// A contiguous `[A-Za-z0-9_-]` run counts as a credential when it is long enough to
/// be a real key (short words like a bare "sk-" in prose never trip it) AND starts
/// with a known prefix or key shape. 20 is the AWS access-key-id length (the shortest
/// of the set).
fn is_credential_token(token: &str) -> bool {
    token.len() >= 20
        && (CREDENTIAL_PREFIXES
            .iter()
            .any(|prefix| token.starts_with(prefix))
            || SHAPED_KEY_RE.is_match(token))
}

/// Redact credential-looking spans from `text` for DISPLAY or persisted reply
/// previews. Never mutates stored message bodies. Each detected secret becomes
/// `[redacted credential, N chars]` (or `[redacted private key, N chars]` for a
/// PEM block), N being the redacted length. Pure — unit-tested over the prefix
/// set.
pub(crate) fn redact_credentials(text: &str) -> String {
    let collapsed = redact_pem_blocks(text);
    let collapsed = DOTTED_TOKEN_RE.replace_all(&collapsed, |token: &Captures| {
        format!("[redacted credential, {} chars]", token[0].len())
    });
    let mut out = String::with_capacity(collapsed.len());
    let mut token = String::new();
    for ch in collapsed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            token.push(ch);
        } else {
            push_token(&token, &mut out);
            token.clear();
            out.push(ch);
        }
    }
    push_token(&token, &mut out);
    out
}

/// Redact the message an agent reports with its state. It can be a provider's error,
/// which quotes the key or URL it refused in no known form, so this hides more than
/// [`redact_credentials`]: values a label marks as secret, URL logins, and long runs
/// that mix letters and digits. Not for Gram: there it would hide parts of ordinary
/// messages and refuse source files as attachments.
///
/// Hashes stay readable without a label: hex in one case or behind `0x`, and the hash in
/// a Nix store path. A commit hash looks the same as a hex key, and these messages name
/// commits far more often. UUIDs and paths stay too, but not a part of 24 or more letters
/// and digits in a path. A ULID has the shape of a key, so it is hidden.
pub(crate) fn redact_agent_message(text: &str) -> String {
    let text = redact_credentials(text);
    let text = URL_USERINFO_RE.replace_all(&text, "://[redacted]@");
    let text = SECRET_LABEL_RE.replace_all(&text, "${shown}${double}${single}[redacted]");
    let text = hide_values(&SECRET_LABEL_ABOVE_RE, &text, |found| {
        mixes_letters_and_digits(&found["value"])
    });
    let text = hide_values(&KEY_LABEL_RE, &text, |found| {
        looks_like_key(&found["value"])
            || (found.name("scheme").is_some() && looks_like_auth_value(&found["value"]))
    });
    let text = hide_values(&AUTH_SCHEME_RE, &text, |found| {
        let value = &found["value"];
        looks_like_key(value)
            || is_basic_login(value)
            || (found.name("bearer").is_some() && looks_like_auth_value(value))
    });
    UNLABELLED_KEY_RE
        .replace_all(&text, |found: &Captures| {
            let run = &found[0];
            if found.name("nix_hash").is_none()
                && (run.starts_with("eyJ") || (mixes_letters_and_digits(run) && !is_hash(run)))
            {
                "[redacted]".to_owned()
            } else {
                run.to_owned()
            }
        })
        .into_owned()
}

/// Hides the group `value`, the end of each match of `labelled`, where there is one and
/// `is_secret` holds.
fn hide_values(labelled: &Regex, text: &str, is_secret: impl Fn(&Captures) -> bool) -> String {
    labelled
        .replace_all(text, |found: &Captures| {
            let matched = &found[0];
            match found.name("value") {
                Some(value) if is_secret(found) => {
                    let shown = &matched[..matched.len() - value.len()];
                    format!("{shown}[redacted]")
                }
                _ => matched.to_owned(),
            }
        })
        .into_owned()
}

/// Whether a value is a key and not a word or a name: it has a digit, or it is long and
/// has an unbroken run longer than the words of a name (`Content-Security-Policy-…`).
fn looks_like_key(value: &str) -> bool {
    (value.len() >= 8 && value.contains(|c: char| c.is_ascii_digit()))
        || (value.len() >= 32
            && value
                .split(['-', '_', '+', '/', '='])
                .any(|run| run.len() >= 24 && run.chars().all(|c| c.is_ascii_alphanumeric())))
}

/// Whether the value behind "bearer" or a labelled scheme is a credential and not a word
/// (`Authorization: Bearer undefined`): it has a digit, a base64 sign or a capital past
/// its first letter.
fn looks_like_auth_value(value: &str) -> bool {
    value.len() >= 8
        && (value.contains(|c: char| c.is_ascii_digit() || matches!(c, '+' | '=' | '_'))
            || value.chars().skip(1).any(|c| c.is_ascii_uppercase()))
}

/// Whether a value is the `user:password` in base64 that the Basic scheme sends, without
/// regard to padding and the punctuation around it.
fn is_basic_login(value: &str) -> bool {
    let encoded =
        value.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/')));
    STANDARD_NO_PAD
        .decode(encoded)
        .is_ok_and(|login| login.contains(&b':') && std::str::from_utf8(&login).is_ok())
}

fn mixes_letters_and_digits(run: &str) -> bool {
    run.contains(|c: char| c.is_ascii_alphabetic()) && run.contains(|c: char| c.is_ascii_digit())
}

/// A hash as commonly written: hex in one case or behind `0x`.
fn is_hash(run: &str) -> bool {
    run.strip_prefix("0x")
        .is_some_and(|digits| digits.chars().all(|c| c.is_ascii_hexdigit()))
        || run.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
        || run.chars().all(|c| matches!(c, '0'..='9' | 'A'..='F'))
}

fn push_token(token: &str, out: &mut String) {
    if is_credential_token(token) {
        out.push_str(&format!(
            "[redacted credential, {} chars]",
            token.chars().count()
        ));
    } else {
        out.push_str(token);
    }
}

/// Collapse each `-----BEGIN … PRIVATE KEY-----` … `-----END … -----` block into a
/// single marker (its multi-line base64 body would otherwise slip past the
/// token scanner). If a BEGIN has no well-formed END, redact to end-of-text
/// (over-redacting a key is the safe failure).
fn redact_pem_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin]);
        let block = &rest[begin..];
        let block_end = block.find("-----END ").and_then(|end| {
            block[end + "-----END ".len()..]
                .find("-----")
                .map(|c| end + "-----END ".len() + c + "-----".len())
        });
        match block_end {
            Some(stop) if block[..stop].contains("PRIVATE KEY") => {
                out.push_str(&format!(
                    "[redacted private key, {} chars]",
                    block[..stop].chars().count()
                ));
                rest = &block[stop..];
            }
            _ => {
                // A BEGIN with no proper END (or not a private key). If it names a
                // PRIVATE KEY, redact the remainder to be safe; else pass it through.
                if block.contains("PRIVATE KEY") {
                    out.push_str(&format!(
                        "[redacted private key, {} chars]",
                        block.chars().count()
                    ));
                    rest = "";
                } else {
                    out.push_str("-----BEGIN ");
                    rest = &block["-----BEGIN ".len()..];
                }
            }
        }
    }
    out.push_str(rest);
    out
}
