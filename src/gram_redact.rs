//! Pure credential-redaction helpers shared by server-side Gram reply previews,
//! CLI display paths and the messages agents report with their state.

use std::sync::LazyLock;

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

/// The value on the same line behind a label that always names a secret
/// (`password=…`, `"api_key": "…"`, `API key provided: …`), of any length and form.
/// A scheme in front of the value (`X-Api-Key: Basic …`) stays readable.
static SECRET_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:api[ _-]?key|access[ _-]?(?:key|token)|secret|password)(?:[ \t]+provided)?[\\"']*[ \t]*[:=][\\"' \t]*(?:(?:bearer|basic)[ \t]+)?)(?:\[redacted [^\]]*\]|[^\s"'&,])+"#,
    )
    .expect("static secret label regex is valid")
});

/// The value behind any label that ends in "key", "token", "secret" or "password".
/// These also label ordinary text (`Duplicate key: email`), so
/// [`redact_agent_message`] hides only a value that [`looks_like_key`].
static KEY_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:key|token|secret|password)(?:\s+provided)?[\\"']*\s*[:=][\\"'\s]*(?:(?:bearer|basic)\s+)?)((?:\[redacted [^\]]*\]|[^\s"'&,])+)"#,
    )
    .expect("static key label regex is valid")
});

/// `Bearer …` and `Basic …` values. "basic" and "bearer" are also ordinary words, so
/// [`redact_agent_message`] hides only a value with a digit, a base64 sign or a
/// capital past its first letter.
static AUTH_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"((?i:\b(?:bearer|basic))\s["'\s]*)([^\s"'&,]{8,})"#)
        .expect("static auth scheme regex is valid")
});

/// Text that no label marks but may be a key: base64url of a JSON object (a JWT), or
/// a long unbroken run, which [`redact_agent_message`] checks further.
static UNLABELLED_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_.-]{8,}|[A-Za-z0-9]{24,}")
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
/// Hex runs, UUIDs and paths stay readable without a label. A commit hash looks the
/// same as a hex key, and these messages name commits far more often.
pub(crate) fn redact_agent_message(text: &str) -> String {
    let text = redact_credentials(text);
    let text = URL_USERINFO_RE.replace_all(&text, "://[redacted]@");
    let text = SECRET_LABEL_RE.replace_all(&text, "${1}[redacted]");
    let text = hide_values(&KEY_LABEL_RE, &text, looks_like_key);
    let text = hide_values(&AUTH_SCHEME_RE, &text, |value| {
        value.contains(|c: char| c.is_ascii_digit() || matches!(c, '+' | '=' | '_'))
            || value.chars().skip(1).any(|c| c.is_ascii_uppercase())
    });
    UNLABELLED_KEY_RE
        .replace_all(&text, |found: &Captures| {
            let run = &found[0];
            if run.starts_with("eyJ") || (mixes_letters_and_digits(run) && !is_plain_hex(run)) {
                "[redacted]".to_owned()
            } else {
                run.to_owned()
            }
        })
        .into_owned()
}

/// Hides the second group of each match of `labelled` for which `is_secret` holds.
fn hide_values(labelled: &Regex, text: &str, is_secret: impl Fn(&str) -> bool) -> String {
    labelled
        .replace_all(text, |found: &Captures| {
            if is_secret(&found[2]) {
                format!("{}[redacted]", &found[1])
            } else {
                found[0].to_owned()
            }
        })
        .into_owned()
}

/// Whether a value behind "key" or "token" is a key and not a word or a field name:
/// it has a digit, or is a run longer than field names are.
fn looks_like_key(value: &str) -> bool {
    (value.len() >= 8 && value.contains(|c: char| c.is_ascii_digit()))
        || (value.len() >= 32 && value.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn mixes_letters_and_digits(run: &str) -> bool {
    run.contains(|c: char| c.is_ascii_alphabetic()) && run.contains(|c: char| c.is_ascii_digit())
}

/// Hex in one case, as hashes are written.
fn is_plain_hex(run: &str) -> bool {
    run.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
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
