//! Pure credential-redaction helpers shared by server-side Gram reply previews,
//! CLI display paths and the messages agents report with their state.

use std::borrow::Cow;
use std::ops::Range;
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

/// A key or token of one of these kinds is a secret, unlike a bare "key" or "token".
const SECRET_KINDS: &str = "access|secret|private|auth|refresh|session|signing|encryption";

/// Quotes and Markdown signs around a label or a value, for use in a regex class.
const SIGNS: &str = r#"\\"'*_`"#;

/// A label with all that stands between it and its value, or a scheme without a label.
/// The kind of the label is the group that matched:
/// - `name`: always names a secret: "API key", "secret", "password", or one of the
///   [`SECRET_KINDS`] written as one name (`refresh_token`, `secret_access_key`)
/// - `phrase`: one of the [`SECRET_KINDS`] with a space. The reason of an error can follow it
///   too (`Failed to refresh token: invalid_grant`)
/// - `about`: a field that describes a secret (`access_token_expires_at`)
/// - `longer`: any other name that starts like a `name` (`SECRET_KEY_BASE`)
/// - `bearer` or `basic`: a scheme without a label
/// - none: "authorization" or the end of any other label (`Duplicate key`)
///
/// `=>`, `==` and `::` also stand in code that only mentions a key, so they are the group
/// `code`.
static LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    let name =
        format!(r"api[\ _-]?(?:key|token)|(?:{SECRET_KINDS})[_-]?(?:key|token)|secret|password");
    Regex::new(&format!(
        r#"(?xi)
        (?: (?P<name>(?:[a-z0-9_]+_)?(?:{name}))
          | (?P<phrase>(?:{SECRET_KINDS})\ (?:key|token))
          | (?P<about>(?:{name})_(?:[a-z0-9_]+_)?(?:at|name))
          | (?P<longer>(?:{name})_[a-z0-9_]+)
          | authorization | key | token )
        (?:[\ \t]+provided)? [{SIGNS}]* [\ \t]*
        (?: (?P<code>=>|={{2,3}}|::) | (?P<assign>:?=) | :(?:[*_`]{{1,3}}\s)? )
        \s* (?:```[a-z0-9]*\n\s*)?
        (?P<scheme>[{SIGNS}]*(?:bearer|basic)\s+)?
        | \b(?:(?P<bearer>bearer)|(?P<basic>basic))\s+"#
    ))
    .expect("static label regex is valid")
});

/// A character of a value without quotes. A credential that [`redact_credentials`] replaced
/// can be a part of it.
const VALUE_CHAR: &str =
    r#"(?:\[redacted\ (?:credential|private\ key),\ [0-9]+\ chars\]|[^\s"'&,])"#;

/// The value at the start of a text, with the signs that open it: a link, a text in quotes
/// or backticks up to the closing one, or a run without spaces.
static VALUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?x)^(?:
        [{SIGNS}]*(?P<link>(?i:https?)://(?:{VALUE_CHAR}|[&,])+)
        | [*_]*\\+(?:"[^"\\\n]+|'[^'\\\n]+)
        | [*_]*(?:"(?:"")?(?:[^"\\\n]|\\.)+|'(?:'')?(?:[^'\\\n]|\\.)+|`{{1,3}}[^`,\n][^`\n]*)
        | [\\*_]*{VALUE_CHAR}+
        )"#
    ))
    .expect("static value regex is valid")
});

/// The first word of a value.
static VALUE_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("(?x)^{VALUE_CHAR}+")).expect("static value word regex is valid")
});

/// Behind the host of a link: the value of a parameter, or a part of the path.
static LINK_PART_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<parameter>[?&#][^=&#/]*=)[^&#]+|(?P<edge>[/?&])(?P<part>[^/?&#]+)")
        .expect("static link part regex is valid")
});

/// Letters that form a word, or a name of words (`JSONDecodeError`, `OpenSSL`).
static WORDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Z]*[a-z]*(?:[A-Z][a-z]{2,})*|(?:[A-Z][a-z]{2,})+[A-Z]{2,3})$")
        .expect("static words regex is valid")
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
    let text = hide_labelled(&text);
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

/// Hides the secret values behind labels and schemes. A value ends at the next label
/// (`unknown key: password=…`) until it proves to be a secret; then all of it goes.
fn hide_labelled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut labels = LABEL_RE.captures_iter(text).peekable();
    while let Some(label) = labels.next() {
        let found = label.get_match();
        if found.start() < copied {
            continue;
        }
        let rest = &text[found.end()..];
        let next_label = labels
            .peek()
            .map_or(text.len(), |next| next.get_match().start());
        let Some((value, shown)) = hidden_value(&label, rest, next_label - found.end()) else {
            continue;
        };
        out.push_str(&text[copied..found.end() + value.start]);
        out.push_str(&shown);
        copied = found.end() + value.end;
    }
    out.push_str(&text[copied..]);
    out
}

/// The range in `rest` of the value to hide behind `label`, and what to show for it.
fn hidden_value(
    label: &Captures,
    rest: &str,
    next_label: usize,
) -> Option<(Range<usize>, Cow<'static, str>)> {
    let is = |group: &str| label.name(group).is_some();
    let names_secret = is("name") || is("phrase");
    let same_line = !label[0].contains('\n');
    let hides_all = is("name") && same_line && !is("code");
    let known = if hides_all { rest } else { &rest[..next_label] };
    if !hides_all && VALUE_RE.captures(known)?.name("link").is_some() {
        let link = VALUE_RE.find(rest)?;
        return Some((link.range(), hide_link_secrets(link.as_str()).into()));
    }
    let value = value_range(known, names_secret)?;
    let opening = &known[..value.start];
    let value = &known[value];
    let is_secret = if is("bearer") {
        value.len() >= 8 && !is_ordinary(value)
    } else if is("basic") {
        looks_like_key(value) || is_basic_login(value)
    } else if names_secret {
        hides_all
            || (same_line && (is("assign") || opening.contains(['"', '\''])))
            || !is_ordinary(value)
    } else if is("scheme") {
        !is_ordinary(value)
    } else if is("longer") {
        looks_like_key(value) && mixes_letters_and_digits(value)
    } else {
        !is("about") && looks_like_key(value) && !(is("code") && opening.is_empty())
    };
    if !is_secret {
        return None;
    }
    Some((value_range(rest, names_secret)?, "[redacted]".into()))
}

/// The range of the value at the start of `text`, without the signs that open it. A
/// `whole` value in quotes ends at the closing quote, any other after its first word.
fn value_range(text: &str, whole: bool) -> Option<Range<usize>> {
    let value = VALUE_RE.find(text)?.as_str();
    let start = value.len() - value.trim_start_matches(|c| SIGNS.contains(c)).len();
    let end = if whole {
        value.len()
    } else {
        start + VALUE_WORD_RE.find(&value[start..])?.end()
    };
    (start < end).then_some(start..end)
}

/// Hides the values of all parameters of a link, and the parts of its path that look like
/// a key. Other parts and an anchor (`#L4103-L4104`) stay readable.
fn hide_link_secrets(link: &str) -> String {
    let host = link.find("://").map_or(0, |scheme| scheme + "://".len());
    let path = link[host..]
        .find(['/', '?', '#'])
        .map_or(link.len(), |path| host + path);
    let hidden = LINK_PART_RE.replace_all(&link[path..], |found: &Captures| {
        match (found.name("parameter"), found.name("part")) {
            (Some(parameter), _) => format!("{}[redacted]", parameter.as_str()),
            (_, Some(part)) if looks_like_key(part.as_str()) || !is_words(part.as_str()) => {
                format!("{}[redacted]", &found["edge"])
            }
            _ => found[0].to_owned(),
        }
    });
    format!("{}{hidden}", &link[..path])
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

/// Whether a value is an ordinary word, a name, a short number or the start of an error's
/// reason (`401`, `invalid_grant`, `x509:`), and neither a key nor a password: words joined
/// by two or more hyphens are a password, and so is a word with digits in it.
fn is_ordinary(value: &str) -> bool {
    let is_passphrase = value.matches('-').count() >= 2
        && value.chars().all(|c| c.is_ascii_lowercase() || c == '-');
    // `resource_metadata=` is the name of a parameter.
    let is_base64 =
        value.len() >= 8 && (value.contains('+') || (value.ends_with('=') && !value.contains('_')));
    is_words(value)
        && !looks_like_key(value)
        && !is_passphrase
        && !is_base64
        && (value.ends_with(':') || !mixes_letters_and_digits(value))
}

/// Whether all letters of a value form words. Fewer than six letters can always be one.
fn is_words(value: &str) -> bool {
    value
        .split(|c: char| !c.is_ascii_alphabetic())
        .all(|letters| letters.len() < 6 || WORDS_RE.is_match(letters))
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
