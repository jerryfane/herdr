//! Pure credential-redaction helpers shared by server-side Gram reply previews,
//! CLI display paths and the messages agents report with their state.

use std::borrow::Cow;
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

/// The last word of the name of a key, a secret only behind one of the [`SECRET_KINDS`].
const KEY_WORDS: &str = "key|token";

/// Words that name a secret on their own.
const SECRET_WORDS: &str = "secret|password|passphrase|passwd|pwd";

/// The quotes around a label or a value, as characters of a regex class.
const QUOTES: &str = r#""'"#;

/// Markdown signs and the backslash of an escaped quote, as characters of a regex class.
const MARKS: &str = r"\\*_`";

/// A label with the sign behind it, or a scheme without a label. The kind of the label is
/// the group that matched:
/// - `name`: always names a secret: "API key", "secret", "password", or one of the
///   [`SECRET_KINDS`] written as one name (`refresh_token`, `secretAccessKey`)
/// - `phrase`: one of the [`SECRET_KINDS`] with a space, or "credential". The reason of an
///   error can follow it too, above all behind `failed` (`Failed to refresh access token: …`)
/// - `about`: a field that describes a secret (`access_token_expires_at`)
/// - `number`: a field that is no secret as long as it is a number (`api_key_id`)
/// - `longer`: any other name that starts like a `name` (`SECRET_KEY_BASE`, `secretKeyBase`)
/// - `authorization`: a scheme can follow it
/// - `bearer` or `basic`: a scheme without a label
/// - none: the end of any other label (`Duplicate key`)
///
/// `word` is the last part of a `name` that is one of the [`SECRET_WORDS`]. A `note` in
/// brackets can stand behind the label (`API key (optional): …`).
/// `=>` and `==` (`code`) and `::` (`path`) also stand in code that only mentions a key.
/// A `cell` ends a table cell.
static LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    let key = format!(r"api[\ _-]?(?:{KEY_WORDS})|(?:{SECRET_KINDS})[_-]?(?:{KEY_WORDS})");
    let name = format!("{key}|{SECRET_WORDS}");
    Regex::new(&format!(
        r#"(?xi)
        (?: (?P<name>(?:api\ )?[a-z0-9_-]*(?:{key}|(?P<word>{SECRET_WORDS}))(?:[{MARKS}{QUOTES}]*\])?)
          | (?P<failed>(?:(?:failed|unable)\ to|cannot|could\ not|error)(?:\ [a-z]+)*\ )?
            (?P<phrase>(?:{SECRET_KINDS})\ (?:{KEY_WORDS})|[a-z0-9_-]*credentials?)
          | (?P<about>(?:{name})
              (?:_(?:[a-z0-9_]+_)?(?:at|name)|(?-i:(?:[A-Z][A-Za-z0-9]*)?(?:At|Name))))
          | (?P<number>(?:{name})
              (?:_(?:[a-z0-9_]+_)?(?:id|in)|(?-i:(?:[A-Z][A-Za-z0-9]*)?(?:Id|In))))
          | (?P<longer>(?:{name})(?:_|(?-i:[A-Z]))[a-z0-9_]+)
          | (?P<authorization>authorization) | {KEY_WORDS} )
        (?:\s+provided|[\ \t]+(?P<note>\([^():=\n]*\)))? [{MARKS}{QUOTES}]* \s*
        (?: (?P<code>=>|={{2,3}}) | (?P<path>::) | (?P<assign>:?=) | : | (?P<cell>\|) )
        | (?-u:\b)(?:(?P<bearer>bearer)|(?P<basic>basic))\s"#
    ))
    .expect("static label regex is valid")
});

/// All that can stand between a label and its value, except quotes: spaces, Markdown signs,
/// the rest of an arrow, and the marks of a quote, a list item or a YAML block.
static GAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^(?:[{MARKS}=>\s]|[|+-]{{1,2}}\s)*")).expect("static gap regex is valid")
});

/// A masked value (`password=*** host=localhost`), which no other value follows.
static MASK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\*{3}\s").expect("static mask regex is valid"));

/// The scheme in front of a value. Behind "authorization" any word can be one.
static SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?i:(?P<known>bearer|basic)|[a-z]+)\s+").expect("static scheme regex is valid")
});

/// Digest authenticates with the response parameter, not the first word of the header.
fn digest_response(params: &str) -> Option<usize> {
    let mut field = 0;
    let mut quote_level = None;
    let mut slashes = 0;
    for (i, b) in params.bytes().enumerate() {
        if b == b'\\' {
            slashes += 1;
            continue;
        }
        if b == b'"' {
            match quote_level {
                None => quote_level = Some(slashes),
                Some(level) if closes_quote(slashes, level) => quote_level = None,
                _ => {}
            }
        } else if quote_level.is_none() && b == b',' {
            field = i + 1;
        } else if quote_level.is_none() && b == b'=' {
            if field <= i && params[field..i].trim().eq_ignore_ascii_case("response") {
                return Some(params.len() - params[i + 1..].trim_start().len());
            }
            // Only the first '=' in a parameter separates its name from its value.
            field = params.len();
        }
        slashes = 0;
    }
    None
}

/// A character of a word in a value, or a credential that [`redact_credentials`] replaced.
static VALUE_CHAR: LazyLock<String> = LazyLock::new(|| {
    format!(r"(?:\[redacted\ (?:credential|private\ key),\ [0-9]+\ chars\]|[^\s{QUOTES}&,])")
});

/// The first word of a value, up to a `&`.
static VALUE_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("(?x)^{}+", *VALUE_CHAR)).expect("static value word regex is valid")
});

static LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("(?x)^(?i:https?)://(?:{}|[&,])+", *VALUE_CHAR))
        .expect("static link regex is valid")
});

/// Behind the host of a link: the value of a parameter, or a part of the path.
static LINK_PART_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<parameter>[?&#][^=&#/]*=)[^&#]+|(?P<edge>[/?&])(?P<part>[^/?&#]+)")
        .expect("static link part regex is valid")
});

/// The arguments of a call or an index, with at most one more pair of brackets in each.
const ARGUMENTS: &str = r"[(\[](?:[^\s()\[\]]|[(\[][^\s()\[\]]*[)\]])*";

/// Code in place of a value: a call or an index (`users2[key]`), or a constant of a type
/// (`KeyCode.Digit1`).
static EXPRESSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^(?:[A-Za-z_]\w*(?:(?:::|\.)\w+)*{ARGUMENTS}[)\]]\W*|(?:[A-Z][a-z]+)+\.(?:[A-Z][a-z]+)+[0-9]*\W*)$"
    ))
    .expect("static expression regex is valid")
});

/// A call behind a path (`PublicKey::from_base64(text)`). A space or comma can cut it off.
static PATH_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^(?:\w+::)*[A-Za-z_]\w*{ARGUMENTS}\W*$"))
        .expect("static path call regex is valid")
});

/// A name for a secret in place of the secret (`${API_TOKEN}`, `DecodePrivateKey`).
static SECRET_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    let words = format!("{KEY_WORDS}|{SECRET_WORDS}");
    let capitalized: Vec<String> = words
        .split('|')
        .map(|word| word[..1].to_ascii_uppercase() + &word[1..])
        .collect();
    let capitalized = capitalized.join("|");
    Regex::new(&format!(
        r"^\W*(?:[A-Za-z_]+_(?i:{words})|[A-Za-z]+(?:{capitalized}))\W*$"
    ))
    .expect("static secret name regex is valid")
});

/// What a text says about a key or a password in place of it: the type of a column, a time,
/// an algorithm or a format, or a line of a file.
static DETAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?x)^(?:
            (?i:n?(?:var)?char2?|(?:var)?binary|string)\([0-9]+\)
          | [0-9]{{1,3}}(?:ms|s|m|min|h|d)
          | (?i:oauth2|http2|pkcs\#?[0-9]{{1,2}}|rsa-?[0-9]{{4}}|aes-?(?:128|192|256)
              |sha-?(?:1|256|384|512)|md5|[hre]s256|ed25519|x25519|x509|argon2(?:id?)?|base64|utf-?8)
          | (?:[A-Za-z_.-]{{1,20}}/)+[A-Za-z_-]{{1,20}}\.[a-z]{{1,5}}(?::[0-9]{{1,5}}){{0,2}}
        )[{MARKS}.:;]*$"
    ))
    .expect("static detail regex is valid")
});

/// The name of a type (`JavaScript`).
static TYPE_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Z][a-z]{2,})+$").expect("static type name regex is valid")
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
    let text = hide_labelled(text);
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

/// Hides the secret values behind labels and schemes, also behind the labels in a link, then
/// the other secrets in the links behind labels.
fn hide_labelled(text: Cow<'_, str>) -> Cow<'_, str> {
    // The end of the last word that is not a secret as a whole. The labels in it can only
    // hide a part of it, and must not read all of it again.
    let mut judged = 0;
    let text = replace_values(text, |label, text, value| {
        let is = |group: &str| label.name(group).is_some();
        let same_line = !text[label.get_match().start()..value.start].contains('\n');
        let in_judged = value.start < judged;
        let names_secret = is("name") || is("phrase");
        let end = if (names_secret || value.has_scheme) && value.quote.is_some() {
            value.end
        } else if in_judged {
            judged
        } else {
            value.start + word_len(&text[value.start..value.end])
        };
        let found = &text[value.start..end];
        if found.is_empty() {
            return None;
        }
        let rest = &text[end..];
        let more_words = rest
            .strip_prefix(' ')
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_alphabetic()));
        let prose_note = is("note") && !is("word") && more_words && value.quote.is_none();
        let explicit = same_line
            && !is("cell")
            && ((is("name") && !prose_note)
                || (is("phrase") && (is("assign") || value.quote.is_some())));
        let scheme = value.has_scheme || is("bearer") || is("basic");
        if !explicit && (in_judged || (!scheme && LINK_RE.is_match(found))) {
            return None;
        }
        if same_line && is_directory_diagnostic(label, text, &value, found) {
            return None;
        }
        let reason = is("failed") && same_line && (more_words || !mixes_letters_and_digits(found));
        if is_secret(label, found, &value, explicit, reason, rest) {
            return Some((found.len(), "[redacted]".into()));
        }
        judged = end;
        None
    });
    replace_values(text, |_, text, value| {
        let link = LINK_RE.find(&text[value.start..value.end])?;
        Some((link.len(), hide_link_secrets(link.as_str()).into()))
    })
}

/// Where the value behind a label starts, and where it ends at the latest: at the closing
/// quote, or at the end of the text.
struct Value {
    start: usize,
    end: usize,
    quote: Option<char>,
    has_scheme: bool,
}

/// Replaces the start of the values behind labels and schemes: `replace` gets the label, the
/// text and the value, and returns the length to replace and the replacement.
fn replace_values<'t>(
    text: Cow<'t, str>,
    mut replace: impl FnMut(&Captures, &str, Value) -> Option<(usize, Cow<'static, str>)>,
) -> Cow<'t, str> {
    let mut out = String::new();
    let mut copied = 0;
    let mut literal_end = 0;
    for label in LABEL_RE.captures_iter(&text) {
        // A label inside a replaced literal cannot introduce another value outside it.
        if label.get_match().start() < literal_end {
            continue;
        }
        let Some(value) = value_behind(&text, &label, copied) else {
            continue;
        };
        let start = value.start;
        let quoted = value.quote.is_some();
        if let Some((len, shown)) = replace(&label, &text, value) {
            if copied == 0 {
                out.reserve(text.len());
            }
            out.push_str(&text[copied..start]);
            out.push_str(&shown);
            copied = start + len;
            if quoted {
                literal_end = copied;
            }
        }
    }
    if copied == 0 {
        return text;
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// Finds the value behind `label`, unless it starts in front of `copied`.
fn value_behind(text: &str, label: &Captures, copied: usize) -> Option<Value> {
    let matched = label.get_match();
    let before = &text[..matched.start()];
    // `| Password | … |` is a table, `|key| …` a closure.
    let is_cell = matched.as_str().ends_with(" |")
        && before
            .trim_end_matches(|c| c == ' ' || MARKS.contains(c))
            .ends_with('|');
    if label.name("cell").is_some() && !is_cell {
        return None;
    }
    let cell_end = if is_cell {
        let cell = &text[matched.end()..];
        cell.match_indices(['|', '\n'])
            .find(|(i, s)| {
                *s == "\n" || cell[..*i].bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0
            })
            .map(|(n, _)| matched.end() + n)
    } else {
        None
    };
    let mut value = Value {
        start: matched.end(),
        end: cell_end.unwrap_or(text.len()),
        quote: None,
        has_scheme: false,
    };
    loop {
        let mut gap = "";
        if value.quote.is_none() {
            gap = GAP_RE.find(&text[value.start..value.end])?.as_str();
            // The first backtick opens a literal. Its contents are not part of the gap.
            if let Some(at) = gap.find('`') {
                gap = &gap[..gap.len() - gap[at..].trim_start_matches('`').len()];
            }
            value.start += gap.len();
        }
        let rest = &text[value.start..value.end];
        if value.quote.is_none() && !value.has_scheme && MASK_RE.is_match(gap) {
            // `***Password:*** …` closes bold text, it is not a mask.
            let opens_bold = before.rfind("***").is_some_and(|opening| {
                let bold = &before[opening + 3..];
                bold.is_empty() || bold.starts_with(|c: char| c.is_alphanumeric())
            });
            let closes_bold =
                opens_bold || (gap.starts_with('*') && matched.as_str().ends_with(':'));
            if !closes_bold {
                return None;
            }
        }
        if let Some(quote) = rest
            .chars()
            .next()
            .filter(|c| value.quote.is_none() && !gap.ends_with('`') && QUOTES.contains(*c))
        {
            // Doubled quotes around both the field name and the value are CSV escaping.
            // In source code an empty literal ends here, even before a method call.
            let csv = rest.starts_with("\"\"") && matched.as_str().contains("\"\"");
            let opening = if csv { 2 } else { 1 };
            let content = rest[opening..].trim_start_matches(['\n', '\r']);
            value.start = value.end - content.len();
            let level = gap.len() - gap.trim_end_matches('\\').len();
            value.end = value.start + quoted_len(content, quote as u8, level, csv);
            value.quote = Some(quote);
            continue;
        }
        let is_next = rest.starts_with(',') || (rest.starts_with('&') && !gap.ends_with('`'));
        if value.quote.is_none() && is_next {
            return None;
        }
        if value.quote.is_none() && gap.ends_with('`') {
            let ticks = &gap[gap.trim_end_matches('`').len()..];
            let fenced = ticks.len() >= 3 && gap.contains('\n');
            let content = match rest.split_once('\n') {
                Some((tag, body))
                    if fenced
                        && tag.starts_with(|c: char| c.is_ascii_alphabetic())
                        && tag
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                        && !body.trim_start().starts_with(ticks) =>
                {
                    body
                }
                _ => rest,
            }
            .trim_start();
            value.start = value.end - content.len();
            let line = if fenced {
                content
            } else {
                content.split('\n').next().unwrap_or_default()
            };
            let closing = line
                .match_indices(ticks)
                .find(|(i, _)| {
                    !line[..*i].ends_with('`') && !line[*i + ticks.len()..].starts_with('`')
                })
                .map_or(line.len(), |(i, _)| i);
            value.end = value.start + line[..closing].trim_end().len();
            value.quote = Some('`');
            continue;
        }
        if !value.has_scheme && (value.quote.is_none() || label.name("name").is_none()) {
            if let Some(scheme) = SCHEME_RE.captures(rest) {
                let word = &scheme[0];
                if scheme.name("known").is_some()
                    || (label.name("authorization").is_some() && is_ordinary(word.trim_end()))
                {
                    value.start += word.len();
                    if word.trim_end().eq_ignore_ascii_case("digest") {
                        let params = rest[word.len()..].split('\n').next().unwrap_or_default();
                        if let Some(response) = digest_response(params) {
                            value.start += response;
                        }
                    }
                    value.has_scheme = true;
                    continue;
                }
            }
        }
        return (value.start >= copied).then_some(value);
    }
}

fn closes_quote(backslashes: usize, level: usize) -> bool {
    backslashes < level || backslashes % (2 * (level + 1)) == level
}

/// The length of a text in quotes up to its closing quote or the end of the line. `level`
/// backslashes stand in front of the opening quote, so in front of the closing one too;
/// a quote with another number of them belongs to the text.
fn quoted_len(content: &str, quote: u8, level: usize, csv: bool) -> usize {
    let mut backslashes = 0;
    for (at, byte) in content.bytes().enumerate() {
        match byte {
            b'\\' => {
                backslashes += 1;
                continue;
            }
            b'\n' => return at,
            _ if csv && byte == quote && backslashes % 2 == 1 => {
                // Both copies of an escaped JSON quote belong to the CSV field.
                continue;
            }
            _ if byte == quote && closes_quote(backslashes, level) => {
                return at - backslashes.min(level);
            }
            _ => backslashes = 0,
        }
    }
    content.len()
}

/// The length of the first word of a value. A `&` is a part of it unless it starts the next
/// parameter of a URL (`&alt=sse`).
fn word_len(value: &str) -> usize {
    let word = |at: usize| VALUE_WORD_RE.find(&value[at..]).map(|word| word.as_str());
    let mut len = word(0).map_or(0, str::len);
    while value[len..].starts_with('&') {
        match word(len + 1) {
            Some(part) if !part.contains('=') => len += 1 + part.len(),
            _ => break,
        }
    }
    len
}

/// Only a standalone PWD can be the working directory in a diagnostic.
/// Keep masking URL parameters, compound names and quoted credentials.
fn is_directory_diagnostic(label: &Captures, text: &str, value: &Value, found: &str) -> bool {
    !value.has_scheme
        && value.quote.is_none()
        && label
            .name("name")
            .is_some_and(|name| name.as_str().eq_ignore_ascii_case("pwd"))
        && text[..label.get_match().start()]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || c == '(')
        && !found.contains(['=', '&', '?'])
        && (found
            .strip_prefix('/')
            .is_some_and(|path| path.contains('/') || !mixes_letters_and_digits(path))
            || matches!(found.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()))
}

/// Whether `found`, the text of `value`, is a secret behind `label`. `rest` follows it.
fn is_secret(
    label: &Captures,
    found: &str,
    value: &Value,
    explicit: bool,
    reason: bool,
    rest: &str,
) -> bool {
    let is = |group: &str| label.name(group).is_some();
    let is_string = value.quote.is_some_and(|quote| QUOTES.contains(quote));
    let is_path = is("path") || (!is("name") && found.contains("::"));
    let is_code = !is_string
        && ((is("code") && EXPRESSION_RE.is_match(found))
            || ((is("code") || is_path) && SECRET_NAME_RE.is_match(found))
            || (is_path && PATH_CALL_RE.is_match(found)));
    if is_code || is("about") {
        return false;
    }
    if explicit || (value.has_scheme && is_string) {
        return true;
    }
    if reason
        && found.ends_with(':')
        && found
            .trim_end_matches(':')
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return false;
    }
    if !value.has_scheme && !is("bearer") && DETAIL_RE.is_match(found) && is_words(found) {
        return false;
    }
    if is("name") {
        return mixes_letters_and_digits(found) || !is_ordinary(found);
    }
    if is("basic") {
        return looks_like_key(found) || is_basic_login(found);
    }
    // The signs that close a value count, so a shorter one in code is a key too.
    let closed = found.len() + rest.len() - rest.trim_start_matches(|c| MARKS.contains(c)).len();
    if looks_like_key(found) || (closed >= 8 && found.contains(|c: char| c.is_ascii_digit())) {
        return !is("number") || mixes_letters_and_digits(found);
    }
    if is("bearer") || value.has_scheme {
        // `Bearer realm="…"`: the name of a parameter, not a value.
        let is_parameter = found.ends_with('=')
            && rest
                .strip_prefix(|c| QUOTES.contains(c))
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphanumeric()));
        // Without a label, "bearer" also stands in front of names.
        let is_name =
            is("bearer") && (SECRET_NAME_RE.is_match(found) || TYPE_NAME_RE.is_match(found));
        let is_long = !is("bearer") || found.len() >= 8;
        return !is_parameter
            && !is_name
            && (looks_like_auth_value(found) || (is_long && !is_ordinary(found)));
    }
    if !is("phrase") {
        return false;
    }
    // The reason why something failed, unless it is one word that can be a password.
    !reason && !is_ordinary(found)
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
                .split(|c: char| {
                    c.is_whitespace() || [QUOTES, MARKS, "-+/=&,"].iter().any(|set| set.contains(c))
                })
                .any(|run| run.len() >= 24 && run.chars().all(|c| c.is_ascii_alphanumeric())))
}

/// Whether the value behind a scheme is a credential and not a word (`Bearer undefined`): it
/// has a digit, a base64 sign or a capital past its first letter.
fn looks_like_auth_value(value: &str) -> bool {
    value.len() >= 8
        && (value.contains(|c: char| c.is_ascii_digit() || matches!(c, '+' | '=' | '_'))
            || value.chars().skip(1).any(|c| c.is_ascii_uppercase()))
}

/// Whether a value is an ordinary word, a name, a short number or the start of an error's
/// reason (`401`, `invalid_grant`, `x509:`), and neither a key nor a password: words joined
/// by two or more hyphens are a password, and so is a word with digits in it.
fn is_ordinary(value: &str) -> bool {
    let is_passphrase = value.split(['&', '`']).any(|part| {
        part.matches('-').count() >= 2 && part.chars().all(|c| c.is_ascii_lowercase() || c == '-')
    });
    let is_base64 = value.len() >= 8 && (value.contains('+') || value.ends_with('='));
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
