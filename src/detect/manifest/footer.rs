//! Structured parser for the built-in `shared_enter_escape_footer` input rule.
//!
//! Parses each footer line once into individual key hints (Enter, Esc-to-cancel,
//! or another key hint) separated by any mix of supported delimiters, and checks
//! either same-line or adjacent two-line Enter+Esc footers without duplicating
//! key-hint grammars across regex alternatives.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FooterHintKind {
    Enter,
    Esc,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HintConnector {
    Symbol,
    To,
    For,
    Bare,
}

#[derive(Debug, Clone, Copy)]
struct ParsedKeyHint<'a> {
    has_press: bool,
    has_brackets: bool,
    key: &'a str,
    connector: HintConnector,
    action: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OtherKeyKind {
    Unambiguous,
    WordKey,
}

#[derive(Debug, Clone, Copy)]
struct FooterLineFlags {
    has_enter: bool,
    has_esc: bool,
}

const BARE_ENTER_VERBS: &[&str] = &[
    "accept", "allow", "apply", "approve", "choose", "confirm", "continue", "finish", "keep", "ok",
    "open", "proceed", "retry", "run", "save", "select", "send", "submit", "toggle", "yes",
];

const ENTER_NON_VERBS: &[&str] = &[
    "a", "after", "an", "are", "at", "be", "before", "by", "for", "from", "if", "in", "is", "not",
    "of", "on", "the", "to", "was", "were", "when", "with",
];

const ENTER_QUALIFIERS: &[&str] = &[
    "all",
    "answer",
    "anyway",
    "change",
    "changes",
    "choice",
    "command",
    "default",
    "file",
    "files",
    "input",
    "now",
    "once",
    "option",
    "plan",
    "prompt",
    "selected",
    "selection",
    "this",
    "value",
];

const MODIFIER_KEYS: &[&str] = &[
    "alt", "cmd", "command", "control", "ctrl", "meta", "opt", "option", "shift", "super",
];

const CHORD_NAMED_KEYS: &[&str] = &[
    "backspace",
    "bs",
    "del",
    "delete",
    "down",
    "end",
    "enter",
    "esc",
    "escape",
    "home",
    "ins",
    "insert",
    "left",
    "pagedown",
    "pageup",
    "pgdn",
    "pgup",
    "return",
    "right",
    "space",
    "spacebar",
    "tab",
    "up",
];

const STANDALONE_NAMED_KEYS: &[&str] = &[
    "arrows",
    "backspace",
    "backtab",
    "del",
    "esc",
    "escape",
    "pagedown",
    "pageup",
    "pgdn",
    "pgup",
    "space",
    "spacebar",
    "tab",
];

const CONTEXTUAL_NAMED_KEYS: &[&str] = &["delete", "end", "home", "insert"];

const SLASH_KEY_PAIRS: &[&str] = &[
    "+/-", "[/]", "a/d", "h/l", "j/k", "k/j", "l/h", "n/p", "n/y", "p/n", "w/s", "y/n",
];

const PROSE_STOPWORDS: &[&str] = &[
    "are", "be", "because", "been", "being", "but", "can", "cannot", "could", "did", "do", "does",
    "had", "has", "have", "he", "here", "if", "is", "it", "may", "might", "must", "my", "never",
    "not", "of", "our", "shall", "she", "should", "since", "that", "their", "there", "these",
    "they", "this", "those", "unless", "was", "we", "were", "when", "which", "while", "who",
    "will", "would", "you", "your",
];

pub(super) fn matches_shared_enter_escape_footer(region_text: &str) -> bool {
    let mut prev: Option<FooterLineFlags> = None;
    for raw_line in region_text.lines() {
        let current = parse_footer_line(raw_line);
        if let Some(flags) = current {
            if flags.has_enter && flags.has_esc {
                return true;
            }
            if let Some(prev_flags) = prev {
                let enter_then_esc = prev_flags.has_enter
                    && !prev_flags.has_esc
                    && !flags.has_enter
                    && flags.has_esc;
                let esc_then_enter = !prev_flags.has_enter
                    && prev_flags.has_esc
                    && flags.has_enter
                    && !flags.has_esc;
                if enter_then_esc || esc_then_enter {
                    return true;
                }
            }
        }
        prev = current;
    }
    false
}

fn trim_horizontal(text: &str) -> &str {
    text.trim_matches(|ch| ch == ' ' || ch == '\t')
}

fn is_horizontal_space(ch: char) -> bool {
    ch == ' ' || ch == '\t'
}

fn parse_footer_line(raw_line: &str) -> Option<FooterLineFlags> {
    let line = trim_horizontal(raw_line);
    if line.is_empty() || line.contains(';') {
        return None;
    }
    let first = line.chars().next()?;
    if matches!(first, '❯' | '>' | '›' | '"' | '\'' | '`')
        || ('\u{2800}'..='\u{28FF}').contains(&first)
    {
        return None;
    }
    let last = line.chars().next_back()?;
    if matches!(last, '.' | ';' | '!' | '?') {
        return None;
    }

    let segments = split_footer_segments(line)?;
    if segments.is_empty() {
        return None;
    }

    let mut has_enter = false;
    let mut has_esc = false;
    for segment in segments {
        match classify_hint(segment)? {
            FooterHintKind::Enter => has_enter = true,
            FooterHintKind::Esc => has_esc = true,
            FooterHintKind::Other => {}
        }
    }

    Some(FooterLineFlags { has_enter, has_esc })
}

fn consume_horizontal_space(text: &str, start: usize) -> (usize, bool) {
    let mut end = start;
    let mut has_tab = false;
    for (rel, ch) in text[start..].char_indices() {
        if !is_horizontal_space(ch) {
            break;
        }
        if ch == '\t' {
            has_tab = true;
        }
        end = start + rel + ch.len_utf8();
    }
    (end, has_tab)
}

fn match_ascii_or_separator(text: &str, start: usize) -> Option<usize> {
    let rest = &text[start..];
    if rest.len() < 3 {
        return None;
    }
    let bytes = rest.as_bytes();
    if !bytes[0].eq_ignore_ascii_case(&b'o') || !bytes[1].eq_ignore_ascii_case(&b'r') {
        return None;
    }
    let after_or = start + 2;
    let (after_ws, _) = consume_horizontal_space(text, after_or);
    (after_ws > after_or).then_some(after_ws)
}

fn split_footer_segments(line: &str) -> Option<Vec<&str>> {
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;

    while i < line.len() {
        let ch = line[i..].chars().next()?;
        if matches!(ch, '·' | '•' | '|' | ',') {
            let segment = trim_horizontal(&line[seg_start..i]);
            if segment.is_empty() || segment.contains('.') {
                return None;
            }
            segments.push(segment);

            let after_delim = i + ch.len_utf8();
            let (after_ws, _) = consume_horizontal_space(line, after_delim);
            if ch == ',' && after_ws > after_delim {
                if let Some(after_or_ws) = match_ascii_or_separator(line, after_ws) {
                    i = after_or_ws;
                    seg_start = i;
                    continue;
                }
            }
            i = after_ws;
            seg_start = i;
            continue;
        }

        if ch == '/' {
            let after_slash = i + 1;
            let (after_ws, _) = consume_horizontal_space(line, after_slash);
            if after_ws > after_slash {
                let segment = trim_horizontal(&line[seg_start..i]);
                if segment.is_empty() || segment.contains('.') {
                    return None;
                }
                segments.push(segment);
                i = after_ws;
                seg_start = i;
                continue;
            }
            i = after_slash;
            continue;
        }

        if is_horizontal_space(ch) {
            let (ws_end, has_tab) = consume_horizontal_space(line, i);
            let rest = &line[ws_end..];
            if rest.starts_with('/') {
                let segment = trim_horizontal(&line[seg_start..i]);
                if segment.is_empty() || segment.contains('.') {
                    return None;
                }
                segments.push(segment);
                let after_slash = ws_end + 1;
                let (after_ws, _) = consume_horizontal_space(line, after_slash);
                i = after_ws;
                seg_start = i;
                continue;
            }
            if let Some(after_or_ws) = match_ascii_or_separator(line, ws_end) {
                let segment = trim_horizontal(&line[seg_start..i]);
                if segment.is_empty() || segment.contains('.') {
                    return None;
                }
                segments.push(segment);
                i = after_or_ws;
                seg_start = i;
                continue;
            }
            if rest.starts_with(['·', '•', '|', ',']) {
                i = ws_end;
                continue;
            }
            if ws_end - i >= 2 || has_tab {
                let segment = trim_horizontal(&line[seg_start..i]);
                if segment.is_empty() || segment.contains('.') {
                    return None;
                }
                segments.push(segment);
                i = ws_end;
                seg_start = i;
                continue;
            }
            i = ws_end;
            continue;
        }

        i += ch.len_utf8();
    }

    let last_segment = trim_horizontal(&line[seg_start..]);
    if last_segment.is_empty() || last_segment.contains('.') {
        return None;
    }
    segments.push(last_segment);
    Some(segments)
}

fn classify_hint(segment: &str) -> Option<FooterHintKind> {
    let parsed = parse_key_hint(segment)?;
    if is_enter_key(parsed.key) {
        return is_valid_enter_action(parsed.connector, parsed.action)
            .then_some(FooterHintKind::Enter);
    }
    if is_esc_key(parsed.key) {
        if matches!(
            parsed.connector,
            HintConnector::To | HintConnector::Symbol | HintConnector::Bare
        ) && parsed.action.eq_ignore_ascii_case("cancel")
        {
            return Some(FooterHintKind::Esc);
        }
        // Reject extended cancel prose such as "Esc to cancel the installer"
        // rather than letting it pass as a generic key hint.
        if parsed
            .action
            .split(' ')
            .next()
            .is_some_and(|first| first.eq_ignore_ascii_case("cancel"))
        {
            return None;
        }
    }
    if let Some(kind) = classify_other_key(
        parsed.key,
        parsed.has_press,
        parsed.has_brackets,
        parsed.connector,
    ) {
        let max_words = match (kind, parsed.connector) {
            (OtherKeyKind::WordKey, HintConnector::Bare) => 1,
            (OtherKeyKind::WordKey, _) => 2,
            (OtherKeyKind::Unambiguous, _) => 3,
        };
        if is_valid_other_action(parsed.action, max_words) {
            return Some(FooterHintKind::Other);
        }
    }
    None
}

fn strip_optional_press(segment: &str) -> (bool, &str) {
    if segment.len() > 6
        && segment.as_bytes()[..5].eq_ignore_ascii_case(b"press")
        && segment.as_bytes()[5] == b' '
    {
        (true, &segment[6..])
    } else {
        (false, segment)
    }
}

fn strip_key_brackets(key: &str) -> Option<(bool, &str)> {
    if let Some(inner) = key.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        (!inner.is_empty()).then_some((true, inner))
    } else if let Some(inner) = key.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        (!inner.is_empty()).then_some((true, inner))
    } else if key.starts_with(['[', '<']) || key.ends_with([']', '>']) {
        None
    } else {
        Some((false, key))
    }
}

fn parse_key_hint(segment: &str) -> Option<ParsedKeyHint<'_>> {
    let (has_press, rest) = strip_optional_press(segment);
    let sep_idx = rest.find([' ', '=', ':'])?;
    let raw_key = &rest[..sep_idx];
    if raw_key.is_empty() {
        return None;
    }
    let (has_brackets, key) = strip_key_brackets(raw_key)?;
    let tail = &rest[sep_idx..];

    let (connector, action) = if let Some(after_sym) = tail.strip_prefix(['=', ':']) {
        (
            HintConnector::Symbol,
            after_sym.strip_prefix(' ').unwrap_or(after_sym),
        )
    } else if let Some(after_space) = tail.strip_prefix(' ') {
        if let Some(after_sym) = after_space.strip_prefix(['=', ':']) {
            (
                HintConnector::Symbol,
                after_sym.strip_prefix(' ').unwrap_or(after_sym),
            )
        } else if after_space.len() > 3
            && after_space.as_bytes()[..2].eq_ignore_ascii_case(b"to")
            && after_space.as_bytes()[2] == b' '
        {
            (HintConnector::To, &after_space[3..])
        } else if after_space.len() > 4
            && after_space.as_bytes()[..3].eq_ignore_ascii_case(b"for")
            && after_space.as_bytes()[3] == b' '
        {
            (HintConnector::For, &after_space[4..])
        } else {
            (HintConnector::Bare, after_space)
        }
    } else {
        return None;
    };

    if action.is_empty() {
        return None;
    }

    Some(ParsedKeyHint {
        has_press,
        has_brackets,
        key,
        connector,
        action,
    })
}

fn is_enter_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("enter")
        || key.eq_ignore_ascii_case("return")
        || matches!(key, "↵" | "⏎")
}

fn is_esc_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("esc") || key.eq_ignore_ascii_case("escape")
}

fn is_valid_enter_action(connector: HintConnector, action: &str) -> bool {
    if connector == HintConnector::For {
        return false;
    }
    let mut words = Vec::with_capacity(3);
    for word in action.split(' ') {
        if word.is_empty() || !word.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return false;
        }
        words.push(word.to_ascii_lowercase());
        if words.len() > 3 {
            return false;
        }
    }
    let Some(verb) = words.first().map(String::as_str) else {
        return false;
    };
    let verb_ok = match connector {
        HintConnector::To | HintConnector::Symbol => !ENTER_NON_VERBS.contains(&verb),
        HintConnector::Bare => BARE_ENTER_VERBS.contains(&verb),
        HintConnector::For => false,
    };
    if !verb_ok {
        return false;
    }
    match words.len() {
        1 => true,
        2 => ENTER_QUALIFIERS.contains(&words[1].as_str()),
        3 => words[1] == "as" && words[2] == "default",
        _ => false,
    }
}

fn is_key_glyph(ch: char) -> bool {
    matches!(
        ch,
        '↑' | '↓'
            | '←'
            | '→'
            | '↔'
            | '↕'
            | '▲'
            | '▼'
            | '◀'
            | '▶'
            | '⇧'
            | '⌃'
            | '⌥'
            | '⌘'
            | '⌫'
            | '⇥'
            | '⎋'
            | '?'
    )
}

fn is_glyph_key_token(key: &str) -> bool {
    !key.is_empty()
        && key
            .split('/')
            .all(|part| !part.is_empty() && part.chars().all(is_key_glyph))
}

fn is_function_key(lower: &str) -> bool {
    let Some(digits) = lower.strip_prefix('f') else {
        return false;
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(digits.parse::<u8>(), Ok(1..=12))
}

fn is_modifier_chord(lower: &str) -> bool {
    let mut parts = lower.split('+');
    let Some(first) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() || !MODIFIER_KEYS.contains(&first) {
        return false;
    }
    let (&last, middle) = rest.split_last().expect("rest is non-empty");
    if !middle.iter().all(|part| MODIFIER_KEYS.contains(part)) {
        return false;
    }
    if last.len() == 1 {
        let byte = last.as_bytes()[0];
        return byte.is_ascii_alphanumeric() || matches!(byte, b'?' | b'/' | b'[' | b']' | b'-');
    }
    CHORD_NAMED_KEYS.contains(&last) || is_function_key(last)
}

fn is_slash_paired_key(lower: &str) -> bool {
    if SLASH_KEY_PAIRS.contains(&lower) {
        return true;
    }
    let Some((left, right)) = lower.split_once('/') else {
        return false;
    };
    if left.is_empty() || right.is_empty() || right.contains('/') {
        return false;
    }
    let is_pair_member = |part: &str| {
        CHORD_NAMED_KEYS.contains(&part) || is_function_key(part) || is_modifier_chord(part)
    };
    is_pair_member(left) && is_pair_member(right)
}

fn classify_other_key(
    key: &str,
    has_press: bool,
    has_brackets: bool,
    connector: HintConnector,
) -> Option<OtherKeyKind> {
    if is_glyph_key_token(key) {
        return Some(OtherKeyKind::Unambiguous);
    }
    let lower = key.to_ascii_lowercase();
    if is_modifier_chord(&lower) || is_slash_paired_key(&lower) || is_function_key(&lower) {
        return Some(OtherKeyKind::Unambiguous);
    }
    if STANDALONE_NAMED_KEYS.contains(&lower.as_str()) {
        return Some(if has_brackets {
            OtherKeyKind::Unambiguous
        } else {
            OtherKeyKind::WordKey
        });
    }
    if has_press || has_brackets || connector != HintConnector::Bare {
        if CONTEXTUAL_NAMED_KEYS.contains(&lower.as_str()) {
            return Some(if has_brackets {
                OtherKeyKind::Unambiguous
            } else {
                OtherKeyKind::WordKey
            });
        }
        if lower.len() == 1 {
            let byte = lower.as_bytes()[0];
            if byte.is_ascii_lowercase() && !matches!(byte, b'a' | b'i') {
                return Some(OtherKeyKind::WordKey);
            }
        }
    }
    None
}

fn is_action_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .split(['-', '/'])
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphabetic()))
}

fn is_valid_other_action(action: &str, max_words: usize) -> bool {
    let mut count = 0usize;
    for word in action.split(' ') {
        if !is_action_word(word) {
            return false;
        }
        let lower = word.to_ascii_lowercase();
        if PROSE_STOPWORDS.contains(&lower.as_str()) {
            return false;
        }
        count += 1;
        if count > max_words {
            return false;
        }
    }
    count > 0
}
