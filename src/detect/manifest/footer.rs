//! Structured parser for the built-in `shared_enter_escape_footer` input rule.
//!
//! Defines each key hint once (using a single named-key inventory) and streams
//! hard- and soft-delimited hints without heap allocations on the hot path.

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
enum NamedKeyRole {
    Enter,
    Esc,
    StandaloneWord,
    ContextualWord,
    ChordOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OtherKeyKind {
    Unambiguous,
    WordKey,
}

const STATE_NEITHER: u8 = 0;
const STATE_ENTER: u8 = 1;
const STATE_ESC: u8 = 2;
const STATE_BOTH: u8 = 3;

const MASK_NEITHER: u8 = 1 << STATE_NEITHER;
const MASK_ENTER: u8 = 1 << STATE_ENTER;
const MASK_ESC: u8 = 1 << STATE_ESC;
const MASK_BOTH: u8 = 1 << STATE_BOTH;

const MAX_SOFT_SEPARATORS: usize = 24;

// Single inventory of all named keys and their context eligibility.
const NAMED_KEYS: &[(&str, NamedKeyRole)] = &[
    ("enter", NamedKeyRole::Enter),
    ("return", NamedKeyRole::Enter),
    ("esc", NamedKeyRole::Esc),
    ("escape", NamedKeyRole::Esc),
    ("arrows", NamedKeyRole::StandaloneWord),
    ("backspace", NamedKeyRole::StandaloneWord),
    ("backtab", NamedKeyRole::StandaloneWord),
    ("del", NamedKeyRole::StandaloneWord),
    ("pagedown", NamedKeyRole::StandaloneWord),
    ("pageup", NamedKeyRole::StandaloneWord),
    ("pgdn", NamedKeyRole::StandaloneWord),
    ("pgup", NamedKeyRole::StandaloneWord),
    ("space", NamedKeyRole::StandaloneWord),
    ("spacebar", NamedKeyRole::StandaloneWord),
    ("tab", NamedKeyRole::StandaloneWord),
    ("delete", NamedKeyRole::ContextualWord),
    ("end", NamedKeyRole::ContextualWord),
    ("home", NamedKeyRole::ContextualWord),
    ("insert", NamedKeyRole::ContextualWord),
    ("bs", NamedKeyRole::ChordOnly),
    ("down", NamedKeyRole::ChordOnly),
    ("ins", NamedKeyRole::ChordOnly),
    ("left", NamedKeyRole::ChordOnly),
    ("right", NamedKeyRole::ChordOnly),
    ("up", NamedKeyRole::ChordOnly),
];

const MODIFIER_KEYS: &[&str] = &[
    "alt", "cmd", "command", "control", "ctrl", "meta", "opt", "option", "shift", "super",
];

const SLASH_KEY_PAIRS: &[&str] = &[
    "+/-", "[/]", "a/d", "h/l", "j/k", "k/j", "l/h", "n/p", "n/y", "p/n", "w/s", "y/n",
];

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

// Recognizable UI actions required as the leading action word for English
// word keys (e.g. Tab, Space, Home, End, single-letter hotkeys).
const WORD_KEY_ACTIONS: &[&str] = &[
    "abort",
    "accept",
    "add",
    "all",
    "allow",
    "amend",
    "approve",
    "back",
    "bottom",
    "cancel",
    "change",
    "check",
    "choose",
    "clear",
    "close",
    "collapse",
    "complete",
    "confirm",
    "continue",
    "copy",
    "cycle",
    "dedent",
    "delete",
    "deny",
    "details",
    "diff",
    "dismiss",
    "edit",
    "exit",
    "expand",
    "filter",
    "focus",
    "forward",
    "go",
    "help",
    "hide",
    "indent",
    "info",
    "insert",
    "inspect",
    "jump",
    "mark",
    "menu",
    "mode",
    "more",
    "move",
    "navigate",
    "next",
    "none",
    "open",
    "options",
    "paste",
    "pick",
    "prev",
    "previous",
    "preview",
    "proceed",
    "quit",
    "redo",
    "reject",
    "remove",
    "reset",
    "retry",
    "run",
    "save",
    "scroll",
    "search",
    "select",
    "send",
    "shortcuts",
    "show",
    "skip",
    "sort",
    "submit",
    "switch",
    "toggle",
    "top",
    "uncheck",
    "undo",
    "unindent",
    "unmark",
    "view",
];

const PROSE_STOPWORDS: &[&str] = &[
    "are", "be", "because", "been", "being", "but", "can", "cannot", "could", "did", "do", "does",
    "had", "has", "have", "he", "here", "if", "is", "it", "may", "might", "must", "my", "never",
    "not", "of", "our", "shall", "she", "should", "since", "that", "their", "there", "these",
    "they", "this", "those", "unless", "was", "we", "were", "when", "which", "while", "who",
    "will", "would", "you", "your",
];

const PROSE_STATUS_WORDS: &[&str] = &[
    "blocked",
    "broken",
    "busy",
    "closed",
    "denied",
    "disabled",
    "done",
    "dropped",
    "empty",
    "enabled",
    "expired",
    "failed",
    "found",
    "full",
    "high",
    "ignored",
    "lost",
    "low",
    "missing",
    "needed",
    "pending",
    "ready",
    "required",
    "running",
    "slow",
    "stuck",
    "unavailable",
    "waiting",
];

pub(super) fn matches_shared_enter_escape_footer(region_text: &str) -> bool {
    let mut prev_mask = 0u8;
    for raw_line in region_text.lines() {
        let current_mask = parse_footer_line_mask(raw_line);
        if (current_mask & MASK_BOTH) != 0 {
            return true;
        }
        let enter_then_esc = (prev_mask & MASK_ENTER) != 0 && (current_mask & MASK_ESC) != 0;
        let esc_then_enter = (prev_mask & MASK_ESC) != 0 && (current_mask & MASK_ENTER) != 0;
        if enter_then_esc || esc_then_enter {
            return true;
        }
        prev_mask = current_mask;
    }
    false
}

fn contains_ignore_ascii_case(haystack: &[&str], needle: &str) -> bool {
    haystack
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(needle))
}

fn lookup_named_key(key: &str) -> Option<NamedKeyRole> {
    NAMED_KEYS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, role)| *role)
}

fn trim_horizontal(text: &str) -> &str {
    text.trim_matches(|ch| ch == ' ' || ch == '\t')
}

fn is_horizontal_space(ch: char) -> bool {
    ch == ' ' || ch == '\t'
}

fn combine_masks(lhs: u8, rhs: u8) -> u8 {
    let mut out = 0u8;
    for a in 0..4u8 {
        if (lhs & (1 << a)) == 0 {
            continue;
        }
        for b in 0..4u8 {
            if (rhs & (1 << b)) == 0 {
                continue;
            }
            out |= 1 << (a | b);
        }
    }
    out
}

fn hint_kind_bit(kind: FooterHintKind) -> u8 {
    match kind {
        FooterHintKind::Enter => STATE_ENTER,
        FooterHintKind::Esc => STATE_ESC,
        FooterHintKind::Other => STATE_NEITHER,
    }
}

fn advance_mask(mask: u8, kind: FooterHintKind) -> u8 {
    let bit = hint_kind_bit(kind);
    let mut out = 0u8;
    for state in 0..4u8 {
        if (mask & (1 << state)) != 0 {
            out |= 1 << (state | bit);
        }
    }
    out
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

fn parse_footer_line_mask(raw_line: &str) -> u8 {
    let line = trim_horizontal(raw_line);
    if line.is_empty() || line.contains(';') {
        return 0;
    }
    let Some(first) = line.chars().next() else {
        return 0;
    };
    if matches!(first, '❯' | '>' | '›' | '"' | '\'' | '`')
        || ('\u{2800}'..='\u{28FF}').contains(&first)
    {
        return 0;
    }
    let Some(last) = line.chars().next_back() else {
        return 0;
    };
    if matches!(last, '.' | ';' | '!' | '?') {
        return 0;
    }

    // Stream hard-delimited chunks into a reachable (has_enter, has_esc) mask.
    let mut line_mask = MASK_NEITHER;
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while i < line.len() {
        let Some(ch) = line[i..].chars().next() else {
            break;
        };
        if matches!(ch, '·' | '•' | '|' | ',') {
            let chunk = trim_horizontal(&line[chunk_start..i]);
            let chunk_mask = classify_chunk_mask(chunk);
            if chunk_mask == 0 {
                return 0;
            }
            line_mask = combine_masks(line_mask, chunk_mask);

            let after_delim = i + ch.len_utf8();
            let (after_ws, _) = consume_horizontal_space(line, after_delim);
            if ch == ',' && after_ws > after_delim {
                if let Some(after_or_ws) = match_ascii_or_separator(line, after_ws) {
                    i = after_or_ws;
                    chunk_start = i;
                    continue;
                }
            }
            i = after_ws;
            chunk_start = i;
            continue;
        }

        if is_horizontal_space(ch) {
            let (ws_end, _) = consume_horizontal_space(line, i);
            let rest = &line[ws_end..];
            if rest.starts_with('/') {
                let after_slash = ws_end + 1;
                let (after_ws, _) = consume_horizontal_space(line, after_slash);
                if after_ws > after_slash {
                    let chunk = trim_horizontal(&line[chunk_start..i]);
                    let chunk_mask = classify_chunk_mask(chunk);
                    if chunk_mask == 0 {
                        return 0;
                    }
                    line_mask = combine_masks(line_mask, chunk_mask);
                    i = after_ws;
                    chunk_start = i;
                    continue;
                }
            }
            if let Some(after_or_ws) = match_ascii_or_separator(line, ws_end) {
                let chunk = trim_horizontal(&line[chunk_start..i]);
                let chunk_mask = classify_chunk_mask(chunk);
                if chunk_mask == 0 {
                    return 0;
                }
                line_mask = combine_masks(line_mask, chunk_mask);
                i = after_or_ws;
                chunk_start = i;
                continue;
            }
            i = ws_end;
            continue;
        }

        i += ch.len_utf8();
    }

    let last_chunk = trim_horizontal(&line[chunk_start..]);
    let last_mask = classify_chunk_mask(last_chunk);
    if last_mask == 0 {
        return 0;
    }
    combine_masks(line_mask, last_mask)
}

fn classify_chunk_mask(chunk: &str) -> u8 {
    if chunk.is_empty() || chunk.contains('.') {
        return 0;
    }

    // Soft-separator DP: '/' (compact or single-sided) and multi-space/tab runs
    // may appear either inside a key/action token ("↑/↓", "edit/expand",
    // "Press\tEnter", "Enter =  accept") or between complete hints
    // ("Enter to confirm/Esc to cancel", "▲/▼ Navigate/Escape to cancel",
    // "Enter to confirm  Esc to cancel"). When soft separators exist, evaluate
    // both the whole chunk and every split so an ambiguous whole-chunk Other
    // parse never hides an Enter/Esc split.
    let mut seps = [(0usize, 0usize); MAX_SOFT_SEPARATORS];
    let mut sep_count = 0usize;
    let mut i = 0usize;

    while i < chunk.len() {
        let Some(ch) = chunk[i..].chars().next() else {
            break;
        };
        if ch == '/' {
            if sep_count == MAX_SOFT_SEPARATORS {
                return 0;
            }
            let (after_ws, _) = consume_horizontal_space(chunk, i + 1);
            seps[sep_count] = (i, after_ws);
            sep_count += 1;
            i = after_ws;
            continue;
        }
        if is_horizontal_space(ch) {
            let (ws_end, has_tab) = consume_horizontal_space(chunk, i);
            if chunk[ws_end..].starts_with('/') {
                if sep_count == MAX_SOFT_SEPARATORS {
                    return 0;
                }
                let (after_ws, _) = consume_horizontal_space(chunk, ws_end + 1);
                seps[sep_count] = (i, after_ws);
                sep_count += 1;
                i = after_ws;
                continue;
            }
            if ws_end - i >= 2 || has_tab {
                if sep_count == MAX_SOFT_SEPARATORS {
                    return 0;
                }
                seps[sep_count] = (i, ws_end);
                sep_count += 1;
            }
            i = ws_end;
            continue;
        }
        i += ch.len_utf8();
    }

    if sep_count == 0 {
        return classify_hint(chunk).map_or(0, |kind| advance_mask(MASK_NEITHER, kind));
    }

    let part_count = sep_count + 1;
    let mut dp = [0u8; MAX_SOFT_SEPARATORS + 2];
    dp[0] = MASK_NEITHER;

    for start_idx in 0..part_count {
        if dp[start_idx] == 0 {
            continue;
        }
        let byte_start = if start_idx == 0 {
            0
        } else {
            seps[start_idx - 1].1
        };
        for end_idx in (start_idx + 1)..=part_count {
            let byte_end = if end_idx == part_count {
                chunk.len()
            } else {
                seps[end_idx - 1].0
            };
            if byte_start >= byte_end {
                continue;
            }
            let piece = trim_horizontal(&chunk[byte_start..byte_end]);
            if let Some(kind) = classify_hint(piece) {
                dp[end_idx] |= advance_mask(dp[start_idx], kind);
            }
        }
    }

    dp[part_count]
}

fn classify_hint(segment: &str) -> Option<FooterHintKind> {
    let parsed = parse_key_hint(segment)?;
    if is_enter_key(parsed.key) {
        return is_valid_enter_action(parsed.connector, parsed.action)
            .then_some(FooterHintKind::Enter);
    }
    if lookup_named_key(parsed.key) == Some(NamedKeyRole::Esc) {
        let mut words = parsed
            .action
            .split(is_horizontal_space)
            .filter(|word| !word.is_empty());
        let first = words.next()?;
        let has_second = words.next().is_some();
        if matches!(
            parsed.connector,
            HintConnector::To | HintConnector::Symbol | HintConnector::Bare
        ) && first.eq_ignore_ascii_case("cancel")
            && !has_second
        {
            return Some(FooterHintKind::Esc);
        }
        // Reject extended cancel prose such as "Esc to cancel the installer"
        // rather than letting it pass as a generic key hint.
        if first.eq_ignore_ascii_case("cancel") {
            return None;
        }
    }
    let kind = classify_other_key(
        parsed.key,
        parsed.has_press,
        parsed.has_brackets,
        parsed.connector,
    )?;
    is_valid_other_action(parsed.action, kind).then_some(FooterHintKind::Other)
}

fn strip_optional_press(segment: &str) -> (bool, &str) {
    if segment.len() > 5 && segment.as_bytes()[..5].eq_ignore_ascii_case(b"press") {
        let (ws_end, _) = consume_horizontal_space(segment, 5);
        if ws_end > 5 && ws_end < segment.len() {
            return (true, &segment[ws_end..]);
        }
    }
    (false, segment)
}

fn strip_key_brackets(key: &str) -> Option<(bool, &str)> {
    if let Some(inner) = key.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        (!inner.is_empty()).then_some((true, inner))
    } else if let Some(inner) = key.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        (!inner.is_empty()).then_some((true, inner))
    } else {
        Some((false, key))
    }
}

fn parse_key_hint(segment: &str) -> Option<ParsedKeyHint<'_>> {
    let (has_press, rest) = strip_optional_press(segment);
    let sep_idx = rest.find(|ch| is_horizontal_space(ch) || ch == '=' || ch == ':')?;
    let raw_key = &rest[..sep_idx];
    if raw_key.is_empty() {
        return None;
    }
    let (has_brackets, key) = strip_key_brackets(raw_key)?;
    let tail = &rest[sep_idx..];

    let (connector, action) = if let Some(after_sym) = tail.strip_prefix(['=', ':']) {
        (HintConnector::Symbol, trim_horizontal(after_sym))
    } else {
        let (ws_end, _) = consume_horizontal_space(tail, 0);
        if ws_end == 0 {
            return None;
        }
        let after_space = &tail[ws_end..];
        if let Some(after_sym) = after_space.strip_prefix(['=', ':']) {
            (HintConnector::Symbol, trim_horizontal(after_sym))
        } else if after_space.len() > 2 && after_space.as_bytes()[..2].eq_ignore_ascii_case(b"to") {
            let (kw_ws_end, _) = consume_horizontal_space(after_space, 2);
            if kw_ws_end > 2 {
                (HintConnector::To, &after_space[kw_ws_end..])
            } else {
                (HintConnector::Bare, after_space)
            }
        } else if after_space.len() > 3 && after_space.as_bytes()[..3].eq_ignore_ascii_case(b"for")
        {
            let (kw_ws_end, _) = consume_horizontal_space(after_space, 3);
            if kw_ws_end > 3 {
                (HintConnector::For, &after_space[kw_ws_end..])
            } else {
                (HintConnector::Bare, after_space)
            }
        } else {
            (HintConnector::Bare, after_space)
        }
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
    matches!(key, "↵" | "⏎") || lookup_named_key(key) == Some(NamedKeyRole::Enter)
}

fn is_valid_enter_action(connector: HintConnector, action: &str) -> bool {
    if connector == HintConnector::For {
        return false;
    }
    let mut words = [""; 3];
    let mut count = 0usize;
    for word in action
        .split(is_horizontal_space)
        .filter(|word| !word.is_empty())
    {
        if count == 3 || !word.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return false;
        }
        words[count] = word;
        count += 1;
    }
    if count == 0 {
        return false;
    }
    let verb = words[0];
    let verb_ok = match connector {
        HintConnector::To | HintConnector::Symbol => {
            !contains_ignore_ascii_case(ENTER_NON_VERBS, verb)
        }
        HintConnector::Bare => contains_ignore_ascii_case(BARE_ENTER_VERBS, verb),
        HintConnector::For => false,
    };
    if !verb_ok {
        return false;
    }
    match count {
        1 => true,
        2 => contains_ignore_ascii_case(ENTER_QUALIFIERS, words[1]),
        3 => words[1].eq_ignore_ascii_case("as") && words[2].eq_ignore_ascii_case("default"),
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

fn is_function_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() < 2 || !bytes[0].eq_ignore_ascii_case(&b'f') {
        return false;
    }
    let digits = &key[1..];
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(digits.parse::<u8>(), Ok(1..=12))
}

fn is_modifier_chord(key: &str) -> bool {
    let Some((prefix, last)) = key.rsplit_once('+') else {
        return false;
    };
    if prefix.is_empty() || last.is_empty() {
        return false;
    }
    if !prefix
        .split('+')
        .all(|part| contains_ignore_ascii_case(MODIFIER_KEYS, part))
    {
        return false;
    }
    if last.len() == 1 {
        let byte = last.as_bytes()[0];
        return byte.is_ascii_alphanumeric() || matches!(byte, b'?' | b'/' | b'[' | b']' | b'-');
    }
    lookup_named_key(last).is_some() || is_function_key(last)
}

fn is_slash_paired_key(key: &str) -> bool {
    if contains_ignore_ascii_case(SLASH_KEY_PAIRS, key) {
        return true;
    }
    let Some((left, right)) = key.split_once('/') else {
        return false;
    };
    if left.is_empty() || right.is_empty() || right.contains('/') {
        return false;
    }
    let is_pair_member = |part: &str| {
        lookup_named_key(part).is_some() || is_function_key(part) || is_modifier_chord(part)
    };
    is_pair_member(left) && is_pair_member(right)
}

fn classify_other_key(
    key: &str,
    has_press: bool,
    has_brackets: bool,
    connector: HintConnector,
) -> Option<OtherKeyKind> {
    if is_glyph_key_token(key)
        || is_modifier_chord(key)
        || is_slash_paired_key(key)
        || is_function_key(key)
    {
        return Some(OtherKeyKind::Unambiguous);
    }
    match lookup_named_key(key) {
        Some(NamedKeyRole::StandaloneWord | NamedKeyRole::Esc) => {
            return Some(if has_brackets {
                OtherKeyKind::Unambiguous
            } else {
                OtherKeyKind::WordKey
            });
        }
        Some(NamedKeyRole::ContextualWord)
            if has_press || has_brackets || connector != HintConnector::Bare =>
        {
            return Some(if has_brackets {
                OtherKeyKind::Unambiguous
            } else {
                OtherKeyKind::WordKey
            });
        }
        Some(_) => return None,
        None => {}
    }
    if (has_press || has_brackets || connector != HintConnector::Bare) && key.len() == 1 {
        let byte = key.as_bytes()[0].to_ascii_lowercase();
        if byte.is_ascii_lowercase() && !matches!(byte, b'a' | b'i') {
            return Some(OtherKeyKind::WordKey);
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

fn is_valid_other_action(action: &str, key_kind: OtherKeyKind) -> bool {
    let max_words = match key_kind {
        OtherKeyKind::Unambiguous => 3,
        OtherKeyKind::WordKey => 2,
    };
    let mut count = 0usize;
    for word in action
        .split(is_horizontal_space)
        .filter(|word| !word.is_empty())
    {
        if !is_action_word(word) || contains_ignore_ascii_case(PROSE_STOPWORDS, word) {
            return false;
        }
        if key_kind == OtherKeyKind::WordKey {
            if count == 0 {
                if !contains_ignore_ascii_case(WORD_KEY_ACTIONS, word) {
                    return false;
                }
            } else if contains_ignore_ascii_case(PROSE_STATUS_WORDS, word) {
                return false;
            }
        }
        count += 1;
        if count > max_words {
            return false;
        }
    }
    count > 0
}
