//! Shared Antigravity CLI (`agy`) screen-chrome recognition used by both
//! `detect` (lifecycle/composer observation) and `api::answer` (ask driver).
//!
//! Keeping these recognizers below both modules ensures lifecycle detection,
//! composer readiness checks, prompt survey dismissal, and the ask driver
//! agree on the exact same screen grammar.

/// Characters that may sit left of a panel's content: padding and box borders.
const LEFT_EDGE: [char; 5] = [' ', '│', '|', '┃', '║'];
/// Characters that may close a row on the right: panel borders and scrollbars.
const RIGHT_EDGE: [char; 12] = ['│', '|', '┃', '║', '█', '▐', '▌', '░', '▒', '▓', '╎', '┆'];
/// Cursor glyphs accepted for `agy`'s highlighted option row (`> ` by default).
const AGY_CURSOR_GLYPHS: [char; 3] = ['>', '❯', '▸'];

/// Fixed tokens of `agy`'s `ProactiveFeedbackModel` survey banner
/// (`third_party/jetski/cli/model/proactive_feedback.go`).
const PROACTIVE_FEEDBACK_PROMPT_TOKENS: &[&str] =
    &["How's", "the", "CLI", "experience", "so", "far?"];
const PROACTIVE_FEEDBACK_SUBTITLE_TOKENS: &[&str] = &["Help", "us", "improve:"];
const PROACTIVE_FEEDBACK_CHOICE_TOKENS: &[&str] =
    &["[1]", "Good", "[2]", "Fine", "[3]", "Bad", "[0]", "Skip"];

fn trim_right_edge(line: &str) -> &str {
    let mut trimmed = line.trim_end();
    while let Some(last) = trimmed.chars().next_back() {
        if RIGHT_EDGE.contains(&last) {
            trimmed = trimmed[..trimmed.len() - last.len_utf8()].trim_end();
        } else {
            break;
        }
    }
    trimmed
}

fn strip_panel_edges(line: &str) -> &str {
    trim_right_edge(line).trim_start_matches(LEFT_EDGE).trim()
}

pub(crate) fn is_write_in_prompt_trimmed(trimmed: &str) -> bool {
    trimmed.starts_with("Your answer:")
}

pub(crate) fn is_write_in_prompt_line(line: &str) -> bool {
    is_write_in_prompt_trimmed(strip_panel_edges(line))
}

pub(crate) fn lines_have_write_in_prompt(lines: &[&str]) -> bool {
    lines.iter().any(|line| is_write_in_prompt_line(line))
}

/// True when `screen` contains a `Your answer:` write-in header line anywhere.
/// Used by `api::answer::agy` when a screen has already failed to locate a
/// numbered option block and is checking whether a write-in editor is open.
pub(crate) fn screen_has_write_in_prompt(screen: &str) -> bool {
    screen.lines().any(is_write_in_prompt_line)
}

pub(crate) fn is_modal_cancel_footer(trimmed: &str) -> bool {
    trimmed == "esc to cancel" || trimmed.starts_with("esc to cancel  ")
}

fn is_horizontal_rule_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let rule_chars = trimmed.chars().take_while(|&ch| ch == '─').count();
    if rule_chars == 0 {
        return false;
    }
    let rule_bytes = trimmed
        .char_indices()
        .nth(rule_chars)
        .map(|(index, _)| index)
        .unwrap_or(trimmed.len());
    let suffix = trimmed[rule_bytes..].trim_start();
    suffix.is_empty() || rule_chars >= 3
}

/// True when `line` is a highlighted `agy` numbered option row (`> 1. ...`,
/// `❯ 2. ...`, `▸ 3. Write-in...`) after stripping panel borders/padding.
fn is_highlighted_numbered_option_line(line: &str) -> bool {
    let rest = trim_right_edge(line).trim_start_matches(LEFT_EDGE);
    let mut chars = rest.chars();
    let Some(glyph) = chars.next() else {
        return false;
    };
    if !AGY_CURSOR_GLYPHS.contains(&glyph) || chars.next() != Some(' ') {
        return false;
    }
    let after_cursor = &rest[glyph.len_utf8() + 1..];
    let Some((digits, _)) = after_cursor.split_once(". ") else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<usize>().is_ok_and(|n| n >= 1)
}

/// True when `screen` has an active `agy` ask-question write-in editor at the
/// bottom interactive region (outside any bordered composer):
/// - Strictly after the last horizontal rule (so draft text inside a bordered
///   composer or old scrollback above a composer never matches),
/// - Shows a `Your answer:` line near the bottom (at most 8 non-empty lines
///   below it), AND
/// - Has evidence of a highlighted numbered option block (`> N. ...`) above
///   `Your answer:` in the same bottom dialog.
pub(crate) fn screen_has_active_write_in_dialog(screen: &str) -> bool {
    let lines: Vec<&str> = screen.lines().collect();
    let tail_start = lines
        .iter()
        .rposition(|line| is_horizontal_rule_line(line))
        .map_or(0, |idx| idx + 1);
    let tail = &lines[tail_start..];

    let Some(write_in_idx) = tail.iter().rposition(|line| is_write_in_prompt_line(line)) else {
        return false;
    };

    let trailing_non_empty = tail[write_in_idx + 1..]
        .iter()
        .filter(|line| !strip_panel_edges(line).is_empty())
        .count();
    if trailing_non_empty > 8 {
        return false;
    }

    let search_start = write_in_idx.saturating_sub(16);
    tail[search_start..write_in_idx]
        .iter()
        .any(|line| is_highlighted_numbered_option_line(line))
}

struct BackwardLineTokens<'a, I> {
    lines: I,
    cur_tokens: Option<std::iter::Rev<std::str::SplitWhitespace<'a>>>,
    peeked: Option<&'a str>,
    lines_consumed: usize,
    stopped: bool,
}

impl<'a, I: Iterator<Item = &'a str>> BackwardLineTokens<'a, I> {
    fn new(lines: I) -> Self {
        Self {
            lines,
            cur_tokens: None,
            peeked: None,
            lines_consumed: 0,
            stopped: false,
        }
    }

    fn next_token(&mut self) -> Option<&'a str> {
        if let Some(tok) = self.peeked.take() {
            return Some(tok);
        }
        if self.stopped {
            return None;
        }
        if let Some(tok) = self.cur_tokens.as_mut().and_then(Iterator::next) {
            return Some(tok);
        }
        let Some((first, rest)) = self.lines.next().and_then(|line| {
            let mut iter = line.split_whitespace().rev();
            iter.next().map(|tok| (tok, iter))
        }) else {
            self.stopped = true;
            self.cur_tokens = None;
            return None;
        };
        self.lines_consumed += 1;
        self.cur_tokens = Some(rest);
        Some(first)
    }

    fn peek(&mut self) -> Option<&'a str> {
        if self.peeked.is_none() {
            self.peeked = self.next_token();
        }
        self.peeked
    }

    fn consume_exact(&mut self, expected: &[&str]) -> bool {
        expected
            .iter()
            .rev()
            .all(|&want| self.next_token() == Some(want))
    }

    fn at_line_start(&mut self) -> bool {
        self.peeked.is_none()
            && self
                .cur_tokens
                .as_mut()
                .is_none_or(|iter| iter.next().is_none())
    }
}

/// True when `agy`'s `ProactiveFeedbackModel` survey banner is actively
/// occupying the bottom interactive region of `screen`.
///
/// Verified against `agy 1.5.26` (`third_party/jetski/cli/model/proactive_feedback.go`):
/// ```text
///  How's the CLI experience so far? Help us improve:
///  [1] Good  [2] Fine  [3] Bad  [0] Skip
/// ```
///
/// Matches the fixed banner tokens backward from the bottom without imposing a
/// physical-line cap (so narrow panes wrapping onto 7+ lines still match):
/// - Below `[0] Skip`, only blank lines and at most one `agy` ask-modal footer
///   line (`esc to cancel` / `esc to cancel  ...`) are allowed — never a normal
///   composer prompt (`>` / `❯`), `? for shortcuts`, divider rules (`───`), or
///   other conversation text.
/// - Prompt + optional subtitle + choices must span at least two contiguous
///   non-empty lines with no blank lines or unrelated tokens in between, and
///   `How's` must start its line.
pub(crate) fn screen_has_proactive_feedback_survey(screen: &str) -> bool {
    let mut rev_lines = screen
        .lines()
        .rev()
        .map(strip_panel_edges)
        .skip_while(|line| line.is_empty())
        .peekable();

    if rev_lines
        .peek()
        .is_some_and(|line| is_modal_cancel_footer(line))
    {
        rev_lines.next();
        while rev_lines.peek().is_some_and(|line| line.is_empty()) {
            rev_lines.next();
        }
    }

    let mut cursor = BackwardLineTokens::new(rev_lines);
    if !cursor.consume_exact(PROACTIVE_FEEDBACK_CHOICE_TOKENS) {
        return false;
    }
    if cursor.peek() == PROACTIVE_FEEDBACK_SUBTITLE_TOKENS.last().copied()
        && !cursor.consume_exact(PROACTIVE_FEEDBACK_SUBTITLE_TOKENS)
    {
        return false;
    }
    if !cursor.consume_exact(PROACTIVE_FEEDBACK_PROMPT_TOKENS) {
        return false;
    }
    cursor.at_line_start() && cursor.lines_consumed >= 2
}
