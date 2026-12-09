//! Shared Antigravity CLI (`agy`) screen-chrome recognition used by both
//! `detect` (lifecycle/composer observation) and `api::answer` (ask driver).
//!
//! Keeping these recognizers below both modules ensures lifecycle detection,
//! composer readiness checks, prompt survey dismissal, and the ask driver
//! agree on the exact same screen grammar.

/// Characters that may sit left of a panel's content: padding and box borders.
pub(crate) const LEFT_EDGE: [char; 5] = [' ', '│', '|', '┃', '║'];
/// Characters that may close a row on the right: panel borders and scrollbars.
pub(crate) const RIGHT_EDGE: [char; 12] =
    ['│', '|', '┃', '║', '█', '▐', '▌', '░', '▒', '▓', '╎', '┆'];
/// Cursor glyphs accepted for `agy`'s highlighted option row (`> ` by default).
const AGY_CURSOR_GLYPHS: [char; 3] = ['>', '❯', '▸'];

/// Fixed tokens of `agy`'s `ProactiveFeedbackModel` survey banner
/// (`third_party/jetski/cli/model/proactive_feedback.go`).
const PROACTIVE_FEEDBACK_PROMPT_TOKENS: &[&str] =
    &["How's", "the", "CLI", "experience", "so", "far?"];
const PROACTIVE_FEEDBACK_SUBTITLE_TOKENS: &[&str] = &["Help", "us", "improve:"];
const PROACTIVE_FEEDBACK_CHOICE_TOKENS: &[&str] =
    &["[1]", "Good", "[2]", "Fine", "[3]", "Bad", "[0]", "Skip"];

pub(crate) fn trim_right_edge(line: &str) -> &str {
    let mut line = line.trim_end();
    // Border plus scrollbar at most; more would start eating content text.
    for _ in 0..2 {
        match line.strip_suffix(RIGHT_EDGE) {
            Some(rest) => line = rest.trim_end(),
            None => break,
        }
    }
    line
}

pub(crate) fn strip_panel_edges(line: &str) -> &str {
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

/// Returns the character width of a pure horizontal box-drawing rule (`───...`,
/// at least 3 `'─'` characters and no other non-whitespace text). Rejects
/// prose or divider-prefixed lines like `"─── details"`.
pub(crate) fn pure_horizontal_rule_width(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch != '─' {
            return None;
        }
        count += 1;
    }
    (count >= 3).then_some(count)
}

pub(crate) fn is_pure_horizontal_rule(line: &str) -> bool {
    pure_horizontal_rule_width(line).is_some()
}

/// Byte offset of `agy`'s composer prompt glyph (`> ` or `>` at column 0..=2).
pub(crate) fn agy_composer_prompt_glyph_byte(line: &str) -> Option<usize> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 2 {
        return None;
    }
    let rest = &line[leading_spaces..];
    let after_glyph = rest.strip_prefix('>')?;
    if after_glyph.is_empty() || after_glyph.starts_with(' ') || after_glyph.starts_with('\u{a0}') {
        Some(leading_spaces)
    } else {
        None
    }
}

/// True when the non-empty lines below an `agy` composer bottom border contain
/// active `@` file/attachment or slash completion picker chrome.
pub(crate) fn agy_tail_has_completion_dropdown(tail_non_empty: &[&str]) -> bool {
    let recent: Vec<String> = tail_non_empty
        .iter()
        .rev()
        .take(3)
        .map(|line| line.to_lowercase())
        .collect();
    if recent.iter().any(|lower| {
        (lower.contains("navigate")
            && lower.contains("enter select")
            && lower.contains("tab complete"))
            || lower.contains("fetching matches for")
            || lower.trim() == "esc cancel"
    }) {
        return true;
    }
    let joined = recent
        .iter()
        .rev()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    joined.contains("navigate")
        && joined.contains("enter select")
        && joined.contains("tab complete")
}

/// True when `screen` currently displays an active `agy` attachment/completion
/// picker below the composer. Used by `classify_agy_post_survey_screen` to
/// avoid firing automated paste+Enter into an open picker while keeping draft
/// observation intact for `--wait`.
pub(crate) fn screen_has_active_completion_picker(screen: &str) -> bool {
    let lines: Vec<&str> = screen.lines().collect();
    let tail_start = lines
        .iter()
        .rposition(|line| is_pure_horizontal_rule(line))
        .map_or(0, |idx| idx + 1);
    let tail_non_empty: Vec<&str> = lines[tail_start..]
        .iter()
        .copied()
        .filter(|line| !line.trim().is_empty())
        .collect();
    tail_non_empty.len() <= 20 && agy_tail_has_completion_dropdown(&tail_non_empty)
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

fn slice_has_write_in_option_pair(lines: &[&str]) -> bool {
    let Some(write_in_idx) = lines.iter().rposition(|line| is_write_in_prompt_line(line)) else {
        return false;
    };
    let search_start = write_in_idx.saturating_sub(16);
    lines[search_start..write_in_idx]
        .iter()
        .any(|line| is_highlighted_numbered_option_line(line))
}

/// Locate genuine bordered `agy` composer bounds `(top_rule, bottom_rule)` at
/// the bottom of `lines`: paired pure horizontal rules enclosing a `> ` prompt
/// row (never an option-block header `> N. ...`), followed only by a composer
/// footer or completion dropdown (never a write-in dialog below `bottom_rule`).
fn bottom_genuine_composer_bounds(lines: &[&str]) -> Option<(usize, usize)> {
    let rules: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| is_pure_horizontal_rule(line).then_some(idx))
        .collect();
    if rules.len() < 2 {
        return None;
    }
    let last_rule = *rules.last()?;
    let tail_non_empty: Vec<&str> = lines[last_rule + 1..]
        .iter()
        .copied()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if tail_non_empty
        .iter()
        .any(|line| is_write_in_prompt_line(line) || is_highlighted_numbered_option_line(line))
    {
        return None;
    }
    let tail_is_footer = tail_non_empty.len() <= 4;
    let tail_is_dropdown =
        tail_non_empty.len() <= 20 && agy_tail_has_completion_dropdown(&tail_non_empty);
    if !tail_is_footer && !tail_is_dropdown {
        return None;
    }

    let first_bottom_idx = if rules.len() >= 3
        && tail_is_footer
        && !slice_has_write_in_option_pair(&lines[rules[rules.len() - 2] + 1..last_rule])
    {
        rules.len() - 2
    } else {
        rules.len() - 1
    };
    for bottom_idx in (first_bottom_idx..rules.len()).rev() {
        let bottom_rule = rules[bottom_idx];
        for top_idx in (0..bottom_idx).rev() {
            let top_rule = rules[top_idx];
            if top_rule + 1 >= bottom_rule {
                continue;
            }
            if agy_composer_prompt_glyph_byte(lines[top_rule + 1]).is_none()
                || is_highlighted_numbered_option_line(lines[top_rule + 1])
            {
                continue;
            }
            // When crossing an internal pure rule, do not mistake a scrollback
            // composer above + a pure rule typed inside a write-in answer below
            // for one giant composer box.
            if top_idx + 1 < bottom_idx {
                let inner_rule = rules[bottom_idx - 1];
                if slice_has_write_in_option_pair(&lines[inner_rule + 1..bottom_rule]) {
                    continue;
                }
            }
            return Some((top_rule, bottom_rule));
        }
    }
    None
}

/// True when `screen` has an active `agy` ask-question write-in editor at the
/// bottom interactive region (outside any genuine bordered composer):
/// - No genuine bordered composer occupies the bottom of `screen` (so draft
///   text inside a bordered composer or old scrollback above a composer never
///   matches),
/// - Shows a `Your answer:` line near the bottom (at most 8 non-empty lines
///   below it, even when wrapped answer lines start with `─── details`), AND
/// - Has a highlighted numbered option row (`> N. ...`) above `Your answer:`
///   without crossing a pure horizontal rule.
pub(crate) fn screen_has_active_write_in_dialog(screen: &str) -> bool {
    let lines: Vec<&str> = screen.lines().collect();
    if bottom_genuine_composer_bounds(&lines).is_some() {
        return false;
    }

    let Some(write_in_idx) = lines.iter().rposition(|line| is_write_in_prompt_line(line)) else {
        return false;
    };

    let trailing_non_empty = lines[write_in_idx + 1..]
        .iter()
        .filter(|line| !strip_panel_edges(line).is_empty())
        .count();
    if trailing_non_empty > 8 {
        return false;
    }

    let search_start = write_in_idx.saturating_sub(16);
    for line in lines[search_start..write_in_idx].iter().rev() {
        if is_pure_horizontal_rule(line) {
            break;
        }
        if is_highlighted_numbered_option_line(line) {
            return true;
        }
    }
    false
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
