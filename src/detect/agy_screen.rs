//! Shared Antigravity CLI (`agy`) screen-chrome recognition used by both
//! `detect` (lifecycle/composer observation) and `api::answer` (ask driver).
//!
//! Keeping these recognizers below both modules ensures lifecycle detection,
//! composer readiness checks, prompt survey dismissal, and the ask driver
//! agree on the exact same screen grammar.

use crate::detect::screen_chrome::{
    is_pure_horizontal_rule, pure_horizontal_rule_width, strip_panel_edges, trim_right_edge,
    LEFT_EDGE,
};

/// Cursor glyphs accepted for `agy`'s highlighted option row (`> ` by default).
const AGY_CURSOR_GLYPHS: [char; 3] = ['>', '❯', '▸'];

/// Fixed tokens of `agy`'s `ProactiveFeedbackModel` survey banner
/// (`third_party/jetski/cli/model/proactive_feedback.go`).
const PROACTIVE_FEEDBACK_PROMPT_TOKENS: &[&str] =
    &["How's", "the", "CLI", "experience", "so", "far?"];
const PROACTIVE_FEEDBACK_SUBTITLE_TOKENS: &[&str] = &["Help", "us", "improve:"];
const PROACTIVE_FEEDBACK_CHOICE_TOKENS: &[&str] =
    &["[1]", "Good", "[2]", "Fine", "[3]", "Bad", "[0]", "Skip"];

/// Shared bounds of a bordered `agy` composer box located by
/// [`agy_composer_box_bounds`], used by both composer observation (`manifest`)
/// and write-in readiness/veto checks (`agy_screen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AgyComposerBounds {
    pub(crate) start_row: usize,
    pub(crate) end_row: usize,
    pub(crate) prompt_glyph_byte: usize,
    pub(crate) top_rule_width: usize,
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
/// verified completion-picker navigation controls (`Navigate` + `enter Select`
/// + `tab Complete`), as opposed to a bare loading substring or modal footer.
fn agy_tail_has_completion_picker_controls(tail_non_empty: &[&str]) -> bool {
    if tail_non_empty
        .iter()
        .any(|line| is_modal_cancel_footer(strip_panel_edges(line)))
    {
        return false;
    }
    let recent: Vec<String> = tail_non_empty
        .iter()
        .rev()
        .take(3)
        .filter(|line| agy_composer_prompt_glyph_byte(line).is_none())
        .map(|line| line.to_lowercase())
        .collect();
    if recent.iter().any(|lower| {
        lower.contains("navigate")
            && lower.contains("enter select")
            && lower.contains("tab complete")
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

/// True when the non-empty lines below an `agy` composer bottom border contain
/// active `@` file/attachment or slash completion picker chrome (including its
/// transient loading state).
pub(crate) fn agy_tail_has_completion_dropdown(tail_non_empty: &[&str]) -> bool {
    if agy_tail_has_completion_picker_controls(tail_non_empty) {
        return true;
    }
    let recent: Vec<String> = tail_non_empty
        .iter()
        .rev()
        .take(3)
        .map(|line| line.to_lowercase())
        .collect();
    recent
        .iter()
        .any(|lower| lower.contains("fetching matches for") || lower.trim() == "esc cancel")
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

/// True when any `Your answer:` line inside `lines` is preceded (within 16
/// lines without crossing a pure horizontal rule) by a highlighted numbered
/// option row (`> N. ...`).
fn slice_has_write_in_option_pair(lines: &[&str]) -> bool {
    lines.iter().enumerate().any(|(write_in_idx, line)| {
        if !is_write_in_prompt_line(line) {
            return false;
        }
        let search_start = write_in_idx.saturating_sub(16);
        for above in lines[search_start..write_in_idx].iter().rev() {
            if is_pure_horizontal_rule(above) {
                break;
            }
            if is_highlighted_numbered_option_line(above) {
                return true;
            }
        }
        false
    })
}

/// True when `rest` is a valid non-empty prefix of `HH:MM:SS]` with valid
/// 24-hour clock digit ranges (`00..=23`, `00..=59`, `00..=59`), including
/// partial digit prefixes (e.g. `07:5` valid, `07:6` invalid, `24` invalid).
fn is_valid_clock_prefix_bytes(rest: &[u8]) -> bool {
    if rest.is_empty() || rest.len() > 9 {
        return false;
    }
    for (idx, &b) in rest.iter().enumerate() {
        let valid = match idx {
            0 => matches!(b, b'0'..=b'2'),
            1 => {
                if rest[0] == b'2' {
                    matches!(b, b'0'..=b'3')
                } else {
                    b.is_ascii_digit()
                }
            }
            2 | 5 => b == b':',
            3 | 6 => matches!(b, b'0'..=b'5'),
            4 | 7 => b.is_ascii_digit(),
            8 => b == b']',
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    true
}

fn has_bracketed_clock_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .windows(10)
        .any(|w| w[0] == b'[' && is_valid_clock_prefix_bytes(&w[1..10]))
}

fn line_reaches_clipped_right_edge(line: &str, rule_width: usize) -> bool {
    let line_width = unicode_width::UnicodeWidthStr::width(line.trim_end());
    line_width <= rule_width && line_width + 1 >= rule_width
}

/// True when `line` shows a narrow-pane clipped `[HH:MM:SS]` clock timestamp
/// prefix such as `● [07:44:5…`, `● [07:44…`, or hard-clipped `● [07:44:5`
/// right up to `rule_width`. Rejects unclipped wide-pane draft fragments like
/// bare `● [07` on a 70-column pane and impossible clock digits like `● [29:9…`.
fn starts_with_clipped_clock_timestamp(line: &str, after_marker: &str, rule_width: usize) -> bool {
    if rule_width > 20 {
        return false;
    }
    if !line_reaches_clipped_right_edge(line, rule_width) {
        return false;
    }
    let Some(rest) = after_marker.strip_prefix('[') else {
        return false;
    };
    let rest = rest
        .strip_suffix("...")
        .or_else(|| rest.strip_suffix('…'))
        .unwrap_or(rest);
    if rest.len() < 2 {
        return false;
    }
    is_valid_clock_prefix_bytes(rest.as_bytes())
}

fn is_clipped_narrow_tray_status(line: &str, after_marker: &str, rule_width: usize) -> bool {
    // Only treat an ellipsis-terminated status prefix as clipped narrow tray
    // chrome when it fills the entire `rule_width` so the next character of
    // the word could NOT fit before the ellipsis (never misclassify literal
    // draft text like `   ● work…` with spare columns inside a 12-col box).
    let line_width = unicode_width::UnicodeWidthStr::width(line.trim_end());
    if rule_width > 24 || line_width != rule_width {
        return false;
    }
    let Some(prefix) = after_marker
        .strip_suffix("...")
        .or_else(|| after_marker.strip_suffix('…'))
        .map(str::trim_end)
    else {
        return false;
    };
    let lower = prefix.to_lowercase();
    if lower.len() < 3 {
        return false;
    }
    const TRAY_STATUS_WORDS: &[&str] = &[
        "running",
        "working",
        "completed",
        "failed",
        "queued",
        "pending",
        "subagent",
        "task",
    ];
    if TRAY_STATUS_WORDS
        .iter()
        .any(|word| lower.len() < word.len() && word.starts_with(&lower))
    {
        return true;
    }
    // Clipped count header like `· 2 task…` or `· 1 suba…`.
    if let Some((digits, word)) = lower.split_once(' ') {
        return !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !word.is_empty()
            && ((word.len() < "tasks".len() && "tasks".starts_with(word))
                || (word.len() < "subagents".len() && "subagents".starts_with(word)));
    }
    false
}

fn agy_line_is_task_tray_item(line: &str, rule_width: usize) -> bool {
    let trimmed = line.trim();
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    let has_marker = matches!(
        first,
        '●' | '○' | '◉' | '✓' | '✔' | '✗' | '✘' | '·' | '\u{2801}'..='\u{28FF}'
    );
    if !has_marker {
        return false;
    }
    let after_marker = trimmed[first.len_utf8()..].trim_start();
    let lower = trimmed.to_lowercase();
    lower.contains("running")
        || lower.contains("working")
        || lower.contains("done")
        || lower.contains("completed")
        || lower.contains("failed")
        || lower.contains("queued")
        || lower.contains("pending")
        || lower.contains("task")
        || lower.contains("subagent")
        || has_bracketed_clock_timestamp(trimmed)
        || starts_with_clipped_clock_timestamp(line, after_marker, rule_width)
        || is_clipped_narrow_tray_status(line, after_marker, rule_width)
}

fn agy_line_is_task_tray_overflow(line: &str) -> bool {
    let trimmed = line.trim();
    (trimmed.starts_with('↓') || trimmed.starts_with('↑') || trimmed.starts_with("..."))
        && trimmed.to_lowercase().contains("more")
}

fn agy_slice_is_task_tray(slice: &[&str], rule_width: usize) -> bool {
    if !(1..=8).contains(&slice.len()) {
        return false;
    }
    if agy_composer_prompt_glyph_byte(slice[0]).is_some() {
        return false;
    }
    let mut saw_item = false;
    for line in slice {
        if line.trim().is_empty() {
            continue;
        }
        if agy_line_is_task_tray_item(line, rule_width) {
            saw_item = true;
        } else if !agy_line_is_task_tray_overflow(line) {
            return false;
        }
    }
    saw_item
}

fn agy_tail_has_normal_shortcuts_footer(tail_non_empty: &[&str]) -> bool {
    !tail_non_empty
        .iter()
        .any(|line| is_modal_cancel_footer(strip_panel_edges(line)))
        && tail_non_empty.iter().any(|line| {
            let trimmed = strip_panel_edges(line).to_lowercase();
            trimmed == "? for shortcuts"
                || trimmed.starts_with("? for shortcuts ")
                || trimmed.starts_with("? for shortcuts\t")
        })
}

fn agy_tail_is_pure_working_footer(tail_non_empty: &[&str]) -> bool {
    tail_non_empty.len() == 1 && is_modal_cancel_footer(strip_panel_edges(tail_non_empty[0]))
}

/// Single shared bordered `agy` composer-bounds parser used by BOTH composer
/// observation (`manifest::agy_composer_rows`) and write-in readiness/veto
/// (`screen_has_active_write_in_dialog`).
///
/// Locates paired pure horizontal rules at the bottom of `lines` enclosing a
/// `> ` prompt row, accounting for an optional active-items task tray below
/// the composer, letting verified completion-picker chrome disambiguate
/// numbered picker items below the bottom border, and requiring independent
/// dialog evidence outside a normal shortcuts composer before rejecting a
/// numbered prompt or quoted write-in dialog.
pub(crate) fn agy_composer_box_bounds(
    lines: &[&str],
    visible_cursor_row: Option<usize>,
) -> Option<AgyComposerBounds> {
    let rules: Vec<(usize, usize)> = lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| pure_horizontal_rule_width(line).map(|width| (idx, width)))
        .collect();
    if rules.len() < 2 {
        return None;
    }

    let (last_rule, _) = *rules.last()?;
    let tail_non_empty: Vec<&str> = lines[last_rule + 1..]
        .iter()
        .copied()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let tail_is_footer = tail_non_empty.len() <= 4;
    let tail_has_picker_controls =
        tail_non_empty.len() <= 20 && agy_tail_has_completion_picker_controls(&tail_non_empty);
    let tail_is_dropdown =
        tail_non_empty.len() <= 20 && agy_tail_has_completion_dropdown(&tail_non_empty);
    if !tail_is_footer && !tail_is_dropdown {
        return None;
    }
    // A write-in option pair (`> N. ...` + `Your answer:`) below the bottom
    // border is ALWAYS an active write-in dialog. A lone highlighted option or
    // `Your answer:` filename below the bottom border is only exempt when
    // verified completion-picker controls (`Navigate / Enter Select / Tab
    // Complete`, never a bare loading substring) occupy the tail.
    if slice_has_write_in_option_pair(&tail_non_empty)
        || (!tail_has_picker_controls
            && tail_non_empty.iter().any(|line| {
                is_write_in_prompt_line(line) || is_highlighted_numbered_option_line(line)
            }))
    {
        return None;
    }
    let has_shortcuts_footer =
        tail_is_footer && agy_tail_has_normal_shortcuts_footer(&tail_non_empty);
    let has_pure_working_footer =
        tail_is_footer && agy_tail_is_pure_working_footer(&tail_non_empty);

    // When agy renders its active-items tray between horizontal rules directly
    // below the composer (`───\n> ...\n───\n  ● [...] running\n───\n? for shortcuts`),
    // recognize the tray by its actual task/subagent markers (while verifying
    // the cursor is not editing inside it), then anchor the composer's bottom
    // border immediately above the tray.
    let composer_bottom_idx = if rules.len() >= 3 && tail_is_footer {
        let (tray_top, tray_rule_width) = rules[rules.len() - 2];
        let tray_end = last_rule;
        let cursor_in_tray = visible_cursor_row.is_some_and(|row| row > tray_top && row < tray_end);
        if !cursor_in_tray
            && agy_slice_is_task_tray(&lines[tray_top + 1..tray_end], tray_rule_width)
        {
            rules.len() - 2
        } else {
            rules.len() - 1
        }
    } else {
        rules.len() - 1
    };

    let (composer_bottom, _) = rules[composer_bottom_idx];

    for top_idx in (0..composer_bottom_idx).rev() {
        let (top_rule, top_rule_width) = rules[top_idx];
        if top_rule + 1 >= composer_bottom {
            continue;
        }
        let Some(prompt_glyph_byte) = agy_composer_prompt_glyph_byte(lines[top_rule + 1]) else {
            continue;
        };
        let crossed_internal_rule = top_idx + 1 < composer_bottom_idx;
        // Require independent modal evidence OUTSIDE a genuine bordered draft
        // before treating quoted `> N. Write-in...` + `Your answer:` text as a
        // write-in modal:
        // - With `? for shortcuts`: never a modal.
        // - With `esc to cancel` (working footer): only reject if the candidate
        //   itself starts on a highlighted numbered option (e.g. an active
        //   write-in dialog whose answer contains two horizontal rules) or if
        //   the write-in pair sits AFTER an internal divider (outside an upper
        //   scrollback box). A divider inside a genuine working draft below the
        //   quoted text is NOT independent modal evidence.
        // - With non-standard/modal footer (and without verified picker
        //   controls): any write-in option pair rejects.
        let modal_pair_veto = if has_shortcuts_footer {
            false
        } else if has_pure_working_footer {
            (is_highlighted_numbered_option_line(lines[top_rule + 1])
                && slice_has_write_in_option_pair(&lines[top_rule + 1..composer_bottom]))
                || (crossed_internal_rule
                    && slice_has_write_in_option_pair(
                        &lines[rules[top_idx + 1].0 + 1..composer_bottom],
                    ))
        } else {
            !tail_has_picker_controls
                && slice_has_write_in_option_pair(&lines[top_rule + 1..composer_bottom])
        };
        if modal_pair_veto {
            continue;
        }
        if crossed_internal_rule {
            if let Some(cursor_row) = visible_cursor_row {
                if cursor_row <= top_rule || cursor_row >= composer_bottom {
                    continue;
                }
            } else {
                let box_rows = composer_bottom.saturating_sub(top_rule + 1);
                if box_rows > 24
                    || lines[top_rule + 1..composer_bottom].iter().any(|line| {
                        let lower = line.trim().to_lowercase();
                        lower.starts_with("? for shortcuts") || lower.starts_with("esc to cancel")
                    })
                {
                    continue;
                }
            }
        }
        return Some(AgyComposerBounds {
            start_row: top_rule + 1,
            end_row: composer_bottom,
            prompt_glyph_byte,
            top_rule_width,
        });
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
    if agy_composer_box_bounds(&lines, None).is_some() {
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
    proactive_feedback_survey(screen).is_some()
}

struct SurveyBanner {
    /// Screen lines above the banner.
    lines_above: usize,
    cancel_footer: bool,
}

fn proactive_feedback_survey(screen: &str) -> Option<SurveyBanner> {
    let mut lines_left = screen.lines().count();
    let mut rev_lines = screen.lines().rev().map(strip_panel_edges).peekable();
    let skip_blank = |rev_lines: &mut std::iter::Peekable<_>, lines_left: &mut usize| {
        while rev_lines.next_if(|line: &&str| line.is_empty()).is_some() {
            *lines_left -= 1;
        }
    };
    skip_blank(&mut rev_lines, &mut lines_left);
    let cancel_footer = rev_lines
        .next_if(|line| is_modal_cancel_footer(line))
        .is_some();
    if cancel_footer {
        lines_left -= 1;
        skip_blank(&mut rev_lines, &mut lines_left);
    }

    let mut cursor = BackwardLineTokens::new(rev_lines);
    if !cursor.consume_exact(PROACTIVE_FEEDBACK_CHOICE_TOKENS) {
        return None;
    }
    if cursor.peek() == PROACTIVE_FEEDBACK_SUBTITLE_TOKENS.last().copied()
        && !cursor.consume_exact(PROACTIVE_FEEDBACK_SUBTITLE_TOKENS)
    {
        return None;
    }
    if !cursor.consume_exact(PROACTIVE_FEEDBACK_PROMPT_TOKENS) {
        return None;
    }
    (cursor.at_line_start() && cursor.lines_consumed >= 2).then(|| SurveyBanner {
        lines_above: lines_left - cursor.lines_consumed,
        cancel_footer,
    })
}

/// How far above the survey its question can start. Older rows are scrollback.
const SURVEY_QUESTION_LINES: usize = 40;

/// What a survey with an `esc to cancel` footer below it is covering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SurveyActivity {
    /// A question waits for an answer.
    OpenQuestion,
    /// No question, or an answered one with output below it.
    Running,
    /// A question that cannot be read reliably.
    Unclear,
}

/// The survey hides the options of an open question but keeps the question row:
/// `? <question>` or `Question <k>/<n>: <question>` in the first column. Once
/// answered, a `> <answer>` row follows it. agy's own prose is indented.
///
/// `None` without a survey or without the `esc to cancel` footer.
pub(crate) fn survey_activity(screen: &str) -> Option<SurveyActivity> {
    let banner = proactive_feedback_survey(screen).filter(|banner| banner.cancel_footer)?;
    let above = || {
        screen
            .lines()
            .take(banner.lines_above)
            .skip(banner.lines_above.saturating_sub(SURVEY_QUESTION_LINES))
            .map(strip_left_panel_edge)
    };
    let Some(question) = above()
        .enumerate()
        .filter(|(_, line)| is_question_row(line))
        .map(|(index, _)| index)
        .last()
    else {
        return Some(SurveyActivity::Running);
    };

    let below = || above().skip(question + 1);
    let numbered = |line: &str| {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && line[digits..].starts_with(". ")
    };
    // `> 1. Yes` is the highlighted row of an open list only next to other rows.
    let open_list = below().any(|line| line.starts_with("  ") && numbered(line.trim_start()));
    let mut answered = false;
    for line in below() {
        let line = line.trim_end();
        if answered {
            if !line.is_empty() {
                return Some(SurveyActivity::Running);
            }
        } else if let Some(row) = line.strip_prefix("> ").or(line.strip_prefix("▸ ")) {
            if !(open_list && numbered(row)) {
                answered = true;
            }
        } else if line.starts_with(['●', '○', '▸', '─', '>']) {
            return Some(SurveyActivity::Unclear);
        }
    }
    Some(if answered {
        // Either just answered or a question that wrapped onto a `> ` row.
        SurveyActivity::Unclear
    } else {
        SurveyActivity::OpenQuestion
    })
}

fn strip_left_panel_edge(line: &str) -> &str {
    line.strip_prefix(['│', '┃'])
        .map_or(line, |rest| rest.strip_prefix(' ').unwrap_or(rest))
}

fn is_question_row(line: &str) -> bool {
    if let Some(question) = line.strip_prefix("? ") {
        // agy's idle footer can stay behind in the scrollback.
        let footer = question
            .strip_prefix("for shortcuts")
            .is_some_and(|rest| rest.trim_end().is_empty() || rest.starts_with("  "));
        return !footer && !question.trim().is_empty();
    }
    line.strip_prefix("Question ")
        .and_then(|rest| rest.split_once(": "))
        .and_then(|(position, _)| position.split_once('/'))
        .is_some_and(|(k, n)| k.parse::<u16>().is_ok() && n.parse::<u16>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::{survey_activity, SurveyActivity};

    #[test]
    fn survey_activity_tells_open_answered_and_unreadable_questions_apart() {
        use SurveyActivity::{OpenQuestion, Running, Unclear};
        const BANNER: &str = " How's the CLI experience so far? Help us improve:\n \
             [1] Good  [2] Fine  [3] Bad  [0] Skip\n";
        const NARROW: &str = " How's the CLI\n experience so far?\n Help us improve:\n \
             [1] Good  [2] Fine\n [3] Bad  [0] Skip\n";
        let old_question = format!("? Merge?\n{}", "  output\n".repeat(45));

        for banner in [BANNER, NARROW] {
            for (above, expected) in [
                ("● Ran 2 commands\n  ? indented prose\n", Running),
                ("? for shortcuts    accept-edits\n\n  Merging.\n", Running),
                ("? Merge them?\n> Yes\n\n  Merging.\n", Running),
                (
                    "? Merge them?\n> 1. merge 2. deploy\n\n  Merging.\n",
                    Running,
                ),
                (&old_question, Running),
                ("? Merge them?\n  All four?\n", OpenQuestion),
                ("? Merge all\nfour PRs?\n", OpenQuestion),
                ("? for shared state, which store?\n", OpenQuestion),
                ("Question 1/2: Merge?\n> 1. Yes\n  2. No\n", OpenQuestion),
                ("? First?\n> Yes\n\n? Second?\n", OpenQuestion),
                ("│ ? Merge them?\n", OpenQuestion),
                ("? Which applies when x\n> 5 and y is unset?\n", Unclear),
                ("? Which mark?\n● one\n", Unclear),
            ] {
                let screen = format!("{above}\n{banner}\nesc to cancel      accept-edits\n");
                assert_eq!(survey_activity(&screen), Some(expected), "{screen}");
            }
        }

        let idle = format!("? Merge them?\n\n{BANNER}\n? for shortcuts    accept-edits\n");
        assert_eq!(survey_activity(&idle), None);
        assert_eq!(survey_activity("? Merge them?\n\nesc to cancel\n"), None);
    }
}
