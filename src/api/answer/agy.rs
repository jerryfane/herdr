//! Reads Antigravity CLI's (`agy`) `AskQuestionModel` off a pane screen and
//! drives it with verified keystrokes.
//!
//! Verified against `/root/.local/bin/agy` (`third_party/jetski/cli/model/ask_question.go`):
//! - Header for multi-question asks: `Question <k>/<n>: <question>`
//! - Highlighted row prefix: `> ` (unhighlighted: `  `)
//! - 1-indexed rows:
//!   - Single-select: `1. <option>` (or `1. ✓ <option>` if previously answered)
//!   - Multi-select:  `1. [ ] <option>` / `1. [x] <option>`
//!   - Trailing row:  `<len+1>. Write-in...`
//!   - An option wider than the pane is word-wrapped onto following lines that
//!     start at column 0 (no row indent), e.g. at 100 columns:
//!     `> 1. (Recommended) Both: Hands-free Fuel Wallet (… true 1-click` then
//!     `Start/Stop Mining with zero popups + Withdraw button) AND 1-block Xverse mode`
//! - Active write-in editor displays `Your answer:` below the list.
//! - Keys:
//!   - `up` / `down`: move cursor (clamped at `0..=options.len()`, no wrap)
//!   - `space`: toggle checkbox on highlighted option (`multi` only, `cursor < options.len()`)
//!   - `enter`: on `Write-in...` opens editor; in editor saves write-in and advances/submits;
//!     otherwise commits single-select choice or multi-select checkboxes and advances/submits
//!   - `escape`: in editor exits editor; otherwise skips the current question (`A<k>: User Skipped`)
//!     and advances to the next question or submits on the last question.

use std::collections::BTreeMap;

use crate::agent_transcript::agy::{agy_ask_form, agy_form_drivable};
use crate::api::schema::{AskFormValue, AskQuestion, ErrorBody};

use super::form::{Action, FormPane};
use super::selector::{trim_right_edge, LEFT_EDGE, SETTLE_POLLS};

/// Cursor glyphs accepted for `agy`'s highlighted option row (`> ` by default).
const AGY_CURSOR_GLYPHS: [char; 3] = ['>', '❯', '▸'];

/// Target answer for one `agy` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuestionTarget {
    /// 0-based indices into `question.options`, sorted ascending.
    pub(crate) checked: Vec<usize>,
    /// Optional single-line write-in ("Other") text.
    pub(crate) other: Option<String>,
}

/// Validated plan for answering all questions of an `agy` `ask_question` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgyPlan {
    pub(crate) targets: Vec<QuestionTarget>,
    /// Expected `(1-based question number, formatted answer text)` pairs as
    /// `agy` writes them (`A<n>: <comma-space joined selections/write-in>`).
    pub(crate) expected: Vec<(usize, String)>,
}

/// Visible state of one `agy` question on screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgyQuestionView {
    /// Highlighted row index (`0..options.len()` for options, `options.len()` for Write-in).
    pub(crate) highlighted: usize,
    /// Checkbox state per option (`options.len()` entries; all `false` for single-select).
    pub(crate) checked: Vec<bool>,
    /// True when the `Your answer:` write-in editor is currently focused.
    pub(crate) write_in_focused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgyScreenError {
    NotFound,
    Ambiguous,
    /// The rows match the options, but they would also match them in another
    /// order (wrapped or cut-short labels look alike), so a row cannot be trusted.
    UnclearOrder,
    WrongQuestion {
        found: usize,
        expected: usize,
    },
}

fn invalid(name: &str, reason: impl std::fmt::Display) -> ErrorBody {
    ErrorBody {
        code: "ask_form_invalid".into(),
        message: format!("{name}: {reason}"),
    }
}

fn ui_error(message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        code: "ask_ui_not_found".into(),
        message: message.into(),
    }
}

fn screen_error_body(err: &AgyScreenError, total_q: usize) -> ErrorBody {
    match err {
        AgyScreenError::NotFound => ui_error(
            "could not find the ask dialog on screen; answer in the terminal",
        ),
        AgyScreenError::Ambiguous => ui_error(
            "more than one matching ask dialog appeared on screen; answer in the terminal",
        ),
        AgyScreenError::UnclearOrder => ui_error(
            "the ask options on screen look alike, so herdr cannot tell which row is which; answer in the terminal",
        ),
        AgyScreenError::WrongQuestion { found, expected } => ui_error(format!(
            "the ask dialog is on question {found}/{total_q} instead of {expected}/{total_q}; answer in the terminal"
        )),
    }
}

/// Validate `agent.answer_form` values against `questions` and compute the
/// driving plan + expected confirmation strings.
pub(crate) fn plan_form(
    questions: &[AskQuestion],
    values: &BTreeMap<String, AskFormValue>,
) -> Result<AgyPlan, ErrorBody> {
    if !agy_form_drivable(questions) {
        return Err(ErrorBody {
            code: "ask_unsupported".into(),
            message: "this ask cannot be driven from the app; answer in the terminal".into(),
        });
    }
    let form = agy_ask_form(questions);
    for name in values.keys() {
        if !form.fields.iter().any(|field| field.name == *name) {
            return Err(invalid(name, "unknown field"));
        }
    }

    let mut targets = Vec::with_capacity(questions.len());
    let mut expected = Vec::with_capacity(questions.len());

    for (idx, (question, field)) in questions.iter().zip(&form.fields).enumerate() {
        let name = &field.name;
        let target = match values.get(name) {
            None => {
                let default_checked: Vec<usize> = field
                    .options
                    .iter()
                    .enumerate()
                    .filter_map(|(opt_idx, opt)| opt.checked.then_some(opt_idx))
                    .collect();
                if default_checked.is_empty() {
                    return Err(invalid(name, "choose one option or Other"));
                }
                QuestionTarget {
                    checked: default_checked,
                    other: None,
                }
            }
            Some(value) => {
                if value.text.is_some() {
                    return Err(invalid(
                        name,
                        "a choice field takes options or other, not text",
                    ));
                }
                let mut checked = Vec::new();
                for raw in value.options.as_deref().unwrap_or_default() {
                    let Some(pos) = question.options.iter().position(|opt| opt == raw) else {
                        return Err(invalid(name, format!("unknown option {raw:?}")));
                    };
                    if !checked.contains(&pos) {
                        checked.push(pos);
                    }
                }
                checked.sort_unstable();
                let other = match value.other.as_deref().map(str::trim) {
                    Some("") | None => None,
                    Some(text) if text.chars().any(char::is_control) => {
                        return Err(invalid(name, "Other takes a single line of plain text"));
                    }
                    Some(text) => Some(text.to_owned()),
                };
                if question.multi {
                    if checked.is_empty() && other.is_none() {
                        return Err(invalid(name, "choose at least one option or Other"));
                    }
                } else {
                    match (checked.len(), &other) {
                        (0, None) => return Err(invalid(name, "choose one option or Other")),
                        (0, Some(_)) | (1, None) => {}
                        (1, Some(_)) => {
                            return Err(invalid(name, "choose one option or Other, not both"))
                        }
                        _ => return Err(invalid(name, "choose only one option")),
                    }
                }
                QuestionTarget { checked, other }
            }
        };

        let mut parts: Vec<String> = target
            .checked
            .iter()
            .map(|&opt_idx| question.options[opt_idx].clone())
            .collect();
        if let Some(other) = &target.other {
            parts.push(other.clone());
        }
        expected.push((idx + 1, parts.join(", ")));
        targets.push(target);
    }

    Ok(AgyPlan { targets, expected })
}

/// Compare `agy`'s recorded `(question_number, answer)` pairs against the plan.
pub(crate) fn answers_match(expected: &[(usize, String)], recorded: &[(usize, String)]) -> bool {
    expected.len() == recorded.len()
        && expected
            .iter()
            .zip(recorded)
            .all(|((e_num, e_txt), (r_num, r_txt))| e_num == r_num && e_txt.trim() == r_txt.trim())
}

/// True when `screen` shows `agy`'s focused write-in input header (`Your answer:`).
pub(crate) fn screen_has_write_in_prompt(screen: &str) -> bool {
    screen.lines().any(|line| {
        let trimmed = trim_right_edge(line).trim_start_matches(LEFT_EDGE).trim();
        trimmed == "Your answer:" || trimmed.starts_with("Your answer:")
    })
}

/// Parse `Question <k>/<total>:` from `screen`, returning the 1-based `<k>` when
/// uniquely present for `total`.
fn visible_question_number(screen: &str, total: usize) -> Option<usize> {
    let suffix = format!("/{total}:");
    let mut found = None;
    for line in screen.lines() {
        let trimmed = trim_right_edge(line).trim_start_matches(LEFT_EDGE).trim();
        let Some(rest) = trimmed.strip_prefix("Question ") else {
            continue;
        };
        let Some((digits, _)) = rest.split_once(&suffix) else {
            continue;
        };
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(num) = digits.parse::<usize>() {
                if (1..=total).contains(&num) {
                    if found.is_some() && found != Some(num) {
                        return None;
                    }
                    found = Some(num);
                }
            }
        }
    }
    found
}

/// Locate `question` (at 0-based `question_idx` of `total_questions`) on `screen`.
pub(crate) fn locate_question(
    screen: &str,
    question_idx: usize,
    total_questions: usize,
    question: &AskQuestion,
) -> Result<AgyQuestionView, AgyScreenError> {
    let expected_num = question_idx + 1;
    if total_questions > 1 {
        match visible_question_number(screen, total_questions) {
            Some(found) if found != expected_num => {
                return Err(AgyScreenError::WrongQuestion {
                    found,
                    expected: expected_num,
                });
            }
            None => return Err(AgyScreenError::NotFound),
            Some(_) => {}
        }
    }

    let lines: Vec<&str> = screen.lines().map(trim_right_edge).collect();
    let expected_labels: Vec<String> = question.options.iter().map(|opt| normalize(opt)).collect();
    let total_rows = question.options.len() + 1;
    let write_in_focused = screen_has_write_in_prompt(screen);

    let mut found: Option<AgyQuestionView> = None;

    for (index, line) in lines.iter().enumerate() {
        let Some((edge, hi_row)) = parse_highlighted_row(line) else {
            continue;
        };
        if hi_row.number == 0 || hi_row.number > total_rows {
            continue;
        }
        let block = collect_block(&lines, index, edge, hi_row, total_rows);
        if block.rows.len() != total_rows {
            continue;
        }
        let mut valid = true;
        let mut checked = vec![false; question.options.len()];
        for (row_idx, row) in block.rows.iter().enumerate() {
            if row.number != row_idx + 1 {
                valid = false;
                break;
            }
            if row_idx < question.options.len() {
                if question.multi {
                    let Some(is_checked) = row.checked else {
                        valid = false;
                        break;
                    };
                    checked[row_idx] = is_checked;
                } else if row.checked.is_some() {
                    valid = false;
                    break;
                }
                if !row_shows_label(&row.label, &expected_labels[row_idx]) {
                    valid = false;
                    break;
                }
            } else {
                // Trailing Write-in row.
                if row.checked.is_some() || row.label.is_empty() {
                    valid = false;
                    break;
                }
            }
        }
        if !valid {
            continue;
        }
        if rows_fit_another_order(
            &block.rows[..question.options.len()],
            &expected_labels,
            &question.options,
        ) {
            return Err(AgyScreenError::UnclearOrder);
        }
        if found.is_some() {
            return Err(AgyScreenError::Ambiguous);
        }
        found = Some(AgyQuestionView {
            highlighted: block.highlighted,
            checked,
            write_in_focused,
        });
    }

    found.ok_or(AgyScreenError::NotFound)
}

#[derive(Debug, Clone)]
struct ParsedRow {
    number: usize,
    checked: Option<bool>,
    label: String,
}

struct ParsedBlock {
    rows: Vec<ParsedRow>,
    highlighted: usize,
}

fn parse_highlighted_row(line: &str) -> Option<(&str, ParsedRow)> {
    let rest = line.trim_start_matches(LEFT_EDGE);
    let edge = &line[..line.len() - rest.len()];
    let mut chars = rest.chars();
    let glyph = chars.next()?;
    if !AGY_CURSOR_GLYPHS.contains(&glyph) || chars.next() != Some(' ') {
        return None;
    }
    let after_cursor = &rest[glyph.len_utf8() + 1..];
    let row = parse_numbered_body(after_cursor)?;
    Some((edge, row))
}

enum SiblingLine<'a> {
    Row(ParsedRow),
    /// Text between rows: the wrapped tail of the row above it.
    Continuation(&'a str),
    End,
}

fn parse_sibling_row<'a>(line: &'a str, edge: &str) -> SiblingLine<'a> {
    if line.trim().is_empty() {
        return SiblingLine::End;
    }
    if let Some(row) = line
        .strip_prefix(edge)
        .and_then(|after_edge| after_edge.strip_prefix("  "))
        .and_then(parse_numbered_body)
    {
        return SiblingLine::Row(row);
    }
    // An indented continuation keeps the edge; `agy`'s own word wrap starts
    // at column 0. Either way the text must extend the row's label, which
    // `locate_question` checks against the expected option.
    SiblingLine::Continuation(line.strip_prefix(edge).unwrap_or(line).trim())
}

fn parse_numbered_body(text: &str) -> Option<ParsedRow> {
    let (digits, rest) = text.split_once(". ")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number = digits.parse::<usize>().ok()?;
    if number == 0 {
        return None;
    }
    let (checked, rest) = if let Some(after) = rest.strip_prefix("[x] ") {
        (Some(true), after)
    } else if let Some(after) = rest.strip_prefix("[X] ") {
        (Some(true), after)
    } else if let Some(after) = rest.strip_prefix("[ ] ") {
        (Some(false), after)
    } else {
        (None, rest)
    };
    let rest = rest.strip_prefix("✓ ").unwrap_or(rest);
    Some(ParsedRow {
        number,
        checked,
        label: normalize(rest),
    })
}

/// Appends a wrapped screen line to `row.label`. Fragments are joined with `\n`
/// so `row_shows_label` knows where the wraps are.
fn append_continuation(row: &mut ParsedRow, text: &str) {
    let text = normalize(text);
    if !text.is_empty() {
        row.label.push('\n');
        row.label.push_str(&text);
    }
}

fn collect_block(
    lines: &[&str],
    hi_index: usize,
    edge: &str,
    hi_row: ParsedRow,
    max_rows: usize,
) -> ParsedBlock {
    let mut above = Vec::new();
    // Continuations seen walking up, nearest first; they belong to the next
    // row found above them.
    let mut pending: Vec<&str> = Vec::new();
    let mut expected_prev = hi_row.number.saturating_sub(1);
    for line in lines[..hi_index].iter().rev() {
        if expected_prev == 0 {
            break;
        }
        match parse_sibling_row(line, edge) {
            SiblingLine::Row(mut row) if row.number == expected_prev => {
                for text in pending.drain(..).rev() {
                    append_continuation(&mut row, text);
                }
                above.push(row);
                expected_prev = expected_prev.saturating_sub(1);
            }
            SiblingLine::Continuation(text) => pending.push(text),
            SiblingLine::Row(_) | SiblingLine::End => break,
        }
    }
    above.reverse();
    let highlighted = above.len();
    let mut rows = above;
    let mut expected_next = hi_row.number + 1;
    rows.push(hi_row);
    for line in &lines[(hi_index + 1)..] {
        if expected_next > max_rows {
            break;
        }
        match parse_sibling_row(line, edge) {
            SiblingLine::Row(row) if row.number == expected_next => {
                rows.push(row);
                expected_next += 1;
            }
            SiblingLine::Continuation(text) => {
                if let Some(row) = rows.last_mut() {
                    append_continuation(row, text);
                }
            }
            SiblingLine::Row(_) | SiblingLine::End => break,
        }
    }
    ParsedBlock { rows, highlighted }
}

fn normalize(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(['`', '*'], "")
}

/// True when the on-screen `row` text shows `label`, whole or cut short with
/// `…`. `row` holds one `\n`-separated fragment per screen line. Spaces inside a
/// fragment must match exactly; only where two fragments join may the label's
/// space be missing (`agy` drops the space it wraps at, or breaks mid-word).
fn row_shows_label(row: &str, label: &str) -> bool {
    let mut rest = label;
    let mut shown = false;
    let mut fragments = row.split('\n').enumerate().peekable();
    while let Some((index, fragment)) = fragments.next() {
        if index > 0 {
            rest = rest.strip_prefix(' ').unwrap_or(rest);
        }
        if fragments.peek().is_none() {
            // The whole label first: it may itself end in, or be, `…`/`...`.
            if rest == fragment {
                return shown || !fragment.is_empty();
            }
            let Some(cut) = fragment
                .strip_suffix('…')
                .or_else(|| fragment.strip_suffix("..."))
            else {
                return false;
            };
            let cut = cut.trim_end();
            return rest.starts_with(cut) && (shown || !cut.is_empty());
        }
        let Some(after) = rest.strip_prefix(fragment) else {
            return false;
        };
        shown |= !fragment.is_empty();
        rest = after;
    }
    false
}

/// True when `rows`, already matched to `labels` in order, would also match
/// some other order that gives a row a different option `value`. Labels are
/// the normalized text the screen shows; values are the options as asked, so
/// two options that only differ in markup are still different answers.
fn rows_fit_another_order(rows: &[ParsedRow], labels: &[String], values: &[String]) -> bool {
    let count = labels.len();
    let shows: Vec<bool> = (0..count * count)
        .map(|cell| row_shows_label(&rows[cell / count].label, &labels[cell % count]))
        .collect();
    let shows = |row: usize, label: usize| shows[row * count + label];
    // Row `start` taking label `other` displaces row `other`, which must take
    // another label, and so on: another order exists when that chain can end
    // with some row taking label `start`. `reaches[row]` marks the rows whose
    // chain can end there without passing through `start`.
    let mut reaches = vec![false; count];
    let mut queue = Vec::with_capacity(count);
    (0..count).any(|start| {
        reaches.fill(false);
        queue.clear();
        for row in (0..count).filter(|&row| row != start && shows(row, start)) {
            reaches[row] = true;
            queue.push(row);
        }
        while let Some(label) = queue.pop() {
            for row in (0..count).filter(|&row| row != start && row != label) {
                if !reaches[row] && shows(row, label) {
                    reaches[row] = true;
                    queue.push(row);
                }
            }
        }
        (0..count).any(|other| {
            other != start
                && values[other] != values[start]
                && shows(start, other)
                && reaches[other]
        })
    })
}

fn settle_question(
    pane: &mut impl FormPane,
    q_idx: usize,
    total_q: usize,
    question: &AskQuestion,
    predicate: impl Fn(&AgyQuestionView) -> bool,
) -> Result<Result<AgyQuestionView, Option<AgyScreenError>>, ErrorBody> {
    let mut last_err = Some(AgyScreenError::NotFound);
    for poll in 0..SETTLE_POLLS {
        if poll > 0 {
            pane.pause();
        }
        let screen = pane.read_screen()?;
        match locate_question(&screen, q_idx, total_q, question) {
            Ok(view) if predicate(&view) => return Ok(Ok(view)),
            Ok(_) => last_err = None,
            Err(err @ AgyScreenError::WrongQuestion { .. }) => return Ok(Err(Some(err))),
            Err(err) => last_err = Some(err),
        }
    }
    Ok(Err(last_err))
}

fn move_cursor(
    pane: &mut impl FormPane,
    q_idx: usize,
    total_q: usize,
    question: &AskQuestion,
    current: usize,
    target: usize,
) -> Result<AgyQuestionView, ErrorBody> {
    if current == target {
        return match settle_question(pane, q_idx, total_q, question, |v| {
            !v.write_in_focused && v.highlighted == target
        })? {
            Ok(view) => Ok(view),
            Err(Some(err)) => Err(screen_error_body(&err, total_q)),
            Err(None) => Err(ui_error("ask dialog highlight moved unexpectedly")),
        };
    }
    let presses = target.abs_diff(current);
    let key = if target > current { "down" } else { "up" };
    pane.send(&Action::Keys(vec![key; presses]))?;
    match settle_question(pane, q_idx, total_q, question, |v| {
        !v.write_in_focused && v.highlighted == target
    })? {
        Ok(view) => Ok(view),
        Err(Some(err)) => Err(screen_error_body(&err, total_q)),
        Err(None) => Err(ui_error(format!(
            "ask dialog highlight did not land on row {}",
            target + 1
        ))),
    }
}

fn enter_write_in_and_submit(
    pane: &mut impl FormPane,
    q_idx: usize,
    total_q: usize,
    question: &AskQuestion,
    current_highlighted: usize,
    text: &str,
) -> Result<(), ErrorBody> {
    let write_in_row = question.options.len();
    move_cursor(
        pane,
        q_idx,
        total_q,
        question,
        current_highlighted,
        write_in_row,
    )?;
    pane.send(&Action::Keys(vec!["enter"]))?;

    let mut opened = false;
    for poll in 0..SETTLE_POLLS {
        if poll > 0 {
            pane.pause();
        }
        let screen = pane.read_screen()?;
        if screen_has_write_in_prompt(&screen) {
            opened = true;
            break;
        }
    }
    if !opened {
        return Err(ui_error(
            "ask dialog did not open the Write-in editor; answer in the terminal",
        ));
    }

    pane.send(&Action::Text(text.to_owned()))?;
    pane.pause();
    pane.send(&Action::Keys(vec!["enter"]))?;
    Ok(())
}

/// Drive every question of `plan` through `agy`'s `AskQuestionModel`.
/// Calls `on_submit_started` right before sending the first mutating keystroke
/// so callers can hold/keep claims appropriately.
pub(crate) fn drive_form(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    plan: &AgyPlan,
    mut on_mutating_key: impl FnMut(),
) -> Result<(), ErrorBody> {
    let total = questions.len();
    let mut mutated = false;
    let mut mark_mutated = || {
        if !mutated {
            mutated = true;
            on_mutating_key();
        }
    };

    for (q_idx, (question, target)) in questions.iter().zip(&plan.targets).enumerate() {
        let mut view = match settle_question(pane, q_idx, total, question, |_| true)? {
            Ok(view) => view,
            Err(Some(err)) => return Err(screen_error_body(&err, total)),
            Err(None) => {
                return Err(ui_error(
                    "could not verify the ask dialog on screen; answer in the terminal",
                ));
            }
        };
        if view.write_in_focused {
            return Err(ui_error(
                "the ask dialog has an active write-in editor in the terminal; answer in the terminal",
            ));
        }

        if question.multi {
            for opt_idx in 0..question.options.len() {
                let want = target.checked.contains(&opt_idx);
                if view.checked[opt_idx] != want {
                    let _ = move_cursor(pane, q_idx, total, question, view.highlighted, opt_idx)?;
                    mark_mutated();
                    pane.send(&Action::Keys(vec!["space"]))?;
                    view = match settle_question(pane, q_idx, total, question, |v| {
                        !v.write_in_focused
                            && v.highlighted == opt_idx
                            && v.checked.get(opt_idx) == Some(&want)
                    })? {
                        Ok(v) => v,
                        Err(Some(err)) => return Err(screen_error_body(&err, total)),
                        Err(None) => {
                            return Err(ui_error(format!(
                                "checkbox {} did not toggle as expected",
                                opt_idx + 1
                            )));
                        }
                    };
                }
            }
            if let Some(other) = &target.other {
                mark_mutated();
                enter_write_in_and_submit(pane, q_idx, total, question, view.highlighted, other)?;
            } else {
                // Pressing Enter on the Write-in row would open the write-in editor
                // instead of submitting checkboxes; step off it first if needed.
                if view.highlighted >= question.options.len() {
                    let safe_row = question.options.len().saturating_sub(1);
                    move_cursor(pane, q_idx, total, question, view.highlighted, safe_row)?;
                }
                mark_mutated();
                pane.send(&Action::Keys(vec!["enter"]))?;
            }
        } else if let Some(other) = &target.other {
            mark_mutated();
            enter_write_in_and_submit(pane, q_idx, total, question, view.highlighted, other)?;
        } else {
            let opt_idx = target.checked[0];
            move_cursor(pane, q_idx, total, question, view.highlighted, opt_idx)?;
            mark_mutated();
            pane.send(&Action::Keys(vec!["enter"]))?;
        }
    }

    Ok(())
}

/// Dismiss an `agy` pending ask by sending `escape` once per question starting
/// from question 1 (in `agy`, Esc skips the current question and advances; on
/// the last question it submits all skipped questions as `A<n>: User Skipped`).
/// Refuses if the user already opened the write-in editor or moved past
/// question 1 in the terminal, so a partial answer is never submitted.
pub(crate) fn drive_dismiss(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    mut on_escape_sent: impl FnMut(),
) -> Result<(), ErrorBody> {
    if questions.is_empty() {
        return Err(ErrorBody {
            code: "ask_unsupported".into(),
            message: "the pending ask has no questions to dismiss".into(),
        });
    }
    let total = questions.len();

    let mut sent = false;
    for (q_idx, question) in questions.iter().enumerate() {
        let view = match settle_question(pane, q_idx, total, question, |_| true)? {
            Ok(view) => view,
            Err(Some(err)) => return Err(screen_error_body(&err, total)),
            Err(None) => {
                return Err(ui_error(
                    "could not find the ask dialog on screen; cancel it in the terminal",
                ));
            }
        };
        if view.write_in_focused {
            return Err(ui_error(
                "the ask dialog has an active write-in editor in the terminal; cancel it in the terminal",
            ));
        }
        pane.send(&Action::Keys(vec!["escape"]))?;
        if !sent {
            sent = true;
            on_escape_sent();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(options: &[&str], multi: bool) -> AskQuestion {
        AskQuestion {
            question: "Pick one".into(),
            options: options.iter().map(|option| (*option).to_owned()).collect(),
            multi,
            recommended: None,
        }
    }

    const LONG_A: &str = "Alpha option that is far too long for one line of the pane";
    const LONG_B: &str = "Beta option that also wraps onto a second screen line";

    #[test]
    fn locates_options_wrapped_onto_unindented_lines() {
        let q = question(&[LONG_A, LONG_B], false);
        let screen = "\
> 1. Alpha option that is far too long
for one line of the pane
  2. Beta option that also wraps
onto a second screen line
  3. Write-in...
";
        let view = locate_question(screen, 0, 1, &q).expect("wrapped dialog is found");
        assert_eq!(view.highlighted, 0);
        assert!(!view.write_in_focused);
    }

    #[test]
    fn attaches_wrapped_lines_above_the_highlight_to_their_row() {
        let q = question(&[LONG_A, LONG_B], true);
        // The last word of option 1 is hard-broken mid-word.
        // (`\n` first: a `\` line continuation would eat the row indent.)
        let screen = "\n  1. [x] Alpha option that is far too long for one line of the pa
ne
  2. [ ] Beta option that also wraps
onto a second screen line
> 3. Write-in...
";
        let view = locate_question(screen, 0, 1, &q).expect("wrapped dialog is found");
        assert_eq!(view.highlighted, 2);
        assert_eq!(view.checked, vec![true, false]);
    }

    #[test]
    fn refuses_a_wrapped_tail_that_is_not_the_option() {
        let q = question(&[LONG_A, LONG_B], false);
        let screen = "\
> 1. Alpha option that is far too long
for one line of the pane
  2. Beta option that also wraps
onto some other text
  3. Write-in...
";
        assert_eq!(
            locate_question(screen, 0, 1, &q),
            Err(AgyScreenError::NotFound)
        );
    }

    #[test]
    fn refuses_options_that_differ_only_by_an_inner_space() {
        let q = question(&["Use read only mode", "Use readonly mode"], false);
        // The two options shown in the other order must not match.
        let screen = "\
> 1. Use readonly mode
  2. Use read only mode
  3. Write-in...
";
        assert_eq!(
            locate_question(screen, 0, 1, &q),
            Err(AgyScreenError::NotFound)
        );
    }

    #[test]
    fn refuses_a_wrapped_tail_with_a_space_the_option_lacks() {
        let q = question(&["Enable the readonly mode for all agents", LONG_B], false);
        let screen = "\
> 1. Enable the
read only mode for all agents
  2. Beta option that also wraps
onto a second screen line
  3. Write-in...
";
        assert_eq!(
            locate_question(screen, 0, 1, &q),
            Err(AgyScreenError::NotFound)
        );
    }

    #[test]
    fn row_label_match_allows_a_missing_space_only_at_a_wrap() {
        assert!(row_shows_label("Use read\nonly mode", "Use read only mode"));
        assert!(row_shows_label("Use read\nonly mode", "Use readonly mode"));
        assert!(!row_shows_label("Use readonly mode", "Use read only mode"));
        assert!(row_shows_label("Use read only…", "Use read only mode"));
        assert!(row_shows_label("Use read\nonly mo…", "Use read only mode"));
        assert!(!row_shows_label(
            "Use read only mode too",
            "Use read only mode"
        ));
    }

    #[test]
    fn locates_options_that_are_a_literal_ellipsis() {
        let q = question(&["...", "…", "Wait..."], false);
        // (`\n` first: a `\` line continuation would eat the row indent.)
        let screen = "\n  1. ...
> 2. …
  3. Wait...
  4. Write-in...
";
        let view = locate_question(screen, 0, 1, &q).expect("literal ellipsis options match");
        assert_eq!(view.highlighted, 1);
        assert!(!row_shows_label("...", "Other"));
    }

    #[test]
    fn refuses_wrapped_options_that_fit_either_order() {
        let q = question(&["Use read only mode", "Use readonly mode"], false);
        let screen = "\
> 1. Use read
only mode
  2. Use read
only mode
  3. Write-in...
";
        assert_eq!(
            locate_question(screen, 0, 1, &q),
            Err(AgyScreenError::UnclearOrder)
        );
    }

    #[test]
    fn locates_options_that_look_alike_only_in_one_order() {
        // Row 1 fits both labels, but row 2 fits only the second, so the
        // order is still certain; identical labels never make it unclear.
        let q = question(
            &["Use read only mode", "Use readonly mode", "Same", "Same"],
            false,
        );
        let screen = "\
> 1. Use read
only mode
  2. Use readonly mode
  3. Same
  4. Same
  5. Write-in...
";
        let view = locate_question(screen, 0, 1, &q).expect("order is certain");
        assert_eq!(view.highlighted, 0);
    }

    #[test]
    fn refuses_options_that_differ_only_in_markup_when_rows_fit_either_order() {
        // Both options normalize to the same text but are different answers.
        let q = question(&["Use read *only* mode", "Use read only mode"], false);
        let screen = "\
> 1. Use read
only mode
  2. Use read
only mode
  3. Write-in...
";
        assert_eq!(
            locate_question(screen, 0, 1, &q),
            Err(AgyScreenError::UnclearOrder)
        );
    }
}
