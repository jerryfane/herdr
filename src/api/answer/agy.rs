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

/// `agy`'s trailing free-text row label (`<len+1>. Write-in...`).
const AGY_WRITE_IN_LABEL: &str = "Write-in...";

/// Fixed tokens of `agy`'s `ProactiveFeedbackModel` survey banner
/// (`third_party/jetski/cli/model/proactive_feedback.go`).
const PROACTIVE_FEEDBACK_PROMPT_TOKENS: &[&str] =
    &["How's", "the", "CLI", "experience", "so", "far?"];
const PROACTIVE_FEEDBACK_SUBTITLE_TOKENS: &[&str] = &["Help", "us", "improve:"];
const PROACTIVE_FEEDBACK_CHOICE_TOKENS: &[&str] =
    &["[1]", "Good", "[2]", "Fine", "[3]", "Bad", "[0]", "Skip"];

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
    /// Checkbox state per option (`options.len()` entries): `Some(state)` for
    /// visible rows (`Some(false)` for single-select), `None` when scrolled off-screen.
    pub(crate) checked: Vec<Option<bool>>,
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

fn is_write_in_prompt_trimmed(trimmed: &str) -> bool {
    trimmed.starts_with("Your answer:")
}

fn is_write_in_prompt_line(line: &str) -> bool {
    is_write_in_prompt_trimmed(trim_right_edge(line).trim_start_matches(LEFT_EDGE).trim())
}

fn lines_have_write_in_prompt(lines: &[&str]) -> bool {
    lines.iter().any(|line| is_write_in_prompt_line(line))
}

/// True when `screen` shows `agy`'s focused write-in input header (`Your answer:`).
pub(crate) fn screen_has_write_in_prompt(screen: &str) -> bool {
    screen.lines().any(is_write_in_prompt_line)
}

fn is_modal_cancel_footer(trimmed: &str) -> bool {
    trimmed == "esc to cancel" || trimmed.starts_with("esc to cancel  ")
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
        .map(|line| trim_right_edge(line).trim_start_matches(LEFT_EDGE).trim())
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisibleQuestionHeader {
    One(usize),
    Missing,
    Conflicting,
}

/// Parse `Question <k>/<total>:` from `screen`, distinguishing a single
/// visible header, no header (scrolled off-screen), and conflicting headers.
fn visible_question_header(screen: &str, total: usize) -> VisibleQuestionHeader {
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
                        return VisibleQuestionHeader::Conflicting;
                    }
                    found = Some(num);
                }
            }
        }
    }
    match found {
        Some(num) => VisibleQuestionHeader::One(num),
        None => VisibleQuestionHeader::Missing,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedQuestionHeader {
    Matched,
    Missing,
}

fn check_expected_question_header(
    screen: &str,
    total_questions: usize,
    question_idx: usize,
) -> Result<ExpectedQuestionHeader, AgyScreenError> {
    if total_questions <= 1 {
        return Ok(ExpectedQuestionHeader::Matched);
    }
    let expected_num = question_idx + 1;
    match visible_question_header(screen, total_questions) {
        VisibleQuestionHeader::One(found) if found != expected_num => {
            Err(AgyScreenError::WrongQuestion {
                found,
                expected: expected_num,
            })
        }
        VisibleQuestionHeader::Conflicting => Err(AgyScreenError::Ambiguous),
        VisibleQuestionHeader::Missing => Ok(ExpectedQuestionHeader::Missing),
        VisibleQuestionHeader::One(_) => Ok(ExpectedQuestionHeader::Matched),
    }
}

enum CheckboxEvidence {
    None,
    /// Unambiguously belongs to `questions[q_idx]` (contradictions abort
    /// immediately; verified observations clear any pending doubt).
    Definitive(Vec<Option<bool>>),
    /// Headerless frame matching both `questions[q_idx]` and another question
    /// (contradictions mark pending doubt that must be visibly reverified
    /// before accepting the settle step).
    Ambiguous(Vec<Option<bool>>),
}

enum PollLocate {
    /// Unambiguously located `questions[q_idx]`.
    Ready(AgyQuestionView),
    /// Definite wrong question visible on screen.
    WrongQuestion { found: usize, expected: usize },
    /// Frame is not ready for the next key, optionally carrying checkbox
    /// evidence from `questions[q_idx]`.
    NotReady {
        err: AgyScreenError,
        checkbox_evidence: CheckboxEvidence,
    },
}

fn inspect_question_in_ask(
    screen: &str,
    questions: &[AskQuestion],
    question_idx: usize,
) -> PollLocate {
    let not_ready = |err| PollLocate::NotReady {
        err,
        checkbox_evidence: CheckboxEvidence::None,
    };
    let Some(question) = questions.get(question_idx) else {
        return not_ready(AgyScreenError::NotFound);
    };
    let expected_num = question_idx + 1;
    let header_missing = match check_expected_question_header(screen, questions.len(), question_idx)
    {
        Ok(ExpectedQuestionHeader::Matched) => false,
        Ok(ExpectedQuestionHeader::Missing) => true,
        Err(AgyScreenError::WrongQuestion { found, expected }) => {
            return PollLocate::WrongQuestion { found, expected };
        }
        Err(err) => return not_ready(err),
    };

    let body = scan_question_body(screen, question);
    if !header_missing {
        return match body {
            QuestionBodyScan::Verified(view) => PollLocate::Ready(view),
            QuestionBodyScan::PlausiblyClipped(checked) => PollLocate::NotReady {
                err: AgyScreenError::NotFound,
                checkbox_evidence: CheckboxEvidence::Definitive(checked),
            },
            QuestionBodyScan::UnclearOrder(checked) => PollLocate::NotReady {
                err: AgyScreenError::UnclearOrder,
                checkbox_evidence: CheckboxEvidence::Definitive(checked),
            },
            QuestionBodyScan::Ambiguous => not_ready(AgyScreenError::Ambiguous),
            QuestionBodyScan::NotFound => not_ready(AgyScreenError::NotFound),
        };
    }

    let headerless_checked_not_ready = |err, checked| {
        let another_matches = questions
            .iter()
            .enumerate()
            .filter(|(other_idx, _)| *other_idx != question_idx)
            .any(|(_, other_q)| {
                !matches!(
                    scan_question_body(screen, other_q),
                    QuestionBodyScan::NotFound
                )
            });
        let checkbox_evidence = if another_matches {
            CheckboxEvidence::Ambiguous(checked)
        } else {
            CheckboxEvidence::Definitive(checked)
        };
        PollLocate::NotReady {
            err,
            checkbox_evidence,
        }
    };

    match body {
        QuestionBodyScan::Verified(view) => {
            for (other_idx, other_q) in questions.iter().enumerate() {
                if other_idx == question_idx {
                    continue;
                }
                match scan_question_body(screen, other_q) {
                    QuestionBodyScan::NotFound => {}
                    QuestionBodyScan::PlausiblyClipped(_) => {
                        return PollLocate::NotReady {
                            err: AgyScreenError::NotFound,
                            checkbox_evidence: CheckboxEvidence::Ambiguous(view.checked),
                        };
                    }
                    QuestionBodyScan::Verified(_)
                    | QuestionBodyScan::Ambiguous
                    | QuestionBodyScan::UnclearOrder(_) => {
                        return PollLocate::NotReady {
                            err: AgyScreenError::Ambiguous,
                            checkbox_evidence: CheckboxEvidence::Ambiguous(view.checked),
                        };
                    }
                }
            }
            PollLocate::Ready(view)
        }
        QuestionBodyScan::PlausiblyClipped(checked) => {
            headerless_checked_not_ready(AgyScreenError::NotFound, checked)
        }
        QuestionBodyScan::UnclearOrder(checked) => {
            headerless_checked_not_ready(AgyScreenError::UnclearOrder, checked)
        }
        QuestionBodyScan::NotFound => {
            let mut matched_other = None;
            for (other_idx, other_q) in questions.iter().enumerate() {
                if other_idx == question_idx {
                    continue;
                }
                match scan_question_body(screen, other_q) {
                    QuestionBodyScan::Verified(_) => {
                        if matched_other.is_some() {
                            return not_ready(AgyScreenError::Ambiguous);
                        }
                        matched_other = Some(other_idx + 1);
                    }
                    QuestionBodyScan::PlausiblyClipped(_) => {
                        return not_ready(AgyScreenError::NotFound);
                    }
                    QuestionBodyScan::Ambiguous | QuestionBodyScan::UnclearOrder(_) => {
                        return not_ready(AgyScreenError::Ambiguous);
                    }
                    QuestionBodyScan::NotFound => {}
                }
            }
            if let Some(found) = matched_other {
                PollLocate::WrongQuestion {
                    found,
                    expected: expected_num,
                }
            } else {
                not_ready(AgyScreenError::NotFound)
            }
        }
        QuestionBodyScan::Ambiguous => not_ready(AgyScreenError::Ambiguous),
    }
}

/// Locate `questions[question_idx]` on `screen` with full ask context.
///
/// For multi-question asks, a visible `Question <k>/<total>:` header for a
/// different question always returns `WrongQuestion`, and conflicting headers
/// return `Ambiguous`. When the header scrolled off-screen at the top of a tall
/// question, the screen is accepted only if it matches `questions[question_idx]`
/// uniquely and cannot be a (possibly edge-clipped) view of any other question
/// in `questions`.
#[cfg(test)]
pub(crate) fn locate_question_in_ask(
    screen: &str,
    questions: &[AskQuestion],
    question_idx: usize,
) -> Result<AgyQuestionView, AgyScreenError> {
    match inspect_question_in_ask(screen, questions, question_idx) {
        PollLocate::Ready(view) => Ok(view),
        PollLocate::WrongQuestion { found, expected } => {
            Err(AgyScreenError::WrongQuestion { found, expected })
        }
        PollLocate::NotReady { err, .. } => Err(err),
    }
}

enum BlockMatch {
    Verified(AgyQuestionView),
    /// Non-bottom rows matched strictly, and the final row at the bottom edge
    /// matched only as a partial prefix (not a full match). Carries checkbox
    /// states for the strictly verified option rows so callers never discard
    /// visible contradiction evidence on clipped polls.
    PlausiblyClipped(Vec<Option<bool>>),
    /// At least one visible option row has an ambiguous identity (another
    /// valid permutation could assign it a different option value). Carries
    /// checkbox states only for the strictly verified rows whose identity IS
    /// unambiguous.
    UnclearOrder(Vec<Option<bool>>),
    NonMatching,
}

enum QuestionBodyScan {
    Verified(AgyQuestionView),
    PlausiblyClipped(Vec<Option<bool>>),
    Ambiguous,
    UnclearOrder(Vec<Option<bool>>),
    NotFound,
}

fn classify_block(
    lines: &[&str],
    block: &ParsedBlock,
    question: &AskQuestion,
    expected_labels: &[String],
) -> BlockMatch {
    let total_rows = question.options.len() + 1;
    let first_num = block.rows[0].number;
    let last_offset = block.rows.len() - 1;
    let mut checked = vec![None; question.options.len()];
    let mut row_evidence = vec![RowLabelEvidence::OffScreen; question.options.len()];
    let mut used_bottom_prefix = false;

    for (offset, row) in block.rows.iter().enumerate() {
        let expected_row_num = first_num + offset;
        if row.number != expected_row_num || row.number == 0 || row.number > total_rows {
            return BlockMatch::NonMatching;
        }
        let Some(expected_label) = expected_label_for_row(expected_labels, row.number) else {
            return BlockMatch::NonMatching;
        };
        let row_idx = row.number - 1;
        if row_idx < question.options.len() {
            if question.multi {
                let Some(is_checked) = row.checked else {
                    return BlockMatch::NonMatching;
                };
                checked[row_idx] = Some(is_checked);
            } else if row.checked.is_some() {
                return BlockMatch::NonMatching;
            } else {
                checked[row_idx] = Some(false);
            }
            row_evidence[row_idx] = RowLabelEvidence::Exact(row);
        } else if row.checked.is_some() {
            return BlockMatch::NonMatching;
        }

        let is_bottom_edge_row = offset == last_offset && block.at_bottom_edge;
        if !row_shows_label(&row.label, expected_label) {
            if is_bottom_edge_row && row_shows_label_prefix(&row.label, expected_label) {
                used_bottom_prefix = true;
                // Clipped bottom rows cannot supply checkbox evidence, but
                // their visible prefix still constrains option permutations.
                if row_idx < checked.len() {
                    checked[row_idx] = None;
                    row_evidence[row_idx] = RowLabelEvidence::ClippedPrefix(row);
                }
            } else {
                return BlockMatch::NonMatching;
            }
        }
    }

    let ambiguous_rows =
        rows_with_ambiguous_identity(&row_evidence, expected_labels, &question.options);
    if ambiguous_rows.iter().any(|&ambiguous| ambiguous) {
        for (idx, is_ambiguous) in ambiguous_rows.iter().enumerate() {
            if *is_ambiguous {
                checked[idx] = None;
            }
        }
        return BlockMatch::UnclearOrder(checked);
    }
    if used_bottom_prefix {
        return BlockMatch::PlausiblyClipped(checked);
    }
    // Detect write-in editor focus strictly below the matched option block so
    // wrapped option text starting with `Your answer:` never triggers a false positive.
    let write_in_focused = lines_have_write_in_prompt(&lines[block.after_block_line..]);
    BlockMatch::Verified(AgyQuestionView {
        highlighted: block.highlighted,
        checked,
        write_in_focused,
    })
}

fn scan_question_body(screen: &str, question: &AskQuestion) -> QuestionBodyScan {
    let lines: Vec<&str> = screen.lines().map(trim_right_edge).collect();
    let expected_labels: Vec<String> = question.options.iter().map(|opt| normalize(opt)).collect();
    let total_rows = question.options.len() + 1;

    let mut verified: Option<AgyQuestionView> = None;
    let mut clipped_checked: Option<Vec<Option<bool>>> = None;
    let mut clipped_count = 0usize;
    let mut unclear_checked: Option<Vec<Option<bool>>> = None;
    let mut unclear_count = 0usize;

    for (index, line) in lines.iter().enumerate() {
        let Some((edge, hi_row)) = parse_highlighted_row(line) else {
            continue;
        };
        if hi_row.number == 0 || hi_row.number > total_rows {
            continue;
        }
        let block = collect_block(&lines, index, edge, hi_row, &expected_labels);
        if !block_window_is_valid(&block, total_rows) {
            continue;
        }
        match classify_block(&lines, &block, question, &expected_labels) {
            BlockMatch::Verified(view) => {
                if verified.is_some() {
                    return QuestionBodyScan::Ambiguous;
                }
                verified = Some(view);
            }
            BlockMatch::PlausiblyClipped(checked) => {
                clipped_count += 1;
                if clipped_count == 1 {
                    clipped_checked = Some(checked);
                } else {
                    clipped_checked = None;
                }
            }
            BlockMatch::UnclearOrder(checked) => {
                unclear_count += 1;
                if unclear_count == 1 {
                    unclear_checked = Some(checked);
                } else {
                    unclear_checked = None;
                }
            }
            BlockMatch::NonMatching => {}
        }
    }

    if unclear_count > 0 {
        let total_matches = usize::from(verified.is_some()) + clipped_count + unclear_count;
        let checked = if total_matches == 1 {
            unclear_checked.unwrap_or_default()
        } else {
            Vec::new()
        };
        QuestionBodyScan::UnclearOrder(checked)
    } else if let Some(view) = verified {
        QuestionBodyScan::Verified(view)
    } else if clipped_count > 0 {
        QuestionBodyScan::PlausiblyClipped(clipped_checked.unwrap_or_default())
    } else {
        QuestionBodyScan::NotFound
    }
}

fn block_window_is_valid(block: &ParsedBlock, total_rows: usize) -> bool {
    if block.rows.is_empty() {
        return false;
    }
    let first_num = block.rows[0].number;
    let last_num = block.rows[block.rows.len() - 1].number;
    if block.rows.len() != total_rows {
        // Allow a viewport-clipped contiguous window only when the missing
        // top/bottom rows actually reach the corresponding screen edge.
        if (first_num > 1 && !block.top_clipped) || (last_num < total_rows && !block.bottom_clipped)
        {
            return false;
        }
        if total_rows >= 2 && block.rows.len() < 2 {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone)]
struct ParsedRow {
    number: usize,
    checked: Option<bool>,
    label: String,
}

struct ParsedBlock {
    rows: Vec<ParsedRow>,
    /// 0-based cursor index (`hi_row.number - 1`), preserved even when top rows
    /// scrolled off-screen.
    highlighted: usize,
    top_clipped: bool,
    bottom_clipped: bool,
    /// True when only blank lines / bottom chrome follow the final visible row.
    at_bottom_edge: bool,
    /// First line index strictly below the matched option block.
    after_block_line: usize,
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
    /// A line matching `agy` UI chrome (footer, divider, hint). Treated as a
    /// wrapped continuation when it extends the expected option label, and as a
    /// block boundary otherwise.
    Chrome(&'a str),
    /// An empty/whitespace-only line: may separate two numbered rows, never a
    /// wrapped continuation of a row.
    Blank,
}

fn is_agy_chrome_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches(LEFT_EDGE).trim();
    is_write_in_prompt_trimmed(trimmed)
        || trimmed.starts_with("↑/↓ Navigate")
        || is_modal_cancel_footer(trimmed)
        || trimmed == "? for shortcuts"
        || trimmed.starts_with("? for shortcuts  ")
        || (trimmed.chars().count() >= 3 && trimmed.chars().all(|c| c == '─'))
}

fn is_bottom_chrome_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches(LEFT_EDGE).trim();
    trimmed.is_empty()
        || is_agy_chrome_line(line)
        || trimmed.starts_with("esc to cancel")
        || trimmed.starts_with("? for shortcuts")
}

fn parse_sibling_row<'a>(line: &'a str, edge: &str) -> SiblingLine<'a> {
    if line.trim().is_empty() {
        return SiblingLine::Blank;
    }
    if let Some(row) = line
        .strip_prefix(edge)
        .and_then(|after_edge| after_edge.strip_prefix("  "))
        .and_then(parse_numbered_body)
    {
        return SiblingLine::Row(row);
    }
    let text = line.strip_prefix(edge).unwrap_or(line).trim();
    if is_agy_chrome_line(line) {
        return SiblingLine::Chrome(text);
    }
    // An indented continuation keeps the edge; `agy`'s own word wrap starts
    // at column 0. Either way the text must extend the row's label, which
    // `locate_question_in_ask` checks against the expected option.
    SiblingLine::Continuation(text)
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

fn expected_label_for_row(expected_labels: &[String], row_num: usize) -> Option<&str> {
    let idx = row_num.checked_sub(1)?;
    if idx < expected_labels.len() {
        Some(expected_labels[idx].as_str())
    } else if idx == expected_labels.len() {
        Some(AGY_WRITE_IN_LABEL)
    } else {
        None
    }
}

fn continuation_extends_label(row_label: &str, continuation: &str, expected_label: &str) -> bool {
    let norm = normalize(continuation);
    if norm.is_empty() {
        return false;
    }
    let mut candidate = String::with_capacity(row_label.len() + 1 + norm.len());
    candidate.push_str(row_label);
    candidate.push('\n');
    candidate.push_str(&norm);
    row_shows_label_prefix(&candidate, expected_label)
}

fn label_may_contain_continuation(expected_label: &str, continuation: &str) -> bool {
    let norm = normalize(continuation);
    if norm.is_empty() {
        return false;
    }
    if expected_label.contains(&norm) {
        return true;
    }
    if let Some(cut) = norm
        .strip_suffix('…')
        .or_else(|| norm.strip_suffix("..."))
        .map(str::trim_end)
    {
        return !cut.is_empty() && expected_label.contains(cut);
    }
    false
}

fn collect_block(
    lines: &[&str],
    hi_index: usize,
    edge: &str,
    hi_row: ParsedRow,
    expected_labels: &[String],
) -> ParsedBlock {
    let max_rows = expected_labels.len() + 1;
    let highlighted = hi_row.number - 1;
    let mut above = Vec::new();
    // Continuations seen walking up, nearest first; they belong to the next
    // row found above them.
    let mut pending: Vec<&str> = Vec::new();
    let mut expected_prev = hi_row.number.saturating_sub(1);
    let mut saw_blank_up = false;
    let mut hit_top_boundary = false;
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
                saw_blank_up = false;
            }
            SiblingLine::Blank if pending.is_empty() && !saw_blank_up => {
                // Allow a single blank separator immediately above the last
                // collected row (before any wrapped tail of `expected_prev`),
                // never a blank line splitting a row from its own continuation.
                saw_blank_up = true;
            }
            SiblingLine::Continuation(text) => pending.push(text),
            SiblingLine::Chrome(text)
                if expected_label_for_row(expected_labels, expected_prev)
                    .is_some_and(|exp| label_may_contain_continuation(exp, text)) =>
            {
                pending.push(text);
            }
            SiblingLine::Blank | SiblingLine::Row(_) | SiblingLine::Chrome(_) => {
                hit_top_boundary = true;
                break;
            }
        }
    }
    let top_clipped = expected_prev > 0 && !hit_top_boundary;

    above.reverse();
    let mut rows = above;
    let mut expected_next = hi_row.number + 1;
    rows.push(hi_row);

    let mut saw_blank_down = false;
    let mut stop_down: Option<usize> = None;
    for (rel_idx, line) in lines[(hi_index + 1)..].iter().enumerate() {
        let abs_idx = hi_index + 1 + rel_idx;
        let last_row_extends = |text: &str| -> bool {
            rows.last()
                .and_then(|row| {
                    expected_label_for_row(expected_labels, row.number)
                        .map(|exp| continuation_extends_label(&row.label, text, exp))
                })
                .unwrap_or(false)
        };
        match parse_sibling_row(line, edge) {
            SiblingLine::Row(row) if expected_next <= max_rows && row.number == expected_next => {
                saw_blank_down = false;
                rows.push(row);
                expected_next += 1;
            }
            SiblingLine::Blank if expected_next <= max_rows && !saw_blank_down => {
                saw_blank_down = true;
            }
            SiblingLine::Continuation(text)
                if !saw_blank_down && (expected_next <= max_rows || last_row_extends(text)) =>
            {
                if let Some(row) = rows.last_mut() {
                    append_continuation(row, text);
                }
            }
            SiblingLine::Chrome(text) if !saw_blank_down && last_row_extends(text) => {
                if let Some(row) = rows.last_mut() {
                    append_continuation(row, text);
                }
            }
            SiblingLine::Blank
            | SiblingLine::Continuation(_)
            | SiblingLine::Chrome(_)
            | SiblingLine::Row(_) => {
                stop_down = Some(abs_idx);
                break;
            }
        }
    }
    let after_block_line = stop_down.unwrap_or(lines.len());
    let at_bottom_edge = match stop_down {
        None => true,
        Some(idx) => lines[idx..].iter().all(|line| is_bottom_chrome_line(line)),
    };
    let bottom_clipped = expected_next <= max_rows && at_bottom_edge;

    ParsedBlock {
        rows,
        highlighted,
        top_clipped,
        bottom_clipped,
        at_bottom_edge,
        after_block_line,
    }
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

/// True when `row` is a non-empty prefix of `label` (allowing a dropped space
/// at `\n` wrap boundaries, or an ellipsized final fragment). Used for bottom
/// edge-clipped rows and incremental continuation checks.
fn row_shows_label_prefix(row: &str, label: &str) -> bool {
    if row_shows_label(row, label) {
        return true;
    }
    let mut rest = label;
    let mut shown = false;
    for (index, fragment) in row.split('\n').enumerate() {
        if index > 0 {
            rest = rest.strip_prefix(' ').unwrap_or(rest);
        }
        let Some(after) = rest.strip_prefix(fragment) else {
            return false;
        };
        shown |= !fragment.is_empty();
        rest = after;
    }
    shown
}

#[derive(Clone, Copy)]
enum RowLabelEvidence<'a> {
    Exact(&'a ParsedRow),
    ClippedPrefix(&'a ParsedRow),
    OffScreen,
}

/// For each option slot `0..labels.len()`, returns `true` when that strictly
/// visible (`Exact`) row could instead take a different option `value` in some
/// valid permutation of the options. Labels are the normalized text the screen
/// shows; values are the options as asked, so two options that only differ in
/// markup are still different answers. `ClippedPrefix` rows constrain matching
/// via `row_shows_label_prefix`, while `OffScreen` rows are treated
/// conservatively as able to match any label.
fn rows_with_ambiguous_identity(
    rows: &[RowLabelEvidence<'_>],
    labels: &[String],
    values: &[String],
) -> Vec<bool> {
    let count = labels.len();
    let shows: Vec<bool> = (0..count * count)
        .map(|cell| match rows[cell / count] {
            RowLabelEvidence::Exact(row) => row_shows_label(&row.label, &labels[cell % count]),
            RowLabelEvidence::ClippedPrefix(row) => {
                row_shows_label_prefix(&row.label, &labels[cell % count])
            }
            RowLabelEvidence::OffScreen => true,
        })
        .collect();
    let shows = |row: usize, label: usize| shows[row * count + label];
    // Row `start` taking label `other` displaces row `other`, which must take
    // another label, and so on: another order exists when that chain can end
    // with some row taking label `start`. `reaches[row]` marks the rows whose
    // chain can end there without passing through `start`.
    let mut ambiguous = vec![false; count];
    let mut reaches = vec![false; count];
    let mut queue = Vec::with_capacity(count);
    for start in 0..count {
        if !matches!(rows[start], RowLabelEvidence::Exact(_)) {
            continue;
        }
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
        ambiguous[start] = (0..count).any(|other| {
            other != start
                && values[other] != values[start]
                && shows(start, other)
                && reaches[other]
        });
    }
    ambiguous
}

enum SettleOutcome {
    Found(AgyQuestionView),
    Failed {
        err: Option<AgyScreenError>,
        last_screen: Option<String>,
    },
}

fn clear_reverified_doubt(
    observed_checked: &[Option<bool>],
    verified: &[Option<bool>],
    pending_doubt: &mut [bool],
) {
    for (idx, doubted) in pending_doubt.iter_mut().enumerate() {
        if *doubted {
            if let (Some(want), Some(observed)) = (
                verified.get(idx).copied().flatten(),
                observed_checked.get(idx).copied().flatten(),
            ) {
                if observed == want {
                    *doubted = false;
                }
            }
        }
    }
}

fn record_ambiguous_doubt(
    observed_checked: &[Option<bool>],
    verified: &[Option<bool>],
    pending_doubt: &mut [bool],
) {
    for (idx, expected) in verified.iter().enumerate() {
        if let (Some(want), Some(observed)) =
            (*expected, observed_checked.get(idx).copied().flatten())
        {
            if observed != want {
                pending_doubt[idx] = true;
            }
        }
    }
}

fn settle_question_raw(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    q_idx: usize,
    verified_checkboxes: &[Option<bool>],
    predicate: impl Fn(&AgyQuestionView) -> bool,
) -> Result<SettleOutcome, ErrorBody> {
    let mut last_err = Some(AgyScreenError::NotFound);
    let mut last_screen = None;
    let mut pending_doubt = vec![false; verified_checkboxes.len()];

    for poll in 0..SETTLE_POLLS {
        if poll > 0 {
            pane.pause();
        }
        let screen = pane.read_screen()?;
        let outcome = inspect_question_in_ask(&screen, questions, q_idx);
        match outcome {
            PollLocate::Ready(view) => {
                assert_verified_checkboxes_slice(&view.checked, verified_checkboxes)?;
                clear_reverified_doubt(&view.checked, verified_checkboxes, &mut pending_doubt);
                last_screen = Some(screen);
                if predicate(&view) && !pending_doubt.iter().any(|&d| d) {
                    return Ok(SettleOutcome::Found(view));
                }
                last_err = None;
            }
            PollLocate::WrongQuestion { found, expected } => {
                return Ok(SettleOutcome::Failed {
                    err: Some(AgyScreenError::WrongQuestion { found, expected }),
                    last_screen: Some(screen),
                });
            }
            PollLocate::NotReady {
                err,
                checkbox_evidence,
            } => {
                match checkbox_evidence {
                    CheckboxEvidence::Definitive(checked) => {
                        assert_verified_checkboxes_slice(&checked, verified_checkboxes)?;
                        clear_reverified_doubt(&checked, verified_checkboxes, &mut pending_doubt);
                    }
                    CheckboxEvidence::Ambiguous(checked) => {
                        record_ambiguous_doubt(&checked, verified_checkboxes, &mut pending_doubt);
                    }
                    CheckboxEvidence::None => {}
                }
                last_screen = Some(screen);
                last_err = Some(err);
            }
        }
    }
    if let Some(idx) = pending_doubt.iter().position(|&d| d) {
        return Err(ui_error(format!(
            "checkbox {} may have changed in the terminal and could not be reverified; answer in the terminal",
            idx + 1
        )));
    }
    Ok(SettleOutcome::Failed {
        err: last_err,
        last_screen,
    })
}

fn settle_question(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    q_idx: usize,
    verified_checkboxes: &[Option<bool>],
    predicate: impl Fn(&AgyQuestionView) -> bool,
) -> Result<Result<AgyQuestionView, Option<AgyScreenError>>, ErrorBody> {
    match settle_question_raw(pane, questions, q_idx, verified_checkboxes, predicate)? {
        SettleOutcome::Found(view) => Ok(Ok(view)),
        SettleOutcome::Failed { err, .. } => Ok(Err(err)),
    }
}

/// Settle on `questions[q_idx]`, auto-dismissing `agy`'s `ProactiveFeedbackModel`
/// survey banner with a single `'0'` keypress at most once when it covers the
/// ask dialog. Never sends `'0'` when write-in is focused, when a wrong
/// question is visible, or after a previous attempt already sent `'0'`.
fn settle_question_or_dismiss_survey(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    q_idx: usize,
    survey_dismissed: &mut bool,
    cancel_action: bool,
) -> Result<AgyQuestionView, ErrorBody> {
    let total = questions.len();
    let action_hint = if cancel_action {
        "cancel it in the terminal"
    } else {
        "answer in the terminal"
    };
    match settle_question_raw(pane, questions, q_idx, &[], |_| true)? {
        SettleOutcome::Found(view) => Ok(view),
        SettleOutcome::Failed {
            err: Some(AgyScreenError::NotFound),
            last_screen: Some(screen),
        } if !*survey_dismissed
            && !screen_has_write_in_prompt(&screen)
            && screen_has_proactive_feedback_survey(&screen) =>
        {
            *survey_dismissed = true;
            pane.send(&Action::Keys(vec!["0"]))?;
            match settle_question_raw(pane, questions, q_idx, &[], |_| true)? {
                SettleOutcome::Found(view) => Ok(view),
                SettleOutcome::Failed {
                    err: Some(AgyScreenError::NotFound),
                    last_screen: after_screen,
                } => {
                    if after_screen
                        .as_deref()
                        .is_some_and(screen_has_proactive_feedback_survey)
                    {
                        Err(ui_error(format!(
                            "agy's feedback survey is still covering the ask dialog after sending 0 to skip it; {action_hint}"
                        )))
                    } else {
                        Err(ui_error(format!(
                            "dismissed agy's feedback survey, but could not find the ask dialog on screen; {action_hint}"
                        )))
                    }
                }
                SettleOutcome::Failed { err: Some(err), .. } => Err(screen_error_body(&err, total)),
                SettleOutcome::Failed { err: None, .. } => Err(ui_error(format!(
                    "could not verify the ask dialog on screen after dismissing agy's feedback survey; {action_hint}"
                ))),
            }
        }
        SettleOutcome::Failed { err: Some(err), .. } => Err(screen_error_body(&err, total)),
        SettleOutcome::Failed { err: None, .. } => Err(ui_error(if cancel_action {
            "could not find the ask dialog on screen; cancel it in the terminal"
        } else {
            "could not verify the ask dialog on screen; answer in the terminal"
        })),
    }
}

fn move_cursor(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    q_idx: usize,
    current: usize,
    target: usize,
    verified_checkboxes: &[Option<bool>],
) -> Result<AgyQuestionView, ErrorBody> {
    let total_q = questions.len();
    let predicate = |v: &AgyQuestionView| !v.write_in_focused && v.highlighted == target;
    if current == target {
        return match settle_question(pane, questions, q_idx, verified_checkboxes, predicate)? {
            Ok(view) => Ok(view),
            Err(Some(err)) => Err(screen_error_body(&err, total_q)),
            Err(None) => Err(ui_error("ask dialog highlight moved unexpectedly")),
        };
    }
    let presses = target.abs_diff(current);
    let key = if target > current { "down" } else { "up" };
    pane.send(&Action::Keys(vec![key; presses]))?;
    match settle_question(pane, questions, q_idx, verified_checkboxes, predicate)? {
        Ok(view) => Ok(view),
        Err(Some(err)) => Err(screen_error_body(&err, total_q)),
        Err(None) => Err(ui_error(format!(
            "ask dialog highlight did not land on row {}",
            target + 1
        ))),
    }
}

/// True when a post-Enter viewport clipped down to just the highlighted
/// `<write_in_num>. Write-in...` row (including soft-wrapped continuations via
/// `collect_block`, with no sibling option rows visible) and `Your answer:`
/// strictly below the completed row.
fn has_clipped_write_in_row_with_editor(screen: &str, question: &AskQuestion) -> bool {
    let lines: Vec<&str> = screen.lines().map(trim_right_edge).collect();
    let expected_labels: Vec<String> = question.options.iter().map(|opt| normalize(opt)).collect();
    let write_in_num = question.options.len() + 1;

    let mut found: Option<(usize, &str, ParsedRow)> = None;
    for (idx, line) in lines.iter().enumerate() {
        if let Some((edge, row)) = parse_highlighted_row(line) {
            if found.is_some() || row.number != write_in_num || row.checked.is_some() {
                return false;
            }
            found = Some((idx, edge, row));
        }
    }
    let Some((idx, edge, hi_row)) = found else {
        return false;
    };
    let block = collect_block(&lines, idx, edge, hi_row, &expected_labels);
    if block.rows.len() != 1 || !row_shows_label(&block.rows[0].label, AGY_WRITE_IN_LABEL) {
        return false;
    }
    let has_other_numbered_row = lines
        .iter()
        .enumerate()
        .any(|(i, line)| i != idx && matches!(parse_sibling_row(line, edge), SiblingLine::Row(_)));
    !has_other_numbered_row && lines_have_write_in_prompt(&lines[block.after_block_line..])
}

/// Verify the post-Enter transition into the Write-in editor for the already-
/// verified `questions[q_idx]` (and its `verified_checkboxes`).
///
/// Unlike initial question discovery, a header scrolled off-screen by opening
/// the editor is accepted even when another question has identical options,
/// while any visible wrong/conflicting question header or any visible checkbox
/// contradiction (including unambiguous rows on `PlausiblyClipped` and
/// `UnclearOrder` polls) aborts immediately.
fn verify_write_in_editor_poll(
    screen: &str,
    questions: &[AskQuestion],
    q_idx: usize,
    verified_checkboxes: &[Option<bool>],
) -> Result<bool, ErrorBody> {
    let total = questions.len();
    if let Err(err) = check_expected_question_header(screen, total, q_idx) {
        return Err(screen_error_body(&err, total));
    }

    let question = &questions[q_idx];
    let write_in_row = question.options.len();
    match scan_question_body(screen, question) {
        QuestionBodyScan::Verified(view) => {
            assert_verified_checkboxes_slice(&view.checked, verified_checkboxes)?;
            Ok(view.highlighted == write_in_row && view.write_in_focused)
        }
        QuestionBodyScan::PlausiblyClipped(checked) | QuestionBodyScan::UnclearOrder(checked) => {
            assert_verified_checkboxes_slice(&checked, verified_checkboxes)?;
            Ok(false)
        }
        QuestionBodyScan::NotFound => Ok(has_clipped_write_in_row_with_editor(screen, question)),
        QuestionBodyScan::Ambiguous => Ok(false),
    }
}

fn open_write_in_and_submit(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    q_idx: usize,
    current_highlighted: usize,
    text: &str,
    verified_checkboxes: &[Option<bool>],
    on_mutating_key: impl FnOnce(),
) -> Result<(), ErrorBody> {
    let write_in_row = questions[q_idx].options.len();
    move_cursor(
        pane,
        questions,
        q_idx,
        current_highlighted,
        write_in_row,
        verified_checkboxes,
    )?;
    on_mutating_key();
    pane.send(&Action::Keys(vec!["enter"]))?;

    let mut opened = false;
    for poll in 0..SETTLE_POLLS {
        if poll > 0 {
            pane.pause();
        }
        let screen = pane.read_screen()?;
        if verify_write_in_editor_poll(&screen, questions, q_idx, verified_checkboxes)? {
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

/// Refuse if any previously verified checkbox is now visible in a different state
/// (e.g. an operator toggled an earlier option in the terminal mid-drive).
fn assert_verified_checkboxes_slice(
    observed_checked: &[Option<bool>],
    verified: &[Option<bool>],
) -> Result<(), ErrorBody> {
    for (idx, expected) in verified.iter().enumerate() {
        if let Some(want) = *expected {
            if let Some(observed) = observed_checked.get(idx).copied().flatten() {
                if observed != want {
                    return Err(ui_error(format!(
                        "checkbox {} changed in the terminal; answer in the terminal",
                        idx + 1
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Drive every question of `plan` through `agy`'s `AskQuestionModel`.
/// Calls `on_mutating_key` right before sending the first mutating keystroke
/// so callers can hold/keep claims appropriately.
pub(crate) fn drive_form(
    pane: &mut impl FormPane,
    questions: &[AskQuestion],
    plan: &AgyPlan,
    mut on_mutating_key: impl FnMut(),
) -> Result<(), ErrorBody> {
    let total = questions.len();
    let mut mutated = false;
    let mut survey_dismissed = false;
    let mut mark_mutated = || {
        if !mutated {
            mutated = true;
            on_mutating_key();
        }
    };

    for (q_idx, (question, target)) in questions.iter().zip(&plan.targets).enumerate() {
        let mut view = settle_question_or_dismiss_survey(
            pane,
            questions,
            q_idx,
            &mut survey_dismissed,
            false,
        )?;
        if view.write_in_focused {
            return Err(ui_error(
                "the ask dialog has an active write-in editor in the terminal; answer in the terminal",
            ));
        }

        if question.multi {
            let mut verified = vec![None; question.options.len()];
            for opt_idx in 0..question.options.len() {
                let want = target.checked.contains(&opt_idx);
                if view.checked[opt_idx] == Some(want) {
                    verified[opt_idx] = Some(want);
                    continue;
                }
                // Move/settle once on rows that are off-screen or need toggling;
                // every parsed poll (including clipped ones) checks `verified`.
                view = move_cursor(pane, questions, q_idx, view.highlighted, opt_idx, &verified)?;
                let current_checked = view.checked[opt_idx].ok_or_else(|| {
                    ui_error(format!(
                        "could not read checkbox state for option {}; answer in the terminal",
                        opt_idx + 1
                    ))
                })?;
                if current_checked != want {
                    mark_mutated();
                    pane.send(&Action::Keys(vec!["space"]))?;
                    view = match settle_question(pane, questions, q_idx, &verified, |v| {
                        !v.write_in_focused
                            && v.highlighted == opt_idx
                            && v.checked.get(opt_idx) == Some(&Some(want))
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
                verified[opt_idx] = Some(want);
            }
            if let Some(other) = &target.other {
                open_write_in_and_submit(
                    pane,
                    questions,
                    q_idx,
                    view.highlighted,
                    other,
                    &verified,
                    &mut mark_mutated,
                )?;
            } else {
                // Pressing Enter on the Write-in row would open the write-in editor
                // instead of submitting checkboxes; step off it first if needed.
                if view.highlighted >= question.options.len() {
                    let safe_row = question.options.len().saturating_sub(1);
                    move_cursor(
                        pane,
                        questions,
                        q_idx,
                        view.highlighted,
                        safe_row,
                        &verified,
                    )?;
                }
                mark_mutated();
                pane.send(&Action::Keys(vec!["enter"]))?;
            }
        } else if let Some(other) = &target.other {
            open_write_in_and_submit(
                pane,
                questions,
                q_idx,
                view.highlighted,
                other,
                &[],
                &mut mark_mutated,
            )?;
        } else {
            let opt_idx = target.checked[0];
            move_cursor(pane, questions, q_idx, view.highlighted, opt_idx, &[])?;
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

    let mut sent = false;
    let mut survey_dismissed = false;
    for q_idx in 0..questions.len() {
        let view =
            settle_question_or_dismiss_survey(pane, questions, q_idx, &mut survey_dismissed, true)?;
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

    fn locate_single(
        screen: &str,
        question: &AskQuestion,
    ) -> Result<AgyQuestionView, AgyScreenError> {
        locate_question_in_ask(screen, std::slice::from_ref(question), 0)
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
        let view = locate_single(screen, &q).expect("wrapped dialog is found");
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
        let view = locate_single(screen, &q).expect("wrapped dialog is found");
        assert_eq!(view.highlighted, 2);
        assert_eq!(view.checked, vec![Some(true), Some(false)]);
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
        assert_eq!(locate_single(screen, &q), Err(AgyScreenError::NotFound));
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
        assert_eq!(locate_single(screen, &q), Err(AgyScreenError::NotFound));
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
        assert_eq!(locate_single(screen, &q), Err(AgyScreenError::NotFound));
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
        let view = locate_single(screen, &q).expect("literal ellipsis options match");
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
        assert_eq!(locate_single(screen, &q), Err(AgyScreenError::UnclearOrder));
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
        let view = locate_single(screen, &q).expect("order is certain");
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
        assert_eq!(locate_single(screen, &q), Err(AgyScreenError::UnclearOrder));
    }

    const ENYO_FLOW_OPT_1: &str = "(Recommended) Wait for all 4 PRs (#4490, #4491, #4493, #4494) to complete L3 independent reviews on test/fast, then merge in dependency order and run the staging smoke suite before promoting";
    const ENYO_FLOW_OPT_2: &str = "Merge the two already-reviewed PRs (#4490 and #4491) immediately onto main while keeping #4493 and #4494 queued behind their pending review jobs and re-testing the train after";
    const ENYO_FLOW_OPT_3: &str = "Pause merges across all four PRs until the nightly full-suite batch window opens, fold any P2 follow-up comments into a single cleanup commit, and request a fresh review on the combined head";

    const LIVE_SURVEY_SCREEN: &str = "\
? All 4 PRs (#4490, #4491, #4493, #4494) are now green on test/fast and awaiting L3 reviews...

 How's the CLI experience so far? Help us improve:
 [1] Good  [2] Fine  [3] Bad  [0] Skip

esc to cancel                                                                       accept-edits · Gemini 4 Neon · high
";

    fn wrap_row_at(prefix: &str, body: &str, width: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut current = prefix.to_owned();
        let mut has_word = false;
        for word in body.split(' ') {
            let sep = usize::from(has_word);
            if current.chars().count() + sep + word.chars().count() <= width {
                if has_word {
                    current.push(' ');
                }
                current.push_str(word);
                has_word = true;
            } else if has_word {
                out.push(current);
                current = String::new();
                has_word = false;
                if word.chars().count() <= width {
                    current.push_str(word);
                    has_word = true;
                } else {
                    let mut chars = word.chars().peekable();
                    while chars.peek().is_some() {
                        let chunk: String = chars.by_ref().take(width).collect();
                        if chars.peek().is_some() {
                            out.push(chunk);
                        } else {
                            current = chunk;
                            has_word = true;
                        }
                    }
                }
            } else {
                let room = width.saturating_sub(current.chars().count()).max(1);
                let mut chars = word.chars().peekable();
                let first: String = chars.by_ref().take(room).collect();
                current.push_str(&first);
                has_word = true;
                while chars.peek().is_some() {
                    out.push(current);
                    current = chars.by_ref().take(width).collect();
                }
            }
        }
        out.push(current);
        out
    }

    struct SimAgyPane {
        questions: Vec<AskQuestion>,
        q_idx: usize,
        highlighted: usize,
        checked: Vec<Vec<bool>>,
        write_in_focused: bool,
        write_in_buf: String,
        survey_covering: bool,
        survey_dismisses: bool,
        scrollback_prefix: String,
        width: usize,
        /// Optional viewport row-window size (in option rows, not screen lines)
        /// for deterministic clipping simulation.
        viewport_rows: Option<usize>,
        viewport_top_row: usize,
        blank_between_rows: bool,
        hide_question_header: bool,
        include_footer: bool,
        actions: Vec<Action>,
        submitted: Vec<(usize, Vec<usize>, Option<String>)>,
        skipped: Vec<usize>,
    }

    impl SimAgyPane {
        fn new(questions: Vec<AskQuestion>, width: usize) -> Self {
            let checked = questions
                .iter()
                .map(|q| vec![false; q.options.len()])
                .collect();
            Self {
                questions,
                q_idx: 0,
                highlighted: 0,
                checked,
                write_in_focused: false,
                write_in_buf: String::new(),
                survey_covering: false,
                survey_dismisses: true,
                scrollback_prefix: String::new(),
                width,
                viewport_rows: None,
                viewport_top_row: 0,
                blank_between_rows: false,
                hide_question_header: false,
                include_footer: true,
                actions: Vec::new(),
                submitted: Vec::new(),
                skipped: Vec::new(),
            }
        }

        fn ensure_highlight_visible(&mut self) {
            if let Some(window) = self.viewport_rows {
                let total_rows = self.questions[self.q_idx].options.len() + 1;
                let window = window.min(total_rows);
                if self.highlighted < self.viewport_top_row {
                    self.viewport_top_row = self.highlighted;
                } else if self.highlighted >= self.viewport_top_row + window {
                    self.viewport_top_row = self.highlighted + 1 - window;
                }
                let max_top = total_rows.saturating_sub(window);
                self.viewport_top_row = self.viewport_top_row.min(max_top);
            }
        }

        fn render(&self) -> String {
            if self.survey_covering {
                return LIVE_SURVEY_SCREEN.to_owned();
            }
            let Some(q) = self.questions.get(self.q_idx) else {
                return "Done.\n? for shortcuts\n".to_owned();
            };
            let total_rows = q.options.len() + 1;
            let (first_row, last_row_excl) = match self.viewport_rows {
                Some(window) => {
                    let window = window.min(total_rows);
                    let top = self.viewport_top_row.min(total_rows.saturating_sub(window));
                    (top, (top + window).min(total_rows))
                }
                None => (0, total_rows),
            };
            let mut out = String::new();
            if first_row == 0 {
                if !self.scrollback_prefix.is_empty() {
                    out.push_str(&self.scrollback_prefix);
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                if !self.hide_question_header {
                    if self.questions.len() > 1 {
                        out.push_str(&format!(
                            "Question {}/{}: {}\n",
                            self.q_idx + 1,
                            self.questions.len(),
                            q.question
                        ));
                    } else {
                        out.push_str(&format!("? {}\n", q.question));
                    }
                }
            }
            for row_idx in first_row..last_row_excl {
                if row_idx > first_row && self.blank_between_rows {
                    out.push('\n');
                }
                let prefix = if row_idx == self.highlighted {
                    "> "
                } else {
                    "  "
                };
                let (row_prefix, row_body) = if row_idx < q.options.len() {
                    if q.multi {
                        let box_mark = if self.checked[self.q_idx][row_idx] {
                            "[x]"
                        } else {
                            "[ ]"
                        };
                        (
                            format!("{prefix}{}. {box_mark} ", row_idx + 1),
                            q.options[row_idx].as_str(),
                        )
                    } else {
                        (
                            format!("{prefix}{}. ", row_idx + 1),
                            q.options[row_idx].as_str(),
                        )
                    }
                } else {
                    (format!("{prefix}{}. ", row_idx + 1), "Write-in...")
                };
                for wrapped in wrap_row_at(&row_prefix, row_body, self.width) {
                    out.push_str(&wrapped);
                    out.push('\n');
                }
            }
            if self.write_in_focused {
                out.push_str("Your answer:\n");
                out.push_str(&self.write_in_buf);
                out.push('\n');
            }
            if self.include_footer {
                out.push_str("↑/↓ Navigate · enter Select · esc Skip\n");
                out.push_str(
                    "esc to cancel                                 accept-edits · Gemini\n",
                );
            }
            out
        }

        fn apply_key(&mut self, key: &str) {
            if self.survey_covering {
                if key == "0" && self.survey_dismisses {
                    self.survey_covering = false;
                }
                return;
            }
            let Some(q) = self.questions.get(self.q_idx) else {
                return;
            };
            let max_row = q.options.len();
            if self.write_in_focused {
                match key {
                    "escape" => self.write_in_focused = false,
                    "enter" => {
                        let selected: Vec<usize> = if q.multi {
                            self.checked[self.q_idx]
                                .iter()
                                .enumerate()
                                .filter_map(|(i, &c)| c.then_some(i))
                                .collect()
                        } else {
                            Vec::new()
                        };
                        self.submitted.push((
                            self.q_idx,
                            selected,
                            Some(self.write_in_buf.clone()),
                        ));
                        self.write_in_focused = false;
                        self.write_in_buf.clear();
                        self.q_idx += 1;
                        self.highlighted = 0;
                        self.viewport_top_row = 0;
                    }
                    _ => {}
                }
                return;
            }
            match key {
                "up" => {
                    self.highlighted = self.highlighted.saturating_sub(1);
                    self.ensure_highlight_visible();
                }
                "down" => {
                    self.highlighted = (self.highlighted + 1).min(max_row);
                    self.ensure_highlight_visible();
                }
                "space" if q.multi && self.highlighted < q.options.len() => {
                    let cur = self.checked[self.q_idx][self.highlighted];
                    self.checked[self.q_idx][self.highlighted] = !cur;
                }
                "enter" => {
                    if self.highlighted == max_row {
                        self.write_in_focused = true;
                        self.write_in_buf.clear();
                    } else {
                        let selected = if q.multi {
                            self.checked[self.q_idx]
                                .iter()
                                .enumerate()
                                .filter_map(|(i, &c)| c.then_some(i))
                                .collect()
                        } else {
                            vec![self.highlighted]
                        };
                        self.submitted.push((self.q_idx, selected, None));
                        self.q_idx += 1;
                        self.highlighted = 0;
                        self.viewport_top_row = 0;
                    }
                }
                "escape" => {
                    self.skipped.push(self.q_idx);
                    self.q_idx += 1;
                    self.highlighted = 0;
                    self.viewport_top_row = 0;
                }
                _ => {}
            }
        }
    }

    impl FormPane for SimAgyPane {
        fn read_screen(&mut self) -> Result<String, ErrorBody> {
            Ok(self.render())
        }

        fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
            self.actions.push(action.clone());
            match action {
                Action::Keys(keys) => {
                    for key in keys {
                        self.apply_key(key);
                    }
                }
                Action::Text(text) => {
                    if self.write_in_focused {
                        self.write_in_buf.push_str(text);
                    }
                }
            }
            Ok(())
        }

        fn pause(&mut self) {}
    }

    #[test]
    fn proactive_feedback_survey_detected_only_in_bottom_interactive_region() {
        assert!(screen_has_proactive_feedback_survey(LIVE_SURVEY_SCREEN));

        // Narrow terminal wrapping the choice row across two lines still matches.
        let narrow = "\
 How's the CLI experience so far?
 Help us improve:
 [1] Good  [2] Fine
 [3] Bad  [0] Skip
esc to cancel
";
        assert!(screen_has_proactive_feedback_survey(narrow));

        // Old scrollback conversation mentioning the survey followed by normal
        // output lines must NOT match.
        let scrollback = format!(
            "{LIVE_SURVEY_SCREEN}\nline 1\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\n? for shortcuts\n"
        );
        assert!(!screen_has_proactive_feedback_survey(&scrollback));

        // Partial text missing choice tokens must NOT match.
        assert!(!screen_has_proactive_feedback_survey(
            "How's the CLI experience so far?\n[0] Skip\nesc to cancel\n"
        ));
        assert!(!screen_has_proactive_feedback_survey(
            "[1] Good  [2] Fine  [3] Bad  [0] Skip\nHow's the CLI experience so far?\n"
        ));
    }

    #[test]
    fn drive_form_auto_dismisses_survey_covering_enyo_flow_long_wrapped_options() {
        let q = question(&[ENYO_FLOW_OPT_1, ENYO_FLOW_OPT_2, ENYO_FLOW_OPT_3], false);
        let mut pane = SimAgyPane::new(vec![q.clone()], 96);
        pane.survey_covering = true;
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![1],
                other: None,
            }],
            expected: vec![(1, ENYO_FLOW_OPT_2.to_owned())],
        };
        let mut mutated_calls = 0usize;
        drive_form(&mut pane, &[q], &plan, || {
            mutated_calls += 1;
        })
        .expect("survey dismissed and wrapped option submitted");

        assert_eq!(mutated_calls, 1);
        assert_eq!(
            pane.actions,
            vec![
                Action::Keys(vec!["0"]),
                Action::Keys(vec!["down"]),
                Action::Keys(vec!["enter"]),
            ]
        );
        assert_eq!(pane.submitted, vec![(0, vec![1], None)]);
    }

    #[test]
    fn drive_dismiss_auto_dismisses_survey_then_sends_escape() {
        let q = question(&[ENYO_FLOW_OPT_1, ENYO_FLOW_OPT_2, ENYO_FLOW_OPT_3], false);
        let mut pane = SimAgyPane::new(vec![q.clone()], 84);
        pane.survey_covering = true;
        let mut escape_notified = 0usize;
        drive_dismiss(&mut pane, &[q], || escape_notified += 1)
            .expect("survey dismissed then ask skipped");

        assert_eq!(escape_notified, 1);
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["0"]), Action::Keys(vec!["escape"])]
        );
        assert_eq!(pane.skipped, vec![0]);
    }

    #[test]
    fn drive_form_does_not_send_zero_for_survey_text_in_old_scrollback() {
        let q = question(&["Alpha", "Beta"], false);

        struct ScrollbackOnlyPane(String, Vec<Action>);
        impl FormPane for ScrollbackOnlyPane {
            fn read_screen(&mut self) -> Result<String, ErrorBody> {
                Ok(self.0.clone())
            }
            fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
                self.1.push(action.clone());
                Ok(())
            }
            fn pause(&mut self) {}
        }

        let screen = format!(
            "{LIVE_SURVEY_SCREEN}\nRecent output 1\nRecent output 2\nRecent output 3\nRecent output 4\nRecent output 5\nRecent output 6\nRecent output 7\n"
        );
        let mut sb_pane = ScrollbackOnlyPane(screen, Vec::new());
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, "Alpha".into())],
        };
        let err = drive_form(&mut sb_pane, &[q], &plan, || panic!("must not mutate"))
            .expect_err("missing dialog fails");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            sb_pane.1.is_empty(),
            "old scrollback survey must never trigger a 0 keypress: {:?}",
            sb_pane.1
        );
    }

    #[test]
    fn drive_form_and_dismiss_stop_after_one_zero_when_survey_refuses_to_dismiss() {
        let q = question(&["Alpha", "Beta"], false);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, "Alpha".into())],
        };

        let mut form_pane = SimAgyPane::new(vec![q.clone()], 80);
        form_pane.survey_covering = true;
        form_pane.survey_dismisses = false;
        let err = drive_form(&mut form_pane, std::slice::from_ref(&q), &plan, || {
            panic!("survey skip must not mark ask mutated")
        })
        .expect_err("stuck survey must fail safely");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            err.message.contains("feedback survey"),
            "error should mention feedback survey: {}",
            err.message
        );
        assert_eq!(form_pane.actions, vec![Action::Keys(vec!["0"])]);
        assert!(form_pane.submitted.is_empty());

        let mut dismiss_pane = SimAgyPane::new(vec![q.clone()], 80);
        dismiss_pane.survey_covering = true;
        dismiss_pane.survey_dismisses = false;
        let err = drive_dismiss(&mut dismiss_pane, &[q], || {
            panic!("stuck survey must not trigger escape claim")
        })
        .expect_err("stuck survey must fail safely on dismiss");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            err.message.contains("feedback survey"),
            "error should mention feedback survey: {}",
            err.message
        );
        assert_eq!(dismiss_pane.actions, vec![Action::Keys(vec!["0"])]);
        assert!(dismiss_pane.skipped.is_empty());
    }

    #[test]
    fn locates_rows_separated_by_single_blank_line_without_swallowing_post_blank_text() {
        let q = question(&[LONG_A, LONG_B], false);
        let spaced = "\
> 1. Alpha option that is far too long
for one line of the pane

  2. Beta option that also wraps
onto a second screen line

  3. Write-in...
";
        let view = locate_single(spaced, &q).expect("single blank line between rows ok");
        assert_eq!(view.highlighted, 0);

        // Text after a blank line must NEVER be treated as a wrapped continuation.
        let broken_by_blank = "\
> 1. Alpha option that is far too long

for one line of the pane
  2. Beta option that also wraps
onto a second screen line
  3. Write-in...
";
        assert_eq!(
            locate_single(broken_by_blank, &q),
            Err(AgyScreenError::NotFound)
        );

        // Same invariant walking UP from a highlighted row below.
        let broken_above = "\n  1. Alpha option that is far too long

for one line of the pane
> 2. Beta option that also wraps
onto a second screen line
  3. Write-in...
";
        assert_eq!(
            locate_single(broken_above, &q),
            Err(AgyScreenError::NotFound)
        );

        // Two blank lines between rows are rejected.
        let double_blank = "\
> 1. Alpha option that is far too long
for one line of the pane


  2. Beta option that also wraps
onto a second screen line
  3. Write-in...
";
        assert_eq!(
            locate_single(double_blank, &q),
            Err(AgyScreenError::NotFound)
        );
    }

    #[test]
    fn top_clipped_dialog_preserves_true_highlight_index_and_navigates_to_row_one() {
        let q = question(&[ENYO_FLOW_OPT_1, ENYO_FLOW_OPT_2, ENYO_FLOW_OPT_3], false);
        // Row 1 scrolled off the top; row 2 is highlighted at line 0 of screen.
        let top_clipped =
            format!("> 2. {ENYO_FLOW_OPT_2}\n  3. {ENYO_FLOW_OPT_3}\n  4. Write-in...\n");
        let view = locate_single(&top_clipped, &q).expect("top-clipped window matches");
        // Critical invariant: highlighted must be row.number - 1 == 1, NOT above.len() == 0!
        assert_eq!(view.highlighted, 1);
        assert_eq!(view.checked, vec![None, Some(false), Some(false)]);

        // Driving to option 0 from a top-clipped start (row 2 highlighted) must
        // press `up` once and submit option 0, never pressing Enter on option 1.
        let mut pane = SimAgyPane::new(vec![q.clone()], 100);
        pane.viewport_rows = Some(3);
        pane.highlighted = 1;
        pane.viewport_top_row = 1; // shows rows 2, 3, 4 (row 1 clipped off top)
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, ENYO_FLOW_OPT_1.to_owned())],
        };
        drive_form(&mut pane, &[q], &plan, || {}).expect("drives up to clipped row 1");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["up"]), Action::Keys(vec!["enter"])]
        );
        assert_eq!(pane.submitted, vec![(0, vec![0], None)]);
    }

    #[test]
    fn bottom_clipped_dialog_matches_and_multi_select_reads_offscreen_checkbox_before_toggling() {
        let q = question(&["Alpha", "Beta", "Gamma", "Delta"], true);
        // Bottom-clipped screen: rows 1 and 2 visible above agy chrome; rows 3, 4, Write-in off-screen.
        let bottom_clipped = "\
? Pick targets
> 1. [ ] Alpha
  2. [x] Beta
↑/↓ Navigate · enter Select · esc Skip
esc to cancel                                 accept-edits · Gemini
";
        let view = locate_single(bottom_clipped, &q).expect("bottom-clipped window matches");
        assert_eq!(view.highlighted, 0);
        assert_eq!(view.checked, vec![Some(false), Some(true), None, None]);

        // Unclipped middle fragment with non-chrome prose below must still be rejected.
        let not_clipped = "\
? Pick targets
> 1. [ ] Alpha
  2. [x] Beta

Unrelated conversation line below
";
        assert_eq!(
            locate_single(not_clipped, &q),
            Err(AgyScreenError::NotFound)
        );

        // Multi-select where option 3 (index 2) is ALREADY checked off-screen:
        // drive_form must scroll to option 3, read `[x]`, and NOT toggle it off!
        let mut pane = SimAgyPane::new(vec![q.clone()], 80);
        pane.viewport_rows = Some(2);
        pane.checked[0] = vec![false, true, true, false];
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0, 2],
                other: None,
            }],
            expected: vec![(1, "Alpha, Gamma".into())],
        };
        drive_form(&mut pane, &[q], &plan, || {}).expect("multi-select clipped drive succeeds");
        assert_eq!(pane.submitted, vec![(0, vec![0, 2], None)]);
    }

    #[test]
    fn multi_question_scrolled_off_header_requires_unique_question_match() {
        let q1 = question(&["Deploy preview", "Wait for review"], false);
        let q2 = question(&["macOS", "Linux"], false);
        let distinct_ask = [q1.clone(), q2.clone()];

        // Header scrolled off-screen on Q1 -> uniquely matches Q1, does not match Q2.
        let q1_no_header = "> 1. Deploy preview\n  2. Wait for review\n  3. Write-in...\n";
        let view = locate_question_in_ask(q1_no_header, &distinct_ask, 0)
            .expect("unique Q1 without header succeeds");
        assert_eq!(view.highlighted, 0);

        // Same screen while expecting Q2 -> detects WrongQuestion(found: 1, expected: 2).
        assert_eq!(
            locate_question_in_ask(q1_no_header, &distinct_ask, 1),
            Err(AgyScreenError::WrongQuestion {
                found: 1,
                expected: 2,
            })
        );

        // Visible wrong header STILL returns WrongQuestion even if options match.
        let wrong_header =
            "Question 2/2: Second\n> 1. Deploy preview\n  2. Wait for review\n  3. Write-in...\n";
        assert_eq!(
            locate_question_in_ask(wrong_header, &distinct_ask, 0),
            Err(AgyScreenError::WrongQuestion {
                found: 2,
                expected: 1,
            })
        );

        // Conflicting headers on screen always fail with Ambiguous.
        let conflicting = "Question 1/2: First\nQuestion 2/2: Second\n> 1. Deploy preview\n  2. Wait for review\n  3. Write-in...\n";
        assert_eq!(
            locate_question_in_ask(conflicting, &distinct_ask, 0),
            Err(AgyScreenError::Ambiguous)
        );

        // Identical options across Q1 and Q2 with scrolled-off header -> Ambiguous (never guess).
        let same_opts_ask = [
            question(&["Yes", "No"], false),
            question(&["Yes", "No"], false),
        ];
        let yes_no_no_header = "> 1. Yes\n  2. No\n  3. Write-in...\n";
        assert_eq!(
            locate_question_in_ask(yes_no_no_header, &same_opts_ask, 0),
            Err(AgyScreenError::Ambiguous)
        );
    }

    #[test]
    fn clipped_window_rejects_lookalike_offscreen_option_and_single_row_windows() {
        let q = question(&["Use read only mode", "Use readonly mode", "Gamma"], false);
        // Row 1 scrolled off-screen; row 2 wraps at "read\nonly" so it matches
        // off-screen row 1 as well -> UnclearOrder!
        let ambiguous_clipped = "> 2. Use read\nonly mode\n  3. Gamma\n  4. Write-in...\n";
        assert_eq!(
            locate_single(ambiguous_clipped, &q),
            Err(AgyScreenError::UnclearOrder)
        );

        // Only 1 row visible when total_rows >= 2 -> NotFound (never trust 1 row).
        let single_row_clipped = "> 3. Gamma\n";
        assert_eq!(
            locate_single(single_row_clipped, &q),
            Err(AgyScreenError::NotFound)
        );
    }

    struct FixedScreenPane {
        screen: String,
        actions: Vec<Action>,
    }

    impl FixedScreenPane {
        fn new(screen: impl Into<String>) -> Self {
            Self {
                screen: screen.into(),
                actions: Vec::new(),
            }
        }
    }

    impl FormPane for FixedScreenPane {
        fn read_screen(&mut self) -> Result<String, ErrorBody> {
            Ok(self.screen.clone())
        }
        fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
            self.actions.push(action.clone());
            Ok(())
        }
        fn pause(&mut self) {}
    }

    #[test]
    fn recent_survey_text_above_normal_composer_does_not_inject_zero() {
        let survey_then_composer = concat!(
            " How's the CLI experience so far? Help us improve:\n",
            " [1] Good  [2] Fine  [3] Bad  [0] Skip\n",
            "\n",
            "──────────────────────────────────────────────────────────\n",
            "> \n",
            "──────────────────────────────────────────────────────────\n",
            "? for shortcuts                     accept-edits · Gemini\n",
        );
        assert!(!screen_has_proactive_feedback_survey(survey_then_composer));

        let survey_then_prompt_and_esc = concat!(
            " How's the CLI experience so far? Help us improve:\n",
            " [1] Good  [2] Fine  [3] Bad  [0] Skip\n",
            "❯ \n",
            "esc to cancel\n",
        );
        assert!(!screen_has_proactive_feedback_survey(
            survey_then_prompt_and_esc
        ));

        let survey_with_intervening_line = "\
 How's the CLI experience so far? Help us improve:
 Someone quoted the choices below:
 [1] Good  [2] Fine  [3] Bad  [0] Skip
esc to cancel
";
        assert!(!screen_has_proactive_feedback_survey(
            survey_with_intervening_line
        ));

        let q = question(&["Alpha", "Beta"], false);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, "Alpha".into())],
        };

        let mut form_pane = FixedScreenPane::new(survey_then_composer);
        let err = drive_form(&mut form_pane, std::slice::from_ref(&q), &plan, || {
            panic!("composer screen must not mutate")
        })
        .expect_err("composer screen must fail");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            form_pane.actions.is_empty(),
            "drive_form must send 0 keys on composer screen: {:?}",
            form_pane.actions
        );

        let mut dismiss_pane = FixedScreenPane::new(survey_then_composer);
        let err = drive_dismiss(&mut dismiss_pane, std::slice::from_ref(&q), || {
            panic!("composer screen must not claim dismiss")
        })
        .expect_err("composer screen dismiss must fail");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            dismiss_pane.actions.is_empty(),
            "drive_dismiss must send 0 keys on composer screen: {:?}",
            dismiss_pane.actions
        );
    }

    #[test]
    fn headerless_clipped_q2_with_partial_third_option_is_not_mistaken_for_q1() {
        // Probe A: Q1 has ["Yes", "No"] (row 3 is Write-in...), Q2 has ["Yes", "No", long 3rd opt].
        // Headerless clipped Q2 shows only the first wrapped line of row 3.
        let q1 = question(&["Yes", "No"], false);
        let q2 = question(
            &[
                "Yes",
                "No",
                "Keep prod dumps and archive them for 30 days before cleanup",
            ],
            false,
        );
        let ask = [q1, q2];
        let clipped_q2_screen = "\
> 1. Yes
  2. No
  3. Keep prod dumps
esc to cancel
";
        assert_eq!(
            locate_question_in_ask(clipped_q2_screen, &ask, 0),
            Err(AgyScreenError::NotFound)
        );

        let plan = AgyPlan {
            targets: vec![
                QuestionTarget {
                    checked: vec![0],
                    other: None,
                },
                QuestionTarget {
                    checked: vec![1],
                    other: None,
                },
            ],
            expected: vec![(1, "Yes".into()), (2, "No".into())],
        };
        let mut form_pane = FixedScreenPane::new(clipped_q2_screen);
        let err = drive_form(&mut form_pane, &ask, &plan, || {
            panic!("clipped Q2 must not mark mutation while expecting Q1")
        })
        .expect_err("clipped Q2 must refuse drive_form");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            form_pane.actions.is_empty(),
            "drive_form must not send keys: {:?}",
            form_pane.actions
        );

        let mut dismiss_pane = FixedScreenPane::new(clipped_q2_screen);
        let err = drive_dismiss(&mut dismiss_pane, &ask, || {
            panic!("clipped Q2 must not mark escape while expecting Q1")
        })
        .expect_err("clipped Q2 must refuse drive_dismiss");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            dismiss_pane.actions.is_empty(),
            "drive_dismiss must not send keys: {:?}",
            dismiss_pane.actions
        );

        // Probe B: Same defect class even when row 3 matches Q1's real option 3:
        // Q1 has ["Yes", "No", "Cancel"], Q2 has ["Yes", "No", "Cancel and revert everything"].
        // Bottom-clipped row 3 ("Cancel") is a prefix of Q2's option 3, so it cannot rule out Q2.
        let q1_prefix = question(&["Yes", "No", "Cancel"], false);
        let q2_longer = question(&["Yes", "No", "Cancel and revert everything now"], false);
        let prefix_ask = [q1_prefix, q2_longer];
        let clipped_prefix_screen = "\
> 1. Yes
  2. No
  3. Cancel
esc to cancel
";
        assert_eq!(
            locate_question_in_ask(clipped_prefix_screen, &prefix_ask, 0),
            Err(AgyScreenError::NotFound)
        );
        assert_eq!(
            locate_question_in_ask(clipped_prefix_screen, &prefix_ask, 1),
            Err(AgyScreenError::NotFound)
        );
    }

    #[test]
    fn complete_ask_with_wrapped_label_identical_to_chrome_is_accepted() {
        let q = question(&["Show keyboard hint ? for shortcuts", "Hide hint"], false);
        let screen_hi_row_1 = "\
? Pick footer style
> 1. Show keyboard hint
? for shortcuts
  2. Hide hint
  3. Write-in...
esc to cancel
";
        let view = locate_question_in_ask(screen_hi_row_1, std::slice::from_ref(&q), 0)
            .expect("wrapped chrome-like continuation below highlight must match");
        assert_eq!(view.highlighted, 0);

        let screen_hi_row_2 = "\
? Pick footer style
  1. Show keyboard hint
? for shortcuts
> 2. Hide hint
  3. Write-in...
esc to cancel
";
        let view2 = locate_question_in_ask(screen_hi_row_2, std::slice::from_ref(&q), 0)
            .expect("wrapped chrome-like continuation above highlight must match");
        assert_eq!(view2.highlighted, 1);

        let mut pane = FixedScreenPane::new(screen_hi_row_1);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, "Show keyboard hint ? for shortcuts".into())],
        };
        let mut mutated = 0usize;
        drive_form(&mut pane, std::slice::from_ref(&q), &plan, || mutated += 1)
            .expect("complete ask with wrapped chrome-like continuation submits");
        assert_eq!(mutated, 1);
        assert_eq!(pane.actions, vec![Action::Keys(vec!["enter"])]);
    }

    #[test]
    fn wrapped_option_starting_with_your_answer_is_not_mistaken_for_write_in_editor() {
        let q = question(
            &[
                "Show the custom label Your answer: to the user",
                "Keep default",
            ],
            false,
        );
        let screen = "\
? Pick label
> 1. Show the custom label
Your answer: to the user
  2. Keep default
  3. Write-in...
esc to cancel
";
        let view = locate_single(screen, &q).expect("wrapped Your answer: continuation must match");
        assert_eq!(view.highlighted, 0);
        assert!(
            !view.write_in_focused,
            "Your answer: inside an option continuation must not mark write_in_focused"
        );

        // Drive form must submit option 1 cleanly.
        let mut pane = FixedScreenPane::new(screen);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, "Show the custom label Your answer: to the user".into())],
        };
        drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect("must submit option whose wrapped continuation starts with Your answer:");
        assert_eq!(pane.actions, vec![Action::Keys(vec!["enter"])]);

        // When a real write-in editor IS open below the option list, it must still be detected.
        let editor_open_screen = "\
? Pick label
  1. Show the custom label
Your answer: to the user
  2. Keep default
> 3. Write-in...

Your answer:
> custom input
esc to cancel
";
        let editor_view =
            locate_single(editor_open_screen, &q).expect("dialog with active editor must parse");
        assert!(
            editor_view.write_in_focused,
            "real Your answer: below the option list must still set write_in_focused"
        );
        assert!(
            !verify_write_in_editor_poll(screen, std::slice::from_ref(&q), 0, &[]).unwrap(),
            "verify_write_in_editor_poll must ignore Your answer: inside an option continuation"
        );
        assert!(
            verify_write_in_editor_poll(editor_open_screen, std::slice::from_ref(&q), 0, &[])
                .unwrap(),
            "verify_write_in_editor_poll must detect real Your answer: below the option list"
        );
        let clipped_write_in_only = "> 3. Write-in...\n\nYour answer:\n> \n";
        assert!(
            verify_write_in_editor_poll(clipped_write_in_only, std::slice::from_ref(&q), 0, &[])
                .unwrap(),
            "verify_write_in_editor_poll must accept 1-row clipped Write-in row with editor"
        );
    }

    #[test]
    fn narrow_seven_line_bottom_anchored_survey_is_detected_and_dismissed() {
        let narrow_survey = "\
Some prior conversation output
How's the CLI
experience so
far? Help us
improve:
[1] Good [2]
Fine [3] Bad
[0] Skip
esc to cancel
";
        assert!(
            screen_has_proactive_feedback_survey(narrow_survey),
            "7-line narrow bottom-anchored survey must be recognized"
        );

        // Bare (no subtitle) narrow survey also works across >= 7 lines.
        let narrow_bare = "\
How's
the
CLI
experience
so
far?
[1] Good
[2] Fine
[3] Bad
[0] Skip
";
        assert!(
            screen_has_proactive_feedback_survey(narrow_bare),
            "10-line narrow bare survey must be recognized"
        );

        // Prefix text on the `How's` line must still be rejected.
        let prefixed = "\
Quoted: How's the CLI experience so far?
[1] Good  [2] Fine  [3] Bad  [0] Skip
";
        assert!(
            !screen_has_proactive_feedback_survey(prefixed),
            "survey with prefix tokens on prompt line must be rejected"
        );

        // Single-line pasted survey must still be rejected.
        let single_line =
            "How's the CLI experience so far? Help us improve: [1] Good [2] Fine [3] Bad [0] Skip\n";
        assert!(
            !screen_has_proactive_feedback_survey(single_line),
            "single-line survey must be rejected"
        );
    }

    struct SequencePane {
        screens: Vec<String>,
        reads: usize,
        actions: Vec<Action>,
    }

    impl SequencePane {
        fn new(screens: impl IntoIterator<Item = impl Into<String>>) -> Self {
            Self {
                screens: screens.into_iter().map(Into::into).collect(),
                reads: 0,
                actions: Vec::new(),
            }
        }
    }

    impl FormPane for SequencePane {
        fn read_screen(&mut self) -> Result<String, ErrorBody> {
            let idx = self.reads.min(self.screens.len() - 1);
            self.reads += 1;
            Ok(self.screens[idx].clone())
        }
        fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
            self.actions.push(action.clone());
            Ok(())
        }
        fn pause(&mut self) {}
    }

    #[test]
    fn multi_select_refuses_when_earlier_checkbox_changes_on_recheck() {
        // Request Beta only; start with both unchecked and Beta highlighted.
        // Before Beta's pre-toggle recheck, an operator checks BOTH Alpha and Beta.
        // Driver must refuse without sending Space or Enter (never submit [Alpha, Beta]).
        let q = question(&["Alpha", "Beta"], true);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![1],
                other: None,
            }],
            expected: vec![(1, "Beta".into())],
        };
        let mut pane = SequencePane::new([
            "? Pick\n  1. [ ] Alpha\n> 2. [ ] Beta\n  3. Write-in...\n",
            "? Pick\n  1. [x] Alpha\n> 2. [x] Beta\n  3. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {
            panic!("external checkbox drift must not mark mutation or press Enter")
        })
        .expect_err("external checkbox drift on earlier row must refuse submission");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            pane.actions.is_empty(),
            "must send zero keys when earlier checkbox drifted: {:?}",
            pane.actions
        );

        // Also refuse if an earlier checkbox changes while stepping off Write-in before Enter.
        let mut writein_step_pane = SequencePane::new([
            "? Pick\n  1. [ ] Alpha\n  2. [x] Beta\n> 3. Write-in...\n",
            "? Pick\n  1. [x] Alpha\n> 2. [x] Beta\n  3. Write-in...\n",
        ]);
        let err = drive_form(
            &mut writein_step_pane,
            std::slice::from_ref(&q),
            &plan,
            || panic!("checkbox drift while stepping off Write-in must not press Enter"),
        )
        .expect_err("checkbox drift while stepping off Write-in must refuse");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            writein_step_pane.actions,
            vec![Action::Keys(vec!["up"])],
            "must stop after stepping off Write-in without sending enter"
        );
    }

    #[test]
    fn multi_select_rechecks_highlight_before_toggling_already_highlighted_row() {
        let q = question(&["Alpha", "Beta"], true);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![0],
                other: None,
            }],
            expected: vec![(1, "Alpha".into())],
        };

        // First read highlights row 1; before toggling, an operator arrow key
        // moves the highlight to row 2. Driver must recheck and refuse cleanly
        // without sending `space` or keeping the claim.
        let mut pane = SequencePane::new([
            "? Pick\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. Write-in...\n",
            "? Pick\n  1. [ ] Alpha\n> 2. [ ] Beta\n  3. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {
            panic!("shifted highlight must not mark mutation or keep claim")
        })
        .expect_err("shifted highlight must fail before toggling");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            pane.actions.is_empty(),
            "must not send space after highlight shifted: {:?}",
            pane.actions
        );

        // If the fresh recheck finds the operator already checked row 1,
        // drive_form must NOT send `space` (which would uncheck it), only `enter`.
        let mut already_checked_pane = SequencePane::new([
            "? Pick\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. Write-in...\n",
            "? Pick\n> 1. [x] Alpha\n  2. [ ] Beta\n  3. Write-in...\n",
        ]);
        drive_form(
            &mut already_checked_pane,
            std::slice::from_ref(&q),
            &plan,
            || {},
        )
        .expect("already checked on recheck submits without toggling off");
        assert_eq!(
            already_checked_pane.actions,
            vec![Action::Keys(vec!["enter"])]
        );
    }

    #[test]
    fn valid_write_in_succeeds_when_editor_pushes_header_offscreen_with_repeated_options() {
        let q1 = question(&["Yes", "No"], false);
        let q2 = question(&["Yes", "No"], false);
        let ask = [q1, q2];
        let plan = AgyPlan {
            targets: vec![
                QuestionTarget {
                    checked: vec![],
                    other: Some("Custom".into()),
                },
                QuestionTarget {
                    checked: vec![1],
                    other: None,
                },
            ],
            expected: vec![(1, "Custom".into()), (2, "No".into())],
        };

        // Q1 starts with header visible on row 1; moving to Write-in lands on row 3;
        // opening the editor pushes `Question 1/2:` off-screen (options match Q2 too),
        // then submitting advances to Q2.
        let mut pane = SequencePane::new([
            "Question 1/2: First?\n> 1. Yes\n  2. No\n  3. Write-in...\n",
            "Question 1/2: First?\n  1. Yes\n  2. No\n> 3. Write-in...\n",
            "  1. Yes\n  2. No\n> 3. Write-in...\n\nYour answer:\n> \nesc to cancel\n",
            "Question 2/2: Second?\n> 1. Yes\n  2. No\n  3. Write-in...\n",
            "Question 2/2: Second?\n  1. Yes\n> 2. No\n  3. Write-in...\n",
        ]);
        drive_form(&mut pane, &ask, &plan, || {})
            .expect("headerless opened write-in editor for verified Q1 must succeed");
        assert_eq!(
            pane.actions,
            vec![
                Action::Keys(vec!["down", "down"]),
                Action::Keys(vec!["enter"]),
                Action::Text("Custom".into()),
                Action::Keys(vec!["enter"]),
                Action::Keys(vec!["down"]),
                Action::Keys(vec!["enter"]),
            ]
        );
    }

    #[test]
    fn multi_select_aborts_on_checkbox_drift_seen_on_discarded_poll_before_clipping() {
        let q = question(&["Alpha", "Beta", "Gamma"], true);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![1],
                other: None,
            }],
            expected: vec![(1, "Beta".into())],
        };
        // Poll 1 (initial): Alpha=[ ], Beta=[ ], Gamma=[ ], hi=Alpha.
        // Driver sends `down` to move to Beta.
        // Poll 2 (during move_cursor): highlight is still on Alpha (so predicate is false),
        // BUT Alpha visibly flipped to [x]!
        // Poll 3: highlight lands on Beta and viewport clips Alpha off-screen.
        // Driver must abort on Poll 2 rather than discarding it and submitting [Alpha, Beta].
        let mut pane = SequencePane::new([
            "? Pick\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. [ ] Gamma\n  4. Write-in...\n",
            "? Pick\n> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Gamma\n  4. Write-in...\n",
            "> 2. [x] Beta\n  3. [ ] Gamma\n  4. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {
            panic!("discarded-poll checkbox drift must abort before Space or Enter")
        })
        .expect_err("must abort on visible checkbox drift seen on intermediate poll");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["down"])],
            "must not send space or enter after drift on intermediate poll: {:?}",
            pane.actions
        );
    }

    #[test]
    fn multi_select_write_in_aborts_when_editor_open_snapshot_shows_extra_checked_option() {
        let q = question(&["Alpha", "Beta"], true);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![1],
                other: Some("Custom".into()),
            }],
            expected: vec![(1, "Beta, Custom".into())],
        };
        // Initial: Alpha=[ ], Beta=[x], hi=Write-in.
        // Same-row settle on Write-in: still Alpha=[ ], Beta=[x], hi=Write-in.
        // Driver sends Enter to open editor.
        // Editor-open snapshot visibly shows Alpha=[x] (extra selection!).
        // Driver must abort before typing "Custom" or pressing final Enter.
        let mut pane = SequencePane::new([
            "? Pick\n  1. [ ] Alpha\n  2. [x] Beta\n> 3. Write-in...\n",
            "? Pick\n  1. [ ] Alpha\n  2. [x] Beta\n> 3. Write-in...\n",
            "? Pick\n  1. [x] Alpha\n  2. [x] Beta\n> 3. Write-in...\n\nYour answer:\n> \n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect_err("extra checked Alpha on editor-open snapshot must abort submission");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["enter"])],
            "must not type write-in text or send final enter after checkbox drift: {:?}",
            pane.actions
        );
    }

    #[test]
    fn clipped_post_enter_option_with_your_answer_continuation_is_not_mistaken_for_editor() {
        let q = question(
            &[
                "Show the custom label Your answer: to the user",
                "Keep default",
            ],
            false,
        );
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![],
                other: Some("Custom".into()),
            }],
            expected: vec![(1, "Custom".into())],
        };
        // Starts on Write-in (row 3), sends Enter to open editor, but post-Enter
        // snapshot is clipped to ONLY row 1 + its wrapped `Your answer:` continuation
        // (no Write-in row, no editor). Must refuse instead of typing Custom + Enter.
        let mut pane = SequencePane::new([
            "? Pick\n  1. Show the custom label\nYour answer: to the user\n  2. Keep default\n> 3. Write-in...\n",
            "? Pick\n  1. Show the custom label\nYour answer: to the user\n  2. Keep default\n> 3. Write-in...\n",
            "> 1. Show the custom label\nYour answer: to the user\n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect_err("clipped single option with Your answer: continuation is not an editor");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["enter"])],
            "must not type text or send final enter without verified Write-in editor: {:?}",
            pane.actions
        );
    }

    #[test]
    fn multi_select_aborts_on_drift_in_plausibly_clipped_move_poll() {
        let q = question(
            &[
                "Alpha",
                "Beta",
                "Gamma option with a long wrapped tail that can clip at the bottom edge",
            ],
            true,
        );
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![1],
                other: None,
            }],
            expected: vec![(1, "Beta".into())],
        };
        // Initial: Alpha=[ ], Beta=[ ], Gamma=[ ], hi=Alpha.
        // Driver sends `down` to move to Beta.
        // Poll 1: Alpha visibly flipped to [x], while row 3 is clipped at bottom (`PlausiblyClipped`).
        // Poll 2: viewport scrolls so Alpha is hidden off-screen and Beta is highlighted & checked.
        // Driver must abort on Poll 1 rather than discarding it and submitting [Alpha, Beta].
        let mut pane = SequencePane::new([
            "? Pick\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. [ ] Gamma option with a long wrapped tail that can clip at the bottom edge\n  4. Write-in...\n",
            "? Pick\n> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Gamma option\nesc to cancel\n",
            "> 2. [x] Beta\n  3. [ ] Gamma option with a long wrapped tail that can clip at the bottom edge\n  4. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {
            panic!("drift on PlausiblyClipped poll must abort before Space or Enter")
        })
        .expect_err("must abort on checkbox drift in PlausiblyClipped poll");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["down"])],
            "must not submit after visible drift on PlausiblyClipped poll: {:?}",
            pane.actions
        );
    }

    #[test]
    fn multi_select_write_in_aborts_on_drift_in_plausibly_clipped_editor_poll() {
        let q = question(&["Alpha", "Beta"], true);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![1],
                other: Some("Custom".into()),
            }],
            expected: vec![(1, "Beta, Custom".into())],
        };
        // Initial + same-row settle on Write-in: Alpha=[ ], Beta=[x], hi=Write-in.
        // Driver sends Enter to open editor.
        // Editor poll 1: Alpha visibly flipped to [x], while Write-in label is clipped (`3. Write-in`).
        // Editor poll 2: viewport scrolls Alpha off-screen and shows Beta=[x], Write-in..., Your answer:.
        // Driver must abort on Editor poll 1 rather than discarding it and submitting [Alpha, Beta, Custom].
        let mut pane = SequencePane::new([
            "? Pick\n  1. [ ] Alpha\n  2. [x] Beta\n> 3. Write-in...\n",
            "? Pick\n  1. [ ] Alpha\n  2. [x] Beta\n> 3. Write-in...\n",
            "? Pick\n  1. [x] Alpha\n  2. [x] Beta\n> 3. Write-in\nesc to cancel\n",
            "  2. [x] Beta\n> 3. Write-in...\n\nYour answer:\n> \n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect_err("must abort on checkbox drift in PlausiblyClipped editor poll");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["enter"])],
            "must not type Custom or press final Enter after drift in clipped editor poll: {:?}",
            pane.actions
        );
    }

    #[test]
    fn survey_separated_by_blank_line_between_prompt_and_choices_is_rejected() {
        let blank_separated = "\
How's the CLI experience so far?

[1] Good  [2] Fine  [3] Bad  [0] Skip
";
        assert!(
            !screen_has_proactive_feedback_survey(blank_separated),
            "blank line between prompt and choices must permanently end the survey block"
        );
        let blank_with_subtitle = "\
How's the CLI experience so far? Help us improve:

[1] Good  [2] Fine  [3] Bad  [0] Skip
";
        assert!(
            !screen_has_proactive_feedback_survey(blank_with_subtitle),
            "blank line between subtitle and choices must reject survey"
        );

        let q = question(&["Yes", "No"], false);
        let mut pane = FixedScreenPane::new(blank_separated);
        let err = drive_dismiss(&mut pane, std::slice::from_ref(&q), || {
            panic!("blank-separated survey must not send escape")
        })
        .expect_err("blank-separated survey must fail without sending 0");
        assert_eq!(err.code, "ask_ui_not_found");
        assert!(
            pane.actions.is_empty(),
            "drive_dismiss must send zero keys on blank-separated survey: {:?}",
            pane.actions
        );
    }

    #[test]
    fn clipped_one_row_soft_wrapped_write_in_with_editor_succeeds() {
        let q = question(&["Alpha", "Beta"], false);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![],
                other: Some("Custom".into()),
            }],
            expected: vec![(1, "Custom".into())],
        };
        // Narrow viewport: after Enter opens the editor, sibling options clip off-screen
        // and the highlighted Write-in row soft-wraps across two lines (`> 3. Write-in` / `...`).
        let mut pane = SequencePane::new([
            "? Pick\n  1. Alpha\n  2. Beta\n> 3. Write-in\n...\n",
            "? Pick\n  1. Alpha\n  2. Beta\n> 3. Write-in\n...\n",
            "> 3. Write-in\n...\n\nYour answer:\n> \nesc to cancel\n",
        ]);
        drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect("1-row soft-wrapped Write-in with open editor must succeed");
        assert_eq!(
            pane.actions,
            vec![
                Action::Keys(vec!["enter"]),
                Action::Text("Custom".into()),
                Action::Keys(vec!["enter"]),
            ]
        );
    }

    #[test]
    fn multi_select_refuses_after_overlapping_headerless_clipped_move_drift() {
        let q1 = question(&["Alpha", "Beta", "Keep backup in staging"], true);
        let q2 = question(&["Alpha", "Beta", "Keep backup in prod"], true);
        let ask = [q1, q2];
        let plan = AgyPlan {
            targets: vec![
                QuestionTarget {
                    checked: vec![1],
                    other: None,
                },
                QuestionTarget {
                    checked: vec![0],
                    other: None,
                },
            ],
            expected: vec![(1, "Beta".into()), (2, "Alpha".into())],
        };
        // Initial: Q1 with Alpha=[ ], Beta=[ ], hi=Alpha. Driver sends `down` to Beta.
        // Move poll 1: headerless clipped frame overlapping Q1 & Q2 shows Alpha=[x] (`Keep backup`).
        // Move poll 2: Q1 identified uniquely (`Keep backup in staging`), but Alpha scrolled off-screen.
        // Driver must NOT submit without visibly reverifying Alpha == [ ].
        let mut pane = SequencePane::new([
            "Question 1/2: First?\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup\nesc to cancel\n",
            "> 2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, &ask, &plan, || {
            panic!("unresolved overlapping headerless drift must refuse before Space or Enter")
        })
        .expect_err("must refuse when Alpha scrolled off without reverifying pending doubt");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["down"])],
            "must send only down, never Space or Enter: {:?}",
            pane.actions
        );

        // If a subsequent unambiguous Q1 frame visibly reverifies Alpha=[ ], doubt clears and succeeds.
        let mut recovered_pane = SequencePane::new([
            "Question 1/2: First?\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup\nesc to cancel\n",
            "Question 1/2: First?\n  1. [ ] Alpha\n> 2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "Question 1/2: First?\n  1. [ ] Alpha\n> 2. [x] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "Question 2/2: Second?\n> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup in prod\n  4. Write-in...\n",
        ]);
        drive_form(&mut recovered_pane, &ask, &plan, || {})
            .expect("visibly reverifying Alpha=[ ] on Q1 clears pending doubt");
    }

    #[test]
    fn multi_select_refuses_after_overlapping_headerless_clipped_toggle_drift() {
        let q1 = question(&["Alpha", "Beta", "Keep backup in staging"], true);
        let q2 = question(&["Alpha", "Beta", "Keep backup in prod"], true);
        let ask = [q1, q2];
        let plan = AgyPlan {
            targets: vec![
                QuestionTarget {
                    checked: vec![1],
                    other: None,
                },
                QuestionTarget {
                    checked: vec![0],
                    other: None,
                },
            ],
            expected: vec![(1, "Beta".into()), (2, "Alpha".into())],
        };
        // Initial: Q1 Alpha=[ ], Beta=[ ], hi=Beta. Same-row settle sees Alpha=[ ], Beta=[ ].
        // Driver sends `space` on Beta.
        // Toggle poll 1: headerless clipped frame overlapping Q1 & Q2 shows Alpha=[x] (`Keep backup`).
        // Toggle poll 2: Q1 identified uniquely (`Keep backup in staging`), Alpha scrolled off-screen.
        // Driver must NOT send Enter.
        let mut pane = SequencePane::new([
            "Question 1/2: First?\n  1. [ ] Alpha\n> 2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "Question 1/2: First?\n  1. [ ] Alpha\n> 2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "  1. [x] Alpha\n> 2. [x] Beta\n  3. [ ] Keep backup\nesc to cancel\n",
            "> 2. [x] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, &ask, &plan, || {})
            .expect_err("must refuse Enter after overlapping headerless toggle drift");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["space"])],
            "must stop after space without sending Enter: {:?}",
            pane.actions
        );
    }

    #[test]
    fn order_ambiguous_rows_above_clipped_bottom_row_do_not_trigger_false_checkbox_drift() {
        let q = question(
            &[
                "Use read only mode",
                "Use readonly mode",
                "Gamma option with a long wrapped tail",
            ],
            true,
        );
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![2],
                other: None,
            }],
            expected: vec![(1, "Gamma option with a long wrapped tail".into())],
        };
        // Initial: all 3 unchecked, hi=row 1. Driver verifies row 1 & 2 unchecked, moves `down down` to row 3.
        // Move poll 1: rows 1 & 2 both wrap identically as `Use read\nonly mode` (ambiguous order!)
        // with row 1 `[x]` and row 3 clipped (`Gamma option`). Must NOT treat order-ambiguous row 1 as
        // definitive drift; waits for poll 2 where all rows are unambiguous and unchecked, then toggles row 3.
        let mut pane = SequencePane::new([
            "? Pick\n> 1. [ ] Use read only mode\n  2. [ ] Use readonly mode\n  3. [ ] Gamma option with a long wrapped tail\n  4. Write-in...\n",
            "? Pick\n  1. [x] Use read\nonly mode\n  2. [ ] Use read\nonly mode\n> 3. [ ] Gamma option\nesc to cancel\n",
            "? Pick\n  1. [ ] Use read only mode\n  2. [ ] Use readonly mode\n> 3. [ ] Gamma option with a long wrapped tail\n  4. Write-in...\n",
            "? Pick\n  1. [ ] Use read only mode\n  2. [ ] Use readonly mode\n> 3. [x] Gamma option with a long wrapped tail\n  4. Write-in...\n",
        ]);
        drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect("order-ambiguous clipped poll must not abort before unambiguous frame arrives");
        assert_eq!(
            pane.actions,
            vec![
                Action::Keys(vec!["down", "down"]),
                Action::Keys(vec!["space"]),
                Action::Keys(vec!["enter"]),
            ]
        );
    }

    #[test]
    fn distinct_alpha_drift_is_caught_despite_order_ambiguous_neighbors_on_clipped_move() {
        let q = question(
            &[
                "Alpha",
                "Use read only mode",
                "Use readonly mode",
                "Gamma option with a long wrapped tail",
            ],
            true,
        );
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![3],
                other: None,
            }],
            expected: vec![(1, "Gamma option with a long wrapped tail".into())],
        };
        // Initial: all unchecked, hi=row 1. Driver verifies rows 1..3 unchecked, moves down 3 to row 4.
        // Move poll 1: distinct Alpha flipped to [x], while rows 2 & 3 wrap identically (order-ambiguous)
        // and row 4 is clipped (`Gamma option`). Alpha's identity IS unambiguous -> must abort immediately!
        // Move poll 2 (would be reached if poll 1 dropped Alpha): Alpha scrolled off-screen, row 4 highlighted.
        let mut pane = SequencePane::new([
            "? Pick\n> 1. [ ] Alpha\n  2. [ ] Use read only mode\n  3. [ ] Use readonly mode\n  4. [ ] Gamma option with a long wrapped tail\n  5. Write-in...\n",
            "? Pick\n  1. [x] Alpha\n  2. [ ] Use read\nonly mode\n  3. [ ] Use read\nonly mode\n> 4. [ ] Gamma option\nesc to cancel\n",
            "  2. [ ] Use read only mode\n  3. [ ] Use readonly mode\n> 4. [ ] Gamma option with a long wrapped tail\n  5. Write-in...\n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {
            panic!("distinct Alpha drift on order-ambiguous frame must abort before Space or Enter")
        })
        .expect_err("must catch distinct Alpha drift despite ambiguous neighbors");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["down", "down", "down"])],
            "must stop before Space or Enter: {:?}",
            pane.actions
        );
    }

    #[test]
    fn distinct_alpha_drift_is_caught_despite_order_ambiguous_neighbors_on_editor_poll() {
        let q = question(&["Alpha", "Use read only mode", "Use readonly mode"], true);
        let plan = AgyPlan {
            targets: vec![QuestionTarget {
                checked: vec![],
                other: Some("Custom".into()),
            }],
            expected: vec![(1, "Custom".into())],
        };
        // Initial + same-row settle on Write-in: all 3 unchecked, hi=row 4 (Write-in...).
        // Driver sends Enter to open editor.
        // Editor poll 1: distinct Alpha flipped to [x], while rows 2 & 3 wrap identically (order-ambiguous).
        // Editor poll 2: Alpha scrolled off-screen, rows 2 & 3 unambiguous, Write-in editor open.
        // Driver must abort on Editor poll 1 rather than typing Custom + Enter.
        let mut pane = SequencePane::new([
            "? Pick\n  1. [ ] Alpha\n  2. [ ] Use read only mode\n  3. [ ] Use readonly mode\n> 4. Write-in...\n",
            "? Pick\n  1. [ ] Alpha\n  2. [ ] Use read only mode\n  3. [ ] Use readonly mode\n> 4. Write-in...\n",
            "? Pick\n  1. [x] Alpha\n  2. [ ] Use read\nonly mode\n  3. [ ] Use read\nonly mode\n> 4. Write-in...\n\nYour answer:\n> \n",
            "  2. [ ] Use read only mode\n  3. [ ] Use readonly mode\n> 4. Write-in...\n\nYour answer:\n> \n",
        ]);
        let err = drive_form(&mut pane, std::slice::from_ref(&q), &plan, || {})
            .expect_err("distinct Alpha drift on order-ambiguous editor poll must abort");
        assert_eq!(err.code, "ask_ui_not_found");
        assert_eq!(
            pane.actions,
            vec![Action::Keys(vec!["enter"])],
            "must not type Custom or send final Enter: {:?}",
            pane.actions
        );
    }

    #[test]
    fn pending_doubt_keeps_polling_until_reverified_within_settle_budget() {
        let q1 = question(&["Alpha", "Beta", "Keep backup in staging"], true);
        let q2 = question(&["Alpha", "Beta", "Keep backup in prod"], true);
        let ask = [q1, q2];
        let plan = AgyPlan {
            targets: vec![
                QuestionTarget {
                    checked: vec![1],
                    other: None,
                },
                QuestionTarget {
                    checked: vec![0],
                    other: None,
                },
            ],
            expected: vec![(1, "Beta".into()), (2, "Alpha".into())],
        };
        // Read 1 (initial): Q1 with Alpha=[ ], Beta=[ ], hi=Alpha. Sends `down`.
        // Read 2 (move poll 1): overlapping headerless clipped frame with Alpha=[x] -> sets pending doubt.
        // Read 3 (move poll 2): Q1 uniquely identified with Beta highlighted, but Alpha still clipped off-screen.
        //   Must NOT abort yet while settle budget remains!
        // Read 4 (move poll 3): Q1 full frame with Alpha=[ ] (clears doubt!) and Beta highlighted.
        // Read 5 (toggle poll 1): Q1 with Alpha=[ ], Beta=[x].
        // Read 6 (Q2 initial): Q2 with Alpha=[x] already checked.
        let mut pane = SequencePane::new([
            "Question 1/2: First?\n> 1. [ ] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup\nesc to cancel\n",
            "> 2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "Question 1/2: First?\n  1. [ ] Alpha\n> 2. [ ] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "Question 1/2: First?\n  1. [ ] Alpha\n> 2. [x] Beta\n  3. [ ] Keep backup in staging\n  4. Write-in...\n",
            "Question 2/2: Second?\n> 1. [x] Alpha\n  2. [ ] Beta\n  3. [ ] Keep backup in prod\n  4. Write-in...\n",
        ]);
        drive_form(&mut pane, &ask, &plan, || {}).expect(
            "settle loop must keep polling within budget and succeed once Alpha reverifies",
        );
        assert_eq!(
            pane.actions,
            vec![
                Action::Keys(vec!["down"]),
                Action::Keys(vec!["space"]),
                Action::Keys(vec!["enter"]),
                Action::Keys(vec!["enter"]),
            ]
        );
    }

    #[test]
    fn seeded_property_fuzz_wrapping_clipping_spacing_and_survey_overlays() {
        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn range(&mut self, upper: usize) -> usize {
                (self.next_u64() as usize) % upper
            }
        }

        const WORDS: [&str; 16] = [
            "deploy", "preview", "staging", "canary", "merge", "review", "rollback", "verify",
            "cluster", "pipeline", "release", "monitor", "snapshot", "worker", "migrate",
            "compact",
        ];

        let mut rng = Rng(0xA670_5EED_2026_1208);

        for iter in 0..300 {
            let num_questions = 1 + rng.range(3);
            let mut questions = Vec::with_capacity(num_questions);
            let mut targets = Vec::with_capacity(num_questions);
            let mut expected = Vec::with_capacity(num_questions);

            for q_i in 0..num_questions {
                let multi = rng.range(2) == 1;
                let num_opts = 2 + rng.range(5); // 2..=6 options
                let mut opts = Vec::with_capacity(num_opts);
                for o_i in 0..num_opts {
                    // Unique tag prefix guarantees distinct options across the ask.
                    let word_count = 2 + rng.range(22);
                    let mut label = format!("Q{q_i}O{o_i}");
                    for _ in 0..word_count {
                        label.push(' ');
                        label.push_str(WORDS[rng.range(WORDS.len())]);
                    }
                    opts.push(label);
                }
                let use_other = rng.range(5) == 0;
                let checked = if multi {
                    let mut picks = Vec::new();
                    for o_i in 0..num_opts {
                        if rng.range(2) == 1 {
                            picks.push(o_i);
                        }
                    }
                    if picks.is_empty() && !use_other {
                        picks.push(rng.range(num_opts));
                    }
                    picks
                } else if use_other {
                    Vec::new()
                } else {
                    vec![rng.range(num_opts)]
                };
                let other = use_other.then(|| format!("custom-{iter}-{q_i}"));
                let mut parts: Vec<String> = checked.iter().map(|&i| opts[i].clone()).collect();
                if let Some(o) = &other {
                    parts.push(o.clone());
                }
                expected.push((q_i + 1, parts.join(", ")));
                targets.push(QuestionTarget { checked, other });
                questions.push(AskQuestion {
                    question: format!("Question {iter}-{q_i}?"),
                    options: opts,
                    multi,
                    recommended: None,
                });
            }

            let width = 56 + rng.range(65); // 56..=120 columns
            let mut pane = SimAgyPane::new(questions.clone(), width);
            // Randomize initial checkbox state on multi-select questions.
            for (q_i, q) in questions.iter().enumerate() {
                if q.multi {
                    for slot in &mut pane.checked[q_i] {
                        *slot = rng.range(2) == 1;
                    }
                }
            }
            let total_rows_q0 = questions[0].options.len() + 1;
            pane.highlighted = rng.range(total_rows_q0);
            pane.blank_between_rows = rng.range(2) == 1;
            pane.hide_question_header = rng.range(3) == 0;
            if rng.range(2) == 1 && total_rows_q0 >= 2 {
                let win = 2 + rng.range(total_rows_q0 - 1); // 2..=total_rows
                pane.viewport_rows = Some(win);
                pane.ensure_highlight_visible();
            }
            let survey_mode = rng.range(4);
            match survey_mode {
                1 => {
                    pane.survey_covering = true;
                    pane.survey_dismisses = true;
                }
                2 => {
                    pane.survey_covering = true;
                    pane.survey_dismisses = false;
                }
                3 => {
                    // Old survey text in scrollback with 8 lines after it.
                    pane.scrollback_prefix = format!(
                        "{LIVE_SURVEY_SCREEN}\nold 1\nold 2\nold 3\nold 4\nold 5\nold 6\nold 7\nold 8\n"
                    );
                }
                _ => {}
            }

            let plan = AgyPlan {
                targets: targets.clone(),
                expected,
            };
            let result = drive_form(&mut pane, &questions, &plan, || {});

            let zero_presses = pane
                .actions
                .iter()
                .filter(|a| matches!(a, Action::Keys(ks) if ks.contains(&"0")))
                .count();
            assert!(
                zero_presses <= 1,
                "iter {iter}: sent 0 more than once ({zero_presses})"
            );
            if survey_mode == 0 || survey_mode == 3 {
                assert_eq!(
                    zero_presses, 0,
                    "iter {iter}: must not send 0 without active survey (mode={survey_mode})"
                );
            }

            match result {
                Ok(()) => {
                    assert_ne!(
                        survey_mode, 2,
                        "iter {iter}: stuck survey must never succeed"
                    );
                    assert_eq!(
                        pane.submitted.len(),
                        questions.len(),
                        "iter {iter}: wrong number of submitted questions"
                    );
                    for (q_i, (sub_q, sub_checked, sub_other)) in pane.submitted.iter().enumerate()
                    {
                        assert_eq!(*sub_q, q_i, "iter {iter}: submitted wrong question index");
                        assert_eq!(
                            *sub_checked, targets[q_i].checked,
                            "iter {iter} q {q_i}: wrong option submitted!"
                        );
                        assert_eq!(
                            *sub_other, targets[q_i].other,
                            "iter {iter} q {q_i}: wrong write-in submitted!"
                        );
                    }
                }
                Err(_) => {
                    // Stuck survey must fail without submitting anything.
                    if survey_mode == 2 {
                        assert!(pane.submitted.is_empty());
                    } else {
                        panic!(
                            "iter {iter}: unexpected failure (mode={survey_mode}, width={width}, blank={}, hide_hdr={}, vp={:?}): {result:?}",
                            pane.blank_between_rows,
                            pane.hide_question_header,
                            pane.viewport_rows
                        );
                    }
                }
            }
        }
    }
}
