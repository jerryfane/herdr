//! Drives omp's HTML form `ask` (both omp 18.x `dialog.ts` flat/paged panels
//! and omp 19.2+ `html-form/model.ts` + `styles/forms/html-form.ts` folded
//! one-field-at-a-time panels) with keys.
//!
//! The terminal form has one focus stop per enabled option row of a radio,
//! checkbox or multi-select group (then the group's Other row), one per
//! dropdown (single `<select>`) and text field, then Submit. ↑/↓ move one stop;
//! Tab jumps to the next field (its first stop on omp 18.x, or its
//! default-checked option on omp 19.2+); Space toggles/picks a choice; typing
//! on an Other row or a text field edits it; ←/→ change a dropdown; Enter on
//! Submit submits.
//!
//! [`plan`] validates the requested values and settles every field's
//! target. [`drive`] checks the form is untouched ([`start_state`]), then sets
//! every field outright from whatever it shows (radios with Space, each
//! checkbox to its target, inputs cleared and retyped, dropdowns stepped from
//! the position they show), reading the focused stop back after each step,
//! and presses Submit only once every field showed what was sent.

use std::collections::BTreeMap;

use crate::agent_transcript::ask_form::{
    choice_value, field_error, one_line, text_value, Choice, FieldKind, FormValue, ParsedForm,
    OTHER_LABEL,
};
use crate::api::schema::{AskFormValue, ErrorBody};

use super::selector::{trim_right_edge, BOX_VERTICAL, CURSOR_GLYPHS, LEFT_EDGE};

/// What omp shows in an empty Other row.
const OTHER_PLACEHOLDER: &str = "type your own";
/// Radio markers of omp's unicode, nerd-font and ascii presets: (selected, unselected).
const RADIO_MARKERS: [(&str, &str); 3] = [("◉", "○"), ("\u{f192}", "\u{f10c}"), ("(o)", "( )")];
/// Checkbox markers of the same presets: (checked, unchecked).
const CHECKBOX_MARKERS: [(&str, &str); 3] = [("☑", "☐"), ("\u{f14a}", "\u{f096}"), ("[x]", "[ ]")];

/// One step of the drive: named keys (`pane.send_keys`) or literal text
/// (typed, as a paste when the terminal asked for bracketed paste).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    Keys(Vec<&'static str>),
    Text(String),
}

/// A focus stop of the terminal form, in focus order (`#stops`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Option { field: usize, option: usize },
    Other { field: usize },
    Select { field: usize },
    Text { field: usize },
    Submit,
}

impl Stop {
    fn field(self) -> Option<usize> {
        match self {
            Self::Option { field, .. }
            | Self::Other { field }
            | Self::Select { field }
            | Self::Text { field } => Some(field),
            Self::Submit => None,
        }
    }
}

/// The form's focus stops, as dialog.ts builds them.
pub(crate) fn stops(form: &ParsedForm) -> Vec<Stop> {
    let mut stops = Vec::new();
    for (field, entry) in form.fields.iter().enumerate() {
        match &entry.kind {
            FieldKind::Text(_) => stops.push(Stop::Text { field }),
            FieldKind::Choice(choice) if choice.is_dropdown() => {
                if choice.options.iter().any(|option| !option.disabled) {
                    stops.push(Stop::Select { field });
                }
            }
            FieldKind::Choice(choice) => {
                for (option, entry) in choice.options.iter().enumerate() {
                    if !entry.disabled {
                        stops.push(Stop::Option { field, option });
                    }
                }
                if choice.other {
                    stops.push(Stop::Other { field });
                }
            }
        }
    }
    stops.push(Stop::Submit);
    stops
}

/// A field's state after the drive.
#[derive(Debug, Clone, PartialEq)]
enum Target {
    Choice {
        checked: Vec<usize>,
        other: Option<String>,
    },
    Text(String),
    /// A textarea the values leave out: left exactly as it is (Tab passes
    /// it). Its prefill is what omp should submit; confirmation reports an
    /// edit made in the terminal.
    Keep,
}

fn invalid(name: &str, reason: impl std::fmt::Display) -> ErrorBody {
    ErrorBody {
        code: "ask_form_invalid".into(),
        message: format!("{name}: {reason}"),
    }
}

fn initial(form: &ParsedForm, field: usize) -> Target {
    match &form.fields[field].kind {
        FieldKind::Choice(choice) => Target::Choice {
            checked: choice.initial_checked(),
            other: None,
        },
        FieldKind::Text(input) if input.multiline => Target::Keep,
        FieldKind::Text(input) => Target::Text(input.value.clone()),
    }
}

/// Control characters, but for a textarea's line breaks (a tab would be
/// drawn as spaces, which the read-back could not tell apart).
fn has_control_chars(text: &str, multiline: bool) -> bool {
    text.chars()
        .any(|ch| ch.is_control() && !(multiline && ch == '\n'))
}

/// Longest textarea answer herdr types: omp's `Editor` turns a longer paste
/// into a `[Paste #N]` marker (`isMarkerSized`, editor.ts `#handlePaste`),
/// which the read-back could not check.
const TEXTAREA_MAX_CHARS: usize = 1000;

const TOO_LONG: &str = "too long to edit from the app; answer in the terminal";

fn choice_target(
    name: &str,
    choice: &Choice,
    initial: Vec<usize>,
    value: &AskFormValue,
) -> Result<Target, ErrorBody> {
    if value.text.is_some() {
        return Err(invalid(
            name,
            "a choice field takes options or other, not text",
        ));
    }
    let mut checked: Vec<usize> = Vec::new();
    for raw in value.options.as_deref().unwrap_or_default() {
        let found = choice
            .options
            .iter()
            .enumerate()
            .filter(|(_, option)| option.value == *raw)
            .min_by_key(|(_, option)| option.disabled);
        match found {
            None => return Err(invalid(name, format!("unknown option {raw:?}"))),
            Some((_, option)) if option.disabled => {
                return Err(invalid(name, format!("option {raw:?} is disabled")))
            }
            Some((index, _)) if !checked.contains(&index) => checked.push(index),
            Some(_) => {}
        }
    }
    checked.sort_unstable();
    let other = match value.other.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(_) if !choice.other => {
            return Err(invalid(name, "this field has no Other answer"));
        }
        Some(text) if has_control_chars(text, false) => {
            return Err(invalid(name, "Other takes a single line of plain text"));
        }
        Some(text) => Some(text.to_owned()),
    };
    if choice.multi {
        // Disabled options keep their state: no stop reaches them.
        for (index, option) in choice.options.iter().enumerate() {
            if option.disabled && initial.contains(&index) && !checked.contains(&index) {
                checked.push(index);
            }
        }
        checked.sort_unstable();
        return Ok(Target::Choice { checked, other });
    }
    match (checked.len(), &other) {
        // A present entry without options means "none chosen" (only a missing
        // name keeps the default), and a radio cannot be unpicked.
        (0, None) => Err(invalid(name, "choose one option or Other")),
        (0, Some(_)) => Ok(Target::Choice { checked, other }),
        (1, None) => Ok(Target::Choice { checked, other }),
        (1, Some(_)) => Err(invalid(name, "choose one option or Other, not both")),
        _ => Err(invalid(name, "choose only one option")),
    }
}

fn targets(
    form: &ParsedForm,
    values: &BTreeMap<String, AskFormValue>,
) -> Result<Vec<Target>, ErrorBody> {
    for name in values.keys() {
        if !form
            .fields
            .iter()
            .any(|field| !field.name.is_empty() && field.name == *name)
        {
            return Err(invalid(name, "unknown field"));
        }
    }
    let mut out = Vec::with_capacity(form.fields.len());
    for (index, field) in form.fields.iter().enumerate() {
        let value = (!field.name.is_empty())
            .then(|| values.get(&field.name))
            .flatten();
        let Some(value) = value else {
            out.push(initial(form, index));
            continue;
        };
        let target = match &field.kind {
            FieldKind::Choice(choice) => {
                choice_target(&field.name, choice, choice.initial_checked(), value)?
            }
            FieldKind::Text(input) => {
                if value.options.is_some() || value.other.is_some() {
                    return Err(invalid(&field.name, "a text field takes text"));
                }
                // A textarea answer's line breaks as omp's editor keeps them:
                // CRLF and lone CR become LF (`#handlePaste`, editor.ts).
                let text = value.text.as_ref().map(|text| {
                    if input.multiline {
                        text.replace("\r\n", "\n").replace('\r', "\n")
                    } else {
                        text.clone()
                    }
                });
                match &text {
                    None => initial(form, index),
                    Some(text) if has_control_chars(text, input.multiline) => {
                        return Err(invalid(
                            &field.name,
                            if input.multiline {
                                "control characters are not allowed"
                            } else {
                                "this field takes a single line of plain text"
                            },
                        ));
                    }
                    // A character built from several code points cannot be
                    // confirmed on screen: herdr's terminal draws an emoji ZWJ
                    // sequence wider than omp lays it out, and reads a letter
                    // with a separate accent mark back precomposed.
                    Some(text)
                        if input.multiline
                            && unicode_segmentation::UnicodeSegmentation::graphemes(
                                text.as_str(),
                                true,
                            )
                            .any(|grapheme| grapheme.chars().nth(1).is_some()) =>
                    {
                        return Err(invalid(
                            &field.name,
                            "combined characters (emoji sequences, separate accent marks) cannot be checked on screen; answer in the terminal",
                        ));
                    }
                    Some(text) if input.multiline => {
                        if text.split('\n').count() > input.height()
                            || text.chars().count() > TEXTAREA_MAX_CHARS
                        {
                            return Err(invalid(&field.name, TOO_LONG));
                        }
                        // Clearing needs a stop before the textarea to prove
                        // the caret reached the first line (`clear_textarea`).
                        if stops(form).first() == Some(&Stop::Text { field: index }) {
                            return Err(invalid(
                                &field.name,
                                "the form's first field cannot be edited from the app; answer in the terminal",
                            ));
                        }
                        Target::Text(text.clone())
                    }
                    Some(text) => Target::Text(text.clone()),
                }
            }
        };
        out.push(target);
    }
    Ok(out)
}

fn value_of(form: &ParsedForm, field: usize, target: &Target) -> Option<FormValue> {
    match (&form.fields[field].kind, target) {
        (FieldKind::Choice(choice), Target::Choice { checked, other }) => {
            choice_value(choice, checked, other.as_deref())
        }
        (FieldKind::Text(input), Target::Text(text)) => Some(text_value(input, text)),
        (FieldKind::Text(input), Target::Keep) => Some(text_value(input, &input.value)),
        _ => None,
    }
}

/// What `agent.answer_form` will make the form hold: each field's target
/// state, and the name-keyed data omp should then submit.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Plan {
    targets: Vec<Target>,
    /// One entry per named field: the value omp should submit (hidden
    /// inputs filling in for fields that give none).
    pub expected: Vec<(String, Option<FormValue>)>,
}

/// Validate `values` against the form as omp would on Submit (all but
/// `pattern`, which omp checks itself) and settle every field's target.
pub(crate) fn plan(
    form: &ParsedForm,
    values: &BTreeMap<String, AskFormValue>,
) -> Result<Plan, ErrorBody> {
    let targets = targets(form, values)?;
    let data: Vec<Option<FormValue>> = targets
        .iter()
        .enumerate()
        .map(|(field, target)| value_of(form, field, target))
        .collect();
    for (field, value) in form.fields.iter().zip(&data) {
        if let Some(reason) = field_error(field, value.as_ref()) {
            let name = if field.name.is_empty() {
                one_line(&field.label)
            } else {
                field.name.clone()
            };
            return Err(invalid(&name, reason));
        }
    }
    Ok(Plan {
        expected: form.submission(&data),
        targets,
    })
}

/// Whether the data omp recorded (`User answers:` JSON) is the one `plan`
/// asked for, compared by value: numbers numerically, text and option
/// values trimmed, lists in order. Formatting differences between herdr and
/// omp (number spelling, whitespace) never turn a real answer into a miss.
pub(crate) fn submission_matches(
    expected: &[(String, Option<FormValue>)],
    recorded: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    use serde_json::Value;
    let text = |value: &Value| -> Option<String> {
        match value {
            Value::String(text) => Some(text.trim().to_owned()),
            Value::Number(number) => number
                .as_f64()
                .map(crate::agent_transcript::ask_form::js_number_string),
            _ => None,
        }
    };
    expected
        .iter()
        .all(|(name, want)| match (want, recorded.get(name)) {
            (None, None) => true,
            (Some(FormValue::Number(want)), Some(got)) => {
                let got = match got {
                    Value::Number(number) => number.as_f64(),
                    Value::String(text) => text.trim().parse::<f64>().ok(),
                    _ => None,
                };
                // Exact: both sides parse the same decimal text (the one
                // herdr typed): omp's `Number(text)` and its JSON round trip
                // are correctly rounded, and so are Rust's parse and
                // serde_json with `float_roundtrip`, so they are the same f64.
                got == Some(*want)
            }
            (Some(FormValue::Text(want)), Some(got)) => {
                text(got).is_some_and(|got| got == want.trim())
            }
            (Some(FormValue::List(want)), Some(Value::Array(got))) => {
                got.len() == want.len()
                    && got
                        .iter()
                        .zip(want)
                        .all(|(got, want)| text(got).is_some_and(|got| got == want.trim()))
            }
            _ => false,
        })
}

/// A label's first line as omp draws it, whitespace collapsed.
fn first_line(label: &str) -> String {
    one_line(label.split('\n').next().unwrap_or_default())
}

/// A screen row with omp's form layout: the cursor slot, then (for option
/// rows) a marker, then text, whitespace collapsed and the panel edge cut.
struct Row {
    focused: bool,
    /// `Some(selected)` for an option row.
    marker: Option<bool>,
    text: String,
}

/// Strip one panel left border (`│ ` / `| `) if present, reporting whether a
/// panel border was stripped. Keeping the inner column origin intact lets
/// [`parse_row`] tell a folded unanswered field (`│ ○ Question`) apart from
/// an unfocused option row (`│   ○ Option`, indented by the 2-cell cursor slot).
fn strip_panel_left(line: &str) -> (&str, bool) {
    let trimmed = line.trim_start_matches(' ');
    for edge in ['│', '|', '┃', '║'] {
        if let Some(rest) = trimmed.strip_prefix(edge) {
            return (rest.strip_prefix(' ').unwrap_or(rest), true);
        }
    }
    (line, false)
}

fn cursor_split(text: &str) -> Option<&str> {
    let glyph = text.chars().next()?;
    if !CURSOR_GLYPHS.contains(&glyph) {
        return None;
    }
    let rest = &text[glyph.len_utf8()..];
    if rest.starts_with(' ') {
        Some(rest.trim_start_matches(' '))
    } else if rest.is_empty() && glyph != '>' {
        // omp 19.2+ draws an unlabeled focused text/dropdown row as `│ ❯   │`,
        // which trims to `❯` after stripping the right border.
        Some("")
    } else {
        None
    }
}

fn parse_row(line: &str) -> Row {
    let line = trim_right_edge(line);
    let (inner, boxed) = strip_panel_left(line);
    let (focused, in_slot, rest) = if boxed {
        if let Some(after) = cursor_split(inner) {
            (true, true, after)
        } else if inner.starts_with("  ") {
            (false, true, inner.trim_start_matches(' '))
        } else {
            (false, false, inner)
        }
    } else {
        let trimmed = inner.trim_start_matches(' ');
        let indent = inner.len() - trimmed.len();
        if let Some(after) = cursor_split(trimmed) {
            (true, true, after)
        } else {
            (false, indent >= 2, trimmed)
        }
    };
    if in_slot {
        for (selected, unselected) in RADIO_MARKERS.into_iter().chain(CHECKBOX_MARKERS) {
            for (marker, is_selected) in [(selected, true), (unselected, false)] {
                if let Some(text) = rest
                    .strip_prefix(marker)
                    .and_then(|text| text.strip_prefix(' '))
                {
                    return Row {
                        focused,
                        marker: Some(is_selected),
                        text: one_line(text),
                    };
                }
            }
        }
    }
    Row {
        focused,
        marker: None,
        text: one_line(rest.trim_start_matches(LEFT_EDGE)),
    }
}

/// Whether an option row's text is `label` as omp draws it: the whole first
/// line (omp 18.x) or flattened single line (omp 19.2+ replaces `\n` with a
/// space), a prefix ending at a word boundary when wrapped, or truncated with
/// `…` in a narrow pane.
fn reads_as_label(text: &str, label: &str) -> bool {
    let matches_line = |full: &str| {
        !text.is_empty()
            && (text == full
                || (full.starts_with(text) && full[text.len()..].starts_with(' '))
                || text
                    .strip_suffix('…')
                    .is_some_and(|cut| !cut.is_empty() && full.starts_with(cut)))
    };
    matches_line(&first_line(label)) || matches_line(&one_line(label))
}

/// The synthetic Other row's text (after `Other: `), `None` when the row is
/// not an Other row. An empty Other shows its placeholder (possibly cut with
/// `…` in a narrow pane).
fn other_text(text: &str) -> Option<&str> {
    let rest = text
        .strip_prefix(OTHER_LABEL)?
        .strip_prefix(':')?
        .trim_start();
    let is_placeholder = rest == OTHER_PLACEHOLDER
        || rest
            .strip_suffix('…')
            .is_some_and(|cut| !cut.is_empty() && OTHER_PLACEHOLDER.starts_with(cut));
    Some(if is_placeholder { "" } else { rest })
}

/// An option row the untouched form draws, in screen order.
struct ExpectedRow {
    /// The option's label; empty for the synthetic Other row.
    label: String,
    other: bool,
    selected: bool,
}

impl ExpectedRow {
    fn matches(&self, row: &Row) -> bool {
        if row.marker != Some(self.selected) {
            return false;
        }
        if self.other {
            return other_text(&row.text) == Some("");
        }
        reads_as_label(&row.text, &self.label)
    }
}

/// The option rows of the untouched form, and the index among them of each
/// option and Other stop.
fn expected_rows(form: &ParsedForm) -> (Vec<ExpectedRow>, Vec<(Stop, usize)>) {
    let mut rows = Vec::new();
    let mut stops = Vec::new();
    for (field, entry) in form.fields.iter().enumerate() {
        let Some(choice) = entry.choice() else {
            continue;
        };
        if choice.is_dropdown() {
            continue;
        }
        let checked = choice.initial_checked();
        for (option, entry) in choice.options.iter().enumerate() {
            stops.push((Stop::Option { field, option }, rows.len()));
            rows.push(ExpectedRow {
                label: entry.label.clone(),
                other: false,
                selected: checked.contains(&option),
            });
        }
        if choice.other {
            stops.push((Stop::Other { field }, rows.len()));
            rows.push(ExpectedRow {
                label: String::new(),
                other: true,
                selected: false,
            });
        }
    }
    (rows, stops)
}

/// The option rows of one open choice field as omp 19.2+ draws it
/// (`styles/forms/html-form.ts:299`, `model.ts:415-421`): enabled options
/// only (disabled options are hidden), then Other.
fn expected_rows_omp19_field(
    form: &ParsedForm,
    field: usize,
) -> (Vec<ExpectedRow>, Vec<(Stop, usize)>) {
    let mut rows = Vec::new();
    let mut stops = Vec::new();
    let Some(choice) = form.fields.get(field).and_then(|entry| entry.choice()) else {
        return (rows, stops);
    };
    if choice.is_dropdown() {
        return (rows, stops);
    }
    let checked = choice.initial_checked();
    for (option, entry) in choice.options.iter().enumerate() {
        if entry.disabled {
            continue;
        }
        stops.push((Stop::Option { field, option }, rows.len()));
        rows.push(ExpectedRow {
            label: entry.label.clone(),
            other: false,
            selected: checked.contains(&option),
        });
    }
    if choice.other {
        stops.push((Stop::Other { field }, rows.len()));
        rows.push(ExpectedRow {
            label: String::new(),
            other: true,
            selected: false,
        });
    }
    (rows, stops)
}

/// The stop index omp 19.2+ focuses when opening a field (`model.ts:439-451`,
/// `#enter(index, "answer")`): for a non-dropdown choice field, its first
/// enabled pre-checked option; otherwise its first stop.
fn omp19_field_initial_stop(
    form: &ParsedForm,
    stops: &[Stop],
    own: std::ops::Range<usize>,
) -> usize {
    let Some(field) = stops[own.start].field() else {
        return own.start;
    };
    let Some(choice) = form.fields[field].choice() else {
        return own.start;
    };
    if choice.is_dropdown() {
        return own.start;
    }
    let checked = choice.initial_checked();
    own.clone()
        .find(|&index| {
            matches!(stops[index], Stop::Option { option, .. } if checked.contains(&option))
        })
        .unwrap_or(own.start)
}

/// How many rows from `start` the label `label` takes: omp 18.x wraps it at
/// the panel width (at a space, or inside a long word), omp 19.2+ truncates
/// it to one line with `…` (`labelLine`, `styles/forms/html-form.ts:286`),
/// and the last row may add the required star and a number field's bounds.
/// An empty label is one row holding just the cursor. `None` when the rows
/// do not read as the label.
fn label_rows(rows: &[Row], start: usize, label: &str) -> Option<usize> {
    let label = one_line(label);
    let first = rows.get(start)?;
    if first.marker.is_some() {
        return None;
    }
    if label.is_empty() {
        return is_label_suffix(&first.text).then_some(1);
    }
    let mut rest = label.as_str();
    for (offset, row) in rows[start..].iter().enumerate() {
        if offset > 0 && (row.focused || row.marker.is_some()) {
            return None;
        }
        let text = row.text.as_str();
        if text.is_empty() {
            return None;
        }
        if let Some(after) = rest.strip_prefix(text) {
            rest = after.trim_start();
            if rest.is_empty() {
                return Some(offset + 1);
            }
        } else if let Some(suffix) = text.strip_prefix(rest) {
            return is_label_suffix(suffix).then_some(offset + 1);
        } else if offset == 0 {
            if let Some(cut) = text.strip_suffix('…') {
                if !cut.is_empty()
                    && (rest.starts_with(cut)
                        || cut.strip_prefix(rest).is_some_and(is_label_suffix))
                {
                    return Some(1);
                }
            }
            return None;
        } else {
            return None;
        }
    }
    None
}

/// What may follow a field label on its last row: the required star and a
/// number field's bounds (`1–9`, `≥ 1`, `≤ 9`).
fn is_label_suffix(suffix: &str) -> bool {
    let rest = suffix.trim_start();
    let rest = rest.strip_prefix('*').unwrap_or(rest).trim_start();
    rest.is_empty()
        || rest.starts_with('≥')
        || rest.starts_with('≤')
        || rest
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit() || ch == '-')
}

/// The focused text or dropdown field: where its label starts and how many
/// rows it takes, when exactly one focused row starts it.
fn focused_label(rows: &[Row], label: &str) -> Option<(usize, usize)> {
    let mut found = (0..rows.len())
        .filter(|&index| rows[index].focused)
        .filter_map(|index| label_rows(rows, index, label).map(|count| (index, count)));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// omp's `boxRound.topLeft` and `boxRound.horizontal` in its symbol presets
/// (unicode and nerd `╭`/`─`, ascii `+`/`-`; pi-tui theme/symbols.ts:436/440,
/// :770/:778, :1238/:1242): the ask panel's top border opens with them, then
/// the title (`topBorder`, chrome/overlay-box.ts:22-33).
const BOX_TOP_LEFT: [char; 2] = ['╭', '+'];
const BOX_HORIZONTAL: [char; 2] = ['─', '-'];
/// omp's `boxRound.bottomLeft` (unicode and nerd `╰`, ascii `+`; pi-tui
/// theme/symbols.ts:438, :774, :1240): the ask panel's bottom border.
const BOX_BOTTOM_LEFT: [char; 2] = ['╰', '+'];
/// The left tee of the rule between the panel's body and its footer:
/// `boxRound.teeRight`, which is `boxSharp.teeRight` (theme/theme-class.ts:
/// 594-602; unicode and nerd `├`, ascii `+`; symbols.ts:455, :806, :1257),
/// drawn by `divider` (chrome/overlay-box.ts:35-39).
const BOX_TEE_RIGHT: [char; 2] = ['├', '+'];

fn is_rule(line: &str, left: [char; 2]) -> bool {
    line.trim_start()
        .strip_prefix(left)
        .is_some_and(|rest| rest.starts_with(BOX_HORIZONTAL))
}

/// Which omp HTML-form terminal layout the screen shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FormStyle {
    /// omp 18.x (`dialog.ts`): all fields expanded (or paged), with a
    /// divider and footer row inside the box; focus opens/Tabs to stop 0.
    Legacy,
    /// omp 19.2+ (`html-form/model.ts` + `styles/forms/html-form.ts`): one
    /// field open at a time, other fields folded (`✓`/`○`/`!`), no in-box
    /// footer; focus opens/Tabs to a choice field's pre-checked option.
    Folded,
    /// Unboxed screen (or truncated panel without its bottom border).
    Unknown,
}

/// The ask panel on the screen: its top border (with page or progress, see
/// [`panel_top`]), its bottom border, and which layout it uses. omp 18.x
/// builds it as the body, a `PanelDivider` rule, then a one-row footer
/// (`dialog.ts:362-366`), closed by `bottomBorder` (`overlay-box.ts:41-44`).
/// omp 19.2+ uses `boxRows` (`panels/common.ts:131-150`) with no in-box
/// footer. Under the ascii preset the divider and the bottom border are both
/// `+---+`; the bottom is the first one no panel row (`│`/`|`) follows.
struct Panel {
    top: usize,
    page: Option<(usize, usize)>,
    progress: Option<(usize, usize)>,
    bottom: usize,
    style: FormStyle,
}

fn panel(lines: &[&str]) -> Option<Panel> {
    let top_info = panel_top(lines)?;
    let bottom = (top_info.index + 1..lines.len())
        .find(|&index| {
            is_rule(lines[index], BOX_BOTTOM_LEFT)
                && !lines
                    .get(index + 1)
                    .is_some_and(|next| next.trim_start().starts_with(BOX_VERTICAL))
        })
        .unwrap_or(lines.len() - 1);
    let has_bottom_border = is_rule(lines[bottom], BOX_BOTTOM_LEFT);
    let mut panel = Panel {
        top: top_info.index,
        page: top_info.page,
        progress: top_info.progress,
        bottom,
        style: FormStyle::Unknown,
    };
    let has_footer = panel.footer(lines).is_some();
    let has_closed_box = has_bottom_border
        && bottom > top_info.index + 1
        && lines[top_info.index + 1..bottom]
            .iter()
            .all(|line| line.trim_end().ends_with(BOX_VERTICAL));
    panel.style = if has_footer || top_info.page.is_some() {
        FormStyle::Legacy
    } else if top_info.omp19_header || (!has_footer && has_closed_box) {
        FormStyle::Folded
    } else {
        FormStyle::Unknown
    };
    Some(panel)
}

fn panel_slice<'a>(lines: &'a [&'a str], panel: Option<&Panel>) -> &'a [&'a str] {
    match panel {
        Some(panel) => &lines[panel.top..=panel.bottom],
        None => lines,
    }
}

impl Panel {
    /// The footer row: the one between the divider and the bottom border.
    fn footer<'a>(&self, lines: &[&'a str]) -> Option<&'a str> {
        let footer = self.bottom.checked_sub(1).filter(|&row| row > self.top)?;
        let divider = footer.checked_sub(1).filter(|&row| row > self.top)?;
        (is_rule(lines[divider], BOX_TEE_RIGHT) && is_rule(lines[self.bottom], BOX_BOTTOM_LEFT))
            .then(|| lines[footer])
    }
}

/// The form panel's title (`DEFAULT_TITLE`, dialog.ts:124; `title`,
/// `styles/forms/html-form.ts:616-620`).
const ASK_TITLE: &str = "Ask";
/// Right corner of the panel's top border (`boxRound.topRight`: unicode/nerd
/// `╮`, ascii `+`).
const BOX_TOP_RIGHT: [char; 2] = ['╮', '+'];

struct PanelTop {
    index: usize,
    page: Option<(usize, usize)>,
    progress: Option<(usize, usize)>,
    /// True when the header carries omp 19.2+'s ` · N of M answered` progress
    /// (full or narrow-pane truncated).
    omp19_header: bool,
}

fn strip_countdown(text: &str) -> &str {
    text.strip_prefix(" (")
        .and_then(|rest| rest.split_once("s)"))
        .filter(|(secs, _)| !secs.is_empty() && secs.bytes().all(|b| b.is_ascii_digit()))
        .map_or(text, |(_, after)| after)
}

/// The ask panel's top border: its line index, and either the page
/// `(page, pages)` (omp 18.x paged form) or progress `(answered, total)`
/// (omp 19.2+ multi-field form).
///
/// Supported titles:
/// - `Ask` / `Ask (30s)`
/// - `Ask · 2/3` / `Ask (30s) · 2/3` (omp 18.x)
/// - `Ask · 1 of 2 answered` / `Ask · 1 of 2 answered (30s)` (omp 19.2+)
/// - Narrow-pane truncated `Ask · 1 of 2 ans…╮` / `Ask · 1 of 2...+`
fn panel_top(lines: &[&str]) -> Option<PanelTop> {
    lines.iter().enumerate().rev().find_map(|(index, line)| {
        let title = line
            .trim_start()
            .strip_prefix(BOX_TOP_LEFT)?
            .strip_prefix(BOX_HORIZONTAL)?
            .strip_prefix(' ')?
            .strip_prefix(ASK_TITLE)?;
        let title = strip_countdown(title);
        if title
            .strip_prefix(' ')
            .is_some_and(|rule| rule.starts_with(BOX_HORIZONTAL) || rule.starts_with(BOX_TOP_RIGHT))
        {
            return Some(PanelTop {
                index,
                page: None,
                progress: None,
                omp19_header: false,
            });
        }
        let after_dot = title.strip_prefix(" · ")?;
        if let Some((page, rest)) = after_dot.split_once('/') {
            let pages: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let (Ok(page), Ok(pages)) = (page.parse(), pages.parse()) {
                return Some(PanelTop {
                    index,
                    page: Some((page, pages)),
                    progress: None,
                    omp19_header: false,
                });
            }
        }
        if let Some((answered, rest)) = after_dot.split_once(" of ") {
            if let Ok(answered) = answered.parse() {
                if let Some((total, rest)) = rest.split_once(" answered") {
                    if let Ok(total) = total.parse() {
                        let rest = strip_countdown(rest);
                        let valid_tail = rest.strip_prefix(' ').is_some_and(|rule| {
                            rule.starts_with(BOX_HORIZONTAL) || rule.starts_with(BOX_TOP_RIGHT)
                        }) || rest.trim_end().ends_with(BOX_TOP_RIGHT);
                        if valid_tail {
                            return Some(PanelTop {
                                index,
                                page: None,
                                progress: Some((answered, total)),
                                omp19_header: true,
                            });
                        }
                    }
                }
            }
        }
        // Narrow pane: `boxRows` truncated ` Ask · N of M answered ` with `…` / `...`.
        let trimmed = after_dot.trim_end();
        if after_dot
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit())
            && trimmed
                .strip_suffix(BOX_TOP_RIGHT)
                .is_some_and(|body| body.ends_with('…') || body.ends_with("..."))
        {
            return Some(PanelTop {
                index,
                page: None,
                progress: None,
                omp19_header: true,
            });
        }
        None
    })
}

/// Whether `field` is reachable by keyboard (`model.ts:424-426`).
fn is_reachable(form: &ParsedForm, field: usize) -> bool {
    match &form.fields[field].kind {
        FieldKind::Text(_) => true,
        FieldKind::Choice(choice) => {
            choice.options.iter().any(|o| !o.disabled) || (choice.other && !choice.is_dropdown())
        }
    }
}

/// Initial `(answered, total)` progress omp 19.2+ shows in the header
/// (`model.ts:363-367`), plus whether `answered` is exact (false when a
/// prefilled text field carries `pattern` or `type="url"`, whose validation
/// omp owns).
fn expected_omp19_progress(form: &ParsedForm) -> (usize, usize, bool) {
    let mut total = 0;
    let mut answered = 0;
    let mut exact = true;
    for (index, field) in form.fields.iter().enumerate() {
        if field.name.is_empty() || !is_reachable(form, index) {
            continue;
        }
        total += 1;
        if let FieldKind::Text(input) = &field.kind {
            if !input.value.trim().is_empty()
                && (input.pattern.is_some() || input.input_type == "url")
            {
                exact = false;
            }
        }
        let value = match &field.kind {
            FieldKind::Text(input) => Some(text_value(input, &input.value)),
            FieldKind::Choice(choice) => choice_value(choice, &choice.initial_checked(), None),
        };
        let non_empty = match &value {
            None => false,
            Some(FormValue::Text(t)) => !t.is_empty(),
            Some(FormValue::List(items)) => !items.is_empty(),
            Some(FormValue::Number(_)) => true,
        };
        if non_empty && field_error(field, value.as_ref()).is_none() {
            answered += 1;
        }
    }
    (answered, total, exact)
}

/// Why a screen does not show the form as it opens ([`start_state`]); the
/// reason `ask_form_moved` gives and herdr logs. It names no field values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotAtStart {
    /// No row is focused and no ask panel is on the screen: the form is
    /// hidden, scrolled away or closed.
    NoPanel,
    /// The panel shows page `page` of `pages` without a focused row: the
    /// focus is on another page.
    FocusOffPage { page: usize, pages: usize },
    /// No focused row.
    NoFocus,
    /// More than one row reads as focused.
    SeveralFocused,
    /// The focused row is not the form's first stop.
    FocusNotFirst,
    /// The option rows on screen do not read as the untouched form's.
    OptionsChanged,
    /// The option rows read as the untouched form's in more than one place.
    OptionsAmbiguous,
}

impl std::fmt::Display for NotAtStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPanel => f.write_str("no form panel on the screen"),
            Self::FocusOffPage { page, pages } => write!(
                f,
                "the panel shows page {page}/{pages} and the focus is on another page"
            ),
            Self::NoFocus => f.write_str("no focused row"),
            Self::SeveralFocused => f.write_str("more than one focused row"),
            Self::FocusNotFirst => f.write_str("the focus is not on the first field"),
            Self::OptionsChanged => f.write_str("option rows differ from the form's defaults"),
            Self::OptionsAmbiguous => {
                f.write_str("option rows match the form's defaults in more than one place")
            }
        }
    }
}

fn align_expected(rows: &[Row], markers: &[usize], expected: &[ExpectedRow]) -> Vec<usize> {
    (0..expected.len())
        .filter(|&start| {
            markers.len() <= expected.len() - start
                && markers
                    .iter()
                    .zip(&expected[start..])
                    .all(|(&row, want)| want.matches(&rows[row]))
        })
        .collect()
}

/// Whether the option rows on screen can only be choice field `field`'s, as
/// omp 19.2+ draws it open: no other choice field's options read the same,
/// whatever is selected in it now (someone may have changed it already).
fn folded_field_is_unique(
    form: &ParsedForm,
    field: usize,
    rows: &[Row],
    markers: &[usize],
) -> bool {
    let reads_as = |row: &Row, want: &ExpectedRow| {
        row.marker.is_some()
            && if want.other {
                other_text(&row.text).is_some()
            } else {
                reads_as_label(&row.text, &want.label)
            }
    };
    (0..form.fields.len())
        .filter(|other| *other != field)
        .all(|other| {
            let (expected, _) = expected_rows_omp19_field(form, other);
            !(0..expected.len()).any(|start| {
                markers.len() <= expected.len() - start
                    && markers
                        .iter()
                        .zip(&expected[start..])
                        .all(|(&row, want)| reads_as(&rows[row], want))
            })
        })
}

/// The stop of the screen's one focused option row, resolved through the one
/// alignment of the screen's option rows with `expected` (every visible row in
/// its default state), and whether every expected row is on screen.
struct FocusedChoice {
    stop: Stop,
    /// Every option row of `expected` is visible, so every one of them was
    /// checked against its default.
    whole: bool,
}

fn focused_choice(
    rows: &[Row],
    markers: &[usize],
    focused_markers: &[usize],
    expected: &[ExpectedRow],
    stop_rows: &[(Stop, usize)],
    want: Stop,
) -> Result<FocusedChoice, NotAtStart> {
    if !stop_rows.iter().any(|(candidate, _)| *candidate == want) {
        return Err(NotAtStart::OptionsChanged);
    }
    let focused = match focused_markers {
        [focused] => *focused,
        [] if rows.iter().any(|row| row.focused) => return Err(NotAtStart::FocusNotFirst),
        [] => return Err(NotAtStart::NoFocus),
        _ => return Err(NotAtStart::SeveralFocused),
    };
    let start = match align_expected(rows, markers, expected).as_slice() {
        [start] => *start,
        [] => return Err(NotAtStart::OptionsChanged),
        _ => return Err(NotAtStart::OptionsAmbiguous),
    };
    let focused_row = start
        + markers
            .iter()
            .position(|marker| *marker == focused)
            .ok_or(NotAtStart::FocusNotFirst)?;
    let stop = stop_rows
        .iter()
        .find(|(_, row)| *row == focused_row)
        .map(|(stop, _)| *stop)
        .ok_or(NotAtStart::FocusNotFirst)?;
    Ok(FocusedChoice {
        stop,
        whole: start == 0 && markers.len() == expected.len(),
    })
}

/// Whether a screen with `rows` shows dropdown `field` focused (handling both
/// labeled dropdowns and unlabeled dropdowns in omp 18.x's 1-row form and
/// omp 19.2+'s 2-row empty-label + value-row form).
fn select_focused(rows: &[Row], label: &str, option_count: usize) -> bool {
    if one_line(label).is_empty() {
        let mut one_row = rows.iter().filter(|row| {
            row.focused && dropdown_position(&row.text, Some(option_count)).is_some()
        });
        if one_row.next().is_some() && one_row.next().is_none() {
            return true;
        }
        return focused_label(rows, label)
            .and_then(|(start, count)| rows.get(start + count))
            .is_some_and(|row| dropdown_position(&row.text, Some(option_count)).is_some());
    }
    focused_label(rows, label).is_some()
}

/// Whether `screen` shows the form as it opens, returning the actual focused
/// stop index in [`stops`] (`0` on omp 18.x, or the first field's pre-checked
/// option stop on omp 19.2+), and checking every visible option row (Other
/// included) is in its default state. Only the starting focus matters to the
/// drive (it sets every field outright and checks each one as it goes); the
/// rest refuses a form someone is filling in the terminal.
#[cfg(test)]
pub(crate) fn start_state(screen: &str, form: &ParsedForm) -> Result<usize, NotAtStart> {
    start_state_with_style(screen, form).map(|(at, _)| at)
}

fn start_state_with_style(
    screen: &str,
    form: &ParsedForm,
) -> Result<(usize, FormStyle), NotAtStart> {
    let stops = stops(form);
    let lines: Vec<&str> = screen.lines().collect();
    let panel = panel(&lines);
    let style = panel.as_ref().map_or(FormStyle::Unknown, |p| p.style);
    // Only the panel's rows count when it is on screen: the composer under
    // it shows its own `❯` (with a draft after it).
    let rows: Vec<Row> = panel_slice(&lines, panel.as_ref())
        .iter()
        .map(|line| parse_row(line))
        .collect();
    // No focused row inside the panel: omp 18.x shows a context page the
    // focus is not on, or omp 19.2+ gave keys to a composer draft.
    let focused = rows.iter().any(|row| row.focused);
    if !focused {
        return Err(match panel {
            Some(Panel {
                page: Some((page, pages)),
                ..
            }) => NotAtStart::FocusOffPage { page, pages },
            Some(_) => NotAtStart::NoFocus,
            None => NotAtStart::NoPanel,
        });
    }
    if let Some((answered, total)) = panel.as_ref().and_then(|p| p.progress) {
        let (want_answered, want_total, exact) = expected_omp19_progress(form);
        if total != want_total || (exact && answered != want_answered) {
            return Err(NotAtStart::OptionsChanged);
        }
    }
    let markers: Vec<usize> = (0..rows.len())
        .filter(|index| rows[*index].marker.is_some())
        .collect();
    let focused_markers: Vec<usize> = markers
        .iter()
        .copied()
        .filter(|index| rows[*index].focused)
        .collect();
    match stops[0] {
        Stop::Option { field, .. } | Stop::Other { field } => {
            let first_end = stops
                .iter()
                .take_while(|stop| stop.field() == Some(field))
                .count();
            let omp19_start = omp19_field_initial_stop(form, &stops, 0..first_end);
            let check_legacy = || {
                let (expected, stop_rows) = expected_rows(form);
                let focused = focused_choice(
                    &rows,
                    &markers,
                    &focused_markers,
                    &expected,
                    &stop_rows,
                    stops[0],
                )?;
                if focused.stop == stops[0] {
                    Ok(0)
                } else {
                    Err(NotAtStart::FocusNotFirst)
                }
            };
            // omp 19.2+ opens on the first field's pre-checked option. A focus
            // moved to another of its options (a click or a key in the
            // terminal) is as good a start, as the drive sets the field
            // outright, but only on proof the field is untouched and is the
            // first one: every one of its options on screen at its default
            // (an off-screen checkbox could hold a change), and no other choice
            // field with the same option labels (omp 19.2+ shows only the open
            // field's options). Without that proof, only the opening stop.
            let check_folded = |moved_ok: bool| {
                let (expected, stop_rows) = expected_rows_omp19_field(form, field);
                let focused = focused_choice(
                    &rows,
                    &markers,
                    &focused_markers,
                    &expected,
                    &stop_rows,
                    stops[omp19_start],
                )?;
                if focused.stop == stops[omp19_start] {
                    return Ok(omp19_start);
                }
                let moved = moved_ok
                    && focused.whole
                    && matches!(focused.stop, Stop::Option { .. })
                    && folded_field_is_unique(form, field, &rows, &markers);
                (0..first_end)
                    .find(|index| moved && stops[*index] == focused.stop)
                    .ok_or(NotAtStart::FocusNotFirst)
            };
            match style {
                FormStyle::Legacy => check_legacy().map(|at| (at, FormStyle::Legacy)),
                FormStyle::Folded => check_folded(true).map(|at| (at, FormStyle::Folded)),
                FormStyle::Unknown => match check_legacy() {
                    Ok(at) => Ok((at, FormStyle::Unknown)),
                    Err(legacy_err) => check_folded(false)
                        .map(|at| (at, FormStyle::Folded))
                        .map_err(|_| legacy_err),
                },
            }
        }
        Stop::Text { field } | Stop::Select { field } => {
            if !focused_markers.is_empty() {
                return Err(NotAtStart::FocusNotFirst);
            }
            let ok = match stops[0] {
                Stop::Select { .. } => {
                    let count = form.fields[field].choice().map_or(0, |c| c.options.len());
                    select_focused(&rows, &form.fields[field].label, count)
                }
                _ => focused_label(&rows, &form.fields[field].label).is_some(),
            };
            if !ok {
                return Err(NotAtStart::FocusNotFirst);
            }
            if style == FormStyle::Folded {
                if !markers.is_empty() {
                    return Err(NotAtStart::OptionsChanged);
                }
                return Ok((0, FormStyle::Folded));
            }
            if markers.is_empty() {
                return Ok((0, style));
            }
            let (expected, _) = expected_rows(form);
            match align_expected(&rows, &markers, &expected).as_slice() {
                [] => Err(NotAtStart::OptionsChanged),
                [_] => Ok((0, style)),
                _ => Err(NotAtStart::OptionsAmbiguous),
            }
        }
        Stop::Submit => {
            if !focused_markers.is_empty() {
                return Err(NotAtStart::FocusNotFirst);
            }
            if rows
                .iter()
                .any(|row| row.focused && row.text.starts_with(SUBMIT_LABEL))
            {
                Ok((0, style))
            } else {
                Err(NotAtStart::NoFocus)
            }
        }
    }
}

const SUBMIT_LABEL: &str = "Submit";

/// What the focused stop shows, read off the screen.
#[derive(Debug, Clone, PartialEq)]
enum Seen {
    Option {
        selected: bool,
    },
    Other {
        selected: bool,
        text: String,
    },
    /// A (single-line) text field's value row.
    Text(String),
    /// A dropdown's 1-based position among all its options.
    Select {
        position: Option<usize>,
    },
    Submit,
}

/// The focused stop as `stop`, if the screen shows that stop focused.
fn seen(screen: &str, form: &ParsedForm, stop: Stop) -> Option<Seen> {
    let lines: Vec<&str> = screen.lines().collect();
    let panel = panel(&lines);
    let rows: Vec<Row> = panel_slice(&lines, panel.as_ref())
        .iter()
        .map(|line| parse_row(line))
        .collect();
    let focused_markers: Vec<&Row> = rows
        .iter()
        .filter(|row| row.focused && row.marker.is_some())
        .collect();
    match stop {
        Stop::Option { field, option } => {
            let choice = form.fields[field].choice()?;
            let [row] = focused_markers.as_slice() else {
                return None;
            };
            reads_as_label(&row.text, &choice.options[option].label).then(|| Seen::Option {
                selected: row.marker == Some(true),
            })
        }
        Stop::Other { .. } => {
            let [row] = focused_markers.as_slice() else {
                return None;
            };
            other_text(&row.text).map(|text| Seen::Other {
                selected: row.marker == Some(true),
                text: text.to_owned(),
            })
        }
        Stop::Text { field } => {
            if !matches!(&form.fields[field].kind, FieldKind::Text(_))
                || !focused_markers.is_empty()
            {
                return None;
            }
            let (start, count) = focused_label(&rows, &form.fields[field].label)?;
            Some(Seen::Text(rows.get(start + count)?.text.clone()))
        }
        Stop::Select { field } => {
            let choice = form.fields[field].choice()?;
            if !focused_markers.is_empty() {
                return None;
            }
            let label = &form.fields[field].label;
            let row = if one_line(label).is_empty() {
                // omp 18.x draws an unlabeled dropdown on one row (`❯ ‹ val › 1/n`);
                // omp 19.2+ draws an empty focused label row (`❯`) then `  │ ‹ val › 1/n`.
                let mut found = rows
                    .iter()
                    .filter(|row| row.focused && row.text.starts_with('‹'));
                if let Some(first) = found.next() {
                    found.next().is_none().then_some(first)?
                } else {
                    let (start, count) = focused_label(&rows, label)?;
                    rows.get(start + count)?
                }
            } else {
                let (start, count) = focused_label(&rows, label)?;
                rows.get(start + count)?
            };
            Some(Seen::Select {
                position: dropdown_position(&row.text, Some(choice.options.len()))?,
            })
        }
        Stop::Submit => (focused_markers.is_empty()
            && rows
                .iter()
                .any(|row| row.focused && row.text.starts_with(SUBMIT_LABEL)))
        .then_some(Seen::Submit),
    }
}

/// `‹ value ›  i/n`: the position `i`, `Some(None)` for `—` (nothing
/// chosen), `None` when the row is not a dropdown row or `n` does not match
/// `expected_total`.
fn dropdown_position(text: &str, expected_total: Option<usize>) -> Option<Option<usize>> {
    let rest = text.strip_prefix('‹')?;
    let (_, after) = rest.rsplit_once('›')?;
    let token = after.split_whitespace().next();
    match token.and_then(|token| token.split_once('/')) {
        Some((at, total_raw)) => {
            let at: usize = at.parse().ok()?;
            let total_digits: String = total_raw.chars().take_while(char::is_ascii_digit).collect();
            let total: usize = total_digits.parse().ok()?;
            if expected_total.is_some_and(|want| total != want) || at == 0 || at > total {
                return None;
            }
            Some(Some(at))
        }
        None => Some(None),
    }
}

/// Whether a text field's value row shows it empty: blank, or its
/// placeholder (possibly truncated with `…` in a narrow pane).
fn is_empty_text(row: &str, placeholder: &str) -> bool {
    let placeholder = one_line(placeholder);
    if row.is_empty() {
        return true;
    }
    if placeholder.is_empty() {
        return false;
    }
    if placeholder.starts_with(row) {
        return true;
    }
    row.strip_suffix('…')
        .is_some_and(|cut| !cut.is_empty() && placeholder.starts_with(cut))
}

/// Minimum rows omp 19.2+ draws for a focused textarea (`styles/forms/html-form.ts:466`).
const OMP19_TEXTAREA_MIN_ROWS: usize = 4;
/// Caret bar omp 19.2+ draws after the text on the caret's row (`styles/forms/html-form.ts:474,487`).
const OMP19_TEXTAREA_CARET: char = '▏';

/// Strip the outer panel frame (`│ ` / ` │`) and the textarea's own rail
/// (`  │ `) from one textarea row, plus the optional 1-cell scrollbar track/thumb
/// (`█` / `│`) on a scrolled omp 19.2+ panel.
fn strip_textarea_row(line: &str, has_scrollbar: bool) -> Option<String> {
    let rest = line.trim_start().strip_prefix(BOX_VERTICAL)?;
    let rest = rest.strip_prefix("   ")?.strip_prefix(BOX_VERTICAL)?;
    let rest = rest.strip_prefix(' ')?;
    let rest = rest.trim_end_matches(' ').strip_suffix(BOX_VERTICAL)?;
    let rest = rest.strip_suffix(' ')?;
    let rest = if has_scrollbar {
        rest.strip_suffix('█')
            .or_else(|| rest.strip_suffix(BOX_VERTICAL))?
    } else {
        rest
    };
    Some(rest.to_owned())
}

/// Whether every interior row of a folded omp 19.2+ panel ends with a 1-cell
/// scrollbar (`█` or `│`) right before ` │` (`styles/forms/html-form.ts:693-694`).
fn has_panel_scrollbar(panel_lines: &[&str], panel: Option<&Panel>) -> bool {
    let Some(panel) = panel else {
        return false;
    };
    if panel.style != FormStyle::Folded || panel_lines.len() <= 2 {
        return false;
    }
    let interior = &panel_lines[1..panel_lines.len() - 1];
    !interior.is_empty()
        && interior.iter().all(|line| {
            line.trim_end_matches(' ')
                .strip_suffix(BOX_VERTICAL)
                .and_then(|rest| rest.strip_suffix(' '))
                .is_some_and(|rest| rest.ends_with('█') || rest.ends_with(BOX_VERTICAL))
        })
}

/// The rows of the focused textarea `field`'s editor, raw: the `height`
/// lines after its focused label with only the form's frame removed, every
/// other cell kept as drawn (padding included). omp frames each one as the
/// panel's `│ ` (`row`, overlay-box.ts:47-50), the field's `  │ `
/// (`#textFieldLines`, dialog.ts:1369-1375), the editor's row padded to the
/// field's inner width, then the panel's ` │`; every `│` is the symbol
/// preset's `boxRound.vertical` (`BOX_VERTICAL`). All rows have that width.
#[cfg(test)]
fn editor_rows(
    screen: &str,
    form: &ParsedForm,
    field: usize,
    height: usize,
) -> Option<Vec<String>> {
    editor_rows_for_style(screen, form, field, FormStyle::Legacy, height)
}

fn editor_rows_for_style(
    screen: &str,
    form: &ParsedForm,
    field: usize,
    style: FormStyle,
    height: usize,
) -> Option<Vec<String>> {
    let all_lines: Vec<&str> = screen.lines().collect();
    let panel = panel(&all_lines);
    let lines = panel_slice(&all_lines, panel.as_ref());
    let rows: Vec<Row> = lines.iter().map(|line| parse_row(line)).collect();
    let (start, count) = focused_label(&rows, &form.fields[field].label)?;
    let scrollbar = has_panel_scrollbar(lines, panel.as_ref());
    let collected: Vec<String> = match style {
        FormStyle::Legacy => {
            let values = lines.get(start + count..start + count + height)?;
            values
                .iter()
                .map(|line| strip_textarea_row(line, false))
                .collect::<Option<_>>()?
        }
        FormStyle::Folded => {
            let after = lines.get(start + count..)?;
            let mut out = Vec::new();
            for line in after {
                match strip_textarea_row(line, scrollbar) {
                    Some(row) => out.push(row),
                    None => break,
                }
            }
            if out.is_empty() {
                return None;
            }
            out
        }
        FormStyle::Unknown => {
            if let Some(values) = lines.get(start + count..start + count + height) {
                if let Some(fixed) = values
                    .iter()
                    .map(|line| strip_textarea_row(line, false))
                    .collect::<Option<Vec<_>>>()
                {
                    fixed
                } else {
                    let after = lines.get(start + count..)?;
                    let mut out = Vec::new();
                    for line in after {
                        match strip_textarea_row(line, false) {
                            Some(row) => out.push(row),
                            None => break,
                        }
                    }
                    if out.is_empty() {
                        return None;
                    }
                    out
                }
            } else {
                return None;
            }
        }
    };
    let width = cells(collected.first()?);
    collected
        .iter()
        .all(|row| cells(row) == width)
        .then_some(collected)
}

fn cells(text: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(text)
}

/// omp's `PLACEHOLDER_MIN_GAP` (editor.ts:465).
const PLACEHOLDER_MIN_GAP: usize = 2;

/// The rows an empty focused textarea of `width` cells and `height` rows
/// shows on omp 18.x. With the hardware cursor omp's form uses nothing is
/// drawn at the caret, and the placeholder (the raw attribute,
/// `editor.placeholder`, dialog.ts:677) is painted flush right on the first
/// row when at least `PLACEHOLDER_MIN_GAP` cells stay free before it, else
/// not at all: omp does not truncate it (`hintTail`, editor.ts:1627-1630).
fn empty_rows(placeholder: &str, width: usize, height: usize) -> Vec<String> {
    let blank = " ".repeat(width);
    let mut rows = vec![blank; height];
    let shown = cells(placeholder);
    if !placeholder.is_empty() && width >= shown + PLACEHOLDER_MIN_GAP {
        rows[0] = format!("{}{placeholder}", " ".repeat(width - shown));
    }
    rows
}

/// The rows an empty focused textarea of `room` cells shows on omp 19.2+
/// (`styles/forms/html-form.ts:466,483-488`): `max(4, 1)` rows, with `▏` at
/// column 0 of row 0 and the placeholder flush right when `room - 1 - cells(ph) >= 1`.
fn empty_rows_omp19(placeholder: &str, room: usize) -> Vec<String> {
    let blank = " ".repeat(room);
    let mut rows = vec![blank; OMP19_TEXTAREA_MIN_ROWS];
    let shown = cells(placeholder);
    if !placeholder.is_empty() && room >= shown + 2 {
        let gap = room - 1 - shown;
        rows[0] = format!("{OMP19_TEXTAREA_CARET}{}{placeholder}", " ".repeat(gap));
    } else if room >= 1 {
        rows[0] = format!("{OMP19_TEXTAREA_CARET}{}", " ".repeat(room - 1));
    }
    rows
}

/// Port of omp 19.2+'s `wrapLine` (`packages/tui/src/term/painters/editor.ts:87-153`).
fn wrap_line_omp19(line: &str, width: usize) -> Vec<String> {
    use unicode_segmentation::UnicodeSegmentation;
    let all: Vec<(usize, &str, usize)> = line
        .grapheme_indices(true)
        .map(|(at, g)| (at, g, cells(g)))
        .collect();
    let total: usize = all.iter().map(|(_, _, w)| *w).sum();
    if total <= width || width == 0 {
        return vec![line.to_owned()];
    }
    let is_ws = |g: &str| g.chars().all(char::is_whitespace);
    let mut chunks: Vec<String> = Vec::new();
    let mut start = 0;
    let mut row_width = 0;
    let mut word_end = 0;
    let mut i = 0;
    while i < all.len() {
        let blank = is_ws(all[i].1);
        let mut j = i;
        let mut token_width = 0;
        while j < all.len() && is_ws(all[j].1) == blank {
            token_width += all[j].2;
            j += 1;
        }
        let token_start = all[i].0;
        let token_end = if j < all.len() { all[j].0 } else { line.len() };
        if blank {
            if row_width + token_width <= width {
                row_width += token_width;
            } else if j >= all.len() {
                chunks.push(line[start..word_end].to_owned());
                return chunks;
            } else {
                chunks.push(line[start..word_end].to_owned());
                start = token_end;
                row_width = 0;
                word_end = token_end;
            }
        } else if row_width + token_width <= width {
            row_width += token_width;
            word_end = token_end;
        } else if token_width <= width {
            chunks.push(line[start..word_end].to_owned());
            start = token_start;
            row_width = token_width;
            word_end = token_end;
        } else {
            for (k, &(at, g, w)) in all.iter().enumerate().take(j).skip(i) {
                if row_width + w > width && row_width > 0 {
                    let text_end = if k == i { word_end } else { at };
                    chunks.push(line[start..text_end].to_owned());
                    start = at;
                    row_width = 0;
                }
                row_width += w;
                word_end = at + g.len();
            }
        }
        i = j;
    }
    chunks.push(line[start..].to_owned());
    chunks
}

/// The rows a focused omp 19.2+ textarea of `room` cells shows holding `text`
/// with the caret at the end of `text` (right after pasting), plus the number
/// of content rows (`visual_count`): wrapped at `room - 1` (`textareaWrap`),
/// `▏` appended to the last visual row, padded to `room`, and grown to at
/// least 4 rows (`styles/forms/html-form.ts:460-492`).
fn layout_rows_omp19(text: &str, room: usize) -> (Vec<String>, usize) {
    let wrap_width = room.saturating_sub(1).max(1);
    let mut rows: Vec<String> = text
        .split('\n')
        .flat_map(|line| wrap_line_omp19(line, wrap_width))
        .collect();
    let visual_count = rows.len();
    if let Some(last) = rows.last_mut() {
        last.push(OMP19_TEXTAREA_CARET);
    }
    let mut padded: Vec<String> = rows
        .into_iter()
        .map(|row| {
            let pad = room.saturating_sub(cells(&row));
            format!("{row}{}", " ".repeat(pad))
        })
        .collect();
    let shown = padded.len().max(OMP19_TEXTAREA_MIN_ROWS);
    padded.resize(shown, " ".repeat(room));
    (padded, visual_count)
}

/// The rows a focused textarea of `width` cells shows holding `text`, each
/// padded to `width`, as omp's `Editor` lays it out (`#layoutText`,
/// editor.ts:3160-3225): a logical line no wider than the editor is one row
/// as is; a wider one is word-wrapped by `wordWrapLine`.
fn layout_rows(text: &str, width: usize) -> Vec<String> {
    text.split('\n')
        .flat_map(|line| {
            if cells(line) <= width {
                vec![line.to_owned()]
            } else {
                word_wrap_line(line, width)
            }
        })
        .map(|row| {
            let pad = width.saturating_sub(cells(&row));
            format!("{row}{}", " ".repeat(pad))
        })
        .collect()
}

/// JS `\s` / `String.prototype.trimEnd`'s whitespace: Unicode White_Space
/// but U+0085, plus U+FEFF.
fn is_js_space(ch: char) -> bool {
    (ch.is_whitespace() && ch != '\u{85}') || ch == '\u{feff}'
}

/// A port of omp's `wordWrapLine` (editor.ts:169-400) for a line wider than
/// `max`: graphemes (`Intl.Segmenter`, here `unicode-segmentation`) grouped
/// into runs of whitespace and non-whitespace (`getWordNavKind`, by a
/// grapheme's first code point); runs that fit are packed onto a row, a
/// row's trailing whitespace is trimmed when it wraps and the next row's
/// leading whitespace skipped; a run wider than a row is broken by
/// grapheme, first filling what is left of the current row; a run with a
/// wide grapheme (CJK) fills the current row before wrapping.
fn word_wrap_line(line: &str, max: usize) -> Vec<String> {
    use unicode_segmentation::UnicodeSegmentation;
    if line.is_empty() || max == 0 {
        return vec![String::new()];
    }
    // Grapheme start offsets (with an end sentinel) and widths.
    let graphemes: Vec<(usize, &str)> = line.grapheme_indices(true).collect();
    let starts: Vec<usize> = graphemes
        .iter()
        .map(|(start, _)| *start)
        .chain([line.len()])
        .collect();
    let widths: Vec<usize> = graphemes.iter().map(|(_, g)| cells(g)).collect();
    let is_space = |g: &str| g.chars().next().is_some_and(char::is_whitespace);
    struct Token {
        start_g: usize,
        end_g: usize,
        whitespace: bool,
    }
    let mut tokens: Vec<Token> = Vec::new();
    for (index, (_, grapheme)) in graphemes.iter().enumerate() {
        let whitespace = is_space(grapheme);
        match tokens.last_mut() {
            Some(token) if token.whitespace == whitespace => token.end_g = index + 1,
            _ => tokens.push(Token {
                start_g: index,
                end_g: index + 1,
                whitespace,
            }),
        }
    }
    let span = |start_g: usize, end_g: usize| -> usize { widths[start_g..end_g].iter().sum() };
    // The widest grapheme prefix of [start_g, end_g) fitting `available`.
    let prefix_to_width = |start_g: usize, end_g: usize, available: usize| -> usize {
        let mut width = 0;
        let mut g = start_g;
        while g < end_g {
            if width + widths[g] > available {
                break;
            }
            width += widths[g];
            g += 1;
            if width == available {
                break;
            }
        }
        g
    };
    let mut chunks: Vec<String> = Vec::new();
    // The pending chunk is line[chunk_start..chunk_end] (byte offsets).
    let mut chunk_start = 0;
    let mut chunk_end = 0;
    let mut current = 0;
    let mut at_line_start = true;
    for token in &tokens {
        let token_start = starts[token.start_g];
        let token_end = starts[token.end_g];
        let token_width = span(token.start_g, token.end_g);
        if at_line_start && token.whitespace {
            chunk_start = token_end;
            chunk_end = token_end;
            continue;
        }
        at_line_start = false;
        if token_width > max {
            let mut prefix_end_g = token.start_g;
            if chunk_end > chunk_start && current < max {
                prefix_end_g = prefix_to_width(token.start_g, token.end_g, max - current);
            }
            if chunk_end > chunk_start {
                if prefix_end_g > token.start_g {
                    let end = starts[prefix_end_g];
                    chunks.push(line[chunk_start..end].to_owned());
                    chunk_start = end;
                    chunk_end = end;
                } else {
                    chunks.push(line[chunk_start..chunk_end].to_owned());
                    chunk_start = token_start;
                    chunk_end = token_start;
                }
                current = 0;
            }
            let mut piece_start = starts[prefix_end_g];
            let mut piece_end = piece_start;
            let mut piece_width = 0;
            for g in prefix_end_g..token.end_g {
                let w = widths[g];
                if piece_width + w > max && piece_end > piece_start {
                    chunks.push(line[piece_start..piece_end].to_owned());
                    piece_start = piece_end;
                    piece_width = w;
                } else {
                    piece_width += w;
                }
                piece_end = starts[g + 1];
            }
            if piece_end > piece_start {
                chunk_start = piece_start;
                chunk_end = piece_end;
                current = piece_width;
            }
            continue;
        }
        if current + token_width > max {
            if chunk_end > chunk_start
                && !token.whitespace
                && current < max
                && (token.start_g..token.end_g).any(|g| widths[g] > 1)
            {
                let end_g = prefix_to_width(token.start_g, token.end_g, max - current);
                if end_g > token.start_g {
                    let end = starts[end_g];
                    chunks.push(line[chunk_start..end].to_owned());
                    chunk_start = end;
                    chunk_end = token_end;
                    current = cells(&line[end..token_end]);
                    at_line_start = false;
                    continue;
                }
            }
            let trimmed = line[chunk_start..chunk_end].trim_end_matches(is_js_space);
            if !trimmed.is_empty() || chunks.is_empty() {
                chunks.push(trimmed.to_owned());
            }
            at_line_start = true;
            if token.whitespace {
                chunk_start = token_end;
                chunk_end = token_end;
                current = 0;
            } else {
                chunk_start = token_start;
                chunk_end = token_end;
                current = token_width;
                at_line_start = false;
            }
        } else {
            if chunk_end == chunk_start {
                chunk_start = token_start;
            }
            chunk_end = token_end;
            current += token_width;
        }
    }
    if chunk_end > chunk_start {
        chunks.push(line[chunk_start..chunk_end].to_owned());
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

/// The outcome of reading a focused textarea back.
enum ReadBack {
    /// The raw rows the editor showed.
    Shows(Vec<String>),
    /// The raw rows the editor showed last; `None` when it was not on
    /// screen.
    Differs(Option<Vec<String>>),
}

/// The agent's pane as the form driver sees it.
pub(crate) trait FormPane {
    fn read_screen(&mut self) -> Result<String, ErrorBody>;
    fn send(&mut self, action: &Action) -> Result<(), ErrorBody>;
    fn pause(&mut self);
}

/// Screen reads (one pause apart) the form gets to show a step.
const SETTLE_READS: usize = 20;
/// Reads a stop must hold, after a key, to count as not having moved.
const STAY_READS: usize = 3;
/// ↑/↓ presses one textarea may take to reach its first or last line.
const TEXTAREA_MAX_MOVES: usize = 40;
/// Hard caps per field, whatever the screen shows.
const MAX_FIELD_KEYS: usize = 6_000;
const MAX_FIELD_READS: usize = 800;

/// Which check stopped a drive with `ask_form_moved`: what herdr logs. It
/// names a field at most (the form's own `name`), never a value or text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Moved {
    /// The screen is not the form as it opens.
    NotAtStart(NotAtStart),
    /// A draft in the composer still held the keys after ↑ released it.
    DraftHeld,
    /// The focused stop did not show what herdr sent (`field` is the form's
    /// field name, or `Submit`).
    NotShown {
        field: String,
    },
    TooManyKeys,
    TooManyReads,
}

impl std::fmt::Display for Moved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAtStart(reason) => write!(f, "not in its starting state: {reason}"),
            Self::DraftHeld => f.write_str("a draft in the composer kept the keys"),
            Self::NotShown { field } => write!(f, "{field} did not show what was sent"),
            Self::TooManyKeys => f.write_str("a field took too many keys"),
            Self::TooManyReads => f.write_str("a field took too many screen reads"),
        }
    }
}

/// Why [`drive`] stopped: the response's error, and for `ask_form_moved`
/// the check that failed, kept apart from the message (which may quote what
/// a textarea showed) so it can be logged.
#[derive(Debug)]
pub(crate) struct DriveError {
    pub(crate) body: ErrorBody,
    pub(crate) moved: Option<Moved>,
}

impl From<ErrorBody> for DriveError {
    fn from(body: ErrorBody) -> Self {
        Self { body, moved: None }
    }
}

impl From<DriveError> for ErrorBody {
    fn from(error: DriveError) -> Self {
        error.body
    }
}

/// [`invalid`] where the drive refuses a value it found it cannot send.
fn refused(name: &str, reason: impl std::fmt::Display) -> DriveError {
    invalid(name, reason).into()
}

fn moved(reason: Moved, message: impl Into<String>) -> DriveError {
    DriveError {
        body: ErrorBody {
            code: "ask_form_moved".into(),
            message: message.into(),
        },
        moved: Some(reason),
    }
}

struct Driver<'a, P> {
    pane: &'a mut P,
    form: &'a ParsedForm,
    stops: Vec<Stop>,
    /// Detected layout style of the terminal form.
    style: FormStyle,
    /// The stop the focus is on.
    at: usize,
    /// Keys sent and screens read for the current field.
    keys_sent: usize,
    reads: usize,
    /// Most recent screen read, used to wait past stale pre-Tab frames on omp 19.2+.
    last_screen: Option<String>,
}

impl<P: FormPane> Driver<'_, P> {
    fn field_name(&self, stop: Stop) -> String {
        match stop.field() {
            Some(field) => format!("field {:?}", self.form.fields[field].name),
            None => "Submit".to_owned(),
        }
    }

    fn keys(&mut self, keys: Vec<&'static str>) -> Result<(), DriveError> {
        if keys.is_empty() {
            return Ok(());
        }
        self.keys_sent += keys.len();
        if self.keys_sent > MAX_FIELD_KEYS {
            return Err(moved(
                Moved::TooManyKeys,
                "a field took more keys than herdr sends to one field; stopped without submitting (answer in the terminal)",
            ));
        }
        Ok(self.pane.send(&Action::Keys(keys))?)
    }

    fn read(&mut self) -> Result<String, DriveError> {
        self.reads += 1;
        if self.reads > MAX_FIELD_READS {
            return Err(moved(
                Moved::TooManyReads,
                "a field took more screen reads than herdr makes for one field; stopped without submitting (answer in the terminal)",
            ));
        }
        let screen = self.pane.read_screen()?;
        self.last_screen = Some(screen.clone());
        Ok(screen)
    }

    /// Move the focus to stop `to` with ↑/↓ (one stop each).
    fn go(&mut self, to: usize) -> Result<(), DriveError> {
        let key = if to > self.at { "down" } else { "up" };
        self.keys(vec![key; to.abs_diff(self.at)])?;
        self.at = to;
        Ok(())
    }

    /// Read until the focused stop is `stop` and `done` holds; stop the
    /// drive otherwise (the settled screen shows `stop` not done, another
    /// stop, or no form). Read failures propagate at once. Nothing more is
    /// sent after a miss: the form keeps whatever was typed so far, and Esc
    /// would cancel the whole ask.
    fn until(&mut self, stop: Stop, done: impl Fn(&Seen) -> bool) -> Result<Seen, DriveError> {
        for read in 0..SETTLE_READS {
            if read > 0 {
                self.pane.pause();
            }
            if let Some(seen) = seen(&self.read()?, self.form, stop) {
                if done(&seen) {
                    return Ok(seen);
                }
            }
        }
        Err(self.displaced(stop))
    }

    fn displaced(&self, stop: Stop) -> DriveError {
        let field = match stop.field() {
            Some(field) => self.form.fields[field].name.clone(),
            None => "Submit".to_owned(),
        };
        moved(Moved::NotShown { field }, format!(
            "the terminal form did not show {} as expected; stopped without submitting (answer in the terminal)",
            self.field_name(stop)
        ))
    }

    /// Empty a single-line input (a text field, or an Other row): Ctrl+E to
    /// the end, Ctrl+U deletes everything before it, so nothing can remain
    /// out of view.
    fn clear_line(&mut self, stop: Stop, placeholder: &str) -> Result<(), DriveError> {
        self.keys(vec!["ctrl+e", "ctrl+u"])?;
        self.until(stop, |seen| match seen {
            Seen::Text(row) => is_empty_text(row, placeholder),
            Seen::Other { text, .. } => text.is_empty(),
            _ => false,
        })
        .map(drop)
    }

    /// Send `key` and read until the focus settles on one of `stops`: its
    /// index. Leaving for `stops[1]` shows at once; staying on `stops[0]` is
    /// taken once it held for `STAY_READS` reads. A later move than that is
    /// caught by the next key, which then finds focus on neither stop.
    fn step(&mut self, key: &'static str, stops: [Stop; 2]) -> Result<usize, DriveError> {
        self.keys(vec![key])?;
        let mut stayed = 0;
        for read in 0..SETTLE_READS {
            if read > 0 {
                self.pane.pause();
            }
            let screen = self.read()?;
            if seen(&screen, self.form, stops[1]).is_some() {
                return Ok(1);
            }
            if seen(&screen, self.form, stops[0]).is_some() {
                stayed += 1;
                if stayed >= STAY_READS {
                    return Ok(0);
                }
            } else {
                stayed = 0;
            }
        }
        Err(self.displaced(stops[0]))
    }

    /// Replace a textarea's whole content with `text`, proving each step by
    /// where omp's form moves the focus rather than by the editor viewport
    /// (which can hide lines and show blank ones):
    /// 1. ↑ until the focus leaves for the stop before: `#textInput`
    ///    (dialog.ts:857-861) hands ↑ to the form only on the first logical
    ///    line, so the caret is then on line 0. Tab comes back (the caret
    ///    stays).
    /// 2. ↓ until the focus leaves for the stop after, counting presses: ↓
    ///    leaves only from the last logical line and moves at most one line
    ///    otherwise, so the count `n` is at least the number of lines.
    ///    Shift+Tab comes back; the caret is on the last line.
    /// 3. Ctrl+E puts the caret at the end of that line (`#moveToLineEnd`,
    ///    editor.ts:4258-4263), the end of the text. Each Ctrl+U deletes to
    ///    the line start, or at a line start joins the line above
    ///    (`#deleteToStartOfLine`, editor.ts:4495-4523), so `2n` of them
    ///    empty the editor; more do nothing on an empty first line.
    /// 4. Paste `text`, then read the focused editor back: every visible
    ///    character of `text` must show, in order, within its rows.
    ///
    /// Too many lines to count (`TEXTAREA_MAX_MOVES`) or an answer that does
    /// not fit the editor is `ask_form_invalid`; anything else unexpected is
    /// `ask_form_moved`. Nothing is submitted either way, and omp's Editor
    /// has no key that empties a whole draft (`keybindings.ts:9-30`), so
    /// these steps are the clear.
    fn edit_textarea(
        &mut self,
        field: usize,
        input: &crate::agent_transcript::ask_form::TextInput,
        text: &str,
    ) -> Result<(), DriveError> {
        let stop = Stop::Text { field };
        let index = self
            .stops
            .iter()
            .position(|candidate| *candidate == stop)
            .expect("a text field has a stop");
        // `plan` refuses a textarea that is the first stop.
        let (before, after) = (self.stops[index - 1], self.stops[index + 1]);
        let name = self.form.fields[field].name.clone();
        self.until(stop, |_| true)?;
        let height = input.height();
        // The editor's width (`editor_rows_for_style` returns rows of one
        // width), read before anything is sent: an answer that would not
        // show whole, or whose rows could not be told from the empty
        // editor's placeholder, is refused while the draft is intact.
        let initial_rows = match self.editor_shows(field, height, |_| true)? {
            ReadBack::Shows(rows) => rows,
            ReadBack::Differs(rows) => return Err(self.misread(stop, rows)),
        };
        let width = cells(&initial_rows[0]);
        let omp19_editor = self.style == FormStyle::Folded
            || initial_rows
                .iter()
                .any(|row| row.contains(OMP19_TEXTAREA_CARET));
        let empty = if omp19_editor {
            empty_rows_omp19(&input.placeholder, width)
        } else {
            empty_rows(&input.placeholder, width, height)
        };
        let (want, want_min_visible) = if text.is_empty() {
            (empty.clone(), 1)
        } else if omp19_editor {
            layout_rows_omp19(text, width)
        } else {
            let mut rows = layout_rows(text, width);
            // More rows than the editor shows would scroll.
            if rows.len() > height {
                return Err(refused(&name, TOO_LONG));
            }
            rows.resize(height, " ".repeat(width));
            let len = rows.len();
            (rows, len)
        };
        if !text.is_empty() && want == empty {
            return Err(refused(
                &name,
                "answer looks like the placeholder; answer in the terminal",
            ));
        }
        let mut up = 0;

        while self.step("up", [stop, before])? == 0 {
            up += 1;
            if up > TEXTAREA_MAX_MOVES {
                return Err(refused(&name, TOO_LONG));
            }
        }
        self.keys(vec!["tab"])?;
        self.until(stop, |_| true)?;
        let mut lines = 1;
        while self.step("down", [stop, after])? == 0 {
            lines += 1;
            if lines > TEXTAREA_MAX_MOVES {
                return Err(refused(&name, TOO_LONG));
            }
        }
        self.keys(vec!["shift+tab"])?;
        self.until(stop, |_| true)?;
        let mut keys = vec!["ctrl+e"];
        keys.extend(std::iter::repeat_n("ctrl+u", 2 * lines));
        self.keys(keys)?;
        // In omp 19.2+, `styles/forms/html-form.ts:491` scrolls a textarea in
        // a short panel so `caretRow` is the bottom visible row, clipping any
        // trailing blank padding rows below the caret. Row 0 (`▏` + placeholder)
        // when empty, and all `want_min_visible` content rows when non-empty,
        // must still match cell-for-cell.
        let matches_rows = |shown: &[String], expected: &[String], min_visible: usize| {
            if omp19_editor {
                shown.len() >= min_visible
                    && shown.len() <= expected.len()
                    && shown == &expected[..shown.len()]
            } else {
                shown == expected
            }
        };
        match self.editor_shows(field, height, |rows| matches_rows(rows, &empty, 1))? {
            ReadBack::Shows(_) => {}
            ReadBack::Differs(rows) => return Err(self.misread(stop, rows)),
        }
        self.type_text(text)?;
        match self.editor_shows(field, height, |rows| {
            matches_rows(rows, &want, want_min_visible)
        })? {
            ReadBack::Shows(_) => Ok(()),
            ReadBack::Differs(rows) => Err(self.misread(stop, rows)),
        }
    }

    /// `ask_form_moved` for a textarea that did not show what was expected,
    /// naming what it showed.
    fn misread(&self, stop: Stop, rows: Option<Vec<String>>) -> DriveError {
        let mut error = self.displaced(stop);
        if let Some(rows) = rows {
            let shown: Vec<&str> = rows.iter().map(|row| row.trim_end()).collect();
            error
                .body
                .message
                .push_str(&format!("; the editor showed {shown:?}"));
        }
        error
    }

    /// Read until the focused textarea's raw rows satisfy `done`. Backend
    /// errors (`pane_not_found`, a failed read) propagate unchanged; a
    /// screen that never shows it is `ReadBack::Differs` with the rows the
    /// editor showed last, `None` when the editor was not found.
    fn editor_shows(
        &mut self,
        field: usize,
        height: usize,
        done: impl Fn(&[String]) -> bool,
    ) -> Result<ReadBack, DriveError> {
        let mut last = None;
        for read in 0..SETTLE_READS {
            if read > 0 {
                self.pane.pause();
            }
            let screen = self.read()?;
            last = editor_rows_for_style(&screen, self.form, field, self.style, height);
            if let Some(rows) = last.take_if(|rows| done(rows)) {
                return Ok(ReadBack::Shows(rows));
            }
        }
        Ok(ReadBack::Differs(last))
    }

    /// Resolve which stop of the field starting at `end` actually received
    /// focus after `Tab`: omp 18.x always lands on `end` (the field's first
    /// stop), whereas omp 19.2+ calls `#enter(target, "answer")` and lands on
    /// the field's first enabled pre-checked option. On omp 19.2+, also wait
    /// past any stale pre-Tab frame (`before_tab`) so two adjacent identical
    /// fields (e.g. unlabeled `<select>`s) never mistake the previous field's
    /// unredrawn frame for the next field.
    fn land_on_next_field(
        &mut self,
        end: usize,
        before_tab: Option<&str>,
    ) -> Result<usize, DriveError> {
        let Some(next_field) = self.stops[end].field() else {
            return Ok(end);
        };
        let next_end = end
            + self.stops[end..]
                .iter()
                .take_while(|stop| stop.field() == Some(next_field))
                .count();
        let omp19_stop = omp19_field_initial_stop(self.form, &self.stops, end..next_end);
        if self.style == FormStyle::Legacy {
            return Ok(end);
        }
        if self.style == FormStyle::Folded {
            let target = self.stops[omp19_stop];
            for read in 0..SETTLE_READS {
                if read > 0 {
                    self.pane.pause();
                }
                let screen = self.read()?;
                if before_tab.is_some_and(|prev| prev == screen) {
                    continue;
                }
                if seen(&screen, self.form, target).is_some() {
                    return Ok(omp19_stop);
                }
            }
            return Err(self.displaced(target));
        }
        if omp19_stop == end {
            return Ok(end);
        }
        // Unboxed / unknown style: wait until either omp 19.2+'s pre-checked
        // option or omp 18.x's first stop shows focused.
        for read in 0..SETTLE_READS {
            if read > 0 {
                self.pane.pause();
            }
            let screen = self.read()?;
            if seen(&screen, self.form, self.stops[omp19_stop])
                == Some(Seen::Option { selected: true })
            {
                return Ok(omp19_stop);
            }
            if seen(&screen, self.form, self.stops[end]) == Some(Seen::Option { selected: false }) {
                return Ok(end);
            }
        }
        Err(self.displaced(self.stops[end]))
    }

    fn type_text(&mut self, text: &str) -> Result<(), DriveError> {
        if text.is_empty() {
            return Ok(());
        }
        Ok(self.pane.send(&Action::Text(text.to_owned()))?)
    }

    fn field(
        &mut self,
        field: usize,
        own: std::ops::Range<usize>,
        target: &Target,
    ) -> Result<(), DriveError> {
        let form = self.form;
        match (&form.fields[field].kind, target) {
            // A textarea the values leave out is left as it is.
            (FieldKind::Text(_), Target::Keep) => {
                self.until(Stop::Text { field }, |_| true).map(drop)
            }
            (FieldKind::Text(input), Target::Text(text)) if input.multiline => {
                self.edit_textarea(field, input, text)
            }
            (FieldKind::Text(input), Target::Text(text)) => {
                let stop = Stop::Text { field };
                self.until(stop, |_| true)?;
                self.clear_line(stop, &input.placeholder)?;
                self.type_text(text)
            }
            (FieldKind::Choice(choice), Target::Choice { checked, .. }) if choice.is_dropdown() => {
                let stop = Stop::Select { field };
                let Seen::Select { position } = self.until(stop, |_| true)? else {
                    unreachable!("a dropdown stop reads as a dropdown");
                };
                let target = checked.first().copied().unwrap_or_default();
                let current = position.map(|position| position - 1);
                self.keys(dropdown_keys(choice, current, target))?;
                self.until(stop, |seen| {
                    *seen
                        == Seen::Select {
                            position: Some(target + 1),
                        }
                })
                .map(drop)
            }
            (FieldKind::Choice(choice), Target::Choice { checked, other }) => {
                let stops = self.stops.clone();
                let option_stop = |option: usize| {
                    own.clone()
                        .find(|&index| stops[index] == Stop::Option { field, option })
                };
                if choice.other {
                    // Empty Other first: a radio's Other text would otherwise
                    // stand in for the picked option.
                    self.go(own.end - 1)?;
                    let stop = Stop::Other { field };
                    self.until(stop, |_| true)?;
                    self.clear_line(stop, "")?;
                    if let Some(text) = other {
                        self.type_text(text)?;
                        self.until(stop, |seen| matches!(seen, Seen::Other { selected: true, text: shown } if !shown.is_empty()))?;
                    }
                }
                if choice.multi {
                    // Every enabled option, set to its target whatever it shows.
                    for (option, entry) in choice.options.iter().enumerate() {
                        let Some(index) = option_stop(option).filter(|_| !entry.disabled) else {
                            continue;
                        };
                        self.go(index)?;
                        let stop = Stop::Option { field, option };
                        let want = checked.contains(&option);
                        if let Seen::Option { selected } = self.until(stop, |_| true)? {
                            if selected != want {
                                self.keys(vec!["space"])?;
                            }
                        }
                        self.until(stop, |seen| *seen == Seen::Option { selected: want })?;
                    }
                    return Ok(());
                }
                if other.is_some() {
                    return Ok(());
                }
                match checked
                    .first()
                    .copied()
                    .and_then(|option| option_stop(option).map(|index| (option, index)))
                {
                    // Space picks the option and stays on it.
                    Some((option, index)) => {
                        self.go(index)?;
                        let stop = Stop::Option { field, option };
                        self.until(stop, |_| true)?;
                        self.keys(vec!["space"])?;
                        self.until(stop, |seen| *seen == Seen::Option { selected: true })
                            .map(drop)
                    }
                    // Nothing to pick (no default, no answer): nothing may be
                    // picked either.
                    None => {
                        for option in 0..choice.options.len() {
                            let Some(index) = option_stop(option) else {
                                continue;
                            };
                            self.go(index)?;
                            self.until(Stop::Option { field, option }, |seen| {
                                *seen == Seen::Option { selected: false }
                            })?;
                        }
                        Ok(())
                    }
                }
            }
            _ => Ok(()),
        }
    }
}

/// ←/→ presses from `current` to `target` on a dropdown: `#step` moves to
/// the next enabled option in that direction each press.
fn dropdown_keys(choice: &Choice, current: Option<usize>, target: usize) -> Vec<&'static str> {
    let enabled = |range: std::ops::Range<usize>| {
        range
            .filter(|index| !choice.options[*index].disabled)
            .count()
    };
    match current {
        Some(current) if current == target => Vec::new(),
        Some(current) if current < target => vec!["right"; enabled(current + 1..target + 1)],
        Some(current) => vec!["left"; enabled(target..current)],
        // `#step` from -1: the first press lands on the first enabled option.
        None => vec!["right"; enabled(0..target + 1)],
    }
}

/// Check the form shows its starting state, then set every field to its
/// target, checking each on screen as it goes, and press Submit once the
/// focus is on it. A field that does not show what was sent stops the drive
/// before Submit.
pub(crate) fn drive(
    pane: &mut impl FormPane,
    form: &ParsedForm,
    plan: &Plan,
) -> Result<(), DriveError> {
    let start = bring_to_start(pane, form)?;
    let mut driver = Driver {
        pane,
        form,
        stops: stops(form),
        style: start.style,
        at: start.at,
        keys_sent: 0,
        reads: 0,
        last_screen: None,
    };
    // On omp 18.x, a draft herdr did not see (its hint cut off in a very
    // narrow pane) would take typed keys; ↑ releases it, and on stop 0 ↑ goes
    // nowhere (`#moveStop`, dialog.ts:1125-1134). On omp 19.2+, a composer
    // draft leaves the form unfocused (refused by `start_state`), and when
    // field 0 opened on a pre-checked option (`start.at > 0`) ↑ would move
    // focus off that option.
    if !start.draft_seen && start.at == 0 && start.style != FormStyle::Folded {
        driver.keys(vec!["up"])?;
    }
    while let Some(field) = driver.stops[driver.at].field() {
        let start = driver
            .stops
            .iter()
            .position(|stop| stop.field() == Some(field))
            .unwrap_or(driver.at);
        let end = start
            + driver.stops[start..]
                .iter()
                .take_while(|stop| stop.field() == Some(field))
                .count();
        driver.keys_sent = 0;
        driver.reads = 0;
        driver.field(field, start..end, &plan.targets[field])?;
        // Tab leaves the field from any of its stops for the next field:
        // omp 18.x lands on `end` (the next field's first stop), while
        // omp 19.2+ lands on its pre-checked option (`#enter(target, "answer")`).
        let before_tab = driver.last_screen.clone();
        driver.keys(vec!["tab"])?;
        driver.at = driver.land_on_next_field(end, before_tab.as_deref())?;
    }
    driver.keys_sent = 0;
    driver.reads = 0;
    driver.until(Stop::Submit, |_| true)?;
    driver.keys(vec!["enter"])
}

/// Screen reads [`drive`] makes while the form may still be drawing.
const START_READS: usize = 3;

struct StartPosition {
    draft_seen: bool,
    at: usize,
    style: FormStyle,
}

/// Bring the untouched form to where [`drive`] starts, one observed state
/// at a time, and check it is untouched ([`start_state`]). Each key is sent
/// once, for the state the screen shows, and its effect is read back before
/// anything else is sent:
///
/// 1. A draft in the composer holds the keys (omp's input guard; its footer
///    says `↑/↓ answer · typing edits your prompt`): ↑ releases it and does
///    nothing else (`handleInput`, dialog.ts:468-472, before any paging).
/// 2. The form opened on a page of context ahead of its first stop, in a
///    pane too short for both (`#followFocus` false, dialog.ts:290-296,
///    :598-603): ↑ only brings the focus's page into view
///    (dialog.ts:486-500).
///
/// Returns whether a draft was seen and released, the focused starting stop
/// index, and the detected form layout style.
fn bring_to_start(
    pane: &mut impl FormPane,
    form: &ParsedForm,
) -> Result<StartPosition, DriveError> {
    let mut reads = 0;
    let mut released = false;
    let mut revealed = false;
    loop {
        if reads > 0 {
            pane.pause();
        }
        reads += 1;
        let settle = if released || revealed {
            SETTLE_READS
        } else {
            START_READS
        };
        let screen = pane.read_screen()?;
        if draft_holds_keys(&screen) {
            if !released {
                pane.send(&Action::Keys(vec!["up"]))?;
                released = true;
                reads = 0;
            } else if reads >= settle {
                return Err(moved(
                    Moved::DraftHeld,
                    "a draft in the agent's composer kept the keys after ↑; stopped without changing the form (answer in the terminal)",
                ));
            }
            continue;
        }
        match start_state_with_style(&screen, form) {
            Ok((at, style)) => {
                return Ok(StartPosition {
                    draft_seen: released,
                    at,
                    style,
                });
            }
            Err(NotAtStart::FocusOffPage { .. }) if !revealed => {
                pane.send(&Action::Keys(vec!["up"]))?;
                revealed = true;
                reads = 0;
            }
            Err(reason) if reads >= settle => {
                // Where the focus was, for telling a moved focus from a
                // misread one later. Never the row's text: an Other answer
                // or a text field holds what someone typed.
                tracing::info!(
                    event = "agent.answer_form.start_refused",
                    subsystem = "api",
                    reason = %reason,
                    focus = %focused_panel_row(&screen),
                    "ask form not at its start"
                );
                return Err(moved(
                    Moved::NotAtStart(reason),
                    format!(
                        "the form on the agent's screen is not in its starting state: {reason} (being answered in the terminal, hidden, or scrolled away)"
                    ),
                ));
            }
            Err(_) => {}
        }
    }
}

/// What the focused row inside the ask panel is, without its text: which
/// option row it is among the visible ones and whether it is selected, or a
/// row that is not an option.
fn focused_panel_row(screen: &str) -> String {
    let lines: Vec<&str> = screen.lines().collect();
    let Some(panel) = panel(&lines) else {
        return "no panel".into();
    };
    let rows: Vec<Row> = panel_slice(&lines, Some(&panel))
        .iter()
        .map(|line| parse_row(line))
        .collect();
    let options = rows.iter().filter(|row| row.marker.is_some()).count();
    let Some(focused) = rows.iter().position(|row| row.focused) else {
        return "none".into();
    };
    match rows[focused].marker {
        Some(selected) => {
            let nth = rows[..focused]
                .iter()
                .filter(|row| row.marker.is_some())
                .count()
                + 1;
            let state = if selected { "selected" } else { "not selected" };
            format!("option {nth} of {options} visible, {state}")
        }
        None => format!("a row that is not an option ({options} options visible)"),
    }
}

/// omp's input-guard hint, shown while a draft that predates the form owns
/// typing (`hint`, coding-agent modes/controllers/extension-ui-controller.ts:
/// 879-881).
const DRAFT_HINT: &str = "typing edits your prompt";

/// Whether the ask panel's footer row shows omp's input guard: the release
/// keys, then ` answer · ` and [`DRAFT_HINT`] (`#footerText` puts
/// `#guardHint` first, dialog.ts:1371-1376 and :913-915, into the footer,
/// :608), possibly cut short with `…` in a narrow pane. Only that row: the
/// same words in the form's text, the transcript or the composer are not
/// the guard.
fn draft_holds_keys(screen: &str) -> bool {
    let lines: Vec<&str> = screen.lines().collect();
    panel(&lines)
        .and_then(|panel| panel.footer(&lines))
        .map(parse_row)
        .is_some_and(|row| {
            row.text
                .split_once(" answer · ")
                .is_some_and(|(keys, rest)| {
                    let hint = rest.split(" · ").next().unwrap_or_default();
                    !keys.is_empty()
                        && !keys.contains(' ')
                        && (hint == DRAFT_HINT
                            || hint
                                .strip_suffix('…')
                                .is_some_and(|cut| DRAFT_HINT.starts_with(cut.trim_end())))
                })
        })
}

/// An error omp shows under a field after a refused Submit, as
/// `(field name, message)`: the first text field whose rows are followed by
/// one of omp's validation messages (`pattern` and URL checks are omp's, and
/// a kept textarea's content was never checked by herdr). omp draws the
/// error after the whole field (dialog.ts:1255-1271): its label rows, then
/// its value rows (`TextInput::height`: one for an input, the textarea's
/// fixed editor height).
pub(crate) fn submit_error(screen: &str, form: &ParsedForm) -> Option<(String, String)> {
    const MESSAGES: [&str; 9] = [
        "Must match ",
        "Enter a full URL",
        "Enter an email address",
        "Enter a number",
        "Must be at least",
        "Must be at most",
        "Needs at least",
        "At most",
        "Required",
    ];
    let lines: Vec<&str> = screen.lines().collect();
    let panel = panel(&lines);
    let rows: Vec<Row> = panel_slice(&lines, panel.as_ref())
        .iter()
        .map(|line| parse_row(line))
        .collect();
    for field in &form.fields {
        let FieldKind::Text(input) = &field.kind else {
            continue;
        };
        for start in 0..rows.len() {
            let Some(count) = label_rows(&rows, start, &field.label) else {
                continue;
            };
            let Some(row) = rows.get(start + count + input.height()) else {
                continue;
            };
            if MESSAGES.iter().any(|message| row.text.starts_with(message)) {
                return Some((field.name.clone(), row.text.clone()));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests;
