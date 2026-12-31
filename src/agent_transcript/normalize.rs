//! omp session lines → chat entries. Pure functions over one parsed line each;
//! the page builder in `mod.rs` decides which lines to read and in what order.

use serde::Deserialize;
use serde_json::Value;

use crate::api::schema::{
    AskForm, AskFormAnswer, AskFormStatus, AskQuestion, TopicSuggestionState, TranscriptAuthor,
    TranscriptAuthorVia, TranscriptJobStatus, TranscriptNoteSource, TranscriptPlanItem,
    TranscriptSubagentStatus, TranscriptTaskStatus, TranscriptTurnStatus, GUEST_PROMPT_MARKER,
    MCP_PROMPT_MARKER,
};

pub(super) const DETAIL_MAX_CHARS: usize = 300;
pub(super) const NOTE_TITLE_MAX_CHARS: usize = 120;
pub(super) const NOTE_BODY_MAX_CHARS: usize = 4000;
pub(super) const SUMMARY_TEXT: &str = "Earlier messages were summarised";
/// omp's effort levels worth showing; `off`, `inherit` and unknown values are not.
pub(super) const THINKING_LEVELS: &[&str] = &["minimal", "low", "medium", "high", "xhigh", "max"];
/// What herdr prefixes to every prompt a guest sends through HerdrUp
/// (`crate::guest::store`) or an AI app sends through an MCP grant
/// (`crate::guest::mcp`), so a transcript can tell guests from the owner.
const GUEST_PROMPT_MARKERS: [(&str, Option<TranscriptAuthorVia>); 2] = [
    (GUEST_PROMPT_MARKER, None),
    (MCP_PROMPT_MARKER, Some(TranscriptAuthorVia::Mcp)),
];

/// Who wrote a user message, and its text without the guest label.
pub(super) struct UserAuthor {
    pub(super) author: TranscriptAuthor,
    pub(super) name: Option<String>,
    pub(super) via: Option<TranscriptAuthorVia>,
    pub(super) text: String,
}

/// Arguments that say what a tool acted on, in the order worth showing.
pub(super) const DETAIL_KEYS: &[&str] = &[
    "command", "path", "file", "pattern", "url", "query", "target", "task",
];

/// A `topic-suggestion` message: `details` is the suggestion.
#[derive(Deserialize)]
pub(super) struct SuggestionLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    pub(super) details: SuggestionDetails,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SuggestionDetails {
    pub(super) id: String,
    #[serde(default)]
    pub(super) title: String,
    #[serde(default)]
    pub(super) reason: String,
    #[serde(default)]
    pub(super) message_ids: Vec<String>,
    #[serde(default)]
    pub(super) created_ms: Option<f64>,
}

/// A `topic-suggestion-state` entry: `data` is the suggestion's new state.
#[derive(Deserialize)]
pub(super) struct SuggestionStateLine {
    pub(super) data: SuggestionStateData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SuggestionStateData {
    pub(super) id: String,
    pub(super) state: String,
    #[serde(default)]
    pub(super) topic_id: Option<String>,
    #[serde(default)]
    pub(super) by: Option<String>,
}

/// A state omp records for a suggestion; `None` for one this build does not
/// know, which leaves the previous state standing.
pub(super) fn suggestion_state(state: &str) -> Option<TopicSuggestionState> {
    match state {
        "open" => Some(TopicSuggestionState::Open),
        "accepted" => Some(TopicSuggestionState::Accepted),
        "dismissed" => Some(TopicSuggestionState::Dismissed),
        _ => None,
    }
}

#[derive(Deserialize)]
pub(super) struct UserLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    pub(super) message: UserMessage,
}

#[derive(Deserialize)]
pub(super) struct UserMessage {
    #[serde(default)]
    pub(super) timestamp: Option<u64>,
    #[serde(default)]
    pub(super) content: Value,
}

#[derive(Deserialize)]
pub(super) struct AssistantLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    pub(super) message: AssistantMessage,
}

#[derive(Deserialize)]
pub(super) struct AssistantMessage {
    #[serde(default)]
    pub(super) timestamp: Option<u64>,
    #[serde(rename = "completedAt", default)]
    pub(super) completed_at: Option<u64>,
    #[serde(default)]
    pub(super) content: Vec<Part>,
    #[serde(rename = "stopReason", default)]
    pub(super) stop_reason: Option<String>,
    #[serde(rename = "errorMessage", default)]
    pub(super) error_message: Option<String>,
    #[serde(default)]
    pub(super) provider: Option<String>,
    #[serde(default)]
    pub(super) model: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Part {
    #[serde(rename = "type", default)]
    pub(super) kind: String,
    #[serde(default)]
    pub(super) text: Option<String>,
    #[serde(default)]
    pub(super) thinking: Option<String>,
    #[serde(default)]
    pub(super) id: Option<String>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) arguments: Option<Value>,
    #[serde(default)]
    pub(super) intent: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct ResultLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    pub(super) message: ResultMessage,
}

#[derive(Deserialize)]
pub(super) struct ResultMessage {
    #[serde(rename = "toolCallId", default)]
    pub(super) tool_call_id: Option<String>,
    #[serde(default)]
    pub(super) timestamp: Option<u64>,
    #[serde(default)]
    pub(super) details: Option<Value>,
    #[serde(default)]
    pub(super) content: Value,
}

#[derive(Deserialize)]
pub(super) struct NoteLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    #[serde(rename = "customType", default)]
    pub(super) custom_type: Option<String>,
    #[serde(default)]
    pub(super) content: Value,
    #[serde(default)]
    pub(super) details: Option<Value>,
}

#[derive(Deserialize)]
pub(super) struct StampLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct CompactionLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    #[serde(rename = "tokensBefore", default)]
    pub(super) tokens_before: Option<u64>,
    #[serde(rename = "tokensAfter", default)]
    pub(super) tokens_after: Option<u64>,
}

/// A `provider_refusal` record: the provider refused the request.
#[derive(Deserialize)]
pub(super) struct RefusalLine {
    #[serde(default)]
    pub(super) timestamp: Option<String>,
    #[serde(default)]
    pub(super) data: RefusalData,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct RefusalData {
    #[serde(default)]
    pub(super) error_message: Option<String>,
    #[serde(default)]
    pub(super) category: Option<String>,
    #[serde(default)]
    pub(super) explanation: Option<String>,
}

/// The error a refusal ends its turn with: omp's own message, else one built
/// from the refusal's category and explanation.
pub(super) fn refusal_error(data: RefusalData) -> String {
    let present = |text: Option<String>| text.filter(|text| !text.trim().is_empty());
    if let Some(message) = present(data.error_message) {
        return message;
    }
    match (present(data.category), present(data.explanation)) {
        (Some(category), Some(explanation)) => format!("Refusal ({category}): {explanation}"),
        (None, Some(explanation)) => format!("Refusal: {explanation}"),
        (Some(category), None) => format!("Refusal ({category})"),
        (None, None) => "Refusal".to_owned(),
    }
}

/// Milliseconds since the epoch: the message's own clock when it has one,
/// else the entry's ISO-8601 `timestamp`.
pub(super) fn ts_ms(message: Option<u64>, entry: Option<&str>) -> u64 {
    message
        .or_else(|| entry.and_then(parse_iso8601_ms))
        .unwrap_or(0)
}

/// `YYYY-MM-DDTHH:MM:SS[.fff]Z` (what omp writes) to epoch milliseconds.
pub(super) fn parse_iso8601_ms(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let slice = value.get(range)?;
        slice
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| slice.parse().ok())?
    };
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let mut millis = 0;
    let mut rest = &value[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        let padded = format!("{:0<3}", &fraction[..end.min(3)]);
        millis = padded.parse::<i64>().ok()?;
        rest = &fraction[end..];
    }
    if rest != "Z" || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let ms = ((days * 86_400 + hour * 3_600 + minute * 60 + second) * 1_000) + millis;
    u64::try_from(ms).ok()
}

/// Text parts of a message's `content` (a string, or a list of parts).
pub(super) fn content_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .filter(|text| !text.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => String::new(),
    }
}

/// Split a guest's `<name> (via HerdrUp): <text>` or `<name> (via MCP): <text>`
/// prompt at whichever marker comes first: a later one is the guest's own text.
pub(super) fn user_author(text: &str) -> UserAuthor {
    let split = GUEST_PROMPT_MARKERS
        .iter()
        .filter_map(|(marker, via)| {
            text.split_once(marker)
                .map(|(name, rest)| (name, rest, *via))
        })
        .min_by_key(|(name, ..)| name.len());
    if let Some((name, rest, via)) = split {
        let name = name.trim();
        if !name.is_empty() && !name.contains('\n') {
            return UserAuthor {
                author: TranscriptAuthor::Guest,
                name: Some(name.to_owned()),
                via,
                text: rest.to_owned(),
            };
        }
    }
    UserAuthor {
        author: TranscriptAuthor::Owner,
        name: None,
        via: None,
        text: text.to_owned(),
    }
}

pub(super) fn is_final_stop(stop_reason: Option<&str>) -> bool {
    matches!(stop_reason, Some("stop" | "length"))
}

/// The turn status an assistant message's stop reason settles, if it settles one.
pub(super) fn turn_status(stop_reason: Option<&str>) -> Option<TranscriptTurnStatus> {
    match stop_reason {
        Some("stop" | "length") => Some(TranscriptTurnStatus::Done),
        Some("error") => Some(TranscriptTurnStatus::Error),
        Some("aborted") => Some(TranscriptTurnStatus::Aborted),
        _ => None,
    }
}

/// The step label: the call's `intent`, else its `i` argument, else the tool.
pub(super) fn step_intent(part: &Part) -> String {
    part.intent
        .as_deref()
        .filter(|intent| !intent.trim().is_empty())
        .or_else(|| {
            part.arguments
                .as_ref()
                .and_then(|arguments| arguments.get("i"))
                .and_then(Value::as_str)
                .filter(|intent| !intent.trim().is_empty())
        })
        .or(part.name.as_deref())
        .unwrap_or("tool")
        .to_owned()
}

/// What the call acted on (command, path, …), else its arguments. A `task`
/// call names the subagents it spawns, never its (long) assignment or context.
pub(super) fn step_detail(tool: &str, arguments: Option<&Value>) -> Option<String> {
    let arguments = arguments?;
    let detail = if tool == "task" {
        task_names(arguments)?
    } else {
        DETAIL_KEYS
            .iter()
            .find_map(|key| arguments.get(*key).and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| {
                let mut rest = arguments.as_object()?.clone();
                rest.remove("i");
                (!rest.is_empty()).then(|| Value::Object(rest).to_string())
            })?
    };
    let detail = detail.trim();
    (!detail.is_empty()).then(|| truncate_chars(detail, DETAIL_MAX_CHARS))
}

/// The subagents a `task` call spawns: each one's `name`, else the first line
/// of its assignment, for the batch (`tasks`) and the single form.
fn task_names(arguments: &Value) -> Option<String> {
    let one = |spawn: &Value| -> Option<String> {
        spawn
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .or_else(|| {
                spawn
                    .get("task")
                    .and_then(Value::as_str)
                    .and_then(|task| task.lines().map(str::trim).find(|line| !line.is_empty()))
            })
            .map(str::to_owned)
    };
    let names: Vec<String> = match arguments.get("tasks").and_then(Value::as_array) {
        Some(tasks) => tasks.iter().filter_map(one).collect(),
        None => one(arguments).into_iter().collect(),
    };
    (!names.is_empty()).then(|| names.join(", "))
}

/// How a subagent ended, from the `status` of its `<task-result id="…">`
/// envelope in an `async-result` note: `completed`, `failed (exit N)`,
/// `merge failed` or `cancelled`. `None` when the text has no envelope for `id`.
pub(super) fn task_result_status(text: &str, id: &str) -> Option<TranscriptSubagentStatus> {
    text.match_indices("<task-result ").find_map(|(start, _)| {
        let tag = &text[start..];
        let tag = &tag[..tag.find('>')?];
        if tag_attribute(tag, "id")? != id {
            return None;
        }
        let status = tag_attribute(tag, "status")?;
        Some(match status {
            "completed" => TranscriptSubagentStatus::Completed,
            "cancelled" | "aborted" => TranscriptSubagentStatus::Aborted,
            failed if failed.starts_with("failed") || failed.ends_with("failed") => {
                TranscriptSubagentStatus::Failed
            }
            _ => TranscriptSubagentStatus::Unknown,
        })
    })
}

/// The value of ` name="…"` inside a tag.
fn tag_attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!(" {name}=\"");
    let start = tag.find(&marker)? + marker.len();
    let end = tag[start..].find('"')?;
    Some(&tag[start..start + end])
}

/// The questions of an `ask` call. omp's schema is `questions: [{question,
/// options: [{label}], multi?, recommended?}]`; plain-string options and a
/// single top-level question are accepted too.
pub(super) fn ask_questions(arguments: Option<&Value>) -> Vec<AskQuestion> {
    let Some(arguments) = arguments else {
        return Vec::new();
    };
    let one = |question: &Value| -> Option<AskQuestion> {
        let text = question.get("question").and_then(Value::as_str)?;
        let options = question
            .get("options")
            .and_then(Value::as_array)
            .map(|options| {
                options
                    .iter()
                    .filter_map(|option| match option {
                        Value::String(label) => Some(label.clone()),
                        other => other
                            .get("label")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(AskQuestion {
            question: text.to_owned(),
            options,
            multi: question
                .get("multi")
                .or_else(|| question.get("is_multi_select"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            recommended: question
                .get("recommended")
                .and_then(Value::as_u64)
                .and_then(|index| u32::try_from(index).ok()),
        })
    };
    match arguments.get("questions").and_then(Value::as_array) {
        Some(questions) => questions.iter().filter_map(one).collect(),
        None => one(arguments).into_iter().collect(),
    }
}

/// The selection recorded in an `ask` result's details: `selectedOptions`
/// (plus any typed-in answer), per question for multi-question asks.
pub(super) fn ask_answer(details: Option<&Value>) -> Vec<String> {
    let Some(details) = details else {
        return Vec::new();
    };
    let mut answer = Vec::new();
    let mut take = |result: &Value| {
        if let Some(selected) = result.get("selectedOptions").and_then(Value::as_array) {
            answer.extend(selected.iter().filter_map(Value::as_str).map(str::to_owned));
        }
        if let Some(custom) = result
            .get("customInput")
            .and_then(Value::as_str)
            .filter(|custom| !custom.trim().is_empty())
        {
            answer.push(custom.to_owned());
        }
    };
    match details.get("results").and_then(Value::as_array) {
        Some(results) => results.iter().for_each(&mut take),
        None => take(details),
    }
    answer
}

/// The answers of a form `ask` result (`details.answers`) and how it ended:
/// timed out when `details.timedOut` is set; cancelled when the result is an
/// error or carries no answers (omp throws on cancel, and a form without
/// named controls records none).
pub(super) fn form_result(
    details: Option<&Value>,
    failed: bool,
) -> (Vec<AskFormAnswer>, AskFormStatus) {
    let answers: Vec<AskFormAnswer> = details
        .and_then(|details| details.get("answers"))
        .and_then(Value::as_array)
        .map(|answers| {
            answers
                .iter()
                .filter_map(|answer| {
                    let text =
                        |key: &str| answer.get(key).and_then(Value::as_str).map(str::to_owned);
                    Some(AskFormAnswer {
                        name: text("name")?,
                        question: text("question").unwrap_or_default(),
                        answer: text("answer").unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let timed_out = details
        .and_then(|details| details.get("timedOut"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let status = if failed || answers.is_empty() {
        AskFormStatus::Cancelled
    } else if timed_out {
        AskFormStatus::TimedOut
    } else {
        AskFormStatus::Answered
    };
    (answers, status)
}

/// The form data a form `ask` result's text carries: omp writes
/// `User answers:` (or, on a timeout, `No answer before the timeout; …`)
/// and the submitted data as JSON on the following lines.
pub(super) fn form_result_data(content: &Value) -> Option<serde_json::Map<String, Value>> {
    let text = match content {
        Value::String(text) => text.as_str(),
        Value::Array(parts) => parts
            .iter()
            .find(|part| part.get("type").and_then(Value::as_str) == Some("text"))?
            .get("text")?
            .as_str()?,
        _ => return None,
    };
    let (_, json) = text.split_once('\n')?;
    match serde_json::from_str(json).ok()? {
        Value::Object(data) => Some(data),
        _ => None,
    }
}

/// The compatibility `answer` lines of a form ask, `"<title>: <answer>"`
/// per field (the form's title for the field, else omp's question). omp
/// records one answer per named field in form order, so answers pair with
/// the form's fields by position; a result that does not line up (another
/// form, edited history) falls back to omp's question.
pub(super) fn form_answer_lines(form: &AskForm, answers: &[AskFormAnswer]) -> Vec<String> {
    let aligned = answers.len() == form.fields.len()
        && answers
            .iter()
            .zip(&form.fields)
            .all(|(answer, field)| answer.name == field.name);
    answers
        .iter()
        .enumerate()
        .map(|(index, answer)| {
            let title = aligned
                .then(|| form.fields[index].title.as_deref())
                .flatten()
                .unwrap_or(&answer.question);
            format!("{title}: {}", answer.answer)
        })
        .collect()
}

/// Todo items from a `todo` result's `details.phases[].tasks[]`; abandoned
/// tasks are left out. `None` when the result carries no todo state.
pub(super) fn plan_items(details: Option<&Value>) -> Option<Vec<TranscriptPlanItem>> {
    let phases = details?.get("phases")?.as_array()?;
    Some(
        phases
            .iter()
            .flat_map(|phase| {
                let name = phase.get("name").and_then(Value::as_str);
                phase
                    .get("tasks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(move |task| {
                        let text = task.get("content").and_then(Value::as_str)?;
                        let status = match task.get("status").and_then(Value::as_str) {
                            Some("pending") => TranscriptTaskStatus::Pending,
                            Some("in_progress") => TranscriptTaskStatus::InProgress,
                            Some("completed") => TranscriptTaskStatus::Completed,
                            Some("blocked") => TranscriptTaskStatus::Blocked,
                            Some("abandoned") => return None,
                            _ => TranscriptTaskStatus::Unknown,
                        };
                        Some(TranscriptPlanItem {
                            text: text.to_owned(),
                            done: status == TranscriptTaskStatus::Completed,
                            status,
                            phase: name.map(str::to_owned),
                            blocker: task
                                .get("blocker")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        })
                    })
            })
            .collect(),
    )
}

pub(super) struct Note {
    pub(super) source: TranscriptNoteSource,
    pub(super) title: String,
    pub(super) from: Option<String>,
    pub(super) body: String,
    pub(super) message_ids: Vec<String>,
    pub(super) job_statuses: Vec<TranscriptJobStatus>,
}

/// Maximum number of gitmoot message IDs attached to a single note entry.
const NOTE_MAX_MESSAGE_IDS: usize = 16;

/// Valid gitmoot message ID: 1 to 20 ASCII digits.
pub(super) fn is_message_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit())
}

fn push_message_id(out: &mut Vec<String>, candidate: &str) {
    let candidate = candidate.trim();
    if out.len() < NOTE_MAX_MESSAGE_IDS
        && is_message_id(candidate)
        && !out.iter().any(|existing| existing == candidate)
    {
        out.push(candidate.to_owned());
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn read_digits(bytes: &[u8], start: usize) -> (usize, usize) {
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    (start, end)
}

fn skip_hspace(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i
}

/// Extract gitmoot message IDs from note text when `details.messageIds` is
/// absent: `"Message ID: 42"`, `"Message IDs: 1, 2"`,
/// `"gitmoot message show 702409"`, and `"message 702409 ["`.
fn parse_gitmoot_message_ids_from_text(text: &str, out: &mut Vec<String>) {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() && out.len() < NOTE_MAX_MESSAGE_IDS {
        if !bytes[i].is_ascii() {
            i += 1;
            continue;
        }
        let word_start = i == 0 || !is_word_byte(bytes[i - 1]);
        if !word_start {
            i += 1;
            continue;
        }
        let rest = &lower[i..];
        if let Some(after) = rest.strip_prefix("message ids:") {
            let mut pos = lower.len() - after.len();
            loop {
                pos = skip_hspace(bytes, pos);
                let (dstart, dend) = read_digits(bytes, pos);
                if dstart == dend {
                    break;
                }
                if dend < bytes.len() && is_word_byte(bytes[dend]) {
                    break;
                }
                push_message_id(out, &text[dstart..dend]);
                pos = skip_hspace(bytes, dend);
                if pos < bytes.len() && bytes[pos] == b',' {
                    pos += 1;
                } else {
                    break;
                }
            }
            i = pos.max(i + 1);
            continue;
        }
        if let Some(after) = rest.strip_prefix("message id:") {
            let pos = skip_hspace(bytes, lower.len() - after.len());
            let (dstart, dend) = read_digits(bytes, pos);
            if dstart < dend && (dend == bytes.len() || !is_word_byte(bytes[dend])) {
                push_message_id(out, &text[dstart..dend]);
                i = dend;
                continue;
            }
        }
        if let Some(after) = rest.strip_prefix("gitmoot message show ") {
            let pos = skip_hspace(bytes, lower.len() - after.len());
            let (dstart, dend) = read_digits(bytes, pos);
            if dstart < dend && (dend == bytes.len() || !is_word_byte(bytes[dend])) {
                push_message_id(out, &text[dstart..dend]);
                i = dend;
                continue;
            }
        }
        if let Some(after) = rest.strip_prefix("message ") {
            let pos = skip_hspace(bytes, lower.len() - after.len());
            let (dstart, dend) = read_digits(bytes, pos);
            if dstart < dend {
                let after_digits = skip_hspace(bytes, dend);
                if after_digits < bytes.len() && bytes[after_digits] == b'[' {
                    push_message_id(out, &text[dstart..dend]);
                    i = after_digits + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn note_message_ids(
    source: TranscriptNoteSource,
    details: Option<&Value>,
    text: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let is_gitmoot = source == TranscriptNoteSource::Gitmoot
        || details
            .and_then(|details| details.get("source"))
            .and_then(Value::as_str)
            == Some("gitmoot");
    if is_gitmoot {
        if let Some(ids) = details
            .and_then(|details| details.get("messageIds"))
            .and_then(Value::as_array)
        {
            for item in ids {
                match item {
                    Value::String(s) => push_message_id(&mut out, s),
                    Value::Number(n) => {
                        if let Some(v) = n.as_u64() {
                            push_message_id(&mut out, &v.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        if out.is_empty() && source == TranscriptNoteSource::Gitmoot {
            parse_gitmoot_message_ids_from_text(text, &mut out);
        }
    }
    out
}

/// How the jobs of an `async-result` message ended, by omp's own status for
/// each; empty when one has none it names here (omp before the field).
fn note_job_statuses(
    source: TranscriptNoteSource,
    details: Option<&Value>,
) -> Vec<TranscriptJobStatus> {
    if source != TranscriptNoteSource::AsyncResult {
        return Vec::new();
    }
    details
        .and_then(|details| details.get("jobs")?.as_array())
        .and_then(|jobs| {
            jobs.iter()
                .map(|job| match job.get("status")?.as_str()? {
                    "completed" => Some(TranscriptJobStatus::Completed),
                    "failed" => Some(TranscriptJobStatus::Failed),
                    "cancelled" => Some(TranscriptJobStatus::Cancelled),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A `custom_message` as a note card: the title is the first meaningful line
/// once the wrapper tag and the "This is information for you…" preamble are
/// gone; the body is what follows it. A Gitmoot notice names every message, its
/// sender and its kind in that first line, so when the title cuts it the body
/// repeats it whole. A finished job says how it ended on its last line, so its
/// body loses the middle, not the end.
pub(super) fn note(line: &NoteLine) -> Option<Note> {
    let custom_type = line.custom_type.as_deref().unwrap_or_default();
    let source = match custom_type {
        "gitmoot-inbox" => TranscriptNoteSource::Gitmoot,
        "async-result" => TranscriptNoteSource::AsyncResult,
        "advisor" => TranscriptNoteSource::Advisor,
        _ => TranscriptNoteSource::Other,
    };
    let text = content_text(&line.content);
    let message_ids = note_message_ids(source, line.details.as_ref(), &text);
    let mut lines = text.lines().map(str::trim_end).filter(|line| {
        let trimmed = line.trim();
        !is_wrapper_tag(trimmed) && !trimmed.contains("This is information for you")
    });
    let title = lines.by_ref().find(|line| !line.trim().is_empty())?.trim();
    let rest = lines.collect::<Vec<_>>().join("\n");
    let body = if source == TranscriptNoteSource::Gitmoot
        && title.chars().count() > NOTE_TITLE_MAX_CHARS
    {
        format!("{title}\n{rest}")
    } else {
        rest
    };
    let from = line.details.as_ref().and_then(|details| {
        details
            .get("from")
            .and_then(Value::as_str)
            .or_else(|| {
                details
                    .get("notes")
                    .and_then(Value::as_array)
                    .and_then(|notes| notes.first())
                    .and_then(|note| note.get("advisor"))
                    .and_then(Value::as_str)
            })
            .filter(|from| !from.trim().is_empty())
            .map(str::to_owned)
    });
    Some(Note {
        source,
        title: truncate_chars(title, NOTE_TITLE_MAX_CHARS),
        from,
        body: if source == TranscriptNoteSource::AsyncResult {
            truncate_middle(body.trim(), NOTE_BODY_MAX_CHARS)
        } else {
            truncate_chars(body.trim(), NOTE_BODY_MAX_CHARS)
        },
        message_ids,
        job_statuses: note_job_statuses(source, line.details.as_ref()),
    })
}

/// Who handed a topic a message, as omp's header line names them.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RelaySender {
    /// The agent's Inbox (`Inbox (\`<id>\`)` in an envelope, the topic's
    /// parent in an `irc:incoming` note).
    Inbox,
    /// Another agent by its id: a topic, or an agent working for one.
    Agent(String),
}

/// The labels omp puts before the sender of a message it hands a topic.
const RELAY_LABELS: &[&str] = &[
    "Asked by ",
    "Reply from ",
    "Progress from ",
    "Broadcast by ",
];

/// A piece of a user turn omp delivered into a topic.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum TopicTurnPiece<T> {
    /// A message the Inbox or another agent handed the topic, as `relay`
    /// made it.
    Relay(T),
    /// The text around those: the owner's words, or an envelope `relay`
    /// did not take.
    Text(String),
}

/// A user turn omp delivered into a topic, split into the messages handed it
/// and the text around them. omp joins the entries it queued for one turn
/// with a blank line, each the owner's text or an envelope
/// `<irc>\n<label> <sender>:\n\n<message>[\n<reply instructions>]\n</irc>`;
/// every envelope `relay` takes (given its sender and the message alone) is
/// a piece of its own. `None` when it takes none.
pub(super) fn relays_into_topic<T>(
    text: &str,
    mut relay: impl FnMut(RelaySender, String) -> Option<T>,
) -> Option<Vec<TopicTurnPiece<T>>> {
    let mut pieces = Vec::new();
    let mut text_from = 0;
    let mut search_from = 0;
    while let Some((start, end)) = next_envelope(text, search_from) {
        search_from = end;
        let Some(taken) =
            relay_envelope(&text[start..end]).and_then(|(sender, message)| relay(sender, message))
        else {
            continue;
        };
        push_turn_text(&mut pieces, &text[text_from..start]);
        pieces.push(TopicTurnPiece::Relay(taken));
        text_from = end;
    }
    if pieces.is_empty() {
        return None;
    }
    push_turn_text(&mut pieces, &text[text_from..]);
    Some(pieces)
}

fn push_turn_text<T>(pieces: &mut Vec<TopicTurnPiece<T>>, text: &str) {
    let text = text.trim();
    if !text.is_empty() {
        pieces.push(TopicTurnPiece::Text(text.to_owned()));
    }
}

/// Where the first envelope at or after byte `from` of `text` starts and
/// ends: `<irc>` opening a line, through the first `</irc>` line after it.
/// omp escapes the tag in the messages it wraps, so none closes early.
fn next_envelope(text: &str, mut from: usize) -> Option<(usize, usize)> {
    const OPEN: &str = "<irc>\n";
    const CLOSE: &str = "\n</irc>";
    loop {
        let start = from + text[from..].find(OPEN)?;
        from = start + OPEN.len();
        if start > 0 && !text[..start].ends_with('\n') {
            continue;
        }
        let mut close_from = start + OPEN.len() - 1;
        while let Some(close) = text[close_from..].find(CLOSE) {
            let end = close_from + close + CLOSE.len();
            if text[end..].is_empty() || text[end..].starts_with('\n') {
                return Some((start, end));
            }
            close_from = end;
        }
        return None;
    }
}

/// One envelope omp delivered into a topic, split into its sender and the
/// message alone; any other text is not one.
fn relay_envelope(text: &str) -> Option<(RelaySender, String)> {
    let inner = text
        .strip_prefix("<irc>\n")?
        .trim_end()
        .strip_suffix("</irc>")?;
    let (header, body) = inner.split_once("\n\n")?;
    let sender = RELAY_LABELS
        .iter()
        .find_map(|label| header.strip_prefix(label))?
        .strip_suffix(':')?;
    let sender = match sender
        .strip_prefix("Inbox (`")
        .and_then(|owner| owner.strip_suffix("`)"))
    {
        Some(owner) if plain_name(owner) => RelaySender::Inbox,
        Some(_) => return None,
        None => {
            let name = sender.strip_prefix('`')?.strip_suffix('`')?;
            if !plain_name(name) {
                return None;
            }
            RelaySender::Agent(name.to_owned())
        }
    };
    let mut body = body.trim_end();
    while let Some(rest) = without_relay_instruction(body) {
        body = rest.trim_end();
    }
    if sender == RelaySender::Inbox {
        body = without_inbox_signature(body);
    }
    let body = body.trim();
    (!body.is_empty()).then(|| (sender, body.to_owned()))
}

/// One line naming an agent: no backticks, no line breaks.
fn plain_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['`', '\n'])
}

/// `text` without its last line when that line is exactly one of the
/// instructions omp appends for the topic (where its answer goes; that it
/// may not ask other topics).
fn without_relay_instruction(text: &str) -> Option<&str> {
    let (rest, last) = text.rsplit_once('\n')?;
    let last = last.trim();
    let instruction = last
        == "Another agent started this turn, so in it you cannot ask other topics."
        || is_answer_instruction(last);
    instruction.then_some(rest)
}

/// omp's ``Your answer goes back to `<from>` when this turn ends; for an
/// interim note write `agent://<from>?progress`.``, both names the same.
fn is_answer_instruction(line: &str) -> bool {
    line.strip_prefix("Your answer goes back to `")
        .and_then(|rest| {
            rest.split_once("` when this turn ends; for an interim note write `agent://")
        })
        .is_some_and(|(from, rest)| {
            plain_name(from)
                && rest
                    .strip_prefix(from)
                    .is_some_and(|rest| rest == "?progress`.")
        })
}

/// The Inbox signs what it hands a topic `From <agent> (Inbox): `; the relay
/// already says so.
fn without_inbox_signature(body: &str) -> &str {
    body.strip_prefix("From ")
        .and_then(|rest| rest.split_once(" (Inbox):"))
        .filter(|(name, _)| plain_name(name))
        .map_or(body, |(_, message)| message.trim_start())
}

/// The `irc:incoming` note omp writes into a session for a message an agent
/// sent it: who sent it and the message alone, from the note's details. omp
/// marks a message from the session's parent `fromParent`; a topic's parent
/// is its Inbox.
pub(super) fn irc_incoming(line: &NoteLine) -> Option<(RelaySender, &str)> {
    if line.custom_type.as_deref() != Some("irc:incoming") {
        return None;
    }
    let details = line.details.as_ref()?;
    let from = details
        .get("from")?
        .as_str()
        .filter(|from| plain_name(from))?;
    let mut message = details.get("message")?.as_str()?.trim();
    let sender = if details.get("fromParent").and_then(Value::as_bool) == Some(true) {
        message = without_inbox_signature(message);
        RelaySender::Inbox
    } else {
        RelaySender::Agent(from.to_owned())
    };
    (!message.is_empty()).then_some((sender, message))
}

/// `<tag …>` or `</tag>` on a line of its own.
fn is_wrapper_tag(line: &str) -> bool {
    line.starts_with('<')
        && line.ends_with('>')
        && line[1..]
            .trim_start_matches('/')
            .starts_with(|c: char| c.is_ascii_alphabetic())
}

/// At most `max` characters, a "…" line standing for the middle when cut.
fn truncate_middle(text: &str, max: usize) -> String {
    const CUT: &str = "\n…\n";
    if text.chars().nth(max).is_none() {
        return text.to_owned();
    }
    let keep = max - CUT.chars().count();
    let tail = keep / 2;
    let start = text
        .char_indices()
        .nth(keep - tail)
        .map_or(text.len(), |(at, _)| at);
    let end = text
        .char_indices()
        .nth_back(tail - 1)
        .map_or(0, |(at, _)| at);
    format!("{}{CUT}{}", &text[..start], &text[end..])
}

/// At most `max` characters, ending in `…` when cut.
pub(super) fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max.saturating_sub(1)) {
        Some((cut, _)) if text.len() > cut && text[cut..].chars().nth(1).is_some() => {
            format!("{}…", &text[..cut])
        }
        _ => text.to_owned(),
    }
}
