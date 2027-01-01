//! `agent.answer` (herdr#308): pick one option of an omp agent's pending `ask`
//! question by driving its on-screen selector, then confirm the pick from the
//! agent's session file. `agent.answer_form` does the same for omp's HTML
//! form asks (omp ≥ 18.18.3), driving the terminal form (`form.rs`).
//!
//! Runs on the API connection thread: every pane read and key write is a
//! normal app request, so the app loop is never blocked while the selector
//! settles or the answer is confirmed.

mod agy;
mod form;
mod selector;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::agent_resume::AgentSessionRefKind;
use crate::api::schema::{
    AgentAnswerFormParams, AgentAnswerParams, AgentAnswerStatus, AgentDismissAskParams, AgentInfo,
    AgentStatus, AskFormAnswer, AskQuestion, ErrorBody, ErrorResponse, Method,
    PaneAskLeaseAcquireParams, PaneAskLeaseReleaseParams, PaneReadParams, PaneReadResult,
    PaneSendInputParams, PaneSendKeysParams, PendingAsk, ReadFormat, ReadIntent, ReadSource,
    Request, ResponseResult, SuccessResponse,
};
use crate::api::server::{
    dispatch_scoped_to_app_outcome, dispatch_scoped_to_app_with_timeout, dispatch_to_app_outcome,
    ActiveGuestFolderScope, DispatchOutcome, APP_RESPONSE_TIMEOUT,
};
use crate::api::ApiRequestSender;

/// How long an answered (Enter sent) ask stays claimed, so a retry while omp
/// is still writing its tool result cannot press Enter a second time.
const CLAIM_TTL: Duration = Duration::from_secs(60);

/// Server-owned monotonic identity for temporary Ask viewport leases.
static NEXT_ASK_LEASE_ID: AtomicU64 = AtomicU64::new(1);

/// Waits used while driving and confirming; tests shrink them.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Between selector screen reads.
    selector_pause: Duration,
    /// Wait after expanding a short pane's PTY so the agent can process
    /// SIGWINCH and redraw its Ask UI before the first screen read.
    resize_settle: Duration,
    /// Timeout waiting for the internal Ask lease acquire/release RPC.
    lease_timeout: Duration,
    /// Between session file looks for the answer.
    confirm_poll: Duration,
    /// How long to look for the answer after Enter.
    confirm_timeout: Duration,
    /// How long to look for the cancelled result after Esc. omp's Esc
    /// aborts the whole turn and writes "Ask input was cancelled" only once
    /// that abort settles: 7.5–11.6 s on dev2306 (2026-12-05), past
    /// `confirm_timeout`, and up to 19.6 s on 2026-12-20. Under the
    /// desktop's 30 s and the app's 60 s.
    dismiss_timeout: Duration,
    /// Between Esc presses while the ask is still open. Longer than omp's
    /// 500 ms double-Esc gesture, so two presses never read as one.
    escape_retry: Duration,
}

/// Most Esc presses one dismiss sends. omp needs more than one when its
/// ask has a nested step open: the "Other" text input goes back to the
/// option list on Esc, and only the next Esc cancels the ask.
const MAX_DISMISS_ESCAPES: usize = 5;

const LIVE: Timing = Timing {
    selector_pause: Duration::from_millis(50),
    resize_settle: Duration::from_millis(250),
    lease_timeout: APP_RESPONSE_TIMEOUT,
    confirm_poll: Duration::from_millis(100),
    confirm_timeout: Duration::from_secs(5),
    dismiss_timeout: Duration::from_secs(25),
    escape_retry: Duration::from_secs(1),
};

pub(super) fn answer_agent(
    request_id: String,
    params: AgentAnswerParams,
    api_tx: &ApiRequestSender,
) -> String {
    answer_agent_scoped(request_id, params, None, api_tx)
}

pub(super) fn answer_agent_scoped(
    request_id: String,
    params: AgentAnswerParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
) -> String {
    answer_response_scoped(request_id, &params, scope, api_tx, LIVE)
}

pub(super) fn answer_agent_form(
    request_id: String,
    params: AgentAnswerFormParams,
    api_tx: &ApiRequestSender,
) -> String {
    answer_agent_form_scoped(request_id, params, None, api_tx)
}

pub(super) fn answer_agent_form_scoped(
    request_id: String,
    params: AgentAnswerFormParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
) -> String {
    answer_form_response_scoped(request_id, &params, scope, api_tx, LIVE)
}

pub(super) fn dismiss_agent_ask(
    request_id: String,
    params: AgentDismissAskParams,
    api_tx: &ApiRequestSender,
) -> String {
    dismiss_agent_ask_scoped(request_id, params, None, api_tx)
}

pub(super) fn dismiss_agent_ask_scoped(
    request_id: String,
    params: AgentDismissAskParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
) -> String {
    dismiss_response_scoped(request_id, &params, scope, api_tx, LIVE)
}

#[cfg(test)]
fn dismiss_response(
    request_id: String,
    params: &AgentDismissAskParams,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> String {
    dismiss_response_scoped(request_id, params, None, api_tx, timing)
}

fn dismiss_response_scoped(
    request_id: String,
    params: &AgentDismissAskParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> String {
    match dismiss(&request_id, params, scope, api_tx, timing) {
        Ok(()) => serde_json::to_string(&SuccessResponse {
            id: request_id,
            result: ResponseResult::AskDismissed { dismissed: true },
        }),
        Err(error) => serde_json::to_string(&ErrorResponse {
            id: request_id,
            error,
        }),
    }
    .expect("agent.dismiss_ask response serializes")
}

/// Close the agent's pending ask with Esc, as the owner does in the
/// terminal: omp cancels both the plain selector and the HTML form on Esc
/// and records an error tool result. Esc goes out only while `ask_id` is the
/// agent's current pending ask, so a stale request never reaches a later
/// ask, the composer or a running turn.
fn dismiss(
    request_id: &str,
    params: &AgentDismissAskParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<(), ErrorBody> {
    let agent = crate::api::wait::agent_get_scoped(request_id, &params.target, scope, api_tx)
        .map_err(|response| response.error)?;
    let store = session_store(&agent).ok_or_else(|| {
        error(
            "ask_unsupported",
            "agent.dismiss_ask needs an omp or agy agent with a session store",
        )
    })?;
    match store {
        SessionStore::Omp(session_path) => dismiss_omp(
            request_id,
            params,
            &agent.pane_id,
            &session_path,
            scope,
            api_tx,
            timing,
        ),
        SessionStore::Agy(db_path) => dismiss_agy(
            request_id,
            params,
            &agent.pane_id,
            &db_path,
            scope,
            api_tx,
            timing,
        ),
    }
}

fn dismiss_omp(
    request_id: &str,
    params: &AgentDismissAskParams,
    pane_id: &str,
    session_path: &Path,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<(), ErrorBody> {
    // Shared with the answer methods: an ask being answered is not
    // dismissed under it, and an ask already dismissed gets no second Esc.
    let mut claim = Claim::take(pane_id, &params.ask_id).ok_or_else(|| {
        error(
            "ask_not_pending",
            "this ask is already being answered or dismissed",
        )
    })?;
    let pending = crate::agent_transcript::pending_ask(session_path)
        .map_err(|err| {
            error(
                "ask_not_pending",
                format!("the agent's session file cannot be read: {err}"),
            )
        })?
        .ok_or_else(|| error("ask_not_pending", "the agent is not waiting on any ask"))?;
    if pending.id != params.ask_id {
        return Err(error(
            "ask_mismatch",
            "the agent's pending ask is a different one; reload the transcript",
        ));
    }
    let mut pane = AppPane {
        request_id,
        pane_id,
        api_tx,
        scope,
        pause: timing.selector_pause,
    };
    // `dismiss_omp` only sends Esc, reads the agent's status and polls the
    // session file; it never reads the screen, so no temporary viewport
    // lease is needed.
    selector::SelectorPane::send_keys(&mut pane, &["escape"])?;
    // Esc is out: a retry must not press it again into whatever comes next.
    claim.keep();
    let deadline = Instant::now() + timing.dismiss_timeout;
    // Press Esc again, as the owner would, while omp still reports the ask
    // open (blocked). omp's status leaves blocked as soon as the ask closes,
    // long before the turn's abort settles and the cancelled result is
    // written, so no Esc reaches the composer or a later dialog.
    let mut escapes = 1;
    let mut next_escape = Instant::now() + timing.escape_retry;
    loop {
        if escapes < MAX_DISMISS_ESCAPES && Instant::now() >= next_escape {
            let still_open =
                crate::api::wait::agent_get_scoped(request_id, &params.target, scope, api_tx)
                    .is_ok_and(|agent| agent.agent_status == AgentStatus::Blocked);
            if still_open
                && crate::agent_transcript::ask_cancelled(session_path, &params.ask_id)
                    .is_ok_and(|settled| settled.is_none())
            {
                selector::SelectorPane::send_keys(&mut pane, &["escape"])?;
                escapes += 1;
                next_escape = Instant::now() + timing.escape_retry;
            } else {
                escapes = MAX_DISMISS_ESCAPES;
            }
        }
        match crate::agent_transcript::ask_cancelled(session_path, &params.ask_id) {
            Ok(Some(true)) => return Ok(()),
            Ok(Some(false)) => {
                return Err(error(
                    "not_cancelled",
                    "the ask was answered before Esc took effect",
                ))
            }
            Ok(None) | Err(_) => {}
        }
        if Instant::now() >= deadline {
            return Err(error(
                "timeout",
                "Esc was sent but no cancelled result reached the session file in time",
            ));
        }
        std::thread::sleep(timing.confirm_poll);
    }
}

fn dismiss_agy(
    request_id: &str,
    params: &AgentDismissAskParams,
    pane_id: &str,
    db_path: &Path,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<(), ErrorBody> {
    let mut claim = Claim::take(pane_id, &params.ask_id).ok_or_else(|| {
        error(
            "ask_not_pending",
            "this ask is already being answered or dismissed",
        )
    })?;
    let pending = crate::agent_transcript::agy::pending_ask(db_path)
        .map_err(|err| {
            error(
                "ask_not_pending",
                format!("the agent's conversation database cannot be read: {err}"),
            )
        })?
        .ok_or_else(|| error("ask_not_pending", "the agent is not waiting on any ask"))?;
    if pending.id != params.ask_id {
        return Err(error(
            "ask_mismatch",
            "the agent's pending ask is a different one; reload the transcript",
        ));
    }
    let mut pane = AppPane {
        request_id,
        pane_id,
        api_tx,
        scope,
        pause: timing.selector_pause,
    };
    let viewport_lease =
        AskViewportLease::acquire(&pane, timing.resize_settle, timing.lease_timeout);
    agy::drive_dismiss(&mut pane, &pending.questions, || claim.keep())?;
    claim.keep();
    drop(viewport_lease);
    let deadline = Instant::now() + timing.dismiss_timeout;
    loop {
        match crate::agent_transcript::agy::ask_cancelled(db_path, &params.ask_id) {
            Ok(Some(true)) => return Ok(()),
            Ok(Some(false)) => {
                return Err(error(
                    "not_cancelled",
                    "the ask was answered before Esc took effect",
                ))
            }
            Ok(None) | Err(_) => {}
        }
        if Instant::now() >= deadline {
            return Err(error(
                "timeout",
                "Esc was sent but no cancelled result reached the conversation database in time",
            ));
        }
        std::thread::sleep(timing.confirm_poll);
    }
}

#[cfg(test)]
fn answer_form_response(
    request_id: String,
    params: &AgentAnswerFormParams,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> String {
    answer_form_response_scoped(request_id, params, None, api_tx, timing)
}

fn answer_form_response_scoped(
    request_id: String,
    params: &AgentAnswerFormParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> String {
    match answer_form(&request_id, params, scope, api_tx, timing) {
        Ok((status, answers)) => serde_json::to_string(&SuccessResponse {
            id: request_id,
            result: ResponseResult::AskFormAnswered { status, answers },
        }),
        Err(error) => serde_json::to_string(&ErrorResponse {
            id: request_id,
            error,
        }),
    }
    .expect("agent.answer_form response serializes")
}

fn answer_form(
    request_id: &str,
    params: &AgentAnswerFormParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<(AgentAnswerStatus, Vec<AskFormAnswer>), ErrorBody> {
    let agent = crate::api::wait::agent_get_scoped(request_id, &params.target, scope, api_tx)
        .map_err(|response| response.error)?;
    let store = session_store(&agent).ok_or_else(|| {
        error(
            "ask_unsupported",
            "agent.answer_form needs an omp or agy agent with a session store",
        )
    })?;
    match store {
        SessionStore::Omp(session_path) => answer_form_omp(
            request_id,
            params,
            &agent.pane_id,
            &session_path,
            scope,
            api_tx,
            timing,
        ),
        SessionStore::Agy(db_path) => answer_form_agy(
            request_id,
            params,
            &agent.pane_id,
            &db_path,
            scope,
            api_tx,
            timing,
        ),
    }
}

fn answer_form_omp(
    request_id: &str,
    params: &AgentAnswerFormParams,
    pane_id: &str,
    session_path: &Path,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<(AgentAnswerStatus, Vec<AskFormAnswer>), ErrorBody> {
    let mut claim = Claim::take(pane_id, &params.ask_id).ok_or_else(|| {
        error(
            "ask_not_pending",
            "this ask is already being answered or was just answered",
        )
    })?;
    let (_, html) = crate::agent_transcript::pending_ask_with_form(session_path)
        .map_err(|err| {
            error(
                "ask_not_pending",
                format!("the agent's session file cannot be read: {err}"),
            )
        })?
        .filter(|(ask, _)| ask.id == params.ask_id)
        .ok_or_else(|| error("ask_not_pending", "the agent is not waiting on this ask"))?;
    let html = html.ok_or_else(|| {
        error(
            "ask_unsupported",
            "this ask is not an HTML form; answer it with agent.answer",
        )
    })?;
    let parsed = crate::agent_transcript::ask_form::parse(&html);
    if let Some(reason) = parsed.refusal() {
        return Err(error("ask_unsupported", reason));
    }
    let plan = form::plan(&parsed, &params.values)?;
    let mut pane = AppPane {
        request_id,
        pane_id,
        api_tx,
        scope,
        pause: timing.selector_pause,
    };
    // Keep the temporary lease across both `drive` and `confirm_form`, because
    // `confirm_form` also reads the visible screen to detect validation errors.
    let _viewport_lease =
        AskViewportLease::acquire(&pane, timing.resize_settle, timing.lease_timeout);
    form::drive(&mut pane, &parsed, &plan).map_err(|error| {
        if let Some(reason) = &error.moved {
            crate::logging::ask_form_moved(
                request_id,
                &params.target,
                &reason.to_string(),
                error.focus.as_deref(),
            );
        }
        error.body
    })?;
    // The claim stays only once omp recorded a result: the ask is answered.
    // Otherwise (refused, or no result in time) it is released when it
    // drops, so a later attempt is not refused while the terminal still
    // shows the form. That cannot submit twice: a retry sends keys only to
    // a form `form::drive` finds untouched at its first stop
    // (`form::start_state`; before it, only the ↑ that releases a draft and
    // the ↑ that shows the focus's page, each sent once for what the screen
    // shows), and a
    // submission omp took closes the form, while one it refused leaves the
    // focus on the field in error.
    match confirm_form(
        &mut pane,
        session_path,
        &params.ask_id,
        &parsed,
        &plan,
        timing,
    )? {
        Some(answered) => {
            claim.keep();
            Ok(answered)
        }
        None => Ok((AgentAnswerStatus::SentUnconfirmed, Vec::new())),
    }
}

fn answer_form_agy(
    request_id: &str,
    params: &AgentAnswerFormParams,
    pane_id: &str,
    db_path: &Path,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<(AgentAnswerStatus, Vec<AskFormAnswer>), ErrorBody> {
    let mut claim = Claim::take(pane_id, &params.ask_id).ok_or_else(|| {
        error(
            "ask_not_pending",
            "this ask is already being answered or was just answered",
        )
    })?;
    let pending = crate::agent_transcript::agy::pending_ask(db_path)
        .map_err(|err| {
            error(
                "ask_not_pending",
                format!("the agent's conversation database cannot be read: {err}"),
            )
        })?
        .filter(|ask| ask.id == params.ask_id)
        .ok_or_else(|| error("ask_not_pending", "the agent is not waiting on this ask"))?;
    let plan = agy::plan_form(&pending.questions, &params.values)?;
    let mut pane = AppPane {
        request_id,
        pane_id,
        api_tx,
        scope,
        pause: timing.selector_pause,
    };
    let viewport_lease =
        AskViewportLease::acquire(&pane, timing.resize_settle, timing.lease_timeout);
    agy::drive_form(&mut pane, &pending.questions, &plan, || claim.keep())?;
    claim.keep();
    drop(viewport_lease);
    Ok(confirm_agy_form(db_path, &params.ask_id, &plan, timing))
}

fn confirm_agy_form(
    db_path: &Path,
    ask_id: &str,
    plan: &agy::AgyPlan,
    timing: Timing,
) -> (AgentAnswerStatus, Vec<AskFormAnswer>) {
    let deadline = Instant::now() + timing.confirm_timeout;
    loop {
        if let Ok(Some(outcome)) = crate::agent_transcript::agy::ask_outcome(db_path, ask_id) {
            return match outcome {
                crate::agent_transcript::agy::AgyAskOutcome::Answered {
                    answers,
                    raw_answers,
                } => {
                    let status = if agy::answers_match(&plan.expected, &raw_answers) {
                        AgentAnswerStatus::Answered
                    } else {
                        AgentAnswerStatus::SentUnconfirmed
                    };
                    (status, answers)
                }
                crate::agent_transcript::agy::AgyAskOutcome::Cancelled => {
                    (AgentAnswerStatus::SentUnconfirmed, Vec::new())
                }
            };
        }
        if Instant::now() >= deadline {
            return (AgentAnswerStatus::SentUnconfirmed, Vec::new());
        }
        std::thread::sleep(timing.confirm_poll);
    }
}

/// Wait for the form ask's result and compare the data omp recorded with
/// the data the plan asked for, by value; `None` when no result came in
/// time. While waiting, a validation error omp shows under a field (its own
/// `pattern` and URL checks, a kept textarea's content) means it refused
/// the submission: that is `ask_form_invalid`, and the form stays open in
/// the terminal with what was typed.
fn confirm_form(
    pane: &mut AppPane<'_>,
    path: &Path,
    ask_id: &str,
    parsed: &crate::agent_transcript::ask_form::ParsedForm,
    plan: &form::Plan,
    timing: Timing,
) -> Result<Option<(AgentAnswerStatus, Vec<AskFormAnswer>)>, ErrorBody> {
    let deadline = Instant::now() + timing.confirm_timeout;
    loop {
        if let Ok(Some(result)) = crate::agent_transcript::form_ask_outcome(path, ask_id) {
            let answered = !result.timed_out
                && result
                    .data
                    .as_ref()
                    .is_some_and(|data| form::submission_matches(&plan.expected, data));
            let status = if answered {
                AgentAnswerStatus::Answered
            } else {
                AgentAnswerStatus::SentUnconfirmed
            };
            return Ok(Some((status, result.answers)));
        }
        if let Some((name, message)) = form::FormPane::read_screen(pane)
            .ok()
            .and_then(|screen| form::submit_error(&screen, parsed))
        {
            return Err(error("ask_form_invalid", format!("{name}: {message}")));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(timing.confirm_poll);
    }
}

#[cfg(test)]
fn answer_response(
    request_id: String,
    params: &AgentAnswerParams,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> String {
    answer_response_scoped(request_id, params, None, api_tx, timing)
}

fn answer_response_scoped(
    request_id: String,
    params: &AgentAnswerParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> String {
    match answer(&request_id, params, scope, api_tx, timing) {
        Ok(status) => serde_json::to_string(&SuccessResponse {
            id: request_id,
            result: ResponseResult::AgentAnswer { status },
        }),
        Err(error) => serde_json::to_string(&ErrorResponse {
            id: request_id,
            error,
        }),
    }
    .expect("agent.answer response serializes")
}

fn answer(
    request_id: &str,
    params: &AgentAnswerParams,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<AgentAnswerStatus, ErrorBody> {
    let agent = crate::api::wait::agent_get_scoped(request_id, &params.target, scope, api_tx)
        .map_err(|response| response.error)?;
    let store = session_store(&agent).ok_or_else(|| {
        error(
            "ask_unsupported",
            "agent.answer needs an omp or agy agent with a session store",
        )
    })?;
    match store {
        SessionStore::Omp(session_path) => answer_omp(
            request_id,
            params,
            &agent.pane_id,
            &session_path,
            scope,
            api_tx,
            timing,
        ),
        SessionStore::Agy(db_path) => answer_agy(
            request_id,
            params,
            &agent.pane_id,
            &db_path,
            scope,
            api_tx,
            timing,
        ),
    }
}

fn answer_omp(
    request_id: &str,
    params: &AgentAnswerParams,
    pane_id: &str,
    session_path: &Path,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<AgentAnswerStatus, ErrorBody> {
    let mut claim = Claim::take(pane_id, &params.ask_id).ok_or_else(|| {
        error(
            "ask_not_pending",
            "this ask is already being answered or was just answered",
        )
    })?;
    let pending = crate::agent_transcript::pending_ask(session_path)
        .map_err(|err| {
            error(
                "ask_not_pending",
                format!("the agent's session file cannot be read: {err}"),
            )
        })?
        .filter(|ask| ask.id == params.ask_id)
        .ok_or_else(|| error("ask_not_pending", "the agent is not waiting on this ask"))?;
    let question = drivable_question(&pending).ok_or_else(|| {
        error(
            "ask_unsupported",
            "only a single single-select question can be answered",
        )
    })?;
    let target = question
        .options
        .iter()
        .position(|option| option == &params.option)
        .ok_or_else(|| error("invalid_request", "option is not one of the ask's labels"))?;
    let rows = selector::display_rows(
        &question.options,
        question
            .recommended
            .and_then(|index| usize::try_from(index).ok()),
    );
    let mut pane = AppPane {
        request_id,
        pane_id,
        api_tx,
        scope,
        pause: timing.selector_pause,
    };
    let viewport_lease =
        AskViewportLease::acquire(&pane, timing.resize_settle, timing.lease_timeout);
    selector::select_and_submit(&mut pane, &rows, target)?;
    // Enter is out: from here on a retry must not press it again.
    claim.keep();
    drop(viewport_lease);
    Ok(confirm(
        session_path,
        &params.ask_id,
        &params.option,
        timing,
    ))
}

fn answer_agy(
    request_id: &str,
    params: &AgentAnswerParams,
    pane_id: &str,
    db_path: &Path,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timing: Timing,
) -> Result<AgentAnswerStatus, ErrorBody> {
    let mut claim = Claim::take(pane_id, &params.ask_id).ok_or_else(|| {
        error(
            "ask_not_pending",
            "this ask is already being answered or was just answered",
        )
    })?;
    let pending = crate::agent_transcript::agy::pending_ask(db_path)
        .map_err(|err| {
            error(
                "ask_not_pending",
                format!("the agent's conversation database cannot be read: {err}"),
            )
        })?
        .filter(|ask| ask.id == params.ask_id)
        .ok_or_else(|| error("ask_not_pending", "the agent is not waiting on this ask"))?;
    let question = match pending.questions.as_slice() {
        [question]
            if !question.multi
                && crate::agent_transcript::agy::agy_form_drivable(&pending.questions) =>
        {
            question
        }
        _ => {
            return Err(error(
                "ask_unsupported",
                "only a single single-select question can be answered",
            ));
        }
    };
    let target = question
        .options
        .iter()
        .position(|option| option == &params.option)
        .ok_or_else(|| error("invalid_request", "option is not one of the ask's labels"))?;
    let plan = agy::AgyPlan {
        targets: vec![agy::QuestionTarget {
            checked: vec![target],
            other: None,
        }],
        expected: vec![(1, params.option.clone())],
    };
    let mut pane = AppPane {
        request_id,
        pane_id,
        api_tx,
        scope,
        pause: timing.selector_pause,
    };
    let viewport_lease =
        AskViewportLease::acquire(&pane, timing.resize_settle, timing.lease_timeout);
    agy::drive_form(&mut pane, &pending.questions, &plan, || claim.keep())?;
    claim.keep();
    drop(viewport_lease);
    let (status, _) = confirm_agy_form(db_path, &params.ask_id, &plan, timing);
    Ok(status)
}

/// The question `agent.answer` (and an actionable push) can drive: the ask's
/// only question, when it is single-select with options.
pub(crate) fn drivable_question(ask: &PendingAsk) -> Option<&AskQuestion> {
    match ask.questions.as_slice() {
        [question] if ask.answerable => Some(question),
        _ => None,
    }
}

enum SessionStore {
    Omp(PathBuf),
    Agy(PathBuf),
}

fn session_store(agent: &AgentInfo) -> Option<SessionStore> {
    if let Some(path) = omp_session_path(agent) {
        return Some(SessionStore::Omp(
            crate::agent_transcript::omp_path::resolve_omp_session_path_or_original(&path),
        ));
    }
    agy_session_db(agent).map(SessionStore::Agy)
}

/// The session file of an omp agent whose session herdr tracks by path.
pub(crate) fn omp_session_path(agent: &AgentInfo) -> Option<PathBuf> {
    if agent.agent.as_deref() != Some("omp") {
        return None;
    }
    let session = agent.agent_session.as_ref()?;
    (session.kind == AgentSessionRefKind::Path && !session.value.is_empty())
        .then(|| PathBuf::from(&session.value))
}

/// The conversation `.db` path of an Antigravity CLI (`agy`) agent.
fn agy_session_db(agent: &AgentInfo) -> Option<PathBuf> {
    if agent
        .agent
        .as_deref()
        .and_then(crate::detect::parse_agent_label)
        != Some(crate::detect::Agent::Antigravity)
    {
        return None;
    }
    let session = agent.agent_session.as_ref()?;
    if session.value.trim().is_empty() {
        return None;
    }
    match session.kind {
        AgentSessionRefKind::Path => {
            let path = PathBuf::from(&session.value);
            if path.extension().and_then(|e| e.to_str()) == Some("db") {
                Some(path)
            } else {
                crate::agent_transcript::agy::conversation_db_from_brain_path(&path, None)
            }
        }
        AgentSessionRefKind::Id => {
            crate::agent_transcript::agy::resolve_db_path(None, Some(&session.value), None)
        }
    }
}

/// Look for the ask's tool result: `answered` once it records exactly
/// `option`, `sent_unconfirmed` if it records something else or does not
/// show up in time. The ask was pending when the keys went out, so any result
/// for it is the one they produced.
fn confirm(path: &Path, ask_id: &str, option: &str, timing: Timing) -> AgentAnswerStatus {
    let deadline = Instant::now() + timing.confirm_timeout;
    loop {
        if let Ok(Some(selected)) = crate::agent_transcript::ask_result(path, ask_id) {
            return if selected == [option] {
                AgentAnswerStatus::Answered
            } else {
                AgentAnswerStatus::SentUnconfirmed
            };
        }
        if Instant::now() >= deadline {
            return AgentAnswerStatus::SentUnconfirmed;
        }
        std::thread::sleep(timing.confirm_poll);
    }
}

fn error(code: &str, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        code: code.to_owned(),
        message: message.into(),
    }
}

/// `(pane id, ask id)` pairs being answered, or answered less than
/// [`CLAIM_TTL`] ago.
static CLAIMS: LazyLock<Mutex<HashMap<(String, String), Instant>>> =
    LazyLock::new(Default::default);

/// One caller's hold on an ask. Dropped without [`Claim::keep`], it is
/// released at once so a failed attempt can be retried; kept, it lasts until
/// [`CLAIM_TTL`] after it was taken.
struct Claim {
    key: (String, String),
    keep: bool,
}

impl Claim {
    fn take(pane_id: &str, ask_id: &str) -> Option<Self> {
        let mut claims = CLAIMS.lock().unwrap_or_else(|err| err.into_inner());
        let now = Instant::now();
        claims.retain(|_, taken| now.duration_since(*taken) < CLAIM_TTL);
        let key = (pane_id.to_owned(), ask_id.to_owned());
        if claims.contains_key(&key) {
            return None;
        }
        claims.insert(key.clone(), now);
        Some(Self { key, keep: false })
    }

    fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.keep {
            CLAIMS
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .remove(&self.key);
        }
    }
}

/// Scoped temporary PTY size lease held while driving an Ask UI on a short
/// pane (`rows < ASK_VIEWPORT_MIN_ROWS`).
///
/// Always best-effort: query or resize failures never fail the ask itself.
/// Uses a server-owned monotonic `lease_id` in the internal `pty_ask_leases`
/// table (disjoint from external `viewer_id`s), expands atomically in one
/// app-loop turn, and always releases on `Drop` (including early errors and
/// queued acquire timeouts) so remaining viewers or headless pre-lease geometry
/// are restored cleanly.
struct AskViewportLease<'a> {
    request_id: &'a str,
    pane_id: &'a str,
    api_tx: &'a ApiRequestSender,
    lease_id: u64,
    timeout: Duration,
}

impl<'a> AskViewportLease<'a> {
    fn acquire(pane: &AppPane<'a>, resize_settle: Duration, timeout: Duration) -> Option<Self> {
        let lease_id = NEXT_ASK_LEASE_ID.fetch_add(1, Ordering::Relaxed);
        let request = Request {
            id: format!("{}:ask_lease_acquire:{lease_id}", pane.request_id),
            method: Method::PaneAskLeaseAcquire(PaneAskLeaseAcquireParams {
                pane_id: pane.pane_id.to_owned(),
                lease_id,
            }),
        };
        let guard = || Self {
            request_id: pane.request_id,
            pane_id: pane.pane_id,
            api_tx: pane.api_tx,
            lease_id,
            timeout,
        };
        match dispatch_scoped_to_app_outcome(request, pane.scope, pane.api_tx, Some(timeout)) {
            DispatchOutcome::NotSent(_) => None,
            DispatchOutcome::TimedOut(_) | DispatchOutcome::Disconnected => {
                // Acquire was already enqueued on `api_tx` before the wait
                // timed out or disconnected. Keep the guard so `Drop` enqueues
                // a matching release behind it in FIFO order if it lands late.
                Some(guard())
            }
            DispatchOutcome::Response(raw) => {
                if let Ok(success) = serde_json::from_str::<SuccessResponse>(&raw) {
                    return match success.result {
                        ResponseResult::PanePtySize { locked, .. } => {
                            if !locked {
                                return None;
                            }
                            if !resize_settle.is_zero() {
                                std::thread::sleep(resize_settle);
                            }
                            Some(guard())
                        }
                        // Unexpected success shape: still guard cleanup in case
                        // a lease landed.
                        _ => Some(guard()),
                    };
                }
                if serde_json::from_str::<ErrorResponse>(&raw).is_ok() {
                    // Explicit app rejection (`pane_not_found`, etc.) installed
                    // no lease.
                    return None;
                }
                // Unparseable response after the app ran: err on the side of
                // sending a release on Drop (a no-op if no lease was installed).
                Some(guard())
            }
        }
    }
}

impl Drop for AskViewportLease<'_> {
    fn drop(&mut self) {
        let _ = dispatch_to_app_outcome(
            Request {
                id: format!("{}:ask_lease_release:{}", self.request_id, self.lease_id),
                method: Method::PaneAskLeaseRelease(PaneAskLeaseReleaseParams {
                    pane_id: self.pane_id.to_owned(),
                    lease_id: self.lease_id,
                }),
            },
            self.api_tx,
            Some(self.timeout),
        );
    }
}

/// The agent's pane, read and typed into through the app.
struct AppPane<'a> {
    request_id: &'a str,
    pane_id: &'a str,
    api_tx: &'a ApiRequestSender,
    scope: Option<&'a ActiveGuestFolderScope>,
    pause: Duration,
}

impl AppPane<'_> {
    fn call(&self, suffix: &str, method: Method) -> Result<serde_json::Value, ErrorBody> {
        let response = dispatch_scoped_to_app_with_timeout(
            Request {
                id: format!("{}:{suffix}", self.request_id),
                method,
            },
            self.scope,
            self.api_tx,
            Some(APP_RESPONSE_TIMEOUT),
        );
        let mut value: serde_json::Value = serde_json::from_str(&response)
            .map_err(|_| error("internal_error", "failed to decode app response"))?;
        if let Some(body) = value.get_mut("error") {
            return Err(serde_json::from_value(body.take())
                .unwrap_or_else(|_| error("internal_error", "failed to decode app error")));
        }
        Ok(value)
    }
}

impl selector::SelectorPane for AppPane<'_> {
    fn read_screen(&mut self) -> Result<String, ErrorBody> {
        let mut value = self.call(
            "read",
            Method::PaneRead(PaneReadParams {
                pane_id: self.pane_id.to_owned(),
                source: ReadSource::Visible,
                lines: None,
                format: ReadFormat::Text,
                strip_ansi: true,
                intent: ReadIntent::Passive,
            }),
        )?;
        serde_json::from_value::<PaneReadResult>(value["result"]["read"].take())
            .map(|read| read.text)
            .map_err(|_| error("internal_error", "failed to decode pane read result"))
    }

    fn send_keys(&mut self, keys: &[&str]) -> Result<(), ErrorBody> {
        self.call(
            "keys",
            Method::PaneSendKeys(PaneSendKeysParams {
                input_source: None,
                pane_id: self.pane_id.to_owned(),
                keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            }),
        )
        .map(drop)
    }

    fn pause(&mut self) {
        std::thread::sleep(self.pause);
    }
}

impl form::FormPane for AppPane<'_> {
    fn read_screen(&mut self) -> Result<String, ErrorBody> {
        selector::SelectorPane::read_screen(self)
    }

    fn send(&mut self, action: &form::Action) -> Result<(), ErrorBody> {
        match action {
            form::Action::Keys(keys) => selector::SelectorPane::send_keys(self, keys),
            // Text goes through `pane.send_input`, which wraps it in a
            // bracketed paste when omp asked for one, so a newline in a
            // textarea answer is text, not Enter.
            form::Action::Text(text) => self
                .call(
                    "text",
                    Method::PaneSendInput(PaneSendInputParams {
                        pane_id: self.pane_id.to_owned(),
                        text: text.clone(),
                        keys: Vec::new(),
                        input_source: None,
                    }),
                )
                .map(drop),
        }
    }

    fn pause(&mut self) {
        std::thread::sleep(self.pause);
    }
}

#[cfg(test)]
mod tests;
