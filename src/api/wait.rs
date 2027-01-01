use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use regex::Regex;

use crate::api::schema::{
    ErrorBody, ErrorResponse, EventData, EventEnvelope, EventKind, EventMatch, EventsWaitParams,
    Method, Request, ResponseResult, Subscription, SubscriptionEventData,
    SubscriptionEventEnvelope, SuccessResponse,
};
use crate::api::server::{
    dispatch_scoped_to_app_outcome, dispatch_scoped_to_app_with_caller_timeout,
    dispatch_scoped_to_app_with_timeout, dispatch_to_app_with_timeout, should_stop_connection,
    ActiveGuestFolderScope, DispatchOutcome, APP_RESPONSE_TIMEOUT, CONNECTION_POLL_INTERVAL,
};
use crate::api::subscriptions::ActiveSubscription;
use crate::api::subscriptions::{match_output, output_match_read_source};
use crate::api::{ApiRequestSender, ApiStream, EventHub};

const AGENT_PROMPT_EFFECT_TIMEOUT_MS: u64 = 5_000;

pub(super) fn wait_for_output(
    request_id: String,
    params: crate::api::schema::PaneWaitForOutputParams,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<String>> {
    crate::logging::api_wait_started(&request_id, &params.pane_id, params.timeout_ms);
    let deadline = params
        .timeout_ms
        .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms));

    let regex = match &params.r#match {
        crate::api::schema::OutputMatch::Regex { value } => match Regex::new(value) {
            Ok(regex) => Some(regex),
            Err(err) => {
                return Ok(Some(
                    serde_json::to_string(&ErrorResponse {
                        id: request_id,
                        error: ErrorBody {
                            code: "invalid_regex".into(),
                            message: err.to_string(),
                        },
                    })
                    .unwrap(),
                ));
            }
        },
        crate::api::schema::OutputMatch::Substring { .. } => None,
    };

    loop {
        if should_stop_connection(stream, running)? {
            crate::logging::api_wait_completed(&request_id, &params.pane_id, "client_disconnected");
            return Ok(None);
        }

        let read_request = Request {
            id: format!("{request_id}:read"),
            method: Method::PaneRead(crate::api::schema::PaneReadParams {
                pane_id: params.pane_id.clone(),
                source: output_match_read_source(&params.source),
                lines: params.lines,
                format: crate::api::schema::ReadFormat::Text,
                strip_ansi: params.strip_ansi,
                intent: crate::api::schema::ReadIntent::Passive,
            }),
        };
        let response =
            dispatch_to_app_with_timeout(read_request, api_tx, Some(APP_RESPONSE_TIMEOUT));
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&response) else {
            return Ok(Some(response));
        };
        if value.get("error").is_some() {
            let mut value = value;
            value["id"] = serde_json::Value::String(request_id.clone());
            return Ok(Some(serde_json::to_string(&value).unwrap()));
        }

        let read_value = value["result"]["read"].clone();
        let Ok(read) = serde_json::from_value::<crate::api::schema::PaneReadResult>(read_value)
        else {
            return Ok(Some(
                serde_json::to_string(&ErrorResponse {
                    id: request_id,
                    error: ErrorBody {
                        code: "internal_error".into(),
                        message: "failed to decode pane read result".into(),
                    },
                })
                .unwrap(),
            ));
        };

        let matched_line = match_output(&read.text, &params.r#match, regex.as_ref());
        if matched_line.is_some() {
            let revision = read.revision;
            crate::logging::api_wait_completed(&request_id, &params.pane_id, "matched");
            return Ok(Some(
                serde_json::to_string(&SuccessResponse {
                    id: request_id,
                    result: ResponseResult::OutputMatched {
                        pane_id: read.pane_id.clone(),
                        revision,
                        matched_line,
                        read,
                    },
                })
                .unwrap(),
            ));
        }

        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            crate::logging::api_wait_timed_out(&request_id, &params.pane_id);
            return Ok(Some(
                serde_json::to_string(&ErrorResponse {
                    id: request_id,
                    error: ErrorBody {
                        code: "timeout".into(),
                        message: "timed out waiting for output match".into(),
                    },
                })
                .unwrap(),
            ));
        }

        std::thread::sleep(CONNECTION_POLL_INTERVAL);
    }
}

pub(super) fn wait_for_agent(
    request_id: String,
    params: crate::api::schema::AgentWaitParams,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<String>> {
    let last_event_sequence = event_hub.current_sequence();
    let initial = match agent_get(&request_id, &params.target, api_tx) {
        Ok(agent) => agent,
        Err(response) => {
            return serde_json::to_string(&response)
                .map(Some)
                .map_err(std::io::Error::other);
        }
    };
    let until = agent_wait_statuses(params.until);
    if agent_wait_matches(&initial, &until, None) {
        return agent_wait_success(request_id, initial).map(Some);
    }

    match wait_for_resolved_agent(
        request_id.clone(),
        ResolvedAgentWait {
            target: params.target,
            until,
            timeout_ms: params.timeout_ms,
            initial,
            last_event_sequence,
            after_state_change_seq: None,
            accept_transient_status: true,
            timeout_kind: AgentWaitTimeoutKind::Status,
        },
        None,
        None,
        stream,
        api_tx,
        event_hub,
        running,
    )? {
        Some(AgentWaitOutcome::Matched(agent)) => agent_wait_success(request_id, *agent).map(Some),
        Some(AgentWaitOutcome::ScopeLost(agent)) => {
            agent_wait_success(request_id, *agent).map(Some)
        }
        Some(AgentWaitOutcome::Response(response)) => Ok(Some(response)),
        None => Ok(None),
    }
}

pub(super) fn prompt_agent(
    request_id: String,
    params: crate::api::schema::AgentPromptParams,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<String>> {
    prompt_agent_scoped(
        request_id, params, None, None, stream, api_tx, event_hub, running,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prompt_agent_scoped(
    request_id: String,
    params: crate::api::schema::AgentPromptParams,
    scope: Option<&ActiveGuestFolderScope>,
    guest_revoked: Option<&dyn Fn(bool) -> bool>,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<String>> {
    prompt_agent_with_effect_timeout_scoped(
        request_id,
        params,
        scope,
        guest_revoked,
        stream,
        api_tx,
        event_hub,
        running,
        AGENT_PROMPT_EFFECT_TIMEOUT_MS,
    )
}

#[cfg(test)]
fn prompt_agent_with_effect_timeout(
    request_id: String,
    params: crate::api::schema::AgentPromptParams,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
    effect_timeout_cap_ms: u64,
) -> std::io::Result<Option<String>> {
    prompt_agent_with_effect_timeout_scoped(
        request_id,
        params,
        None,
        None,
        stream,
        api_tx,
        event_hub,
        running,
        effect_timeout_cap_ms,
    )
}

fn is_guest_scope_loss_error(response: &ErrorResponse) -> bool {
    matches!(
        response.error.code.as_str(),
        "guest_forbidden" | "guest_paused"
    )
}

fn guest_revoked_response(request_id: &str) -> std::io::Result<String> {
    agent_prompt_observation_error(request_id, "guest_revoked", "guest access was revoked")
}

fn is_guest_revoked(revoked: Option<&dyn Fn(bool) -> bool>, strict: bool) -> bool {
    revoked.is_some_and(|check| check(strict))
}

#[allow(clippy::too_many_arguments)]
fn prompt_agent_with_effect_timeout_scoped(
    request_id: String,
    mut params: crate::api::schema::AgentPromptParams,
    scope: Option<&ActiveGuestFolderScope>,
    guest_revoked: Option<&dyn Fn(bool) -> bool>,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
    effect_timeout_cap_ms: u64,
) -> std::io::Result<Option<String>> {
    if is_guest_revoked(guest_revoked, true) {
        return guest_revoked_response(&request_id).map(Some);
    }
    let Some(wait) = params.wait.clone() else {
        let response = dispatch_scoped_to_app_with_timeout(
            Request {
                id: request_id.clone(),
                method: Method::AgentPrompt(params),
            },
            scope,
            api_tx,
            None,
        );
        if is_guest_revoked(guest_revoked, true) {
            return guest_revoked_response(&request_id).map(Some);
        }
        return Ok(Some(response));
    };

    let wait_started = std::time::Instant::now();
    let before_prompt = match agent_get_for_prompt(
        &request_id,
        &params.target,
        scope,
        api_tx,
        wait.timeout_ms,
        wait_started,
    ) {
        Ok(agent) => agent,
        Err(response) => {
            return serde_json::to_string(&response)
                .map(Some)
                .map_err(std::io::Error::other);
        }
    };
    if is_guest_revoked(guest_revoked, true) {
        return guest_revoked_response(&request_id).map(Some);
    }
    let prompt_started_working =
        before_prompt.agent_status == crate::api::schema::AgentStatus::Working;
    let target = params.target.clone();
    if let Some(prompt_wait) = params.wait.as_mut() {
        prompt_wait.submission_deadline = wait
            .timeout_ms
            .map(|timeout_ms| wait_started + std::time::Duration::from_millis(timeout_ms));
    }
    let last_event_sequence = event_hub.current_sequence();
    let prompt_request = Request {
        id: request_id.clone(),
        method: Method::AgentPrompt(params),
    };
    #[cfg(windows)]
    let prompt_response = dispatch_scoped_to_app_with_caller_timeout(
        prompt_request,
        scope,
        api_tx,
        remaining_timeout_ms(wait.timeout_ms, wait_started).map(std::time::Duration::from_millis),
    );
    #[cfg(not(windows))]
    let prompt_response = dispatch_scoped_to_app_with_timeout(prompt_request, scope, api_tx, None);
    if is_guest_revoked(guest_revoked, true) {
        return guest_revoked_response(&request_id).map(Some);
    }
    // Only the app's explicit PTY-write receipt authorizes a later
    // WrittenToPty result. A generic agent-shaped success is not evidence.
    let prompted = match serde_json::from_str::<SuccessResponse>(&prompt_response) {
        Ok(SuccessResponse {
            id,
            result:
                ResponseResult::AgentPrompted {
                    agent,
                    delivery: Some(crate::api::schema::AgentPromptDelivery::WrittenToPty),
                },
        }) if id == request_id => agent,
        _ => return Ok(Some(prompt_response)),
    };
    if !agent_wait_identity_matches(
        &prompted,
        &before_prompt.terminal_id,
        before_prompt.name.as_deref().filter(|name| *name == target),
        before_prompt.agent.as_deref(),
    ) {
        return agent_prompt_success(
            request_id,
            prompted,
            crate::api::schema::AgentPromptDelivery::WrittenToPty,
        )
        .map(Some);
    }
    let supports_submission_verification = prompted
        .agent
        .as_deref()
        .or(before_prompt.agent.as_deref())
        .and_then(crate::detect::parse_agent_label)
        .is_none_or(crate::detect::manifest::submission_verification_supported);
    if !supports_submission_verification {
        // When the active manifest cannot observe the composer, return the
        // honest PTY receipt immediately without polling across async races.
        return agent_prompt_success(
            request_id,
            prompted,
            crate::api::schema::AgentPromptDelivery::WrittenToPty,
        )
        .map(Some);
    }
    let composer_attempt_id = prompted.composer.attempt_id.clone();
    let prompt_started_working =
        prompt_started_working || prompted.agent_status == crate::api::schema::AgentStatus::Working;
    let prompt_state_change_seq = before_prompt
        .state_change_seq
        .max(prompted.state_change_seq);
    let until = agent_wait_statuses(wait.until);
    let cap_deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(effect_timeout_cap_ms);
    let effect_deadline = wait
        .timeout_ms
        .map(|timeout_ms| wait_started + std::time::Duration::from_millis(timeout_ms))
        .map_or(cap_deadline, |overall| overall.min(cap_deadline));
    let Some(effect) = observe_prompt_effect(
        &request_id,
        &target,
        &before_prompt,
        prompted,
        composer_attempt_id.as_deref(),
        effect_deadline,
        scope,
        guest_revoked,
        stream,
        api_tx,
        running,
    )?
    else {
        return Ok(None);
    };
    let (mut initial, status_sampled_after_prompt) = match effect {
        PromptEffectOutcome::Submitted {
            agent,
            status_sampled_after_prompt,
        } => (agent, status_sampled_after_prompt),
        // A PTY write is a receipt, not proof of submission. If submission
        // could not be verified, do not turn the subsequent status wait into a
        // failure (or imply that resending the prompt is safe).
        PromptEffectOutcome::WrittenToPty(agent) => {
            return agent_prompt_success(
                request_id,
                agent,
                crate::api::schema::AgentPromptDelivery::WrittenToPty,
            )
            .map(Some);
        }
        PromptEffectOutcome::Response(response) => return Ok(Some(response)),
    };
    let delivery = crate::api::schema::AgentPromptDelivery::Submitted;
    let caller_deadline = wait
        .timeout_ms
        .map(|timeout_ms| wait_started + std::time::Duration::from_millis(timeout_ms));
    if !status_sampled_after_prompt {
        if is_guest_revoked(guest_revoked, true) {
            return guest_revoked_response(&request_id).map(Some);
        }
        // `agent.prompt` refreshes only `agent.composer` onto its validation-time
        // snapshot; require a post-prompt `agent.get` status sample before
        // matching `until` so stale pre-prompt Idle cannot satisfy `--wait`.
        let (probe_timeout, caller_bounded) = match caller_deadline {
            Some(deadline) => {
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    return agent_wait_timeout(
                        request_id,
                        AgentWaitTimeoutKind::AfterSubmitted,
                        &initial,
                    )
                    .map(Some);
                }
                if rem <= APP_RESPONSE_TIMEOUT {
                    (rem, true)
                } else {
                    (APP_RESPONSE_TIMEOUT, false)
                }
            }
            None => (APP_RESPONSE_TIMEOUT, false),
        };
        let refreshed = match dispatch_scoped_to_app_outcome(
            Request {
                id: format!("{request_id}:agent"),
                method: Method::AgentGet(crate::api::schema::AgentTarget {
                    target: target.clone(),
                }),
            },
            scope,
            api_tx,
            Some(probe_timeout),
        ) {
            DispatchOutcome::Response(response) => {
                match agent_from_response(&request_id, &response) {
                    Ok(agent) => agent,
                    Err(response) => {
                        // The prompt was already submitted; losing folder scope
                        // during post-prompt observation stops further status
                        // disclosure while retaining the established receipt.
                        if scope.is_some() && is_guest_scope_loss_error(&response) {
                            return agent_prompt_success(request_id, initial, delivery).map(Some);
                        }
                        return agent_wait_probe_error(response).map(Some);
                    }
                }
            }
            DispatchOutcome::TimedOut(elapsed) => {
                if caller_bounded || caller_deadline.is_some_and(|d| std::time::Instant::now() >= d)
                {
                    return agent_wait_timeout(
                        request_id,
                        AgentWaitTimeoutKind::AfterSubmitted,
                        &initial,
                    )
                    .map(Some);
                }
                return agent_prompt_observation_error(
                    &request_id,
                    "server_unavailable",
                    &format!(
                        "request handling failed: timed out waiting for app response after {} ms",
                        elapsed.as_millis()
                    ),
                )
                .map(Some);
            }
            DispatchOutcome::NotSent(err) => {
                return agent_prompt_observation_error(
                    &request_id,
                    "server_unavailable",
                    &format!("failed to dispatch request: {err}"),
                )
                .map(Some);
            }
            DispatchOutcome::Disconnected => {
                return agent_prompt_observation_error(
                    &request_id,
                    "server_unavailable",
                    "request handling failed: app response channel closed",
                )
                .map(Some);
            }
        };
        if !agent_wait_identity_matches(
            &refreshed,
            &before_prompt.terminal_id,
            before_prompt.name.as_deref().filter(|name| *name == target),
            before_prompt.agent.as_deref(),
        ) {
            return agent_wait_not_running(request_id).map(Some);
        }
        if is_guest_revoked(guest_revoked, true) {
            return guest_revoked_response(&request_id).map(Some);
        }
        initial = refreshed;
    }
    // When `observe_prompt_effect` itself polled a post-prompt `agent.get`
    // (`status_sampled_after_prompt`), preserve the existing same-attempt clear
    // fast-path. When the prompt receipt itself arrived with `Empty` (before
    // lifecycle detection ticked), do NOT let an unchanged pre-prompt settled
    // status (`seq <= prompt_state_change_seq` and same status as before prompt)
    // short-circuit `--wait`; fall through into the lifecycle-advance wait loop.
    let can_match_immediately = if status_sampled_after_prompt {
        until.contains(&initial.agent_status)
    } else {
        let unchanged_pre_prompt_status = !prompt_started_working
            && initial.state_change_seq <= prompt_state_change_seq
            && initial.agent_status == before_prompt.agent_status;
        until.contains(&initial.agent_status) && !unchanged_pre_prompt_status
    };
    if can_match_immediately {
        if is_guest_revoked(guest_revoked, true) {
            return guest_revoked_response(&request_id).map(Some);
        }
        return agent_prompt_success(request_id, initial, delivery).map(Some);
    }
    let prompt_activity_observed = prompt_started_working
        || matches!(
            initial.agent_status,
            crate::api::schema::AgentStatus::Working | crate::api::schema::AgentStatus::Blocked
        );
    if !prompt_activity_observed {
        let remaining_timeout_ms = remaining_timeout_ms(wait.timeout_ms, wait_started);
        let stall_timeout_ms = remaining_timeout_ms
            .filter(|ms| *ms <= AGENT_PROMPT_EFFECT_TIMEOUT_MS)
            .unwrap_or(AGENT_PROMPT_EFFECT_TIMEOUT_MS);
        // A fast turn can go directly to done/idle without a sampled working
        // frame. Its new lifecycle sequence is enough to satisfy a requested
        // status; stale pre-prompt status is excluded below.
        let mut activity_statuses = prompt_activity_statuses();
        for status in &until {
            if !activity_statuses.contains(status) {
                activity_statuses.push(*status);
            }
        }
        let Some(outcome) = wait_for_resolved_agent(
            request_id.clone(),
            ResolvedAgentWait {
                target: target.clone(),
                until: activity_statuses,
                timeout_ms: Some(stall_timeout_ms),
                initial,
                last_event_sequence,
                after_state_change_seq: Some(prompt_state_change_seq),
                accept_transient_status: true,
                timeout_kind: AgentWaitTimeoutKind::AfterSubmitted,
            },
            scope,
            guest_revoked,
            stream,
            api_tx,
            event_hub,
            running,
        )?
        else {
            return Ok(None);
        };
        initial = match outcome {
            AgentWaitOutcome::Matched(agent) => *agent,
            AgentWaitOutcome::ScopeLost(last_authorized) => {
                if is_guest_revoked(guest_revoked, true) {
                    return guest_revoked_response(&request_id).map(Some);
                }
                return agent_prompt_success(request_id, *last_authorized, delivery).map(Some);
            }
            AgentWaitOutcome::Response(response) => return Ok(Some(response)),
        };
    }
    if agent_wait_matches(&initial, &until, None) {
        if is_guest_revoked(guest_revoked, true) {
            return guest_revoked_response(&request_id).map(Some);
        }
        return agent_prompt_success(request_id, initial, delivery).map(Some);
    }

    let Some(outcome) = wait_for_resolved_agent(
        request_id.clone(),
        ResolvedAgentWait {
            target,
            until,
            timeout_ms: remaining_timeout_ms(wait.timeout_ms, wait_started),
            initial,
            last_event_sequence,
            after_state_change_seq: None,
            accept_transient_status: false,
            timeout_kind: AgentWaitTimeoutKind::AfterSubmitted,
        },
        scope,
        guest_revoked,
        stream,
        api_tx,
        event_hub,
        running,
    )?
    else {
        return Ok(None);
    };
    let agent = match outcome {
        AgentWaitOutcome::Matched(agent) => *agent,
        AgentWaitOutcome::ScopeLost(last_authorized) => {
            if is_guest_revoked(guest_revoked, true) {
                return guest_revoked_response(&request_id).map(Some);
            }
            return agent_prompt_success(request_id, *last_authorized, delivery).map(Some);
        }
        AgentWaitOutcome::Response(response) => return Ok(Some(response)),
    };
    if is_guest_revoked(guest_revoked, true) {
        return guest_revoked_response(&request_id).map(Some);
    }
    agent_prompt_success(request_id, agent, delivery).map(Some)
}

fn remaining_timeout_ms(total_ms: Option<u64>, started: std::time::Instant) -> Option<u64> {
    total_ms.map(|total_ms| {
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        total_ms.saturating_sub(elapsed_ms)
    })
}

fn agent_prompt_success(
    request_id: String,
    agent: crate::api::schema::AgentInfo,
    delivery: crate::api::schema::AgentPromptDelivery,
) -> std::io::Result<String> {
    serde_json::to_string(&SuccessResponse {
        id: request_id,
        result: ResponseResult::AgentPrompted {
            agent,
            delivery: Some(delivery),
        },
    })
    .map_err(std::io::Error::other)
}

enum PromptEffectOutcome {
    Submitted {
        agent: crate::api::schema::AgentInfo,
        status_sampled_after_prompt: bool,
    },
    WrittenToPty(crate::api::schema::AgentInfo),
    Response(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptObservationVerdict {
    Submitted,
    WrittenToPty,
    Unsubmitted,
}

/// Classifies only attempt-bound composer evidence attributable to this PTY
/// write. An uncorroborated lifecycle-sequence advance (which can come from a
/// pre-Enter frame or competing write) never proves submission on its own; a
/// missing composer observation is not proof of non-submission, nor is a
/// deadline.
fn classify_prompt_observation(
    composer_clear_observed: bool,
    composer_matches: bool,
    timed_out: bool,
) -> Option<PromptObservationVerdict> {
    if composer_clear_observed {
        return Some(PromptObservationVerdict::Submitted);
    }
    if !timed_out {
        return None;
    }
    if composer_matches {
        return Some(PromptObservationVerdict::Unsubmitted);
    }
    Some(PromptObservationVerdict::WrittenToPty)
}

// The observation boundary keeps identity, evidence, timeout, and transport
// inputs explicit so prompt attribution cannot accidentally reuse wait state.
#[allow(clippy::too_many_arguments)]
fn observe_prompt_effect(
    request_id: &str,
    target: &str,
    before_prompt: &crate::api::schema::AgentInfo,
    mut current: crate::api::schema::AgentInfo,
    composer_attempt_id: Option<&str>,
    deadline: std::time::Instant,
    scope: Option<&ActiveGuestFolderScope>,
    guest_revoked: Option<&dyn Fn(bool) -> bool>,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<PromptEffectOutcome>> {
    let expected_name = before_prompt.name.as_deref().filter(|name| *name == target);
    let mut composer_observed = false;
    let mut status_sampled_after_prompt = false;
    let prompted_submit_abandoned = current.composer.submit_abandoned;

    loop {
        if should_stop_connection(stream, running)? {
            return Ok(None);
        }
        if is_guest_revoked(guest_revoked, false) {
            return guest_revoked_response(request_id)
                .map(PromptEffectOutcome::Response)
                .map(Some);
        }
        if !agent_wait_identity_matches(
            &current,
            &before_prompt.terminal_id,
            expected_name,
            before_prompt.agent.as_deref(),
        ) {
            if is_guest_revoked(guest_revoked, true) {
                return guest_revoked_response(request_id)
                    .map(PromptEffectOutcome::Response)
                    .map(Some);
            }
            return Ok(Some(PromptEffectOutcome::WrittenToPty(
                before_prompt.clone(),
            )));
        }

        let mut composer_clear_observed = false;
        let same_attempt = composer_attempt_id.is_some()
            && current.composer.attempt_id.as_deref() == composer_attempt_id;
        let composer_matches = same_attempt
            && current.composer.state == crate::api::schema::ComposerState::DraftPresent;
        if composer_matches {
            composer_observed = true;
        }
        let stable_empty_region = current.composer.evidence.is_stable_empty();
        if same_attempt
            && stable_empty_region
            && !prompted_submit_abandoned
            && !current.composer.submit_abandoned
            && (composer_observed
                || current.composer.state == crate::api::schema::ComposerState::Empty)
        {
            composer_clear_observed = true;
        }

        match classify_prompt_observation(
            composer_clear_observed,
            composer_matches,
            std::time::Instant::now() >= deadline,
        ) {
            Some(PromptObservationVerdict::Submitted) => {
                if is_guest_revoked(guest_revoked, true) {
                    return guest_revoked_response(request_id)
                        .map(PromptEffectOutcome::Response)
                        .map(Some);
                }
                return Ok(Some(PromptEffectOutcome::Submitted {
                    agent: current,
                    status_sampled_after_prompt,
                }));
            }
            Some(PromptObservationVerdict::WrittenToPty) => {
                if is_guest_revoked(guest_revoked, true) {
                    return guest_revoked_response(request_id)
                        .map(PromptEffectOutcome::Response)
                        .map(Some);
                }
                return Ok(Some(PromptEffectOutcome::WrittenToPty(current)));
            }
            Some(PromptObservationVerdict::Unsubmitted) => {
                if is_guest_revoked(guest_revoked, true) {
                    return guest_revoked_response(request_id)
                        .map(PromptEffectOutcome::Response)
                        .map(Some);
                }
                return agent_prompt_observation_error(
                    request_id,
                    "agent_prompt_unsubmitted",
                    "agent prompt remains visible in the live composer after the PTY write",
                )
                .map(PromptEffectOutcome::Response)
                .map(Some);
            }
            None => {}
        }

        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            continue;
        }
        std::thread::sleep(remaining.min(CONNECTION_POLL_INTERVAL));
        if is_guest_revoked(guest_revoked, false) {
            return guest_revoked_response(request_id)
                .map(PromptEffectOutcome::Response)
                .map(Some);
        }
        let probe_budget = deadline.saturating_duration_since(std::time::Instant::now());
        if probe_budget.is_zero() {
            continue;
        }
        let next = match agent_get_with_timeout(
            request_id,
            target,
            scope,
            api_tx,
            probe_budget.min(APP_RESPONSE_TIMEOUT),
        ) {
            Ok(agent) => agent,
            Err(_) => {
                if is_guest_revoked(guest_revoked, true) {
                    return guest_revoked_response(request_id)
                        .map(PromptEffectOutcome::Response)
                        .map(Some);
                }
                // The write has already been acknowledged. A failed or timed-out
                // probe cannot revoke it or establish non-submission.
                return Ok(Some(PromptEffectOutcome::WrittenToPty(current)));
            }
        };
        if std::time::Instant::now() >= deadline {
            // Do not accept a transition observed after the caller's deadline;
            // re-evaluate the pre-expiry state (returns WrittenToPty or
            // Unsubmitted if our draft was already visible).
            continue;
        }
        current = next;
        status_sampled_after_prompt = true;
    }
}

fn agent_prompt_observation_error(
    request_id: &str,
    code: &str,
    message: &str,
) -> std::io::Result<String> {
    serde_json::to_string(&ErrorResponse {
        id: request_id.to_string(),
        error: ErrorBody {
            code: code.to_string(),
            message: message.to_string(),
        },
    })
    .map_err(std::io::Error::other)
}

struct ResolvedAgentWait {
    target: String,
    until: Vec<crate::api::schema::AgentStatus>,
    timeout_ms: Option<u64>,
    initial: crate::api::schema::AgentInfo,
    last_event_sequence: u64,
    after_state_change_seq: Option<u64>,
    accept_transient_status: bool,
    timeout_kind: AgentWaitTimeoutKind,
}

#[derive(Clone, Copy)]
enum AgentWaitTimeoutKind {
    Status,
    AfterSubmitted,
}

enum AgentWaitOutcome {
    Matched(Box<crate::api::schema::AgentInfo>),
    /// Scoped post-prompt observation lost access; retain the last authorized
    /// snapshot without disclosing further status.
    ScopeLost(Box<crate::api::schema::AgentInfo>),
    Response(String),
}

#[allow(clippy::too_many_arguments)]
fn wait_for_resolved_agent(
    request_id: String,
    wait: ResolvedAgentWait,
    scope: Option<&ActiveGuestFolderScope>,
    guest_revoked: Option<&dyn Fn(bool) -> bool>,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<AgentWaitOutcome>> {
    let deadline = wait
        .timeout_ms
        .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms));
    let expected_terminal_id = wait.initial.terminal_id.clone();
    let expected_name = wait
        .initial
        .name
        .as_ref()
        .filter(|name| name.as_str() == wait.target)
        .cloned();
    let expected_agent = wait.initial.agent.clone();
    let pane_id = wait.initial.pane_id.clone();
    let mut last_authorized: Option<crate::api::schema::AgentInfo> =
        scope.map(|_| wait.initial.clone());
    let mut last_event_sequence = wait.last_event_sequence;

    loop {
        if should_stop_connection(stream, running)? {
            return Ok(None);
        }
        if is_guest_revoked(guest_revoked, false) {
            return guest_revoked_response(&request_id)
                .map(AgentWaitOutcome::Response)
                .map(Some);
        }

        let mut should_probe = false;
        let mut matched_event_status = None;
        for (sequence, event) in event_hub.events_after(last_event_sequence) {
            last_event_sequence = sequence;
            match event.data {
                EventData::PaneAgentDetected {
                    pane_id: event_pane,
                    agent,
                    released,
                    final_status,
                    ..
                } if event_pane == pane_id => {
                    if released {
                        if is_guest_revoked(guest_revoked, true) {
                            return guest_revoked_response(&request_id)
                                .map(AgentWaitOutcome::Response)
                                .map(Some);
                        }
                        if scope.is_some() {
                            // Require a successful folder scope recheck before
                            // disclosing any newly observed terminal status,
                            // bounded by the caller's remaining wait deadline.
                            // On ANY probe error (scope loss, timeout, budget
                            // exhausted, or app loop unavailable), stop
                            // observing and keep the last authorized receipt
                            // without disclosing `final_status`.
                            let Some(probe_timeout) = wait_probe_timeout(scope, deadline) else {
                                return Ok(Some(AgentWaitOutcome::ScopeLost(Box::new(
                                    last_authorized.unwrap_or_else(|| wait.initial.clone()),
                                ))));
                            };
                            if agent_get_with_timeout(
                                &request_id,
                                &wait.target,
                                scope,
                                api_tx,
                                probe_timeout,
                            )
                            .is_err()
                            {
                                return Ok(Some(AgentWaitOutcome::ScopeLost(Box::new(
                                    last_authorized.unwrap_or_else(|| wait.initial.clone()),
                                ))));
                            }
                        }
                        if is_guest_revoked(guest_revoked, true) {
                            return guest_revoked_response(&request_id)
                                .map(AgentWaitOutcome::Response)
                                .map(Some);
                        }
                        if let Some((status, stop_reason, provider_wait, provider_reset_unix_ms)) =
                            final_status
                                .filter(|status| wait.until.contains(status))
                                .map(|status| (status, None, None, None))
                                .or(matched_event_status)
                        {
                            let mut matched = wait.initial.clone();
                            matched.agent_status = status;
                            matched.stop_reason = stop_reason;
                            matched.provider_wait = provider_wait;
                            matched.provider_reset_unix_ms = provider_reset_unix_ms;
                            return Ok(Some(AgentWaitOutcome::Matched(Box::new(matched))));
                        }
                        return agent_wait_not_running(request_id)
                            .map(AgentWaitOutcome::Response)
                            .map(Some);
                    }
                    if agent.is_some() && expected_agent.is_some() && agent != expected_agent {
                        if is_guest_revoked(guest_revoked, true) {
                            return guest_revoked_response(&request_id)
                                .map(AgentWaitOutcome::Response)
                                .map(Some);
                        }
                        return agent_wait_not_running(request_id)
                            .map(AgentWaitOutcome::Response)
                            .map(Some);
                    }
                    should_probe = true;
                }
                EventData::PaneAgentStatusChanged {
                    pane_id: event_pane,
                    agent_status,
                    stop_reason,
                    provider_wait,
                    provider_reset_unix_ms,
                    ..
                } if event_pane == pane_id => {
                    if wait.accept_transient_status && wait.until.contains(&agent_status) {
                        matched_event_status = Some((
                            agent_status,
                            stop_reason,
                            provider_wait,
                            provider_reset_unix_ms,
                        ));
                    }
                    should_probe = true;
                }
                EventData::PaneUpdated { pane } if pane.pane_id == pane_id => should_probe = true,
                EventData::PaneMoved {
                    previous_pane_id, ..
                } if previous_pane_id == pane_id => {
                    if is_guest_revoked(guest_revoked, true) {
                        return guest_revoked_response(&request_id)
                            .map(AgentWaitOutcome::Response)
                            .map(Some);
                    }
                    return agent_wait_not_running(request_id)
                        .map(AgentWaitOutcome::Response)
                        .map(Some);
                }
                EventData::PaneClosed {
                    pane_id: event_pane,
                    ..
                }
                | EventData::PaneExited {
                    pane_id: event_pane,
                    ..
                } if event_pane == pane_id => {
                    if is_guest_revoked(guest_revoked, true) {
                        return guest_revoked_response(&request_id)
                            .map(AgentWaitOutcome::Response)
                            .map(Some);
                    }
                    return agent_wait_not_running(request_id)
                        .map(AgentWaitOutcome::Response)
                        .map(Some);
                }
                _ => {}
            }
        }

        // A spent scoped budget skips the probe; the deadline branch below
        // then reports the timeout.
        let probe_timeout = if should_probe {
            wait_probe_timeout(scope, deadline)
        } else {
            None
        };
        if let Some(probe_timeout) = probe_timeout {
            if is_guest_revoked(guest_revoked, true) {
                return guest_revoked_response(&request_id)
                    .map(AgentWaitOutcome::Response)
                    .map(Some);
            }
            let current = match agent_get_with_timeout(
                &request_id,
                &wait.target,
                scope,
                api_tx,
                probe_timeout,
            ) {
                Ok(agent) => agent,
                Err(response) => {
                    if is_guest_revoked(guest_revoked, true) {
                        return guest_revoked_response(&request_id)
                            .map(AgentWaitOutcome::Response)
                            .map(Some);
                    }
                    if scope.is_some() && is_guest_scope_loss_error(&response) {
                        return Ok(Some(AgentWaitOutcome::ScopeLost(Box::new(
                            last_authorized.unwrap_or_else(|| wait.initial.clone()),
                        ))));
                    }
                    if scope.is_some()
                        && deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline)
                    {
                        // The probe ran out of the caller's budget: a timeout,
                        // reported with the last authorized snapshot.
                        return agent_wait_timeout(
                            request_id,
                            wait.timeout_kind,
                            last_authorized.as_ref().unwrap_or(&wait.initial),
                        )
                        .map(AgentWaitOutcome::Response)
                        .map(Some);
                    }
                    return agent_wait_probe_error(response)
                        .map(AgentWaitOutcome::Response)
                        .map(Some);
                }
            };
            if is_guest_revoked(guest_revoked, true) {
                return guest_revoked_response(&request_id)
                    .map(AgentWaitOutcome::Response)
                    .map(Some);
            }
            if !agent_wait_identity_matches(
                &current,
                &expected_terminal_id,
                expected_name.as_deref(),
                expected_agent.as_deref(),
            ) {
                return agent_wait_not_running(request_id)
                    .map(AgentWaitOutcome::Response)
                    .map(Some);
            }
            if let Some((status, stop_reason, provider_wait, provider_reset_unix_ms)) =
                matched_event_status
            {
                let mut matched = current;
                matched.agent_status = status;
                matched.stop_reason = stop_reason;
                matched.provider_wait = provider_wait;
                matched.provider_reset_unix_ms = provider_reset_unix_ms;
                return Ok(Some(AgentWaitOutcome::Matched(Box::new(matched))));
            }
            if agent_wait_matches(&current, &wait.until, wait.after_state_change_seq) {
                return Ok(Some(AgentWaitOutcome::Matched(Box::new(current))));
            }
            if scope.is_some() {
                last_authorized = Some(current);
            }
        }

        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            if is_guest_revoked(guest_revoked, true) {
                return guest_revoked_response(&request_id)
                    .map(AgentWaitOutcome::Response)
                    .map(Some);
            }
            if scope.is_some() {
                // The caller's budget is spent: no new probe, so a stalled
                // app cannot extend the wait and a late status cannot
                // satisfy it. Report the last authorized snapshot.
                return agent_wait_timeout(
                    request_id,
                    wait.timeout_kind,
                    last_authorized.as_ref().unwrap_or(&wait.initial),
                )
                .map(AgentWaitOutcome::Response)
                .map(Some);
            }
            let current = match agent_get_scoped(&request_id, &wait.target, scope, api_tx) {
                Ok(agent) => agent,
                Err(response) => {
                    if is_guest_revoked(guest_revoked, true) {
                        return guest_revoked_response(&request_id)
                            .map(AgentWaitOutcome::Response)
                            .map(Some);
                    }
                    if scope.is_some() && is_guest_scope_loss_error(&response) {
                        return Ok(Some(AgentWaitOutcome::ScopeLost(Box::new(
                            last_authorized.unwrap_or_else(|| wait.initial.clone()),
                        ))));
                    }
                    return agent_wait_probe_error(response)
                        .map(AgentWaitOutcome::Response)
                        .map(Some);
                }
            };
            if is_guest_revoked(guest_revoked, true) {
                return guest_revoked_response(&request_id)
                    .map(AgentWaitOutcome::Response)
                    .map(Some);
            }
            if !agent_wait_identity_matches(
                &current,
                &expected_terminal_id,
                expected_name.as_deref(),
                expected_agent.as_deref(),
            ) {
                return agent_wait_not_running(request_id)
                    .map(AgentWaitOutcome::Response)
                    .map(Some);
            }
            if agent_wait_matches(&current, &wait.until, wait.after_state_change_seq) {
                return Ok(Some(AgentWaitOutcome::Matched(Box::new(current))));
            }
            return agent_wait_timeout(request_id, wait.timeout_kind, &current)
                .map(AgentWaitOutcome::Response)
                .map(Some);
        }
        std::thread::sleep(CONNECTION_POLL_INTERVAL);
    }
}

/// How long a wait may block on one `agent.get` probe. Scoped (guest) waits
/// get the caller's remaining budget capped at [`APP_RESPONSE_TIMEOUT`], and
/// `None` once it is spent; unscoped waits keep the full app timeout.
fn wait_probe_timeout(
    scope: Option<&ActiveGuestFolderScope>,
    deadline: Option<std::time::Instant>,
) -> Option<std::time::Duration> {
    match (scope, deadline) {
        (Some(_), Some(deadline)) => deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| remaining.min(APP_RESPONSE_TIMEOUT)),
        _ => Some(APP_RESPONSE_TIMEOUT),
    }
}

fn prompt_activity_statuses() -> Vec<crate::api::schema::AgentStatus> {
    vec![
        crate::api::schema::AgentStatus::Working,
        crate::api::schema::AgentStatus::Blocked,
    ]
}
fn agent_wait_statuses(
    until: Vec<crate::api::schema::AgentStatus>,
) -> Vec<crate::api::schema::AgentStatus> {
    if until.is_empty() {
        vec![
            crate::api::schema::AgentStatus::Idle,
            crate::api::schema::AgentStatus::Done,
            crate::api::schema::AgentStatus::Blocked,
        ]
    } else {
        until
    }
}

fn agent_wait_identity_matches(
    agent: &crate::api::schema::AgentInfo,
    expected_terminal_id: &str,
    expected_name: Option<&str>,
    expected_agent: Option<&str>,
) -> bool {
    agent.terminal_id == expected_terminal_id
        && expected_name.is_none_or(|name| agent.name.as_deref() == Some(name))
        && match (expected_agent, agent.agent.as_deref()) {
            (Some(expected), Some(current)) => expected == current,
            (Some(_), None) => agent.name.is_some(),
            (None, _) => true,
        }
}

fn agent_wait_matches(
    agent: &crate::api::schema::AgentInfo,
    until: &[crate::api::schema::AgentStatus],
    after_state_change_seq: Option<u64>,
) -> bool {
    until.contains(&agent.agent_status)
        && after_state_change_seq.is_none_or(|baseline| agent.state_change_seq > baseline)
}

pub(super) fn agent_get(
    request_id: &str,
    target: &str,
    api_tx: &ApiRequestSender,
) -> Result<crate::api::schema::AgentInfo, ErrorResponse> {
    agent_get_scoped(request_id, target, None, api_tx)
}

pub(super) fn agent_get_scoped(
    request_id: &str,
    target: &str,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
) -> Result<crate::api::schema::AgentInfo, ErrorResponse> {
    agent_get_with_timeout(request_id, target, scope, api_tx, APP_RESPONSE_TIMEOUT)
}

fn agent_get_with_timeout(
    request_id: &str,
    target: &str,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    timeout: std::time::Duration,
) -> Result<crate::api::schema::AgentInfo, ErrorResponse> {
    let response = dispatch_scoped_to_app_with_timeout(
        Request {
            id: format!("{request_id}:agent"),
            method: Method::AgentGet(crate::api::schema::AgentTarget {
                target: target.to_string(),
            }),
        },
        scope,
        api_tx,
        Some(timeout),
    );
    agent_from_response(request_id, &response)
}

fn agent_get_for_prompt(
    request_id: &str,
    target: &str,
    scope: Option<&ActiveGuestFolderScope>,
    api_tx: &ApiRequestSender,
    total_timeout_ms: Option<u64>,
    started: std::time::Instant,
) -> Result<crate::api::schema::AgentInfo, ErrorResponse> {
    let request = Request {
        id: format!("{request_id}:agent"),
        method: Method::AgentGet(crate::api::schema::AgentTarget {
            target: target.to_string(),
        }),
    };
    let remaining_ms = remaining_timeout_ms(total_timeout_ms, started);
    let response = match remaining_ms {
        Some(timeout_ms) if timeout_ms <= APP_RESPONSE_TIMEOUT.as_millis() as u64 => {
            dispatch_scoped_to_app_with_caller_timeout(
                request,
                scope,
                api_tx,
                Some(std::time::Duration::from_millis(timeout_ms)),
            )
        }
        _ => {
            dispatch_scoped_to_app_with_timeout(request, scope, api_tx, Some(APP_RESPONSE_TIMEOUT))
        }
    };
    agent_from_response(request_id, &response)
}

fn agent_from_response(
    request_id: &str,
    response: &str,
) -> Result<crate::api::schema::AgentInfo, ErrorResponse> {
    let value: serde_json::Value = serde_json::from_str(response).map_err(|_| ErrorResponse {
        id: request_id.into(),
        error: ErrorBody {
            code: "internal_error".into(),
            message: "failed to decode agent response".into(),
        },
    })?;
    if value.get("error").is_some() {
        let error = serde_json::from_value(value["error"].clone()).map_err(|_| ErrorResponse {
            id: request_id.into(),
            error: ErrorBody {
                code: "internal_error".into(),
                message: "failed to decode agent error".into(),
            },
        })?;
        return Err(ErrorResponse {
            id: request_id.into(),
            error,
        });
    }
    serde_json::from_value(value["result"]["agent"].clone()).map_err(|_| ErrorResponse {
        id: request_id.into(),
        error: ErrorBody {
            code: "internal_error".into(),
            message: "failed to decode agent result".into(),
        },
    })
}

fn agent_wait_success(
    request_id: String,
    agent: crate::api::schema::AgentInfo,
) -> std::io::Result<String> {
    serde_json::to_string(&SuccessResponse {
        id: request_id,
        result: ResponseResult::AgentInfo { agent },
    })
    .map_err(std::io::Error::other)
}

fn agent_wait_timeout(
    request_id: String,
    kind: AgentWaitTimeoutKind,
    current: &crate::api::schema::AgentInfo,
) -> std::io::Result<String> {
    let (code, message) = match kind {
        AgentWaitTimeoutKind::Status => {
            ("timeout", "timed out waiting for agent status".to_string())
        }
        AgentWaitTimeoutKind::AfterSubmitted => {
            let status = format!("{:?}", current.agent_status).to_ascii_lowercase();
            (
                "agent_status_unobserved_after_submit",
                format!(
                    "prompt submission was confirmed, but the requested agent status was not observed before the wait deadline; current status is {status}"
                ),
            )
        }
    };
    serde_json::to_string(&ErrorResponse {
        id: request_id,
        error: ErrorBody {
            code: code.into(),
            message,
        },
    })
    .map_err(std::io::Error::other)
}

fn agent_wait_not_running(request_id: String) -> std::io::Result<String> {
    serde_json::to_string(&ErrorResponse {
        id: request_id,
        error: ErrorBody {
            code: "agent_not_running".into(),
            message: "agent is no longer running in the target pane".into(),
        },
    })
    .map_err(std::io::Error::other)
}

fn agent_wait_probe_error(response: ErrorResponse) -> std::io::Result<String> {
    if response.error.code == "agent_not_found" {
        return agent_wait_not_running(response.id);
    }
    serde_json::to_string(&response).map_err(std::io::Error::other)
}

pub(super) fn wait_for_event(
    request_id: String,
    params: EventsWaitParams,
    stream: &mut ApiStream,
    api_tx: &ApiRequestSender,
    event_hub: &EventHub,
    running: &Arc<AtomicBool>,
) -> std::io::Result<Option<String>> {
    let deadline = params
        .timeout_ms
        .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms));

    let subscription = match event_match_subscription(&request_id, params.match_event) {
        Ok(subscription) => subscription,
        Err(response) => return Ok(Some(serde_json::to_string(&response).unwrap())),
    };
    let mut cursor = event_hub.current_sequence();
    let mut active =
        match ActiveSubscription::new(subscription, &request_id, 0, api_tx, event_hub, cursor) {
            Ok(active) => active,
            Err(response) => return Ok(Some(serde_json::to_string(&response).unwrap())),
        };

    loop {
        if should_stop_connection(stream, running)? {
            return Ok(None);
        }

        let batch = event_hub.read_after(cursor);
        cursor = batch.head;
        match active.poll_for_wait(api_tx, event_hub, &batch) {
            Ok(Some(event)) => return Ok(Some(wait_matched_response(&request_id, event))),
            Ok(None) => {}
            Err(mut response) if response.error.code == "pane_not_found" => {
                response.id = request_id;
                return serde_json::to_string(&response)
                    .map(Some)
                    .map_err(std::io::Error::other);
            }
            Err(_) => {}
        }

        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Ok(Some(
                serde_json::to_string(&ErrorResponse {
                    id: request_id,
                    error: ErrorBody {
                        code: "timeout".into(),
                        message: "timed out waiting for event match".into(),
                    },
                })
                .unwrap(),
            ));
        }

        std::thread::sleep(CONNECTION_POLL_INTERVAL);
    }
}

fn event_match_subscription(
    request_id: &str,
    match_event: EventMatch,
) -> Result<Subscription, ErrorResponse> {
    match match_event {
        EventMatch::PaneAgentStatusChanged {
            pane_id,
            agent_status,
        } => Ok(Subscription::PaneAgentStatusChanged {
            pane_id: Some(pane_id),
            agent_status: Some(agent_status),
        }),
        _ => Err(ErrorResponse {
            id: request_id.into(),
            error: ErrorBody {
                code: "unsupported_event_wait_match".into(),
                message: "events.wait currently supports pane agent status matches".into(),
            },
        }),
    }
}

fn wait_matched_response(request_id: &str, event: serde_json::Value) -> String {
    let Ok(event) = serde_json::from_value::<SubscriptionEventEnvelope>(event) else {
        return serde_json::to_string(&ErrorResponse {
            id: request_id.into(),
            error: ErrorBody {
                code: "internal_error".into(),
                message: "failed to decode matched event".into(),
            },
        })
        .unwrap();
    };

    let SubscriptionEventData::PaneAgentStatusChanged(data) = event.data else {
        return serde_json::to_string(&ErrorResponse {
            id: request_id.into(),
            error: ErrorBody {
                code: "unsupported_event_wait_match".into(),
                message: "events.wait currently supports pane agent status matches".into(),
            },
        })
        .unwrap();
    };

    serde_json::to_string(&SuccessResponse {
        id: request_id.into(),
        result: ResponseResult::WaitMatched {
            event: EventEnvelope {
                event: EventKind::PaneAgentStatusChanged,
                data: EventData::PaneAgentStatusChanged {
                    pane_id: data.pane_id,
                    workspace_id: data.workspace_id,
                    agent_status: data.agent_status,
                    input_pending: data.input_pending,
                    input_prompt_kind: data.input_prompt_kind,
                    stop_reason: data.stop_reason,
                    provider_wait: data.provider_wait,
                    provider_reset_unix_ms: data.provider_reset_unix_ms,
                    setup_required: data.setup_required,
                    agent: data.agent,
                    title: data.title,
                    display_agent: data.display_agent,
                    state_labels: data.state_labels,
                    turn: data.turn,
                    turn_epoch: data.turn_epoch,
                },
            },
        },
    })
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::LocalStream;
    use interprocess::local_socket::traits::Listener as _;
    use std::collections::{HashMap, VecDeque};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::mpsc;

    fn test_agent(
        status: crate::api::schema::AgentStatus,
        state_change_seq: u64,
    ) -> crate::api::schema::AgentInfo {
        crate::api::schema::AgentInfo {
            account: None,
            account_config_dir: None,
            account_unresolved: false,
            restore_error: None,
            terminal_id: "term_1".into(),
            name: Some("reviewer".into()),
            agent: Some("claude".into()),
            title: None,
            terminal_title: None,
            terminal_title_stripped: None,
            display_agent: None,
            agent_status: status,
            input_pending: false,
            input_prompt_kind: None,
            composer: Default::default(),
            screen_detection_skipped: false,
            stop_reason: None,
            provider_wait: None,
            provider_reset_unix_ms: None,
            setup_required: None,
            state_labels: HashMap::new(),
            tokens: HashMap::new(),
            agent_session: None,
            agent_incarnation: None,
            last_completed_turn: None,
            state_stale: None,
            turn: Some(1),
            turn_epoch: Some(9),
            workspace_id: "ws_1".into(),
            tab_id: "tab_1".into(),
            pane_id: "pane_1".into(),
            focused: true,
            launch_pending: false,
            interactive_ready: true,
            state_change_seq,
            status_since_unix_ms: None,
            completion_seq: None,
            cwd: None,
            foreground_cwd: None,
            revision: 1,
            machine_id: None,
            machine_profile_id: None,
            machine_label: None,
            origin_machine_id: None,
            reachability: None,
            last_known_status: None,
            gram_reachable: None,
            mailbox: None,
            archived: None,
            parked_work: Vec::new(),
            session_transfer: None,
            avatar: None,
            topic_sessions: None,
            topics_enabled: None,
            topics_switch_pending: false,
            background_work: None,
            hibernated: false,
            hibernated_since_unix_ms: None,
        }
    }

    fn with_composer(
        mut agent: crate::api::schema::AgentInfo,
        state: crate::api::schema::ComposerState,
        attempt_id: Option<&str>,
    ) -> crate::api::schema::AgentInfo {
        agent.composer = crate::api::schema::ComposerInfo {
            submit_abandoned: false,
            author: None,
            state,
            attempt_id: attempt_id.map(str::to_string),
            evidence: crate::api::schema::ComposerEvidence {
                provenance: if attempt_id.is_some() {
                    crate::api::schema::ComposerProvenance::AgentPrompt
                } else {
                    crate::api::schema::ComposerProvenance::None
                },
                region: match state {
                    crate::api::schema::ComposerState::Empty => {
                        crate::api::schema::ComposerRegionEvidence::Empty
                    }
                    crate::api::schema::ComposerState::DraftPresent => {
                        crate::api::schema::ComposerRegionEvidence::Text
                    }
                    crate::api::schema::ComposerState::Unknown => {
                        crate::api::schema::ComposerRegionEvidence::Unavailable
                    }
                },
                cursor: crate::api::schema::ComposerCursorEvidence::Unavailable,
                style: crate::api::schema::ComposerStyleEvidence::Unavailable,
                frame_stable: state != crate::api::schema::ComposerState::Unknown,
            },
        };
        agent
    }

    fn with_composer_region(
        agent: crate::api::schema::AgentInfo,
        state: crate::api::schema::ComposerState,
        attempt_id: Option<&str>,
        region: crate::api::schema::ComposerRegionEvidence,
    ) -> crate::api::schema::AgentInfo {
        let mut agent = with_composer(agent, state, attempt_id);
        agent.composer.evidence.region = region;
        agent.composer.evidence.frame_stable = true;
        agent
    }

    fn success_agent_response(
        id: String,
        agent: crate::api::schema::AgentInfo,
        prompted: bool,
    ) -> String {
        serde_json::to_string(&SuccessResponse {
            id,
            result: if prompted {
                ResponseResult::AgentPrompted {
                    agent,
                    delivery: Some(crate::api::schema::AgentPromptDelivery::WrittenToPty),
                }
            } else {
                ResponseResult::AgentInfo { agent }
            },
        })
        .expect("serialize agent response")
    }

    fn local_stream_pair() -> (LocalStream, LocalStream, PathBuf) {
        static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(0);

        let file_name = format!(
            "hpw-{:x}-{:x}.sock",
            std::process::id(),
            NEXT_SOCKET_ID.fetch_add(1, Ordering::Relaxed)
        );
        #[cfg(unix)]
        let path = PathBuf::from("/tmp").join(file_name);
        #[cfg(windows)]
        let path = std::env::temp_dir().join(file_name);
        #[cfg(unix)]
        assert!(
            path.as_os_str().as_encoded_bytes().len() < 104,
            "test socket path must fit macOS sockaddr_un.sun_path"
        );
        let listener = crate::ipc::bind_local_listener(&path).expect("bind local listener");
        let client = crate::ipc::connect_local_stream(&path).expect("connect local stream");
        let server = listener.accept().expect("accept local stream");
        (client, server, path)
    }

    struct PromptHarness {
        agents: VecDeque<crate::api::schema::AgentInfo>,
        prompted: crate::api::schema::AgentInfo,
        prompt_error: Option<ErrorBody>,
    }

    fn spawn_prompt_responder(
        mut harness: PromptHarness,
    ) -> (ApiRequestSender, std::thread::JoinHandle<()>) {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let responder = std::thread::spawn(move || {
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                let response = match message.request.method {
                    Method::AgentGet(_) => success_agent_response(
                        id,
                        harness
                            .agents
                            .pop_front()
                            .unwrap_or_else(|| harness.prompted.clone()),
                        false,
                    ),
                    Method::AgentPrompt(_) => match harness.prompt_error.clone() {
                        Some(error) => serde_json::to_string(&ErrorResponse { id, error })
                            .expect("serialize prompt error"),
                        None => success_agent_response(id, harness.prompted.clone(), true),
                    },
                    other => panic!("unexpected prompt observation request: {other:?}"),
                };
                message
                    .respond_to
                    .send(response)
                    .expect("prompt observer still receiving");
            }
        });
        (api_tx, responder)
    }

    fn run_prompt_harness(
        name: &str,
        text: &str,
        until: crate::api::schema::AgentStatus,
        effect_timeout_cap_ms: u64,
        harness: PromptHarness,
    ) -> serde_json::Value {
        let (api_tx, responder) = spawn_prompt_responder(harness);
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let response = prompt_agent_with_effect_timeout(
            name.into(),
            crate::api::schema::AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: text.into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: vec![until],
                    timeout_ms: Some(10_000),
                    submission_deadline: None,
                }),
            },
            &mut client,
            &api_tx,
            &EventHub::default(),
            &Arc::new(AtomicBool::new(true)),
            effect_timeout_cap_ms,
        )
        .expect("prompt wait succeeds")
        .expect("connection remains active");
        drop(api_tx);
        responder.join().expect("prompt responder joins");
        drop(client);
        let _ = std::fs::remove_file(path);
        serde_json::from_str(&response).expect("decode prompt response")
    }

    #[test]
    fn prompt_observation_verdicts_preserve_the_evidence_boundaries() {
        assert_eq!(
            classify_prompt_observation(true, false, false),
            Some(PromptObservationVerdict::Submitted),
            "same-attempt composer clearance proves submission"
        );
        assert_eq!(
            classify_prompt_observation(false, true, true),
            Some(PromptObservationVerdict::Unsubmitted),
            "a same-attempt draft remains a real error, even at the caller deadline"
        );
        assert_eq!(
            classify_prompt_observation(false, false, false),
            None,
            "an inconclusive write may still gather evidence"
        );
        assert_eq!(
            classify_prompt_observation(false, false, true),
            Some(PromptObservationVerdict::WrittenToPty),
            "observation expiry without composer proof returns written_to_pty"
        );
    }

    #[test]
    fn prompt_agent_does_not_confirm_submission_from_uncorroborated_lifecycle_sequence() {
        // Without same-attempt composer clearance, an Idle(10) -> Working(11)
        // transition could come from a pre-Enter frame or competing write and
        // must return written_to_pty rather than submitted.
        let response = run_prompt_harness(
            "lifecycle-uncorroborated",
            "review the diff",
            crate::api::schema::AgentStatus::Working,
            200,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    test_agent(crate::api::schema::AgentStatus::Working, 11),
                ]),
                prompted: test_agent(crate::api::schema::AgentStatus::Idle, 10),
                prompt_error: None,
            },
        );

        assert_eq!(
            response["result"]["type"], "agent_prompted",
            "response: {response}"
        );
        assert_eq!(response["result"]["delivery"], "written_to_pty");
    }

    #[test]
    fn prompt_agent_uses_attempt_provenance_for_bracketed_paste_without_rendered_token() {
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-paste"),
        );
        let response = run_prompt_harness(
            "paste-provenance",
            "multiline input whose rendered form is intentionally irrelevant",
            crate::api::schema::AgentStatus::Idle,
            0,
            PromptHarness {
                agents: VecDeque::from([test_agent(crate::api::schema::AgentStatus::Idle, 10)]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(response["error"]["code"], "agent_prompt_unsubmitted");
    }

    #[test]
    fn prompt_agent_accepts_only_the_same_attempt_clearing() {
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-clear"),
        );
        let cleared = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Working, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-clear"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        let response = run_prompt_harness(
            "composer-submitted",
            "composer evidence",
            crate::api::schema::AgentStatus::Working,
            2_000,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    cleared,
                ]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(response["result"]["delivery"], "submitted");
    }

    #[test]
    fn prompt_agent_accepts_defer_window_draft_cleared_before_first_poll() {
        // The prompt receipt is snapshotted before the draft echoes (Unknown),
        // then the draft renders during the defer window and clears before the
        // first post-ack poll (which therefore reports ComposerState::Empty
        // with the same attempt_id). This must verify submission and satisfy
        // --until working without any raw sequence fallback.
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-defer"),
        );
        let cleared = with_composer(
            test_agent(crate::api::schema::AgentStatus::Working, 11),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-defer"),
        );
        let response = run_prompt_harness(
            "defer-window-clear",
            "review the diff",
            crate::api::schema::AgentStatus::Working,
            2_000,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    cleared,
                ]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(response["result"]["delivery"], "submitted", "{response}");
        assert_eq!(response["result"]["agent"]["agent_status"], "working");
    }

    #[test]
    fn prompt_agent_accepts_fast_done_after_confirmed_submission() {
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-fast"),
        );
        let cleared = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Done, 11),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-fast"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        let response = run_prompt_harness(
            "fast-done",
            "quick turn",
            crate::api::schema::AgentStatus::Done,
            2_000,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    cleared,
                ]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(response["result"]["delivery"], "submitted", "{response}");
        assert_eq!(response["result"]["agent"]["agent_status"], "done");
    }

    #[test]
    fn prompt_agent_reports_status_timeout_after_confirmed_submission() {
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-no-state"),
        );
        let cleared = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-no-state"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        let response = run_prompt_harness(
            "submitted-status-unobserved",
            "still waiting for status",
            crate::api::schema::AgentStatus::Done,
            500,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    cleared,
                ]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(
            response["error"]["code"], "agent_status_unobserved_after_submit",
            "{response}"
        );
    }

    #[test]
    fn prompt_agent_accepts_post_write_composer_clear_in_requested_idle() {
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-idle-clear"),
        );
        let cleared = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-idle-clear"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        let response = run_prompt_harness(
            "idle-clear",
            "fast completed turn",
            crate::api::schema::AgentStatus::Idle,
            2_000,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    cleared,
                ]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(response["result"]["delivery"], "submitted", "{response}");
        assert_eq!(response["result"]["agent"]["agent_status"], "idle");
    }

    #[test]
    fn prompt_agent_does_not_attribute_another_attempt_clearing_our_draft() {
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-ours"),
        );
        let other_cleared = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-other"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        // Keep the other attempt's observation in the queue throughout the
        // deadline. The harness otherwise repeats `prompted` after exhausting
        // the queue, which would expose our original draft again and correctly
        // produce an unsubmitted verdict instead of testing cross-attribution.
        let window_ms = 3 * CONNECTION_POLL_INTERVAL.as_millis() as u64;
        let response = run_prompt_harness(
            "different-clear-attempt",
            "our delivery",
            crate::api::schema::AgentStatus::Idle,
            window_ms,
            PromptHarness {
                agents: std::iter::once(test_agent(crate::api::schema::AgentStatus::Idle, 10))
                    .chain(std::iter::repeat_n(other_cleared, 6))
                    .collect(),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(
            response["result"]["delivery"], "written_to_pty",
            "{response}"
        );
    }

    #[test]
    fn prompt_agent_does_not_use_another_attempts_draft_to_clear_ours() {
        // Another attempt's draft must not count as evidence for this one.
        let prompted = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-ours"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        let other = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-other"),
        );
        let ours_cleared = with_composer_region(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Unknown,
            Some("attempt-ours"),
            crate::api::schema::ComposerRegionEvidence::Empty,
        );
        let response = run_prompt_harness(
            "different-draft-attempt",
            "our delivery",
            crate::api::schema::AgentStatus::Idle,
            250,
            PromptHarness {
                agents: VecDeque::from([
                    test_agent(crate::api::schema::AgentStatus::Idle, 10),
                    other,
                    ours_cleared,
                ]),
                prompted,
                prompt_error: None,
            },
        );
        assert_eq!(response["result"]["delivery"], "written_to_pty");
    }

    #[test]
    fn prompt_agent_reports_unsubmitted_without_leaking_prompt_text() {
        let text = "secret removal-sensitive prompt";
        let prompted = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::DraftPresent,
            Some("attempt-secret"),
        );
        let response = run_prompt_harness(
            "unsubmitted",
            text,
            crate::api::schema::AgentStatus::Idle,
            0,
            PromptHarness {
                agents: VecDeque::from([test_agent(crate::api::schema::AgentStatus::Idle, 10)]),
                prompted,
                prompt_error: None,
            },
        );

        assert_eq!(response["error"]["code"], "agent_prompt_unsubmitted");
        assert!(
            !response.to_string().contains(text),
            "prompt text must not leak into observation errors"
        );
    }

    /// An observable but inconclusive composer must retain the PTY receipt.
    #[test]
    fn prompt_agent_reports_written_to_pty_when_observation_stalls() {
        let observable = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Empty,
            None,
        );
        let response = run_prompt_harness(
            "stalled",
            "review the diff",
            crate::api::schema::AgentStatus::Idle,
            0,
            PromptHarness {
                agents: VecDeque::from([observable.clone()]),
                prompted: observable,
                prompt_error: None,
            },
        );

        assert_eq!(response["result"]["type"], "agent_prompted");
        assert_eq!(response["result"]["delivery"], "written_to_pty");
    }

    /// Missing composer coverage cannot turn a completed PTY write into an
    /// API error, even when the caller requested a status wait.
    #[test]
    fn prompt_agent_reports_written_to_pty_without_composer_observation() {
        let unobservable = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        assert_eq!(
            unobservable.composer.evidence.region,
            crate::api::schema::ComposerRegionEvidence::Unavailable,
            "fixture must have no composer to observe, or this pins nothing"
        );
        let response = run_prompt_harness(
            "unverifiable",
            "review the diff",
            crate::api::schema::AgentStatus::Idle,
            0,
            PromptHarness {
                agents: VecDeque::from([unobservable.clone()]),
                prompted: unobservable,
                prompt_error: None,
            },
        );

        assert_eq!(response["result"]["type"], "agent_prompted");
        assert_eq!(response["result"]["delivery"], "written_to_pty");
    }

    #[test]
    fn prompt_agent_does_not_attribute_an_already_working_sequence_advance() {
        let response = run_prompt_harness(
            "already-working",
            "follow-up prompt",
            crate::api::schema::AgentStatus::Working,
            0,
            PromptHarness {
                agents: VecDeque::from([test_agent(crate::api::schema::AgentStatus::Working, 10)]),
                prompted: test_agent(crate::api::schema::AgentStatus::Working, 11),
                prompt_error: None,
            },
        );

        assert_eq!(response["result"]["type"], "agent_prompted");
        assert_eq!(response["result"]["delivery"], "written_to_pty");
    }

    #[test]
    fn prompt_agent_short_circuits_non_composer_agent_without_polling() {
        let codex = |status, seq| {
            let mut agent = test_agent(status, seq);
            agent.agent = Some("codex".into());
            agent
        };
        assert!(
            !crate::detect::manifest::submission_verification_supported(
                crate::detect::Agent::Codex
            ),
            "codex must not claim composer verification"
        );
        for (case_id, status) in [
            (
                "non-composer-idle-short-circuit",
                crate::api::schema::AgentStatus::Idle,
            ),
            (
                "non-composer-working-short-circuit",
                crate::api::schema::AgentStatus::Working,
            ),
        ] {
            let initial = codex(status, 10);
            let agent_get_calls = Arc::new(AtomicU64::new(0));
            let calls_ref = Arc::clone(&agent_get_calls);
            let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
            let responder = std::thread::spawn(move || {
                while let Some(message) = api_rx.blocking_recv() {
                    let id = message.request.id;
                    let response = match message.request.method {
                        Method::AgentGet(_) => {
                            calls_ref.fetch_add(1, Ordering::SeqCst);
                            success_agent_response(id, initial.clone(), false)
                        }
                        Method::AgentPrompt(_) => success_agent_response(id, initial.clone(), true),
                        other => panic!("unexpected prompt observation request: {other:?}"),
                    };
                    message
                        .respond_to
                        .send(response)
                        .expect("prompt observer still receiving");
                }
            });
            let (client, _server, path) = local_stream_pair();
            let mut client = ApiStream::Local(client);
            let response = prompt_agent_with_effect_timeout(
                case_id.into(),
                crate::api::schema::AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "follow-up prompt".into(),
                    wait: Some(crate::api::schema::AgentPromptWaitOptions {
                        until: vec![crate::api::schema::AgentStatus::Working],
                        timeout_ms: Some(10_000),
                        submission_deadline: None,
                    }),
                },
                &mut client,
                &api_tx,
                &EventHub::default(),
                &Arc::new(AtomicBool::new(true)),
                2_000,
            )
            .expect("prompt wait succeeds")
            .expect("connection remains active");
            drop(api_tx);
            responder.join().expect("prompt responder joins");
            drop(client);
            let _ = std::fs::remove_file(path);
            let response: serde_json::Value =
                serde_json::from_str(&response).expect("decode prompt response");

            assert_eq!(response["result"]["type"], "agent_prompted");
            assert_eq!(response["result"]["delivery"], "written_to_pty");
            assert_eq!(
                agent_get_calls.load(Ordering::SeqCst),
                1,
                "{case_id}: only before_prompt should call agent_get; observe_prompt_effect must short-circuit without polling"
            );
        }
    }

    #[test]
    fn prompt_agent_bounds_effect_observation_by_original_caller_deadline() {
        let idle = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        let agent_get_calls = Arc::new(AtomicU64::new(0));
        let calls_ref = Arc::clone(&agent_get_calls);
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let responder = std::thread::spawn(move || {
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                let response = match message.request.method {
                    Method::AgentGet(_) => {
                        calls_ref.fetch_add(1, Ordering::SeqCst);
                        success_agent_response(id, idle.clone(), false)
                    }
                    Method::AgentPrompt(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(240));
                        success_agent_response(id, idle.clone(), true)
                    }
                    other => panic!("unexpected prompt observation request: {other:?}"),
                };
                let _ = message.respond_to.send(response);
            }
        });
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let response = prompt_agent_with_effect_timeout(
            "caller-deadline-bounded".into(),
            crate::api::schema::AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "slow ack".into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: vec![crate::api::schema::AgentStatus::Working],
                    timeout_ms: Some(200),
                    submission_deadline: None,
                }),
            },
            &mut client,
            &api_tx,
            &EventHub::default(),
            &Arc::new(AtomicBool::new(true)),
            5_000,
        )
        .expect("prompt wait succeeds")
        .expect("connection remains active");
        drop(api_tx);
        responder.join().expect("responder joins");
        drop(client);
        let _ = std::fs::remove_file(path);
        let response: serde_json::Value =
            serde_json::from_str(&response).expect("decode prompt response");

        assert_eq!(response["result"]["type"], "agent_prompted");
        assert_eq!(response["result"]["delivery"], "written_to_pty");
        assert_eq!(
            agent_get_calls.load(Ordering::SeqCst),
            1,
            "exhausted caller timeout_ms must not restart polling after PTY ack"
        );
    }

    #[test]
    fn prompt_agent_does_not_attribute_done_when_receipt_already_working() {
        assert!(
            crate::detect::manifest::submission_verification_supported(
                crate::detect::Agent::Claude
            ),
            "claude must support composer verification so observe_prompt_effect polls"
        );
        // Preflight saw Claude Idle(10), the prompt receipt already saw
        // Working(11) from an in-flight turn, and a subsequent poll observes
        // Done(12) with no composer evidence. Verify the observer actually
        // fetches Done(12) and still returns written_to_pty rather than
        // claiming submitted / satisfying --until done.
        let idle = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        let working = test_agent(crate::api::schema::AgentStatus::Working, 11);
        let done = test_agent(crate::api::schema::AgentStatus::Done, 12);
        let done_observed = Arc::new(AtomicBool::new(false));
        let done_observed_ref = Arc::clone(&done_observed);
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let responder = std::thread::spawn(move || {
            let mut get_count = 0usize;
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                let response = match message.request.method {
                    Method::AgentGet(_) => {
                        get_count += 1;
                        let agent = if get_count == 1 {
                            idle.clone()
                        } else {
                            done_observed_ref.store(true, Ordering::SeqCst);
                            done.clone()
                        };
                        success_agent_response(id, agent, false)
                    }
                    Method::AgentPrompt(_) => success_agent_response(id, working.clone(), true),
                    other => panic!("unexpected prompt observation request: {other:?}"),
                };
                let _ = message.respond_to.send(response);
            }
        });
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let response = prompt_agent_with_effect_timeout(
            "receipt-already-working".into(),
            crate::api::schema::AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "follow-up prompt".into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: vec![crate::api::schema::AgentStatus::Done],
                    timeout_ms: Some(300),
                    submission_deadline: None,
                }),
            },
            &mut client,
            &api_tx,
            &EventHub::default(),
            &Arc::new(AtomicBool::new(true)),
            300,
        )
        .expect("prompt wait succeeds")
        .expect("connection remains active");
        drop(api_tx);
        responder.join().expect("responder joins");
        drop(client);
        let _ = std::fs::remove_file(path);
        let response: serde_json::Value =
            serde_json::from_str(&response).expect("decode prompt response");

        assert!(
            done_observed.load(Ordering::SeqCst),
            "observer must actually fetch the Done(12) snapshot before expiring"
        );
        assert_eq!(
            response["result"]["delivery"], "written_to_pty",
            "existing turn finishing after a Working receipt must not confirm submission: {response}"
        );
    }

    #[test]
    fn stalled_agent_get_probe_is_bounded_by_caller_deadline() {
        // Warm the bundled manifest cache before starting the timer so
        // debug-build regex compilation does not distort the deadline check.
        assert!(
            crate::detect::manifest::submission_verification_supported(
                crate::detect::Agent::Claude
            ),
            "claude must support composer verification so observe_prompt_effect polls"
        );
        let idle = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        let working = test_agent(crate::api::schema::AgentStatus::Working, 11);
        let stalled_probe_seen = Arc::new(AtomicBool::new(false));
        let stalled_probe_seen_ref = Arc::clone(&stalled_probe_seen);
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let responder = std::thread::spawn(move || {
            let mut get_count = 0usize;
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                match message.request.method {
                    Method::AgentGet(_) => {
                        get_count += 1;
                        if get_count == 1 {
                            let _ = message.respond_to.send(success_agent_response(
                                id,
                                idle.clone(),
                                false,
                            ));
                        } else {
                            stalled_probe_seen_ref.store(true, Ordering::SeqCst);
                            // Stall well past the caller's 300ms deadline, then reply
                            // with a post-deadline Working transition.
                            std::thread::sleep(std::time::Duration::from_millis(900));
                            let _ = message.respond_to.send(success_agent_response(
                                id,
                                working.clone(),
                                false,
                            ));
                        }
                    }
                    Method::AgentPrompt(_) => {
                        let _ =
                            message
                                .respond_to
                                .send(success_agent_response(id, idle.clone(), true));
                    }
                    other => panic!("unexpected prompt observation request: {other:?}"),
                }
            }
        });
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let started = std::time::Instant::now();
        let response = prompt_agent_with_effect_timeout(
            "stalled-probe-deadline".into(),
            crate::api::schema::AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "slow probe".into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: vec![crate::api::schema::AgentStatus::Working],
                    timeout_ms: Some(300),
                    submission_deadline: None,
                }),
            },
            &mut client,
            &api_tx,
            &EventHub::default(),
            &Arc::new(AtomicBool::new(true)),
            5_000,
        )
        .expect("prompt wait succeeds")
        .expect("connection remains active");
        let elapsed = started.elapsed();
        drop(api_tx);
        responder.join().expect("responder joins");
        drop(client);
        let _ = std::fs::remove_file(path);
        let response: serde_json::Value =
            serde_json::from_str(&response).expect("decode prompt response");

        assert!(
            stalled_probe_seen.load(Ordering::SeqCst),
            "test must actually exercise the stalled agent_get probe"
        );
        assert_eq!(
            response["result"]["delivery"], "written_to_pty",
            "post-deadline transition must not confirm submission: {response}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(750),
            "stalled agent_get probe overran caller timeout_ms=300 (took {elapsed:?})"
        );
    }

    #[test]
    fn prompt_agent_preserves_the_not_received_verdict() {
        let response = run_prompt_harness(
            "write-failure",
            "review the diff",
            crate::api::schema::AgentStatus::Idle,
            0,
            PromptHarness {
                agents: VecDeque::from([test_agent(crate::api::schema::AgentStatus::Idle, 10)]),
                prompted: test_agent(crate::api::schema::AgentStatus::Idle, 10),
                prompt_error: Some(ErrorBody {
                    code: "agent_prompt_not_received".into(),
                    message: "agent prompt was not fully written to the pane PTY".into(),
                }),
            },
        );

        assert_eq!(response["error"]["code"], "agent_prompt_not_received");
    }

    #[test]
    fn agent_wait_probe_only_translates_agent_disappearance() {
        let disappeared = agent_wait_probe_error(ErrorResponse {
            id: "wait".into(),
            error: ErrorBody {
                code: "agent_not_found".into(),
                message: "missing".into(),
            },
        })
        .unwrap();
        let disappeared: ErrorResponse = serde_json::from_str(&disappeared).unwrap();
        assert_eq!(disappeared.id, "wait");
        assert_eq!(disappeared.error.code, "agent_not_running");

        let unavailable = agent_wait_probe_error(ErrorResponse {
            id: "wait".into(),
            error: ErrorBody {
                code: "server_unavailable".into(),
                message: "timed out waiting for app response".into(),
            },
        })
        .unwrap();
        let unavailable: ErrorResponse = serde_json::from_str(&unavailable).unwrap();
        assert_eq!(unavailable.id, "wait");
        assert_eq!(unavailable.error.code, "server_unavailable");
    }

    #[test]
    fn agy_prompt_verifies_composer_submission_and_reports_unsubmitted() {
        assert!(
            crate::detect::manifest::submission_verification_supported(
                crate::detect::Agent::Antigravity
            ),
            "agy must support composer verification so observe_prompt_effect polls"
        );

        let mut before = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        before.agent = Some("agy".into());

        // Case 1: Draft remains trapped in agy's composer -> emits `agent_prompt_unsubmitted`
        let mut trapped = before.clone();
        trapped.composer = crate::api::schema::ComposerInfo {
            state: crate::api::schema::ComposerState::DraftPresent,
            attempt_id: Some("cmp-agy-1".into()),
            author: None,
            submit_abandoned: false,
            evidence: crate::api::schema::ComposerEvidence {
                provenance: crate::api::schema::ComposerProvenance::AgentPrompt,
                region: crate::api::schema::ComposerRegionEvidence::Text,
                cursor: crate::api::schema::ComposerCursorEvidence::Draft,
                style: crate::api::schema::ComposerStyleEvidence::Unavailable,
                frame_stable: true,
            },
        };
        let unsubmitted = run_prompt_harness(
            "agy-trapped",
            "check @AGENTS",
            crate::api::schema::AgentStatus::Idle,
            80,
            PromptHarness {
                agents: VecDeque::from([before.clone(), trapped.clone()]),
                prompted: trapped.clone(),
                prompt_error: None,
            },
        );
        assert_eq!(
            unsubmitted["error"]["code"], "agent_prompt_unsubmitted",
            "trapped agy composer draft must return agent_prompt_unsubmitted: {unsubmitted}"
        );

        // Case 2: Draft clears to stable empty composer -> returns `submitted`
        let mut cleared = before.clone();
        cleared.state_change_seq = 11;
        cleared.agent_status = crate::api::schema::AgentStatus::Working;
        cleared.composer = crate::api::schema::ComposerInfo {
            state: crate::api::schema::ComposerState::Empty,
            attempt_id: Some("cmp-agy-1".into()),
            author: None,
            submit_abandoned: false,
            evidence: crate::api::schema::ComposerEvidence {
                provenance: crate::api::schema::ComposerProvenance::AgentPrompt,
                region: crate::api::schema::ComposerRegionEvidence::Empty,
                cursor: crate::api::schema::ComposerCursorEvidence::Unavailable,
                style: crate::api::schema::ComposerStyleEvidence::Unavailable,
                frame_stable: true,
            },
        };
        let submitted = run_prompt_harness(
            "agy-submitted",
            "check @AGENTS",
            crate::api::schema::AgentStatus::Working,
            500,
            PromptHarness {
                agents: VecDeque::from([before, cleared]),
                prompted: trapped,
                prompt_error: None,
            },
        );
        assert_eq!(
            submitted["result"]["delivery"], "submitted",
            "cleared agy composer must confirm submitted delivery: {submitted}"
        );
    }

    #[test]
    fn prompt_agent_requires_post_prompt_status_sample_when_receipt_composer_is_empty() {
        // Repro for P1 #1: `AgentPrompt` returns the validation-time Idle(10)
        // snapshot with only `agent.composer` refreshed to Empty after Enter.
        // Meanwhile the agent is already Working(11) on the new turn and only
        // finishes later at Done(12). `--wait` with default statuses (Idle/Done/Blocked)
        // must NOT immediately satisfy `until` from the stale validation-time Idle(10).
        let before = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        let prompted_empty = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-post-enter-empty"),
        );
        let working = with_composer(
            test_agent(crate::api::schema::AgentStatus::Working, 11),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-post-enter-empty"),
        );
        let done = with_composer(
            test_agent(crate::api::schema::AgentStatus::Done, 12),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-post-enter-empty"),
        );

        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let event_hub = EventHub::default();
        let hub_for_responder = event_hub.clone();
        let post_prompt_gets = Arc::new(AtomicU64::new(0));
        let post_prompt_gets_ref = Arc::clone(&post_prompt_gets);
        let responder = std::thread::spawn(move || {
            let mut saw_prompt = false;
            let mut get_after_prompt = 0usize;
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                let response = match message.request.method {
                    Method::AgentGet(_) => {
                        if !saw_prompt {
                            success_agent_response(id, before.clone(), false)
                        } else {
                            get_after_prompt += 1;
                            post_prompt_gets_ref.fetch_add(1, Ordering::SeqCst);
                            let snapshot = if get_after_prompt == 1 {
                                // Emit status change to Done(12) shortly after Working(11) is observed.
                                let hub = hub_for_responder.clone();
                                let pane_id = working.pane_id.clone();
                                std::thread::spawn(move || {
                                    std::thread::sleep(std::time::Duration::from_millis(40));
                                    hub.push(EventEnvelope {
                                        event: EventKind::PaneAgentStatusChanged,
                                        data: EventData::PaneAgentStatusChanged {
                                            pane_id,
                                            workspace_id: "ws-1".into(),
                                            agent_status: crate::api::schema::AgentStatus::Done,
                                            input_pending: false,
                                            input_prompt_kind: None,
                                            stop_reason: None,
                                            provider_wait: None,
                                            provider_reset_unix_ms: None,
                                            setup_required: None,
                                            agent: Some("claude".into()),
                                            title: None,
                                            display_agent: None,
                                            state_labels: std::collections::HashMap::new(),
                                            turn: Some(1),
                                            turn_epoch: None,
                                        },
                                    });
                                });
                                working.clone()
                            } else {
                                done.clone()
                            };
                            success_agent_response(id, snapshot, false)
                        }
                    }
                    Method::AgentPrompt(_) => {
                        saw_prompt = true;
                        success_agent_response(id, prompted_empty.clone(), true)
                    }
                    other => panic!("unexpected prompt request: {other:?}"),
                };
                let _ = message.respond_to.send(response);
            }
        });

        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let response = prompt_agent_with_effect_timeout(
            "empty-receipt-stale-idle".into(),
            crate::api::schema::AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "run tests".into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: Vec::new(), // default: Idle, Done, Blocked
                    timeout_ms: Some(2_000),
                    submission_deadline: None,
                }),
            },
            &mut client,
            &api_tx,
            &event_hub,
            &Arc::new(AtomicBool::new(true)),
            2_000,
        )
        .expect("prompt wait succeeds")
        .expect("connection remains active");
        drop(api_tx);
        responder.join().expect("responder joins");
        drop(client);
        let _ = std::fs::remove_file(path);

        let response: serde_json::Value =
            serde_json::from_str(&response).expect("decode prompt response");
        assert!(
            post_prompt_gets.load(Ordering::SeqCst) >= 1,
            "must sample post-prompt status via agent.get instead of reusing validation-time Idle: {response}"
        );
        assert_eq!(
            response["result"]["delivery"], "submitted",
            "expected submitted delivery: {response}"
        );
        assert_eq!(
            response["result"]["agent"]["agent_status"], "done",
            "must wait through Working(11) until Done(12), not return stale pre-prompt Idle(10): {response}"
        );
    }

    #[test]
    fn prompt_agent_waits_for_lifecycle_advance_when_post_prompt_get_still_returns_pre_turn_idle() {
        // Repro for R3 P1 #1: Enter clears the composer immediately so the
        // prompt receipt carries ComposerState::Empty, AND the first post-prompt
        // `agent.get` runs before the independent lifecycle detector ticks, so
        // it STILL returns Idle with the pre-prompt state_change_seq (10).
        // `--wait` must NOT short-circuit on stale Idle(10); it must wait for
        // lifecycle advance (Working(11) -> Done(12)).
        let before = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        let prompted_empty = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-pre-tick-idle"),
        );
        let stale_idle_after_enter = prompted_empty.clone();
        let working = with_composer(
            test_agent(crate::api::schema::AgentStatus::Working, 11),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-pre-tick-idle"),
        );
        let done = with_composer(
            test_agent(crate::api::schema::AgentStatus::Done, 12),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-pre-tick-idle"),
        );

        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let event_hub = EventHub::default();
        let hub_for_responder = event_hub.clone();
        let responder = std::thread::spawn(move || {
            let mut saw_prompt = false;
            let mut get_after_prompt = 0usize;
            while let Some(message) = api_rx.blocking_recv() {
                let id = message.request.id;
                let response = match message.request.method {
                    Method::AgentGet(_) => {
                        if !saw_prompt {
                            success_agent_response(id, before.clone(), false)
                        } else {
                            get_after_prompt += 1;
                            let snapshot = match get_after_prompt {
                                1 => {
                                    // Lifecycle detector ticks later and moves to Working(11).
                                    let hub = hub_for_responder.clone();
                                    let pane_id = working.pane_id.clone();
                                    std::thread::spawn(move || {
                                        std::thread::sleep(std::time::Duration::from_millis(30));
                                        hub.push(EventEnvelope {
                                            event: EventKind::PaneAgentStatusChanged,
                                            data: EventData::PaneAgentStatusChanged {
                                                pane_id,
                                                workspace_id: "ws-1".into(),
                                                agent_status:
                                                    crate::api::schema::AgentStatus::Working,
                                                input_pending: false,
                                                input_prompt_kind: None,
                                                stop_reason: None,
                                                provider_wait: None,
                                                provider_reset_unix_ms: None,
                                                setup_required: None,
                                                agent: Some("claude".into()),
                                                title: None,
                                                display_agent: None,
                                                state_labels: std::collections::HashMap::new(),
                                                turn: Some(1),
                                                turn_epoch: None,
                                            },
                                        });
                                    });
                                    stale_idle_after_enter.clone()
                                }
                                2 => {
                                    // After Working(11) is observed, transition to Done(12).
                                    let hub = hub_for_responder.clone();
                                    let pane_id = done.pane_id.clone();
                                    std::thread::spawn(move || {
                                        std::thread::sleep(std::time::Duration::from_millis(40));
                                        hub.push(EventEnvelope {
                                            event: EventKind::PaneAgentStatusChanged,
                                            data: EventData::PaneAgentStatusChanged {
                                                pane_id,
                                                workspace_id: "ws-1".into(),
                                                agent_status: crate::api::schema::AgentStatus::Done,
                                                input_pending: false,
                                                input_prompt_kind: None,
                                                stop_reason: None,
                                                provider_wait: None,
                                                provider_reset_unix_ms: None,
                                                setup_required: None,
                                                agent: Some("claude".into()),
                                                title: None,
                                                display_agent: None,
                                                state_labels: std::collections::HashMap::new(),
                                                turn: Some(1),
                                                turn_epoch: None,
                                            },
                                        });
                                    });
                                    working.clone()
                                }
                                _ => done.clone(),
                            };
                            success_agent_response(id, snapshot, false)
                        }
                    }
                    Method::AgentPrompt(_) => {
                        saw_prompt = true;
                        success_agent_response(id, prompted_empty.clone(), true)
                    }
                    other => panic!("unexpected prompt request: {other:?}"),
                };
                let _ = message.respond_to.send(response);
            }
        });

        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let response = prompt_agent_with_effect_timeout(
            "pre-tick-idle-seq-10".into(),
            crate::api::schema::AgentPromptParams {
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
                target: "reviewer".into(),
                text: "run tests".into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: Vec::new(), // default: Idle, Done, Blocked
                    timeout_ms: Some(2_000),
                    submission_deadline: None,
                }),
            },
            &mut client,
            &api_tx,
            &event_hub,
            &Arc::new(AtomicBool::new(true)),
            2_000,
        )
        .expect("prompt wait succeeds")
        .expect("connection remains active");
        drop(api_tx);
        responder.join().expect("responder joins");
        drop(client);
        let _ = std::fs::remove_file(path);

        let response: serde_json::Value =
            serde_json::from_str(&response).expect("decode prompt response");
        assert_eq!(
            response["result"]["delivery"], "submitted",
            "expected submitted delivery: {response}"
        );
        assert_eq!(
            response["result"]["agent"]["agent_status"], "done",
            "must NOT return stale pre-turn Idle(10) when post-prompt agent.get ran before detection tick: {response}"
        );
        assert_eq!(
            response["result"]["agent"]["state_change_seq"], 12,
            "must observe lifecycle advance to Done(12): {response}"
        );
    }

    #[test]
    fn prompt_agent_post_prompt_probe_deadline_exhaustion_reports_status_unobserved_after_submit() {
        // Repro for R3 P2 #7: when a small positive caller budget remains for
        // the post-prompt `agent.get` probe and that probe exhausts the caller's
        // deadline, return `agent_status_unobserved_after_submit` (not
        // `server_unavailable`), while a genuine channel disconnect still
        // returns `server_unavailable`.
        let before = test_agent(crate::api::schema::AgentStatus::Idle, 10);
        let prompted_empty = with_composer(
            test_agent(crate::api::schema::AgentStatus::Idle, 10),
            crate::api::schema::ComposerState::Empty,
            Some("attempt-probe-deadline"),
        );

        // Case 1: Post-prompt `agent.get` stalls past the remaining caller budget ->
        // must classify as `agent_status_unobserved_after_submit`.
        {
            let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
            let event_hub = EventHub::default();
            let before_c = before.clone();
            let prompted_c = prompted_empty.clone();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let responder = std::thread::spawn(move || {
                let mut saw_prompt = false;
                while let Some(message) = api_rx.blocking_recv() {
                    let id = message.request.id;
                    match message.request.method {
                        Method::AgentGet(_) => {
                            if !saw_prompt {
                                let _ = message.respond_to.send(success_agent_response(
                                    id,
                                    before_c.clone(),
                                    false,
                                ));
                            } else {
                                // Hold response until caller's deadline expires.
                                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(2));
                            }
                        }
                        Method::AgentPrompt(_) => {
                            saw_prompt = true;
                            let _ = message.respond_to.send(success_agent_response(
                                id,
                                prompted_c.clone(),
                                true,
                            ));
                        }
                        other => panic!("unexpected request: {other:?}"),
                    }
                }
            });

            let (client, _server, path) = local_stream_pair();
            let mut client = ApiStream::Local(client);
            let response = prompt_agent_with_effect_timeout(
                "probe-deadline-exhausted".into(),
                crate::api::schema::AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "run tests".into(),
                    wait: Some(crate::api::schema::AgentPromptWaitOptions {
                        until: Vec::new(),
                        timeout_ms: Some(80),
                        submission_deadline: None,
                    }),
                },
                &mut client,
                &api_tx,
                &event_hub,
                &Arc::new(AtomicBool::new(true)),
                1_000,
            )
            .expect("prompt wait responds")
            .expect("connection active");
            let _ = release_tx.send(());
            drop(api_tx);
            responder.join().expect("responder joins");
            drop(client);
            let _ = std::fs::remove_file(path);

            let response: serde_json::Value =
                serde_json::from_str(&response).expect("decode response");
            assert_eq!(
                response["error"]["code"], "agent_status_unobserved_after_submit",
                "exhausting remaining caller budget in post-prompt probe must return agent_status_unobserved_after_submit: {response}"
            );
        }

        // Case 2: Post-prompt `agent.get` hits genuine channel disconnect ->
        // must preserve `server_unavailable`.
        {
            let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
            let event_hub = EventHub::default();
            let before_c = before.clone();
            let prompted_c = prompted_empty.clone();
            let responder = std::thread::spawn(move || {
                let mut saw_prompt = false;
                while let Some(message) = api_rx.blocking_recv() {
                    let id = message.request.id;
                    match message.request.method {
                        Method::AgentGet(_) => {
                            if !saw_prompt {
                                let _ = message.respond_to.send(success_agent_response(
                                    id,
                                    before_c.clone(),
                                    false,
                                ));
                            } else {
                                // Drop respond_to without sending -> Disconnected.
                                drop(message.respond_to);
                            }
                        }
                        Method::AgentPrompt(_) => {
                            saw_prompt = true;
                            let _ = message.respond_to.send(success_agent_response(
                                id,
                                prompted_c.clone(),
                                true,
                            ));
                        }
                        other => panic!("unexpected request: {other:?}"),
                    }
                }
            });

            let (client, _server, path) = local_stream_pair();
            let mut client = ApiStream::Local(client);
            let response = prompt_agent_with_effect_timeout(
                "probe-disconnected".into(),
                crate::api::schema::AgentPromptParams {
                    input_source: None,
                    guest_prompt: None,
                    expected_occupant: None,
                    target: "reviewer".into(),
                    text: "run tests".into(),
                    wait: Some(crate::api::schema::AgentPromptWaitOptions {
                        until: Vec::new(),
                        timeout_ms: Some(1_000),
                        submission_deadline: None,
                    }),
                },
                &mut client,
                &api_tx,
                &event_hub,
                &Arc::new(AtomicBool::new(true)),
                1_000,
            )
            .expect("prompt wait responds")
            .expect("connection active");
            drop(api_tx);
            responder.join().expect("responder joins");
            drop(client);
            let _ = std::fs::remove_file(path);

            let response: serde_json::Value =
                serde_json::from_str(&response).expect("decode response");
            assert_eq!(
                response["error"]["code"], "server_unavailable",
                "genuine post-prompt channel disconnect must stay server_unavailable: {response}"
            );
        }
    }

    /// [16] P2: On a release event with `final_status`, a folder-scoped wait
    /// MUST require a successful scope recheck before disclosing
    /// `final_status`; on ANY probe error (such as the app loop not
    /// answering / channel closed), return `ScopeLost(last_authorized)`!
    #[cfg(unix)]
    #[test]
    fn release_event_fails_closed_when_folder_scope_recheck_is_unavailable() {
        let (api_tx, api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        // Drop receiver so the scope probe immediately fails with channel-closed
        // (`server_unavailable`), NOT `guest_forbidden`/`guest_paused`.
        drop(api_rx);
        let event_hub = EventHub::default();
        let initial = test_agent(crate::api::schema::AgentStatus::Working, 1);
        let pane_id = initial.pane_id.clone();
        let workspace_id = initial.workspace_id.clone();
        let scope = ActiveGuestFolderScope {
            folder_id: "f1".into(),
            folder_incarnation: "inc-1".into(),
            target: crate::api::schema::GuestFolderTarget::Terminal {
                terminal_id: initial.terminal_id.clone(),
                require_running: true,
            },
        };
        let last_seq = event_hub.current_sequence();
        event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneAgentDetected,
            data: EventData::PaneAgentDetected {
                workspace_id,
                pane_id,
                agent: Some("claude".into()),
                released: true,
                final_status: Some(crate::api::schema::AgentStatus::Done),
            },
        });
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let outcome = wait_for_resolved_agent(
            "rel-unavail".into(),
            ResolvedAgentWait {
                target: "reviewer".into(),
                until: vec![crate::api::schema::AgentStatus::Done],
                timeout_ms: Some(1_000),
                initial: initial.clone(),
                last_event_sequence: last_seq,
                after_state_change_seq: None,
                accept_transient_status: true,
                timeout_kind: AgentWaitTimeoutKind::AfterSubmitted,
            },
            Some(&scope),
            None,
            &mut client,
            &api_tx,
            &event_hub,
            &Arc::new(AtomicBool::new(true)),
        )
        .expect("wait succeeds")
        .expect("connection active");
        drop(client);
        let _ = std::fs::remove_file(path);
        match outcome {
            AgentWaitOutcome::ScopeLost(agent) => {
                assert_eq!(
                    agent.agent_status,
                    crate::api::schema::AgentStatus::Working,
                    "must retain last authorized status and never disclose final_status"
                );
            }
            AgentWaitOutcome::Matched(agent) => {
                panic!("must not disclose final_status when scope probe failed: {agent:?}");
            }
            AgentWaitOutcome::Response(resp) => {
                panic!("expected ScopeLost, got response: {resp}");
            }
        }
    }

    /// [14] P2: A scoped release-event authorization probe MUST be bounded by
    /// the caller's remaining wait deadline rather than waiting a full
    /// `APP_RESPONSE_TIMEOUT`, and retain `last_authorized` on exhaustion.
    #[cfg(unix)]
    #[test]
    fn release_event_scope_probe_respects_remaining_wait_deadline() {
        let (api_tx, _api_rx_stalled) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let event_hub = EventHub::default();
        let initial = test_agent(crate::api::schema::AgentStatus::Working, 1);
        let pane_id = initial.pane_id.clone();
        let workspace_id = initial.workspace_id.clone();
        let scope = ActiveGuestFolderScope {
            folder_id: "f1".into(),
            folder_incarnation: "inc-1".into(),
            target: crate::api::schema::GuestFolderTarget::Terminal {
                terminal_id: initial.terminal_id.clone(),
                require_running: true,
            },
        };
        let last_seq = event_hub.current_sequence();
        event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneAgentDetected,
            data: EventData::PaneAgentDetected {
                workspace_id,
                pane_id,
                agent: Some("claude".into()),
                released: true,
                final_status: Some(crate::api::schema::AgentStatus::Done),
            },
        });
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let started = std::time::Instant::now();
        let outcome = wait_for_resolved_agent(
            "rel-budget".into(),
            ResolvedAgentWait {
                target: "reviewer".into(),
                until: vec![crate::api::schema::AgentStatus::Done],
                timeout_ms: Some(80),
                initial: initial.clone(),
                last_event_sequence: last_seq,
                after_state_change_seq: None,
                accept_transient_status: true,
                timeout_kind: AgentWaitTimeoutKind::AfterSubmitted,
            },
            Some(&scope),
            None,
            &mut client,
            &api_tx,
            &event_hub,
            &Arc::new(AtomicBool::new(true)),
        )
        .expect("wait succeeds")
        .expect("connection active");
        let elapsed = started.elapsed();
        drop(client);
        let _ = std::fs::remove_file(path);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "release-event scope probe exceeded caller's 80ms wait deadline: {elapsed:?}"
        );
        match outcome {
            AgentWaitOutcome::ScopeLost(agent) => {
                assert_eq!(
                    agent.agent_status,
                    crate::api::schema::AgentStatus::Working,
                    "must retain last authorized snapshot without disclosing final_status"
                );
            }
            AgentWaitOutcome::Matched(agent) => {
                panic!("expected ScopeLost on budget exhaustion, got Matched({agent:?})");
            }
            AgentWaitOutcome::Response(resp) => {
                panic!("expected ScopeLost on budget exhaustion, got Response({resp})");
            }
        }
    }

    #[cfg(unix)]
    fn scoped_terminal(initial: &crate::api::schema::AgentInfo) -> ActiveGuestFolderScope {
        ActiveGuestFolderScope {
            folder_id: "f1".into(),
            folder_incarnation: "inc-1".into(),
            target: crate::api::schema::GuestFolderTarget::Terminal {
                terminal_id: initial.terminal_id.clone(),
                require_running: true,
            },
        }
    }

    #[cfg(unix)]
    fn run_scoped_wait(
        initial: &crate::api::schema::AgentInfo,
        api_tx: &ApiRequestSender,
        event_hub: &EventHub,
        last_seq: u64,
        timeout_ms: u64,
    ) -> (AgentWaitOutcome, std::time::Duration) {
        let scope = scoped_terminal(initial);
        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let started = std::time::Instant::now();
        let outcome = wait_for_resolved_agent(
            "scoped-budget".into(),
            ResolvedAgentWait {
                target: "reviewer".into(),
                until: vec![crate::api::schema::AgentStatus::Done],
                timeout_ms: Some(timeout_ms),
                initial: initial.clone(),
                last_event_sequence: last_seq,
                after_state_change_seq: None,
                accept_transient_status: false,
                timeout_kind: AgentWaitTimeoutKind::Status,
            },
            Some(&scope),
            None,
            &mut client,
            api_tx,
            event_hub,
            &Arc::new(AtomicBool::new(true)),
        )
        .expect("wait succeeds")
        .expect("connection active");
        let elapsed = started.elapsed();
        drop(client);
        let _ = std::fs::remove_file(path);
        (outcome, elapsed)
    }

    /// An ordinary scoped status probe against a stalled app is bounded by the
    /// caller's remaining budget and ends as a timeout, not a multi-second
    /// `server_unavailable` after the wait already expired.
    #[cfg(unix)]
    #[test]
    fn scoped_status_probe_respects_remaining_wait_deadline() {
        let (api_tx, _api_rx_stalled) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let event_hub = EventHub::default();
        let initial = test_agent(crate::api::schema::AgentStatus::Working, 1);
        let last_seq = event_hub.current_sequence();
        event_hub.push(crate::api::schema::EventEnvelope {
            event: crate::api::schema::EventKind::PaneAgentStatusChanged,
            data: EventData::PaneAgentStatusChanged {
                workspace_id: initial.workspace_id.clone(),
                pane_id: initial.pane_id.clone(),
                agent_status: crate::api::schema::AgentStatus::Blocked,
                input_pending: false,
                input_prompt_kind: None,
                stop_reason: None,
                provider_wait: None,
                provider_reset_unix_ms: None,
                setup_required: None,
                agent: Some("claude".into()),
                title: None,
                display_agent: None,
                state_labels: std::collections::HashMap::new(),
                turn: Some(1),
                turn_epoch: None,
            },
        });
        let (outcome, elapsed) = run_scoped_wait(&initial, &api_tx, &event_hub, last_seq, 80);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "scoped status probe exceeded caller's 80ms wait deadline: {elapsed:?}"
        );
        match outcome {
            AgentWaitOutcome::Response(resp) => assert!(
                resp.contains("\"timeout\""),
                "expected a timeout response, got {resp}"
            ),
            AgentWaitOutcome::Matched(agent) => panic!("expected timeout, got Matched({agent:?})"),
            AgentWaitOutcome::ScopeLost(agent) => {
                panic!("expected timeout, got ScopeLost({agent:?})")
            }
        }
    }

    /// Once a scoped wait's budget is spent it reports the timeout without a
    /// fresh probe, so a status that arrived after the deadline cannot
    /// satisfy the expired wait.
    #[cfg(unix)]
    #[test]
    fn expired_scoped_wait_is_not_satisfied_by_a_late_status() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let event_hub = EventHub::default();
        let initial = test_agent(crate::api::schema::AgentStatus::Working, 1);
        let app_initial = initial.clone();
        let app_thread = std::thread::spawn(move || {
            while let Some(msg) = api_rx.blocking_recv() {
                let mut agent = app_initial.clone();
                agent.agent_status = crate::api::schema::AgentStatus::Done;
                agent.state_change_seq = 2;
                let resp = success_agent_response(msg.request.id, agent, false);
                let _ = msg.respond_to.send(resp);
            }
        });
        let last_seq = event_hub.current_sequence();
        let (outcome, _) = run_scoped_wait(&initial, &api_tx, &event_hub, last_seq, 30);
        drop(api_tx);
        let _ = app_thread.join();
        match outcome {
            AgentWaitOutcome::Response(resp) => assert!(
                resp.contains("\"timeout\""),
                "expected a timeout response, got {resp}"
            ),
            AgentWaitOutcome::Matched(agent) => {
                panic!("expired scoped wait was satisfied by a late status: {agent:?}")
            }
            AgentWaitOutcome::ScopeLost(agent) => {
                panic!("expected timeout, got ScopeLost({agent:?})")
            }
        }
    }

    /// [11] P1 (Round 6): When a folder guest is revoked (or its device is
    /// removed) while an in-flight `agent.prompt --wait` is waiting for a
    /// status transition, the wait MUST abort promptly with `guest_revoked`
    /// without ever disclosing the later agent status — even when the target
    /// remains in the folder.
    #[cfg(unix)]
    #[test]
    fn revoked_folder_guest_aborts_in_flight_prompt_wait_without_disclosing_later_status() {
        let (api_tx, mut api_rx) = mpsc::unbounded_channel::<crate::api::ApiRequestMessage>();
        let event_hub = EventHub::default();
        let initial = test_agent(crate::api::schema::AgentStatus::Working, 1);
        let pane_id = initial.pane_id.clone();
        let workspace_id = initial.workspace_id.clone();
        let scope = ActiveGuestFolderScope {
            folder_id: "f1".into(),
            folder_incarnation: "inc-1".into(),
            target: crate::api::schema::GuestFolderTarget::Terminal {
                terminal_id: initial.terminal_id.clone(),
                require_running: true,
            },
        };
        let revoked = Arc::new(AtomicBool::new(false));
        let revoked_for_app = Arc::clone(&revoked);
        let hub_for_app = event_hub.clone();
        let app_initial = initial.clone();
        let app_thread = std::thread::spawn(move || {
            let mut prompt_seen = false;
            while let Some(msg) = api_rx.blocking_recv() {
                let inner_method = match msg.request.method {
                    Method::GuestFolderScoped(scoped) => *scoped.method,
                    other => other,
                };
                match inner_method {
                    Method::AgentGet(_) => {
                        let mut agent = app_initial.clone();
                        if prompt_seen {
                            agent.agent_status = crate::api::schema::AgentStatus::Done;
                            agent.state_change_seq = 2;
                        }
                        let resp = success_agent_response(msg.request.id, agent, false);
                        let _ = msg.respond_to.send(resp);
                    }
                    Method::AgentPrompt(_) => {
                        prompt_seen = true;
                        let agent = with_composer(
                            app_initial.clone(),
                            crate::api::schema::ComposerState::Empty,
                            Some("att-1"),
                        );
                        let resp = success_agent_response(msg.request.id, agent, true);
                        let _ = msg.respond_to.send(resp);
                        // Simulate owner revoking the guest while wait is in flight,
                        // right before the agent finishes (`Done`), without removing
                        // the target from the folder!
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        revoked_for_app.store(true, std::sync::atomic::Ordering::SeqCst);
                        hub_for_app.push(crate::api::schema::EventEnvelope {
                            event: crate::api::schema::EventKind::PaneAgentStatusChanged,
                            data: EventData::PaneAgentStatusChanged {
                                workspace_id: workspace_id.clone(),
                                pane_id: pane_id.clone(),
                                agent_status: crate::api::schema::AgentStatus::Done,
                                input_pending: false,
                                input_prompt_kind: None,
                                stop_reason: None,
                                provider_wait: None,
                                provider_reset_unix_ms: None,
                                setup_required: None,
                                agent: Some("claude".into()),
                                title: None,
                                display_agent: None,
                                state_labels: std::collections::HashMap::new(),
                                turn: Some(1),
                                turn_epoch: None,
                            },
                        });
                    }
                    _ => {}
                }
            }
        });

        let (client, _server, path) = local_stream_pair();
        let mut client = ApiStream::Local(client);
        let revoked_check = |_strict: bool| revoked.load(std::sync::atomic::Ordering::SeqCst);
        let started = std::time::Instant::now();
        let response = prompt_agent_scoped(
            "revoked-wait-1".into(),
            crate::api::schema::AgentPromptParams {
                target: "reviewer".into(),
                text: "run task".into(),
                wait: Some(crate::api::schema::AgentPromptWaitOptions {
                    until: vec![crate::api::schema::AgentStatus::Done],
                    timeout_ms: Some(5_000),
                    submission_deadline: None,
                }),
                input_source: None,
                guest_prompt: None,
                expected_occupant: None,
            },
            Some(&scope),
            Some(&revoked_check),
            &mut client,
            &api_tx,
            &event_hub,
            &Arc::new(AtomicBool::new(true)),
        )
        .expect("prompt wait returns io::Ok")
        .expect("connection active");
        let elapsed = started.elapsed();
        drop(api_tx);
        let _ = app_thread.join();
        drop(client);
        let _ = std::fs::remove_file(path);

        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "revoked guest wait must terminate promptly instead of waiting for 5s timeout: {elapsed:?}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(
            parsed["error"]["code"], "guest_revoked",
            "revoked folder guest must receive guest_revoked and NEVER later Done status: {parsed}"
        );
    }
}
