//! `agent.transcript`: resolve the agent's omp session file on the app thread,
//! then read and page it on a worker thread, since a cold index of a long
//! session scans a file of over a hundred megabytes.

use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use crate::agent_transcript::{self, Page, PageRequest, ReplyLimit};
use crate::api::schema::{AgentTranscriptParams, ErrorBody, Method, Request, ResponseResult};
use crate::api::FEDERATION_MAX_RESPONSE_BYTES;
use crate::app::App;

use super::responses::{encode_error, encode_error_body, encode_success};

/// Which harness backs a transcript, and how the worker thread locates its store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TranscriptKind {
    Omp {
        path: PathBuf,
    },
    Agy {
        shell_pid: Option<u32>,
        reported_session_id: Option<String>,
        reported_session_path: Option<PathBuf>,
        #[cfg(test)]
        direct_path: Option<PathBuf>,
    },
}

/// Where an agent's conversation is recorded, and how the reply names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TranscriptSource {
    pub(crate) kind: TranscriptKind,
    pub(crate) agent: String,
    pub(crate) pane_id: String,
    /// The pane's remembered brokered prompts, to mark their user turns.
    pub(crate) brokered_prompts: Vec<agent_transcript::BrokeredPrompt>,
}

/// Why [`TranscriptSource::read_page`] returned no page.
#[derive(Debug)]
pub(crate) enum TranscriptReadError {
    /// The agy agent has not opened a conversation database yet.
    NoConversation,
    Read(agent_transcript::TranscriptError),
}

impl TranscriptSource {
    /// Read one page of this agent's transcript. Disk I/O: call it on a
    /// worker thread, never on the main loop.
    pub(crate) fn read_page(
        &self,
        request: &PageRequest,
    ) -> Result<agent_transcript::Page, TranscriptReadError> {
        match &self.kind {
            TranscriptKind::Omp { path } => {
                agent_transcript::read_page(path, request).map_err(TranscriptReadError::Read)
            }
            TranscriptKind::Agy {
                shell_pid,
                reported_session_id,
                reported_session_path,
                #[cfg(test)]
                direct_path,
            } => {
                #[cfg(test)]
                let db_path = direct_path.clone().or_else(|| {
                    agent_transcript::agy::resolve_db_path(
                        *shell_pid,
                        reported_session_id.as_deref(),
                        reported_session_path.as_deref(),
                    )
                });
                #[cfg(not(test))]
                let db_path = agent_transcript::agy::resolve_db_path(
                    *shell_pid,
                    reported_session_id.as_deref(),
                    reported_session_path.as_deref(),
                );
                let path = db_path.ok_or(TranscriptReadError::NoConversation)?;
                agent_transcript::agy::read_page(&path, request).map_err(TranscriptReadError::Read)
            }
        }
    }
}

impl App {
    /// The session backing `target` (an agent name or pane id, as `agent.read`
    /// resolves it). Supports omp (reported session JSONL) and agy (live
    /// conversation SQLite `.db` resolved on the worker thread). Errors are
    /// `agent_not_found` (and the other target errors) or `transcript_unsupported`.
    pub(crate) fn agent_transcript_source(
        &self,
        target: &str,
    ) -> Result<TranscriptSource, ErrorBody> {
        let resolved = self
            .resolve_agent_target(target)
            .map_err(|err| self.agent_target_error_body(err))?;
        let not_found = || ErrorBody {
            code: "agent_not_found".into(),
            message: format!("agent target {target} not found"),
        };
        let unsupported = |message: &str| ErrorBody {
            code: "transcript_unsupported".into(),
            message: message.into(),
        };
        let terminal = self
            .state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .and_then(|terminal_id| self.state.terminals.get(terminal_id))
            .ok_or_else(not_found)?;
        let info = self
            .agent_info(resolved.ws_idx, resolved.pane_id)
            .ok_or_else(not_found)?;
        let kind = self
            .transcript_kind(
                resolved.ws_idx,
                resolved.pane_id,
                terminal,
                info.agent.as_deref(),
            )
            .map_err(unsupported)?;
        let agent = match &kind {
            TranscriptKind::Omp { .. } => info.name.clone().unwrap_or_else(|| "omp".into()),
            TranscriptKind::Agy { .. } => info
                .name
                .clone()
                .or_else(|| info.agent.clone())
                .unwrap_or_else(|| "agy".into()),
        };
        Ok(TranscriptSource {
            kind,
            agent,
            pane_id: info.pane_id,
            brokered_prompts: terminal.brokered_prompts.delivered(),
        })
    }

    /// Where the omp or agy agent `terminal` (in `pane_id`, detected as
    /// `agent_label`) records its conversation, or why it records none here.
    /// No disk I/O: an agy database is resolved later, on a worker thread.
    pub(crate) fn transcript_kind(
        &self,
        ws_idx: usize,
        pane_id: crate::layout::PaneId,
        terminal: &crate::terminal::TerminalState,
        agent_label: Option<&str>,
    ) -> Result<TranscriptKind, &'static str> {
        let resume_source = Self::terminal_resume_source(terminal);

        if let Some((source, agent, session_ref)) = resume_source.as_ref() {
            if crate::detect::parse_agent_label(agent) == Some(crate::detect::Agent::Omp) {
                let path = terminal
                    .reported_agent_session_path_for(source, agent, session_ref)
                    .map(PathBuf::from)
                    .or_else(|| {
                        (session_ref.kind == crate::agent_resume::AgentSessionRefKind::Path)
                            .then(|| PathBuf::from(&session_ref.value))
                    })
                    .ok_or("the agent has not reported a session file")?;
                return Ok(TranscriptKind::Omp { path });
            }
        }

        let is_agy = agent_label.and_then(crate::detect::parse_agent_label)
            == Some(crate::detect::Agent::Antigravity)
            || resume_source.as_ref().is_some_and(|(_, agent, _)| {
                crate::detect::parse_agent_label(agent) == Some(crate::detect::Agent::Antigravity)
            });
        if is_agy {
            let shell_pid = self
                .lookup_runtime(ws_idx, pane_id)
                .and_then(|(runtime, _)| runtime.child_pid());
            let (reported_session_id, reported_session_path) = resume_source
                .as_ref()
                .filter(|(_, agent, _)| {
                    crate::detect::parse_agent_label(agent)
                        == Some(crate::detect::Agent::Antigravity)
                })
                .map(|(source, agent, session_ref)| {
                    let id = (session_ref.kind == crate::agent_resume::AgentSessionRefKind::Id)
                        .then(|| session_ref.value.clone());
                    let path = terminal
                        .reported_agent_session_path_for(source, agent, session_ref)
                        .map(PathBuf::from)
                        .or_else(|| {
                            (session_ref.kind == crate::agent_resume::AgentSessionRefKind::Path)
                                .then(|| PathBuf::from(&session_ref.value))
                        });
                    (id, path)
                })
                .unwrap_or((None, None));
            return Ok(TranscriptKind::Agy {
                shell_pid,
                reported_session_id,
                reported_session_path,
                #[cfg(test)]
                direct_path: None,
            });
        }

        if resume_source.is_none() {
            return Err("the agent has not reported a session file");
        }
        Err("transcripts are read from omp and agy agents only")
    }

    /// Answers `agent.transcript` through `respond_to` from a worker thread.
    /// Returns false for any other method.
    pub(crate) fn handle_deferred_transcript_request(
        &self,
        request: Request,
        respond_to: Sender<String>,
    ) -> bool {
        let Method::AgentTranscript(params) = request.method else {
            return false;
        };
        let id = request.id;
        let source = match self.agent_transcript_source(&params.target) {
            Ok(source) => source,
            Err(error) => {
                let _ = respond_to.send(encode_error_body(id, error));
                return true;
            }
        };
        let reply = respond_to.clone();
        let reply_id = id.clone();
        let spawned = crate::thread_spawn::spawn_named("herdr-agent-transcript", move || {
            let _ = reply.send(transcript_response(reply_id, &source, params));
        });
        if let Err(err) = spawned {
            tracing::warn!(err = %err, "failed to spawn agent transcript reader");
            let _ = respond_to.send(encode_error(
                id,
                "transcript_unavailable",
                format!("could not start the transcript reader: {err}"),
            ));
        }
        true
    }
}

fn transcript_response(
    id: String,
    source: &TranscriptSource,
    params: AgentTranscriptParams,
) -> String {
    // An `after` page admits the origin updates its reply has room for: a
    // federated owner reads this reply through a proxy that takes at most
    // `FEDERATION_MAX_RESPONSE_BYTES`, its newline included. A guest's reply
    // never passes that proxy: only the guest gate sets `guest`, and it asks
    // this app directly and writes the projected reply to the guest link,
    // which frames a reply of any length. Sizing the owner's reply there
    // would count private fields the projection drops.
    let reply = (params.after.is_some() && !params.guest).then(|| {
        let id = id.clone();
        let agent = source.agent.clone();
        let pane_id = source.pane_id.clone();
        ReplyLimit {
            max_bytes: FEDERATION_MAX_RESPONSE_BYTES,
            measure: Arc::new(move |page: &Page| {
                agent_transcript::json_len(&MeasuredReply::new(&id, &agent, &pane_id, page)) + 1
            }),
        }
    });
    let request = PageRequest {
        brokered_prompts: source.brokered_prompts.clone(),
        before: params.before,
        after: params.after,
        limit: params.limit,
        max_bytes: params.max_bytes,
        held_from: params.held_from,
        subagent: params.subagent,
        review: params.review,
        topic: params.topic,
        relay_entries: params.relay_entries,
        reply,
        guest: params.guest,
    };
    match source.read_page(&request) {
        Ok(page) => encode_success(
            id,
            transcript_result(source.agent.clone(), source.pane_id.clone(), page),
        ),
        Err(TranscriptReadError::NoConversation) => encode_error(
            id,
            "transcript_unsupported",
            "the agent has not opened a conversation database",
        ),
        Err(TranscriptReadError::Read(error)) => encode_error(id, error.code(), error.message()),
    }
}

fn transcript_result(agent: String, pane_id: String, page: Page) -> ResponseResult {
    ResponseResult::AgentTranscript {
        agent,
        pane_id,
        session_id: page.session_id,
        entries: page.entries,
        before: page.before,
        after: page.after,
        pending_ask: page.pending_ask,
        working: page.working,
        model: page.model,
        plan: page.plan,
        recap: page.recap,
        subagents: page.subagents,
        reviews: page.reviews,
        ci_checks: page.ci_checks,
        resent: page.resent,
        origin_updates: page.origin_updates,
        relay_entries: page.relay_entries,
    }
}

/// The reply [`encode_success`] writes for a transcript page, borrowed, so
/// sizing it copies nothing: `{"id", "result": ResponseResult::AgentTranscript}`
/// field for field, its skip rules included.
#[derive(serde::Serialize)]
struct MeasuredReply<'a> {
    id: &'a str,
    result: MeasuredResult<'a>,
}

#[derive(serde::Serialize)]
struct MeasuredResult<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    agent: &'a str,
    pane_id: &'a str,
    session_id: &'a str,
    entries: &'a [crate::api::schema::TranscriptEntry],
    before: Option<&'a str>,
    after: &'a str,
    pending_ask: Option<&'a crate::api::schema::PendingAsk>,
    working: Option<&'a crate::api::schema::TranscriptWorking>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a crate::api::schema::TranscriptModel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<&'a [crate::api::schema::TranscriptPlanItem]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recap: Option<&'a crate::api::schema::TranscriptRecap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subagents: Option<&'a [crate::api::schema::TranscriptSubagent]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reviews: Option<&'a [crate::api::schema::TranscriptReview]>,
    #[serde(skip_serializing_if = "no_ci_checks")]
    ci_checks: &'a [crate::api::schema::TranscriptCiCheck],
    #[serde(skip_serializing_if = "Option::is_none")]
    resent: Option<&'a [String]>,
    #[serde(skip_serializing_if = "no_updates")]
    origin_updates: &'a [crate::api::schema::TranscriptOriginUpdate],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    relay_entries: bool,
}

impl<'a> MeasuredReply<'a> {
    fn new(id: &'a str, agent: &'a str, pane_id: &'a str, page: &'a Page) -> Self {
        Self {
            id,
            result: MeasuredResult {
                kind: "agent_transcript",
                agent,
                pane_id,
                session_id: &page.session_id,
                entries: &page.entries,
                before: page.before.as_deref(),
                after: &page.after,
                pending_ask: page.pending_ask.as_ref(),
                working: page.working.as_ref(),
                model: page.model.as_ref(),
                plan: page.plan.as_deref(),
                recap: page.recap.as_ref(),
                subagents: page.subagents.as_deref(),
                reviews: page.reviews.as_deref(),
                ci_checks: &page.ci_checks,
                resent: page.resent.as_deref(),
                origin_updates: &page.origin_updates,
                relay_entries: page.relay_entries,
            },
        }
    }
}

fn no_updates(updates: &&[crate::api::schema::TranscriptOriginUpdate]) -> bool {
    updates.is_empty()
}

fn no_ci_checks(checks: &&[crate::api::schema::TranscriptCiCheck]) -> bool {
    checks.is_empty()
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::agent_transcript::tests::{text, Fixture};

    /// The sizing reply writes the bytes the sent reply does, with every
    /// optional field present and with each absent.
    #[test]
    fn the_measured_reply_is_the_reply_sent() {
        let mut session = Fixture::new("api-measured-reply");
        session.user("hello");
        session.assistant(vec![text("ok")], "stop");
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
        };
        let request = PageRequest {
            brokered_prompts: Vec::new(),
            before: None,
            after: None,
            limit: None,
            max_bytes: None,
            held_from: None,
            subagent: None,
            review: None,
            topic: None,
            relay_entries: false,
            reply: None,
            guest: false,
        };
        let bare = source.read_page(&request).unwrap();
        let mut full = bare.clone();
        full.before = Some("b".into());
        full.model = Some(serde_json::from_value(json!({"provider": "p", "id": "m"})).unwrap());
        full.plan = Some(vec![serde_json::from_value(
            json!({"text": "t", "done": false}),
        )
        .unwrap()]);
        full.recap = Some(serde_json::from_value(json!({"turn_id": "u", "text": "r"})).unwrap());
        full.subagents = Some(Vec::new());
        full.reviews = Some(vec![serde_json::from_value(json!({
            "run_id": "r", "status": "running", "location": "remote", "requested_ms": 1,
            "has_transcript": true,
        }))
        .unwrap()]);
        full.ci_checks = vec![serde_json::from_value(json!({
            "id": "pr:o/r#1", "kind": "pull_request", "repo": "o/r", "pull_request": 1,
            "status": "running", "passed": 1, "failed": 0, "running": 1, "skipped": 0,
            "total": 2, "updated_ms": 10,
            "jobs": [{"name": "test", "status": "running", "detail": "Archive"}]
        }))
        .unwrap()];
        full.resent = Some(vec!["e".into()]);
        full.origin_updates =
            vec![serde_json::from_value(json!({"id": "e", "origin": "mine"})).unwrap()];
        full.relay_entries = true;
        for page in [bare, full] {
            let sent = encode_success(
                "t".into(),
                transcript_result("omp".into(), "w1:p1".into(), page.clone()),
            );
            assert_eq!(
                serde_json::to_string(&MeasuredReply::new("t", "omp", "w1:p1", &page)).unwrap(),
                sent,
            );
        }
    }

    fn respond(source: &TranscriptSource, after: Option<&str>) -> Value {
        let params = AgentTranscriptParams {
            target: source.agent.clone(),
            before: None,
            after: after.map(str::to_owned),
            limit: None,
            max_bytes: None,
            held_from: None,
            subagent: None,
            review: None,
            topic: None,
            relay_entries: false,
            guest: false,
        };
        serde_json::from_str(&transcript_response("t".into(), source, params)).unwrap()
    }

    /// An `after` reply that owes the most origin updates and delivers an
    /// entry near the federation cap (#664) admits only the updates that fit:
    /// a proxy reading at most `FEDERATION_MAX_RESPONSE_BYTES`, newline
    /// included, takes every reply, and later polls drain the rest.
    #[test]
    fn an_after_reply_admits_only_the_origin_updates_its_federation_room_takes() {
        use crate::agent_transcript::ORIGIN_UPDATE_LIMIT;

        let mut session = Fixture::new("api-origin-room");
        let count = ORIGIN_UPDATE_LIMIT + 100;
        for n in 0..count {
            session.user(&format!("turn {n}"));
            session.assistant(vec![text("ok")], "stop");
        }
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
        };
        // A client holding the whole session: every entry before the newest
        // page owes its (unknown) origin.
        let poll = |after: &str| {
            let params = AgentTranscriptParams {
                after: Some(after.to_owned()),
                held_from: Some(String::new()),
                ..serde_json::from_value(json!({"target": "omp"})).unwrap()
            };
            let line = transcript_response("t".into(), &source, params);
            assert!(
                line.len() < FEDERATION_MAX_RESPONSE_BYTES,
                "{} bytes with the newline",
                line.len() + 1
            );
            serde_json::from_str::<Value>(&line).unwrap()
        };
        let newest = respond(&source, None);
        let held_users = newest["result"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["kind"] == "user")
            .count();
        session.user(&"x".repeat(1000 * 1024));
        session.assistant(vec![text("ok")], "stop");

        let first = poll(newest["result"]["after"].as_str().unwrap());
        assert_eq!(first["result"]["entries"][0]["kind"], "user");
        let admitted = first["result"]["origin_updates"].as_array().unwrap().len();
        assert!(admitted > 0 && admitted < ORIGIN_UPDATE_LIMIT, "{admitted}");
        let mut ids = Vec::new();
        let mut reply = first;
        while let Some(updates) = reply["result"]["origin_updates"].as_array() {
            ids.extend(updates.iter().map(ToString::to_string));
            reply = poll(reply["result"]["after"].as_str().unwrap());
        }
        let sent = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), sent, "each entry once");
        assert_eq!(
            sent,
            count - held_users,
            "every entry before the newest page"
        );
    }

    /// A guest's reply goes to the guest link, never through a federation
    /// proxy, and the guest gate strips private plan blockers from it: a
    /// guest `after` reply admits its owed origin updates though the owner's
    /// reply, blockers included, is past `FEDERATION_MAX_RESPONSE_BYTES`.
    #[test]
    fn a_guest_after_reply_is_not_held_to_the_owners_federation_room() {
        use crate::agent_transcript::tests::call;

        let mut session = Fixture::new("api-guest-origin-room");
        for n in 0..3 {
            session.user(&format!("turn {n}"));
            session.assistant(vec![text("ok")], "stop");
        }
        session.assistant(vec![call("tasks", "todo", None, json!({}))], "toolUse");
        session.result(
            "tasks",
            "todo",
            false,
            json!({"phases": [{"name": "Ship", "tasks": [{
                "content": "Review",
                "status": "blocked",
                "blocker": "x".repeat(FEDERATION_MAX_RESPONSE_BYTES),
            }]}]}),
        );
        session.user("next");
        session.assistant(vec![text("ok")], "stop");
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
        };
        // The newest turn only: the client holds the three turns before it
        // too (`held_from`), whose origins are unknown to it.
        let newest: Value = serde_json::from_str(&transcript_response(
            "t".into(),
            &source,
            serde_json::from_value(json!({"target": "omp", "limit": 1})).unwrap(),
        ))
        .unwrap();
        let after = newest["result"]["after"].as_str().unwrap();
        let poll = |guest: bool| {
            let params = AgentTranscriptParams {
                after: Some(after.to_owned()),
                held_from: Some(String::new()),
                guest,
                ..serde_json::from_value(json!({"target": "omp"})).unwrap()
            };
            let line = transcript_response("t".into(), &source, params);
            serde_json::from_str::<Value>(&line).unwrap()
        };

        let owner = poll(false);
        assert!(
            owner["result"]["origin_updates"].is_null(),
            "the owner's reply has no room left"
        );
        let guest = poll(true);
        assert_eq!(
            guest["result"]["origin_updates"].as_array().map(Vec::len),
            Some(3),
            "{}",
            guest["result"]["origin_updates"]
        );
    }

    #[test]
    fn a_fresh_omp_session_answers_an_empty_page_whose_after_poll_returns_the_first_turn() {
        // omp reports the session file before its first turn creates it (#399).
        let mut session = Fixture::new("api-fresh");
        let header = std::fs::read_to_string(&session.path).unwrap();
        std::fs::remove_file(&session.path).unwrap();
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
        };

        let fresh = respond(&source, None);
        assert_eq!(fresh["result"]["type"], "agent_transcript", "{fresh}");
        assert_eq!(fresh["result"]["entries"], json!([]));
        assert_eq!(fresh["result"]["pending_ask"], Value::Null);
        let after = fresh["result"]["after"].as_str().unwrap();

        session.raw(&header);
        session.user("first");
        session.assistant(vec![text("hello")], "stop");
        let first = respond(&source, Some(after));
        assert_eq!(first["result"]["entries"][0]["kind"], "user", "{first}");
        assert_eq!(first["result"]["entries"][0]["text"], "first");
    }

    #[test]
    fn agy_source_without_open_db_answers_transcript_unsupported() {
        let source = TranscriptSource {
            kind: TranscriptKind::Agy {
                shell_pid: None,
                reported_session_id: None,
                reported_session_path: None,
                direct_path: None,
            },
            agent: "agy".into(),
            pane_id: "w1:p2".into(),
            brokered_prompts: Vec::new(),
        };
        let reply = respond(&source, None);
        assert_eq!(reply["error"]["code"], "transcript_unsupported", "{reply}");
    }

    #[test]
    fn agy_source_with_fixture_db_answers_agent_transcript_entries() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-api-agy-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("conv-fixture-0001.db");
        std::fs::write(&db, include_bytes!("../../agent_transcript/agy_fixture.db")).unwrap();

        let source = TranscriptSource {
            kind: TranscriptKind::Agy {
                shell_pid: None,
                reported_session_id: None,
                reported_session_path: None,
                direct_path: Some(db),
            },
            agent: "agy".into(),
            pane_id: "w1:p2".into(),
            brokered_prompts: Vec::new(),
        };
        let reply = respond(&source, None);
        assert_eq!(reply["result"]["type"], "agent_transcript", "{reply}");
        assert_eq!(reply["result"]["agent"], "agy");
        assert_eq!(reply["result"]["session_id"], "conv-fixture-0001");
        assert_eq!(reply["result"]["entries"][0]["kind"], "user");
        assert_eq!(reply["result"]["entries"][0]["text"], "Hey");
        assert_eq!(reply["result"]["entries"][1]["kind"], "reply");
        assert_eq!(
            reply["result"]["entries"][1]["text"],
            "Hey! How can I help?"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
