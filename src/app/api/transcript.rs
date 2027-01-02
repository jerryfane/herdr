//! `agent.transcript`: resolve the agent's omp session file on the app thread,
//! then read and page it on a worker thread, since a cold index of a long
//! session scans a file of over a hundred megabytes.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use crate::agent_transcript::inline_images::ReplyImage;
use crate::agent_transcript::{self, ImageScope, Page, PageRequest, ReplyLimit};
use crate::api::schema::{
    AgentTranscriptImageParams, AgentTranscriptParams, ErrorBody, Method, Request, ResponseResult,
};
use crate::api::FEDERATION_MAX_RESPONSE_BYTES;
use crate::app::App;

use super::responses::{encode_error, encode_error_body, encode_success};

/// Maximum concurrent `agent.transcript.image` worker threads so a burst of
/// image loads never spawns unbounded OS threads or exhausts memory.
const MAX_INFLIGHT_IMAGE_READS: usize = 16;
static INFLIGHT_IMAGE_READS: AtomicUsize = AtomicUsize::new(0);
/// Those for images on the web, counted by themselves: a slow site must not
/// keep local images away.
static INFLIGHT_WEB_IMAGES: AtomicUsize = AtomicUsize::new(0);
/// How many of these there may be when a guest asks: the rest is the owner's.
const MAX_INFLIGHT_GUEST_WEB_IMAGES: usize = MAX_INFLIGHT_IMAGE_READS / 2;

struct InFlightImageGuard(&'static AtomicUsize);

impl InFlightImageGuard {
    fn try_acquire(inflight: &'static AtomicUsize, most: usize) -> Option<Self> {
        let mut current = inflight.load(Ordering::Acquire);
        loop {
            if current >= most {
                return None;
            }
            match inflight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(inflight)),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for InFlightImageGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn external_format_for_agent(
    agent: crate::detect::Agent,
) -> Option<agent_transcript::external::ExternalFormat> {
    match agent {
        crate::detect::Agent::Claude => Some(agent_transcript::external::ExternalFormat::Claude),
        crate::detect::Agent::Codex => Some(agent_transcript::external::ExternalFormat::Codex),
        _ => None,
    }
}

/// The session file the terminal's report of `session_ref` names, else the
/// reference itself when it is a path.
pub(crate) fn reported_session_path(
    terminal: &crate::terminal::TerminalState,
    source: &str,
    agent: &str,
    session_ref: &crate::agent_resume::AgentSessionRef,
) -> Option<PathBuf> {
    terminal
        .reported_agent_session_path_for(source, agent, session_ref)
        .map(PathBuf::from)
        .or_else(|| {
            (session_ref.kind == crate::agent_resume::AgentSessionRefKind::Path)
                .then(|| PathBuf::from(&session_ref.value))
        })
}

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
    External {
        format: agent_transcript::external::ExternalFormat,
        reported_session_id: Option<String>,
        reported_session_path: Option<PathBuf>,
        config_dirs: Vec<PathBuf>,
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
    /// Active context compaction state reported by the agent hook, if any.
    pub(crate) compacting: Option<crate::api::schema::TranscriptCompacting>,
}

/// Why [`TranscriptSource::read_page`] returned no page.
#[derive(Debug)]
pub(crate) enum TranscriptReadError {
    /// The agy agent has not opened a conversation database yet.
    NoConversation,
    Read(agent_transcript::TranscriptError),
}

impl TranscriptSource {
    fn agy_db_path(
        shell_pid: Option<u32>,
        reported_session_id: Option<&str>,
        reported_session_path: Option<&Path>,
        #[cfg(test)] direct_path: Option<&Path>,
    ) -> Result<PathBuf, TranscriptReadError> {
        #[cfg(test)]
        let db_path = direct_path.map(Path::to_path_buf).or_else(|| {
            agent_transcript::agy::resolve_db_path(
                shell_pid,
                reported_session_id,
                reported_session_path,
            )
        });
        #[cfg(not(test))]
        let db_path = agent_transcript::agy::resolve_db_path(
            shell_pid,
            reported_session_id,
            reported_session_path,
        );
        db_path.ok_or(TranscriptReadError::NoConversation)
    }

    /// Points this source at the omp session file's new place when `/move`
    /// moved it, and returns the old and new path. Disk I/O: worker threads only.
    pub(super) fn follow_moved_omp_file(&mut self) -> Option<(PathBuf, PathBuf)> {
        let TranscriptKind::Omp { path } = &mut self.kind else {
            return None;
        };
        let agent_transcript::omp_path::OmpSessionPathResolution::Relocated(new_path) =
            agent_transcript::omp_path::resolve_omp_session_path(path)
        else {
            return None;
        };
        let old_path = std::mem::replace(path, new_path.clone());
        Some((old_path, new_path))
    }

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
                let path = Self::agy_db_path(
                    *shell_pid,
                    reported_session_id.as_deref(),
                    reported_session_path.as_deref(),
                    #[cfg(test)]
                    direct_path.as_deref(),
                )?;
                agent_transcript::agy::read_page(&path, request).map_err(TranscriptReadError::Read)
            }
            TranscriptKind::External {
                format,
                reported_session_id,
                reported_session_path,
                config_dirs,
            } => {
                let path = agent_transcript::external::resolve_session_path(
                    *format,
                    reported_session_id.as_deref(),
                    reported_session_path.as_deref(),
                    config_dirs,
                )
                .ok_or(TranscriptReadError::NoConversation)?;
                agent_transcript::external::read_page(
                    *format,
                    &path,
                    reported_session_id.as_deref(),
                    request,
                )
                .map_err(TranscriptReadError::Read)
            }
        }
    }

    /// Whether any assistant `reply` entry in this agent's transcript (under
    /// `scope`) explicitly references `image`. Disk I/O: worker thread only.
    pub(crate) fn contains_reply_image(
        &self,
        scope: &ImageScope,
        image: &ReplyImage,
    ) -> Result<bool, TranscriptReadError> {
        match &self.kind {
            TranscriptKind::Omp { path, .. } => {
                agent_transcript::contains_reply_image(path, scope, image)
                    .map_err(TranscriptReadError::Read)
            }
            TranscriptKind::Agy {
                shell_pid,
                reported_session_id,
                reported_session_path,
                #[cfg(test)]
                direct_path,
            } => {
                let path = Self::agy_db_path(
                    *shell_pid,
                    reported_session_id.as_deref(),
                    reported_session_path.as_deref(),
                    #[cfg(test)]
                    direct_path.as_deref(),
                )?;
                agent_transcript::agy::contains_reply_image(&path, scope, image)
                    .map_err(TranscriptReadError::Read)
            }
            TranscriptKind::External {
                format,
                reported_session_id,
                reported_session_path,
                config_dirs,
            } => {
                let path = agent_transcript::external::resolve_session_path(
                    *format,
                    reported_session_id.as_deref(),
                    reported_session_path.as_deref(),
                    config_dirs,
                )
                .ok_or(TranscriptReadError::NoConversation)?;
                agent_transcript::external::contains_reply_image(*format, &path, scope, image)
                    .map_err(TranscriptReadError::Read)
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
            TranscriptKind::External { format, .. } => info
                .name
                .clone()
                .or_else(|| info.agent.clone())
                .unwrap_or_else(|| format.harness_name().into()),
        };
        Ok(TranscriptSource {
            kind,
            agent,
            pane_id: info.pane_id,
            brokered_prompts: terminal.brokered_prompts.delivered(),
            compacting: terminal.reported_compacting.clone(),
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
            match crate::detect::parse_agent_label(agent) {
                Some(crate::detect::Agent::Omp) => {
                    let path = reported_session_path(terminal, source, agent, session_ref)
                        .ok_or("the agent has not reported a session file")?;
                    return Ok(TranscriptKind::Omp { path });
                }
                Some(agent_kind) => {
                    if let Some(format) = external_format_for_agent(agent_kind) {
                        let reported_session_id = (session_ref.kind
                            == crate::agent_resume::AgentSessionRefKind::Id)
                            .then(|| session_ref.value.clone());
                        let reported_session_path =
                            reported_session_path(terminal, source, agent, session_ref);
                        if reported_session_id.is_none() && reported_session_path.is_none() {
                            return Err("the agent has not reported a session");
                        }
                        let config_dirs = self.external_transcript_config_dirs(terminal, format);
                        return Ok(TranscriptKind::External {
                            format,
                            reported_session_id,
                            reported_session_path,
                            config_dirs,
                        });
                    }
                }
                None => {}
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
                    let path = reported_session_path(terminal, source, agent, session_ref);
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
        Err("transcripts are read from omp, agy, claude and codex agents only")
    }

    /// Candidate config-home directories for resolving a Claude Code or Codex
    /// transcript by session id on the worker thread (zero disk I/O here).
    fn external_transcript_config_dirs(
        &self,
        terminal: &crate::terminal::TerminalState,
        format: agent_transcript::external::ExternalFormat,
    ) -> Vec<PathBuf> {
        let account_kind = format.harness_name();
        let default_subdir = format.default_config_subdir();
        let mut dirs = Vec::new();
        let mut push_unique = |path: PathBuf| {
            if !path.as_os_str().is_empty() && !dirs.contains(&path) {
                dirs.push(path);
            }
        };
        if let Some(account_id) = terminal.agent_account.as_deref() {
            if let Some(account) = self
                .loaded_accounts
                .iter()
                .find(|a| a.id == account_id && a.kind == account_kind)
            {
                push_unique(PathBuf::from(&account.config_dir));
            }
        }
        if let Some(env_var) = crate::config::env_var_for_kind(account_kind) {
            for (key, value) in &terminal.pending_launch_env {
                if key == env_var {
                    push_unique(PathBuf::from(value));
                }
            }
            if let Ok(value) = std::env::var(env_var) {
                if !value.trim().is_empty() {
                    push_unique(PathBuf::from(value));
                }
            }
        }
        if let Some(home) = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
        {
            push_unique(home.join(default_subdir));
        }
        for account in &self.loaded_accounts {
            if account.kind == account_kind {
                push_unique(PathBuf::from(&account.config_dir));
            }
        }
        dirs
    }

    fn terminal_id_for_target(&self, target: &str) -> Option<crate::terminal::TerminalId> {
        let resolved = self.resolve_agent_target(target).ok()?;
        self.state
            .workspaces
            .get(resolved.ws_idx)
            .and_then(|workspace| workspace.terminal_id(resolved.pane_id))
            .cloned()
    }

    /// Answers `agent.transcript` and `agent.transcript.image` through
    /// `respond_to` from a worker thread. Returns false for any other method.
    pub(crate) fn handle_deferred_transcript_request(
        &self,
        request: Request,
        respond_to: Sender<String>,
    ) -> bool {
        match request.method {
            Method::AgentTranscript(params) => {
                let id = request.id;
                let terminal_id = self.terminal_id_for_target(&params.target);
                let mut source = match self.agent_transcript_source(&params.target) {
                    Ok(source) => source,
                    Err(error) => {
                        let _ = respond_to.send(encode_error_body(id, error));
                        return true;
                    }
                };
                let reply = respond_to.clone();
                let reply_id = id.clone();
                let event_tx = self.event_tx.clone();
                let spawned =
                    crate::thread_spawn::spawn_named("herdr-agent-transcript", move || {
                        notify_omp_relocation(&mut source, terminal_id.as_ref(), &event_tx);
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
            Method::AgentTranscriptImage(params) => {
                let id = request.id;
                let Some(image) = ReplyImage::parse(&params.path) else {
                    let _ = respond_to.send(encode_error(
                        id,
                        "invalid_params",
                        "path must be a normalized local absolute image path without traversal, \
                         or an https address",
                    ));
                    return true;
                };
                let terminal_id = self.terminal_id_for_target(&params.target);
                let mut source = match self.agent_transcript_source(&params.target) {
                    Ok(source) => source,
                    Err(error) => {
                        let _ = respond_to.send(encode_error_body(id, error));
                        return true;
                    }
                };
                let (inflight, most) = match image {
                    ReplyImage::Local(_) => (&INFLIGHT_IMAGE_READS, MAX_INFLIGHT_IMAGE_READS),
                    ReplyImage::Web(_) if params.guest => {
                        (&INFLIGHT_WEB_IMAGES, MAX_INFLIGHT_GUEST_WEB_IMAGES)
                    }
                    ReplyImage::Web(_) => (&INFLIGHT_WEB_IMAGES, MAX_INFLIGHT_IMAGE_READS),
                };
                let Some(guard) = InFlightImageGuard::try_acquire(inflight, most) else {
                    let _ = respond_to.send(encode_error(
                        id,
                        "busy",
                        "too many transcript image requests in progress; retry shortly",
                    ));
                    return true;
                };
                let reply = respond_to.clone();
                let reply_id = id.clone();
                let event_tx = self.event_tx.clone();
                let spawned =
                    crate::thread_spawn::spawn_named("herdr-transcript-image", move || {
                        let _guard = guard;
                        notify_omp_relocation(&mut source, terminal_id.as_ref(), &event_tx);
                        let _ = reply
                            .send(transcript_image_response(reply_id, &source, params, &image));
                    });
                if let Err(err) = spawned {
                    tracing::warn!(err = %err, "failed to spawn transcript image reader");
                    let _ = respond_to.send(encode_error(
                        id,
                        "image_read_error",
                        format!("could not start the image reader: {err}"),
                    ));
                }
                true
            }
            _ => false,
        }
    }
}

pub(super) fn notify_omp_relocation(
    source: &mut TranscriptSource,
    terminal_id: Option<&crate::terminal::TerminalId>,
    event_tx: &crate::events::AppEventSender,
) {
    let Some((old_path, new_path)) = source.follow_moved_omp_file() else {
        return;
    };
    if let Some(terminal_id) = terminal_id {
        let _ = event_tx.try_send(crate::events::AppEvent::OmpSessionPathRelocated {
            terminal_id: terminal_id.clone(),
            old_path,
            new_path,
        });
    }
}

fn transcript_image_response(
    id: String,
    source: &TranscriptSource,
    params: AgentTranscriptImageParams,
    image: &ReplyImage,
) -> String {
    if let ReplyImage::Web(address) = image {
        if let Err(error) = agent_transcript::web_images::check_address(address) {
            return encode_error_body(id, error);
        }
    }
    let scope = ImageScope {
        topic: params.topic,
        subagent: params.subagent,
        review: params.review,
    };
    let referenced = match source.contains_reply_image(&scope, image) {
        Ok(referenced) => referenced,
        Err(TranscriptReadError::NoConversation) => {
            return encode_error(
                id,
                "transcript_unsupported",
                "the agent has not opened a conversation database",
            );
        }
        Err(TranscriptReadError::Read(error)) => {
            return encode_error(id, error.code(), error.message());
        }
    };
    if !referenced {
        return encode_error(
            id,
            "image_not_referenced",
            "image path is not referenced in an assistant reply of this transcript",
        );
    }
    let normalized_path = match image {
        ReplyImage::Local(path) => path,
        ReplyImage::Web(address) => {
            return match agent_transcript::web_images::respond(
                address,
                params.thumbnail,
                params.offset.unwrap_or(0),
                params.guest,
            ) {
                Ok(result) => encode_success(id, result),
                Err(error) => encode_error_body(id, error),
            };
        }
    };
    let read_path: PathBuf = if params.guest {
        // Guests may fetch any image explicitly referenced in an assistant reply
        // regardless of the agent's working directory. Canonicalize first so the
        // verified target is the exact path read; symlink targets cannot widen
        // access beyond a real image file referenced in a reply because
        // `read_verified_image` / `read_verified_image_chunk` enforces a regular
        // file, size cap, and raster magic bytes.
        match std::fs::canonicalize(normalized_path) {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return encode_error(id, "not_found", "referenced image file was not found");
            }
            Err(err) => {
                return encode_error(
                    id,
                    "image_read_error",
                    format!("failed to resolve referenced image path: {err}"),
                );
            }
        }
    } else {
        normalized_path.clone()
    };
    if let Some(thumb_params) = params.thumbnail {
        let image = match agent_transcript::inline_images::read_verified_image(&read_path) {
            Ok(image) => image,
            Err(error) => return encode_error_body(id, error),
        };
        match agent_transcript::inline_images::build_thumbnail_response(&image, thumb_params) {
            Ok(result) => encode_success(id, result),
            Err(error) => encode_error_body(id, error),
        }
    } else {
        let chunk = match agent_transcript::inline_images::read_verified_image_chunk(
            &read_path,
            params.offset.unwrap_or(0),
        ) {
            Ok(chunk) => chunk,
            Err(error) => return encode_error_body(id, error),
        };
        encode_success(
            id,
            agent_transcript::inline_images::build_chunk_response(chunk),
        )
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
    let is_root_scope =
        params.subagent.is_none() && params.review.is_none() && params.topic.is_none();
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
        compacting: is_root_scope.then(|| source.compacting.clone()).flatten(),
        skip_ci_checks: false,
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
    agent_transcript::remember_gitmoot_message_panes(&pane_id, &page.entries);
    ResponseResult::AgentTranscript {
        agent,
        pane_id,
        session_id: page.session_id,
        entries: page.entries,
        before: page.before,
        after: page.after,
        pending_ask: page.pending_ask,
        working: page.working,
        compacting: page.compacting,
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
    compacting: Option<&'a crate::api::schema::TranscriptCompacting>,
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
                compacting: page.compacting.as_ref(),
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
            compacting: None,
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
            compacting: None,
            skip_ci_checks: false,
        };
        let bare = source.read_page(&request).unwrap();
        let mut full = bare.clone();
        full.before = Some("b".into());
        full.compacting = Some(crate::api::schema::TranscriptCompacting {
            since_ms: 42,
            reason: Some("threshold".into()),
            manual: false,
        });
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
            compacting: None,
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
            compacting: None,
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
            compacting: None,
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
            compacting: None,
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
            compacting: None,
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

    fn test_png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut encoder = png::Encoder::new(&mut buf, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        let pixels = vec![120u8; (width * height * 3) as usize];
        writer.write_image_data(&pixels).unwrap();
        drop(writer);
        buf
    }

    fn image_call(
        source: &TranscriptSource,
        path: &str,
        thumbnail: Option<u32>,
        offset: Option<u64>,
    ) -> Value {
        let image = ReplyImage::parse(path).unwrap();
        let params = AgentTranscriptImageParams {
            target: source.agent.clone(),
            path: path.to_owned(),
            topic: None,
            subagent: None,
            review: None,
            thumbnail: thumbnail.map(|max_px| crate::api::schema::GramThumbnailParams { max_px }),
            offset,
            guest: false,
        };
        serde_json::from_str(&transcript_image_response(
            "img".into(),
            source,
            params,
            &image,
        ))
        .unwrap()
    }

    #[test]
    fn transcript_image_serves_referenced_markdown_and_html_images_and_blocks_others() {
        use base64::Engine as _;

        let dir = std::env::temp_dir().join(format!(
            "herdr-transcript-image-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let md_png = dir.join("shot.png");
        let png_bytes = test_png_bytes(64, 48);
        std::fs::write(&md_png, &png_bytes).unwrap();

        let html_webp = dir.join("anim.webp");
        let webp_bytes = b"RIFF\x10\x00\x00\x00WEBPfakewebpbody".to_vec();
        std::fs::write(&html_webp, &webp_bytes).unwrap();

        // Multi-chunk (> 512 KiB) PNG so we prove chunked transfer & reassembly.
        let big_png = dir.join("big.png");
        let mut big_bytes = test_png_bytes(4, 4);
        big_bytes.extend(vec![0u8; 600 * 1024]);
        std::fs::write(&big_png, &big_bytes).unwrap();

        let user_only_png = dir.join("user-only.png");
        std::fs::write(&user_only_png, &png_bytes).unwrap();

        let fenced_only_png = dir.join("fenced-only.png");
        std::fs::write(&fenced_only_png, &png_bytes).unwrap();

        let secret_txt = dir.join("not-image.png");
        std::fs::write(&secret_txt, b"plain secret text").unwrap();

        let missing_png = dir.join("deleted.png");

        let mut session = Fixture::new("api-transcript-images");
        // User turn references user_only_png — MUST NOT authorize it!
        session.user(&format!("Look at ![user]({})", user_only_png.display()));
        session.assistant(
            vec![text(&format!(
                "Here are the shots:\n![Main]({})\n<img src=\"{}\" alt=\"webp\">\n![Big](file://{})\n![Fake]({})\n![Gone]({})\n```md\n![Code]({})\n```",
                md_png.display(),
                html_webp.display(),
                big_png.display(),
                secret_txt.display(),
                missing_png.display(),
                fenced_only_png.display(),
            ))],
            "stop",
        );

        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };

        // 1. Thumbnail for Markdown PNG
        let thumb = image_call(&source, md_png.to_str().unwrap(), Some(32), None);
        assert_eq!(
            thumb["result"]["type"], "transcript_image_thumbnail",
            "{thumb}"
        );
        assert_eq!(thumb["result"]["name"], "shot.png");
        assert_eq!(thumb["result"]["mime"], "image/png");
        assert_eq!(thumb["result"]["size"], png_bytes.len() as u64);
        assert_eq!(thumb["result"]["width"], 32);
        assert_eq!(thumb["result"]["height"], 24);
        let decoded_thumb = base64::engine::general_purpose::STANDARD
            .decode(thumb["result"]["data_base64"].as_str().unwrap())
            .unwrap();
        assert!(decoded_thumb.starts_with(&[0xFF, 0xD8, 0xFF]));

        // 2. HTML <img src> WebP: thumbnail_unavailable, chunk succeeds
        let webp_thumb = image_call(&source, html_webp.to_str().unwrap(), Some(256), None);
        assert_eq!(
            webp_thumb["error"]["code"], "thumbnail_unavailable",
            "{webp_thumb}"
        );
        let webp_chunk = image_call(&source, html_webp.to_str().unwrap(), None, Some(0));
        assert_eq!(
            webp_chunk["result"]["type"], "transcript_image_chunk",
            "{webp_chunk}"
        );
        assert_eq!(webp_chunk["result"]["mime"], "image/webp");
        let decoded_webp = base64::engine::general_purpose::STANDARD
            .decode(webp_chunk["result"]["data_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded_webp, webp_bytes);

        // 3. Multi-chunk (> 512 KiB) reassembly via file:// URI
        let mut assembled = Vec::new();
        let mut offset = 0u64;
        let mut expected_sha = String::new();
        let file_uri = format!("file://{}", big_png.display());
        loop {
            let chunk = image_call(&source, &file_uri, None, Some(offset));
            assert_eq!(chunk["result"]["type"], "transcript_image_chunk", "{chunk}");
            assert!(
                chunk.to_string().len() < FEDERATION_MAX_RESPONSE_BYTES,
                "chunk must fit inside FEDERATION_MAX_RESPONSE_BYTES"
            );
            let sha = chunk["result"]["sha256"].as_str().unwrap().to_owned();
            if expected_sha.is_empty() {
                expected_sha = sha;
            } else {
                assert_eq!(sha, expected_sha);
            }
            let part = base64::engine::general_purpose::STANDARD
                .decode(chunk["result"]["data_base64"].as_str().unwrap())
                .unwrap();
            if part.is_empty() {
                break;
            }
            assembled.extend_from_slice(&part);
            offset += part.len() as u64;
        }
        assert_eq!(assembled, big_bytes);

        // Offset past EOF returns invalid_params
        let oob = image_call(&source, &file_uri, None, Some(big_bytes.len() as u64 + 1));
        assert_eq!(oob["error"]["code"], "invalid_params", "{oob}");

        // 4. Security boundaries: user-only, fenced-code-only, fake image, missing file
        let user_err = image_call(&source, user_only_png.to_str().unwrap(), Some(128), None);
        assert_eq!(
            user_err["error"]["code"], "image_not_referenced",
            "{user_err}"
        );

        let fenced_err = image_call(&source, fenced_only_png.to_str().unwrap(), Some(128), None);
        assert_eq!(
            fenced_err["error"]["code"], "image_not_referenced",
            "{fenced_err}"
        );

        let fake_err = image_call(&source, secret_txt.to_str().unwrap(), None, Some(0));
        assert_eq!(fake_err["error"]["code"], "invalid_image", "{fake_err}");

        let gone_err = image_call(&source, missing_png.to_str().unwrap(), None, Some(0));
        assert_eq!(gone_err["error"]["code"], "not_found", "{gone_err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transcript_image_serves_a_web_image_of_a_reply_like_a_local_one() {
        use base64::Engine as _;

        // The address is fetched already, so none of this asks the network.
        let shown = "https://pictures.example/api-shot?size=1&kind=png";
        let prompted = "https://pictures.example/api-prompted.png";
        let coded = "https://pictures.example/api-coded.png";
        let mut png = test_png_bytes(64, 48);
        png.extend(vec![7u8; 600 * 1024]);
        for address in [shown, prompted, coded] {
            agent_transcript::web_images::keep_for_test(address, png.clone());
        }

        let mut session = Fixture::new("api-transcript-web-images");
        session.user(&format!("Look at ![user]({prompted})"));
        session.assistant(
            vec![text(&format!(
                "![Shot](https://pictures.example/api-shot?size=1&amp;kind=png) `![Code]({coded})` \
                 ![Local](https://localhost/a.png) ![User](https://me:pw@pictures.example/a.png)"
            ))],
            "stop",
        );
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };

        let thumb = image_call(&source, shown, Some(32), None);
        assert_eq!(
            thumb["result"]["type"], "transcript_image_thumbnail",
            "{thumb}"
        );
        assert_eq!(thumb["result"]["name"], "image.png");
        assert_eq!(thumb["result"]["mime"], "image/png");
        assert_eq!(thumb["result"]["size"], png.len());
        assert_eq!(thumb["result"]["width"], 32);
        assert_eq!(thumb["result"]["height"], 24);

        let mut assembled = Vec::new();
        for _ in 0..3 {
            let chunk = image_call(&source, shown, None, Some(assembled.len() as u64));
            assert_eq!(chunk["result"]["type"], "transcript_image_chunk", "{chunk}");
            assert_eq!(chunk["result"]["offset"], assembled.len());
            assert_eq!(chunk["result"]["size"], png.len());
            assert_eq!(chunk["result"]["sha256"], thumb["result"]["sha256"]);
            assembled.extend(
                base64::engine::general_purpose::STANDARD
                    .decode(chunk["result"]["data_base64"].as_str().unwrap())
                    .unwrap(),
            );
        }
        assert_eq!(assembled, png);
        let past = image_call(&source, shown, None, Some(png.len() as u64 + 1));
        assert_eq!(past["error"]["code"], "invalid_params", "{past}");

        for (address, code) in [
            (prompted, "image_not_referenced"),
            (coded, "image_not_referenced"),
            ("https://pictures.example/other.png", "image_not_referenced"),
            ("https://localhost/a.png", "image_address_not_allowed"),
            (
                "https://me:pw@pictures.example/a.png",
                "image_address_not_allowed",
            ),
        ] {
            let refused = image_call(&source, address, None, None);
            assert_eq!(refused["error"]["code"], code, "{address}: {refused}");
        }
    }

    #[test]
    fn agy_transcript_image_authorizes_planner_reply_only() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-agy-image-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ok_png = dir.join("agy-shot.png");
        let user_png = dir.join("user-shot.png");
        let bytes = test_png_bytes(16, 16);
        std::fs::write(&ok_png, &bytes).unwrap();
        std::fs::write(&user_png, &bytes).unwrap();

        let db = dir.join("conv-img-0001.db");
        agent_transcript::agy::write_test_reply_db(
            &db,
            "conv-img-0001",
            &format!("Check ![user]({})", user_png.display()),
            &format!("Done! ![Result]({})", ok_png.display()),
        );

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
            compacting: None,
        };

        let ok = image_call(&source, ok_png.to_str().unwrap(), None, Some(0));
        assert_eq!(ok["result"]["type"], "transcript_image_chunk", "{ok}");
        assert_eq!(ok["result"]["name"], "agy-shot.png");

        let denied = image_call(&source, user_png.to_str().unwrap(), None, Some(0));
        assert_eq!(denied["error"]["code"], "image_not_referenced", "{denied}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_transcript_image_serves_referenced_images_outside_cwd_and_rejects_unreferenced_or_non_images(
    ) {
        let base = std::env::temp_dir().join(format!(
            "herdr-guest-cwd-image-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work_dir = base.join("work");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let png_bytes = test_png_bytes(8, 8);
        let inside_png = work_dir.join("inside.png");
        let outside_png = outside_dir.join("outside.png");
        let unreferenced_png = outside_dir.join("unreferenced.png");
        let non_image_txt = outside_dir.join("secret.txt");
        let missing_png = outside_dir.join("missing.png");
        std::fs::write(&inside_png, &png_bytes).unwrap();
        std::fs::write(&outside_png, &png_bytes).unwrap();
        std::fs::write(&unreferenced_png, &png_bytes).unwrap();
        std::fs::write(&non_image_txt, b"not a raster image").unwrap();

        #[cfg(unix)]
        let (image_link, non_image_link) = {
            let img_link = work_dir.join("outside-link.png");
            std::os::unix::fs::symlink(&outside_png, &img_link).unwrap();
            let txt_link = work_dir.join("secret-link.png");
            std::os::unix::fs::symlink(&non_image_txt, &txt_link).unwrap();
            (img_link, txt_link)
        };

        let mut session = Fixture::new("api-guest-cwd");
        #[cfg(unix)]
        session.assistant(
            vec![text(&format!(
                "![in]({}) ![out]({}) ![sym]({}) ![txt]({}) ![txtsym]({}) ![gone]({})",
                inside_png.display(),
                outside_png.display(),
                image_link.display(),
                non_image_txt.display(),
                non_image_link.display(),
                missing_png.display(),
            ))],
            "stop",
        );
        #[cfg(not(unix))]
        session.assistant(
            vec![text(&format!(
                "![in]({}) ![out]({}) ![txt]({}) ![gone]({})",
                inside_png.display(),
                outside_png.display(),
                non_image_txt.display(),
                missing_png.display(),
            ))],
            "stop",
        );

        let call = |path: &Path, guest: bool| -> Value {
            let source = TranscriptSource {
                kind: TranscriptKind::Omp {
                    path: session.path.clone(),
                },
                agent: "omp".into(),
                pane_id: "w1:p1".into(),
                brokered_prompts: Vec::new(),
                compacting: None,
            };
            let image = ReplyImage::parse(path.to_str().unwrap()).unwrap();
            let params = AgentTranscriptImageParams {
                target: "omp".into(),
                path: path.to_str().unwrap().to_owned(),
                topic: None,
                subagent: None,
                review: None,
                thumbnail: None,
                offset: Some(0),
                guest,
            };
            serde_json::from_str(&transcript_image_response(
                "g".into(),
                &source,
                params,
                &image,
            ))
            .unwrap()
        };

        // Referenced images inside cwd, outside cwd, and via symlink to a real image succeed for
        // guests without requiring an active agent working directory.
        assert_eq!(
            call(&inside_png, true)["result"]["type"],
            "transcript_image_chunk"
        );
        assert_eq!(
            call(&outside_png, true)["result"]["type"],
            "transcript_image_chunk"
        );
        #[cfg(unix)]
        assert_eq!(
            call(&image_link, true)["result"]["type"],
            "transcript_image_chunk"
        );

        // Unreferenced image, non-image files (direct or symlinked), and missing files are refused.
        assert_eq!(
            call(&unreferenced_png, true)["error"]["code"],
            "image_not_referenced"
        );
        assert_eq!(call(&non_image_txt, true)["error"]["code"], "invalid_image");
        #[cfg(unix)]
        assert_eq!(
            call(&non_image_link, true)["error"]["code"],
            "invalid_image"
        );
        assert_eq!(call(&missing_png, true)["error"]["code"], "not_found");

        // Owner (`guest: false`) remains unrestricted by cwd.
        assert_eq!(
            call(&outside_png, false)["result"]["type"],
            "transcript_image_chunk"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn transcript_response_carries_compacting_when_active() {
        let mut session = Fixture::new("api-compacting");
        session.user("hello");
        session.assistant(vec![text("ok")], "stop");
        let compacting = crate::api::schema::TranscriptCompacting {
            since_ms: 1_700_000_000_000,
            reason: Some("threshold".into()),
            manual: false,
        };
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w1:p1".into(),
            brokered_prompts: Vec::new(),
            compacting: Some(compacting),
        };
        let root = respond(&source, None);
        assert_eq!(
            root["result"]["compacting"],
            json!({
                "since_ms": 1_700_000_000_000u64,
                "reason": "threshold",
                "manual": false,
            })
        );

        let cleared = TranscriptSource {
            compacting: None,
            ..source
        };
        let root_cleared = respond(&cleared, None);
        assert!(root_cleared["result"].get("compacting").is_none());
    }

    #[test]
    fn transcript_response_records_gitmoot_note_message_panes() {
        let mut session = Fixture::new("api-gitmoot-note-pane");
        session.user("watch the inbox");
        session.assistant(vec![text("ok")], "stop");
        session.note(
            "gitmoot-inbox",
            "jarvis asked: ping\n\nMessage ID: 987654321012.",
            true,
            json!({"source": "gitmoot", "messageIds": ["987654321012", "987654321013"]}),
        );
        let source = TranscriptSource {
            kind: TranscriptKind::Omp {
                path: session.path.clone(),
            },
            agent: "omp".into(),
            pane_id: "w6536a4e5b44342:p9Z".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };
        let root = respond(&source, None);
        assert_eq!(root["result"]["pane_id"], "w6536a4e5b44342:p9Z");
        assert_eq!(
            agent_transcript::gitmoot_message_pane_for_test("987654321012").as_deref(),
            Some("w6536a4e5b44342:p9Z")
        );
        assert_eq!(
            agent_transcript::gitmoot_message_pane_for_test("987654321013").as_deref(),
            Some("w6536a4e5b44342:p9Z")
        );
    }

    #[test]
    fn claude_and_codex_sources_serve_transcripts_and_refuse_wrong_session() {
        use std::io::Write as _;

        let base =
            std::env::temp_dir().join(format!("herdr-api-ext-transcript-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let claude_path = base.join("claude-s1.jsonl");
        {
            let mut f = std::fs::File::create(&claude_path).unwrap();
            writeln!(
                f,
                "{}",
                json!({
                    "type": "user", "uuid": "u1", "parentUuid": null, "sessionId": "claude-s1",
                    "timestamp": "2026-12-27T10:00:00.000Z",
                    "message": {"role": "user", "content": "hi claude"}
                })
            )
            .unwrap();
            writeln!(
                f,
                "{}",
                json!({
                    "type": "assistant", "uuid": "a1", "parentUuid": "u1", "sessionId": "claude-s1",
                    "timestamp": "2026-12-27T10:00:01.000Z",
                    "message": {"role": "assistant", "model": "claude-sonnet-4-6", "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "hello from claude"}]}
                })
            )
            .unwrap();
        }

        let ok_claude = TranscriptSource {
            kind: TranscriptKind::External {
                format: agent_transcript::external::ExternalFormat::Claude,
                reported_session_id: Some("claude-s1".into()),
                reported_session_path: Some(claude_path.clone()),
                config_dirs: Vec::new(),
            },
            agent: "claude".into(),
            pane_id: "w1:p2".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };
        let reply = respond(&ok_claude, None);
        assert_eq!(reply["result"]["session_id"], "claude-s1");
        assert_eq!(reply["result"]["entries"][0]["text"], "hi claude");
        assert_eq!(reply["result"]["entries"][1]["text"], "hello from claude");

        let wrong_claude = TranscriptSource {
            kind: TranscriptKind::External {
                format: agent_transcript::external::ExternalFormat::Claude,
                reported_session_id: Some("different-session".into()),
                reported_session_path: Some(claude_path),
                config_dirs: Vec::new(),
            },
            agent: "claude".into(),
            pane_id: "w1:p2".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };
        let err = respond(&wrong_claude, None);
        assert_eq!(err["error"]["code"], "transcript_unsupported");

        let codex_path = base.join("rollout-2026-12-27-codex-s1.jsonl");
        {
            let mut f = std::fs::File::create(&codex_path).unwrap();
            writeln!(
                f,
                "{}",
                json!({"type": "session_meta", "timestamp": "2026-12-27T10:00:00.000Z", "payload": {"id": "codex-s1"}})
            )
            .unwrap();
            writeln!(
                f,
                "{}",
                json!({
                    "type": "event_msg", "timestamp": "2026-12-27T10:00:01.000Z",
                    "payload": {"type": "item_completed", "item": {"type": "UserMessage", "id": "um1", "content": [{"type": "text", "text": "hi codex"}]}}
                })
            )
            .unwrap();
            writeln!(
                f,
                "{}",
                json!({
                    "type": "response_item", "timestamp": "2026-12-27T10:00:02.000Z",
                    "payload": {"type": "message", "id": "am1", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "hello from codex"}]}
                })
            )
            .unwrap();
        }

        let ok_codex = TranscriptSource {
            kind: TranscriptKind::External {
                format: agent_transcript::external::ExternalFormat::Codex,
                reported_session_id: Some("codex-s1".into()),
                reported_session_path: Some(codex_path.clone()),
                config_dirs: Vec::new(),
            },
            agent: "codex".into(),
            pane_id: "w1:p3".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };
        let reply = respond(&ok_codex, None);
        assert_eq!(reply["result"]["session_id"], "codex-s1");
        assert_eq!(reply["result"]["entries"][0]["text"], "hi codex");
        assert_eq!(reply["result"]["entries"][1]["text"], "hello from codex");

        let wrong_codex = TranscriptSource {
            kind: TranscriptKind::External {
                format: agent_transcript::external::ExternalFormat::Codex,
                reported_session_id: Some("other-codex".into()),
                reported_session_path: Some(codex_path),
                config_dirs: Vec::new(),
            },
            agent: "codex".into(),
            pane_id: "w1:p3".into(),
            brokered_prompts: Vec::new(),
            compacting: None,
        };
        let err = respond(&wrong_codex, None);
        assert_eq!(err["error"]["code"], "transcript_unsupported");

        let _ = std::fs::remove_dir_all(&base);
    }

    fn test_omp_app() -> (App, crate::terminal::TerminalId, String) {
        let (_api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new(
            &crate::config::Config::default(),
            crate::app::AppPolicy::TEST,
            None,
            api_rx,
            crate::api::EventHub::default(),
        );
        app.state.workspaces = vec![crate::workspace::Workspace::test_new("omp-test")];
        app.state.ensure_test_terminals();
        app.state.active = Some(0);
        app.state.selected = 0;
        let pane_id = app.state.workspaces[0].tabs[0].root_pane;
        let terminal_id = app.state.workspaces[0].tabs[0].panes[&pane_id]
            .attached_terminal_id
            .clone();
        let terminal = app
            .state
            .terminals
            .get_mut(&terminal_id)
            .expect("test terminal");
        terminal.set_agent_name("worker".into());
        terminal.set_detected_state(
            Some(crate::detect::Agent::Omp),
            crate::detect::AgentState::Idle,
        );
        let public_pane = app.public_pane_id(0, pane_id).expect("public pane id");
        (app, terminal_id, public_pane)
    }

    fn report_omp_session(app: &mut App, pane_id: &str, path: &Path, seq: u64, start_source: &str) {
        let reply: Value = serde_json::from_str(&app.handle_api_request(Request {
            id: format!("sess-{seq}"),
            method: Method::PaneReportAgentSession(
                crate::api::schema::PaneReportAgentSessionParams {
                    pane_id: pane_id.into(),
                    source: "herdr:omp".into(),
                    agent: "omp".into(),
                    seq: Some(seq),
                    agent_session_id: None,
                    agent_session_path: Some(path.display().to_string()),
                    agent_session_cursor: None,
                    agent_process_pid: None,
                    session_start_source: Some(start_source.into()),
                    resume_argv: None,
                },
            ),
        }))
        .expect("session report json");
        assert!(
            reply.get("error").is_none(),
            "session report error: {reply}"
        );
    }

    fn report_omp_state(
        app: &mut App,
        pane_id: &str,
        path: &Path,
        seq: u64,
        state: crate::api::schema::PaneAgentState,
        background_jobs: Option<u32>,
    ) {
        let reply: Value = serde_json::from_str(&app.handle_api_request(Request {
            id: format!("state-{seq}"),
            method: Method::PaneReportAgent(crate::api::schema::PaneReportAgentParams {
                pane_id: pane_id.into(),
                source: "herdr:omp".into(),
                agent: "omp".into(),
                state,
                message: None,
                seq: Some(seq),
                agent_session_id: None,
                agent_session_path: Some(path.display().to_string()),
                agent_session_cursor: None,
                agent_process_pid: None,
                resume_argv: None,
                background_jobs,
                compacting: None,
                stop_reason: None,
                provider_wait: None,
                setup_required: None,
                provider_reset_unix_ms: None,
                heartbeat: false,
            }),
        }))
        .expect("state report json");
        assert!(reply.get("error").is_none(), "state report error: {reply}");
    }

    fn fetch_transcript_through_server(app: &App, target: &str) -> Value {
        let (tx, rx) = std::sync::mpsc::channel();
        let handled = app.handle_deferred_transcript_request(
            Request {
                id: "tr-1".into(),
                method: Method::AgentTranscript(AgentTranscriptParams {
                    target: target.into(),
                    before: None,
                    after: None,
                    limit: None,
                    subagent: None,
                    review: None,
                    topic: None,
                    max_bytes: None,
                    held_from: None,
                    relay_entries: false,
                    guest: false,
                }),
            },
            tx,
        );
        assert!(handled, "agent.transcript must be handled");
        let raw = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("transcript worker reply");
        serde_json::from_str(&raw).expect("valid transcript json")
    }

    #[test]
    fn omp_refused_and_too_long_first_prompt_without_file_return_empty_page() {
        let base = std::env::temp_dir().join(format!(
            "herdr-omp-no-file-yet-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sessions_dir = base.join("sessions").join("--tmp-proj--");
        std::fs::create_dir_all(&sessions_dir).unwrap();

        let (mut app, _terminal_id, pane_id) = test_omp_app();

        // Case 1: Refused first prompt -> omp reports session, working, idle, no file created.
        let refused_path = sessions_dir.join("2026-12-28T01-00-00-000Z_sess-refused.jsonl");
        report_omp_session(&mut app, &pane_id, &refused_path, 1, "startup");
        report_omp_state(
            &mut app,
            &pane_id,
            &refused_path,
            2,
            crate::api::schema::PaneAgentState::Working,
            None,
        );
        report_omp_state(
            &mut app,
            &pane_id,
            &refused_path,
            3,
            crate::api::schema::PaneAgentState::Idle,
            None,
        );

        let reply = fetch_transcript_through_server(&app, &pane_id);
        assert!(
            reply.get("error").is_none(),
            "refused first prompt with no file must return empty page, got: {reply}"
        );
        assert_eq!(reply["result"]["entries"], json!([]));
        assert_eq!(reply["result"]["session_id"], "sess-refused");

        // Case 2: Too-long first prompt -> omp reports session, multiple working reports, idle, no file created.
        let too_long_path = sessions_dir.join("2026-12-28T01-01-00-000Z_sess-toolong.jsonl");
        report_omp_session(&mut app, &pane_id, &too_long_path, 4, "new");
        report_omp_state(
            &mut app,
            &pane_id,
            &too_long_path,
            5,
            crate::api::schema::PaneAgentState::Working,
            None,
        );
        report_omp_state(
            &mut app,
            &pane_id,
            &too_long_path,
            6,
            crate::api::schema::PaneAgentState::Working,
            None,
        );
        report_omp_state(
            &mut app,
            &pane_id,
            &too_long_path,
            7,
            crate::api::schema::PaneAgentState::Working,
            None,
        );
        report_omp_state(
            &mut app,
            &pane_id,
            &too_long_path,
            8,
            crate::api::schema::PaneAgentState::Idle,
            None,
        );

        let reply2 = fetch_transcript_through_server(&app, &pane_id);
        assert!(
            reply2.get("error").is_none(),
            "too-long first prompt with no file must return empty page, got: {reply2}"
        );
        assert_eq!(reply2["result"]["entries"], json!([]));
        assert_eq!(reply2["result"]["session_id"], "sess-toolong");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn omp_old_path_report_after_relocation_keeps_background_jobs_while_other_session_is_rejected()
    {
        let base = std::env::temp_dir().join(format!(
            "herdr-omp-reloc-report-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let old_path = base
            .join("sessions")
            .join("--tmp-old--")
            .join("2026-12-28T01-00-00-000Z_sess-move.jsonl");
        let new_path = base
            .join("sessions")
            .join("--tmp-new--")
            .join("2026-12-28T01-00-00-000Z_sess-move.jsonl");
        let other_path = base
            .join("sessions")
            .join("--tmp-other--")
            .join("2026-12-28T01-05-00-000Z_sess-different.jsonl");

        let (mut app, terminal_id, pane_id) = test_omp_app();
        report_omp_session(&mut app, &pane_id, &old_path, 1, "startup");
        report_omp_state(
            &mut app,
            &pane_id,
            &old_path,
            2,
            crate::api::schema::PaneAgentState::Idle,
            Some(1),
        );
        assert_eq!(
            app.state.terminals[&terminal_id].reported_background_jobs,
            Some(1)
        );

        // Server adopts the moved path after /move.
        app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::OmpSessionPathRelocated {
                terminal_id: terminal_id.clone(),
                old_path: old_path.clone(),
                new_path: new_path.clone(),
            },
        );
        let (_, _, relocated_ref) = app.state.terminals[&terminal_id]
            .current_session()
            .expect("active session after relocation");
        assert_eq!(
            relocated_ref.value,
            new_path.display().to_string(),
            "relocation event must update active session to new_path"
        );

        // omp's refreshJobs still names old_path until its next agent_start: must be accepted
        // as the same session so background job count updates and session stays on new_path.
        report_omp_state(
            &mut app,
            &pane_id,
            &old_path,
            3,
            crate::api::schema::PaneAgentState::Idle,
            Some(2),
        );
        assert_eq!(
            app.state.terminals[&terminal_id].reported_background_jobs,
            Some(2),
            "old-path report after relocation must keep background job count"
        );
        let (_, _, active_ref) = app.state.terminals[&terminal_id]
            .current_session()
            .expect("active session");
        assert_eq!(
            active_ref.value,
            new_path.display().to_string(),
            "adopted new_path must not revert to old_path"
        );

        // A genuinely different session must still be rejected.
        report_omp_state(
            &mut app,
            &pane_id,
            &other_path,
            4,
            crate::api::schema::PaneAgentState::Working,
            Some(9),
        );
        assert_eq!(
            app.state.terminals[&terminal_id].reported_background_jobs,
            Some(2),
            "different session report must be ignored"
        );
        assert_eq!(
            app.state.terminals[&terminal_id].state,
            crate::detect::AgentState::Idle
        );
    }

    #[test]
    fn omp_move_there_and_back_keeps_the_session_at_its_current_path() {
        let dir = std::env::temp_dir().join(format!(
            "herdr-omp-move-back-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let dir_a = dir.join("sessions").join("--tmp-a--");
        let dir_b = dir.join("sessions").join("--tmp-b--");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let file_name = "2026-12-28T02-00-00-000Z_sess-roundtrip.jsonl";
        let path_a = dir_a.join(file_name);
        let path_b = dir_b.join(file_name);
        std::fs::write(
            &path_a,
            "{\"type\":\"session\",\"id\":\"sess-roundtrip\"}\n",
        )
        .unwrap();

        let (mut app, terminal_id, pane_id) = test_omp_app();
        report_omp_session(&mut app, &pane_id, &path_a, 1, "startup");
        report_omp_state(
            &mut app,
            &pane_id,
            &path_a,
            2,
            crate::api::schema::PaneAgentState::Idle,
            None,
        );

        // /move A -> B while a client reads the transcript, so the server adopts B.
        std::fs::rename(&path_a, &path_b).unwrap();
        app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::OmpSessionPathRelocated {
                terminal_id: terminal_id.clone(),
                old_path: path_a.clone(),
                new_path: path_b.clone(),
            },
        );
        let (_, _, active_b) = app.state.terminals[&terminal_id]
            .current_session()
            .expect("active session after move A -> B");
        assert_eq!(active_b.value, path_b.display().to_string());

        // /move B -> A back to original folder, then omp's agent_start sends
        // reportSession() (default session_start_source "startup") naming A.
        std::fs::rename(&path_b, &path_a).unwrap();
        report_omp_session(&mut app, &pane_id, &path_a, 3, "startup");
        report_omp_state(
            &mut app,
            &pane_id,
            &path_a,
            4,
            crate::api::schema::PaneAgentState::Working,
            None,
        );
        let (_, _, active_a) = app.state.terminals[&terminal_id]
            .current_session()
            .expect("active session after move back B -> A");
        assert_eq!(
            active_a.value,
            path_a.display().to_string(),
            "fresh report for existing path A must not be rewritten to missing path B"
        );
        assert!(
            std::path::Path::new(&active_a.value).is_file(),
            "active session path must exist on disk"
        );

        // Also test moving A -> B and back B -> A via relocation events: a late
        // report still naming B must not bring back the path that is gone.
        std::fs::rename(&path_a, &path_b).unwrap();
        app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::OmpSessionPathRelocated {
                terminal_id: terminal_id.clone(),
                old_path: path_a.clone(),
                new_path: path_b.clone(),
            },
        );
        std::fs::rename(&path_b, &path_a).unwrap();
        app.handle_internal_event_with_render_impact(
            crate::events::AppEvent::OmpSessionPathRelocated {
                terminal_id: terminal_id.clone(),
                old_path: path_b.clone(),
                new_path: path_a.clone(),
            },
        );
        let (_, _, active_back) = app.state.terminals[&terminal_id]
            .current_session()
            .expect("active session after relocation back to A");
        assert_eq!(active_back.value, path_a.display().to_string());
        report_omp_session(&mut app, &pane_id, &path_b, 5, "startup");
        report_omp_state(
            &mut app,
            &pane_id,
            &path_b,
            6,
            crate::api::schema::PaneAgentState::Idle,
            None,
        );
        let (_, _, after_late_report) = app.state.terminals[&terminal_id]
            .current_session()
            .expect("active session after a late report naming B");
        assert_eq!(after_late_report.value, path_a.display().to_string());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
