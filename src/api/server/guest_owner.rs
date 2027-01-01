//! Owner-only `guest.*` RPCs, and saved-machine routing for owner-only
//! `prompt_log.*`. Federation peers never reach this (the method table denies
//! every `guest.*` and `prompt_log.*`) and guests never reach it (their gate
//! is an allowlist). A `machine` alias routes the call to that saved SSH
//! machine; a `prompt_log.*` call without one goes on to the app dispatch.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use super::{
    api_method_name, error_response_json, federation_identity_unverified_error,
    proxy_federated_response, stale_peer_generation_response, write_text_line_allow_disconnect,
};
use super::{log_api_response_completed, ApiRequestSender};
use crate::api::client::ConnectionTarget;
use crate::api::federation_manager::PeerRoute;
use crate::api::schema::{ErrorResponse, Method, Request};
use crate::api::transport::ApiStream;

pub(super) fn maybe_handle(
    stream: &mut ApiStream,
    request: &mut Request,
    peers: &HashMap<String, PeerRoute>,
    api_tx: &ApiRequestSender,
    running: &Arc<AtomicBool>,
    changes_ui: bool,
) -> Option<std::io::Result<()>> {
    let machine = match &mut request.method {
        Method::GuestInviteCreate(params) => params.machine.take(),
        Method::GuestList(params) => params.machine.take(),
        Method::GuestRevoke(params) => params.machine.take(),
        Method::GuestUpdate(params) => params.machine.take(),
        Method::GuestRemoveDevice(params) => params.machine.take(),
        Method::GuestAudit(params) => params.machine.take(),
        Method::McpGrantCreate(params) => params.machine.take(),
        Method::McpGrantUpdate(params) => params.machine.take(),
        Method::McpGrantList(params) => params.machine.take(),
        Method::McpGrantRevoke(params) => params.machine.take(),
        Method::PromptLogList(params) => Some(params.machine.take()?),
        Method::PromptLogMarkRead(params) => Some(params.machine.take()?),
        _ => return None,
    };
    let method = api_method_name(&request.method);
    let response = match machine {
        Some(alias) => route_to_saved_machine(&alias, request, peers, running),
        None => handle_local(request, api_tx),
    };
    let result = write_text_line_allow_disconnect(stream, &response);
    match &result {
        Ok(()) => log_api_response_completed(&request.id, method, &response, changes_ui),
        Err(err) => crate::logging::api_request_failed(&request.id, method, &err.to_string()),
    }
    Some(result)
}

/// Forward to a saved SSH machine through its bridge. Explicit TCP peers are
/// not owner channels, so they are refused.
fn route_to_saved_machine(
    alias: &str,
    request: &Request,
    peers: &HashMap<String, PeerRoute>,
    running: &Arc<AtomicBool>,
) -> String {
    let Some(route) = peers
        .get(alias)
        .filter(|route| matches!(route.target(), ConnectionTarget::SocketPath(_)))
    else {
        return error_response_json(
            request.id.clone(),
            "machine_not_found",
            format!("no saved SSH machine named {alias:?} is connected"),
        );
    };
    route.want_bridge();
    if !route.identity_validated() {
        return serde_json::to_string(&federation_identity_unverified_error(
            request.id.clone(),
            alias,
        ))
        .unwrap_or_default();
    }
    let is_prompt_log = matches!(
        &request.method,
        Method::PromptLogList(_) | Method::PromptLogMarkRead(_)
    );
    if is_prompt_log && route.prompt_log_known_unsupported() {
        return error_response_json(
            request.id.clone(),
            "unsupported",
            format!("machine {alias} does not serve prompt history"),
        );
    }
    let stamp = route.stamp();
    let response = proxy_federated_response(route, &stamp, request, running);
    if route.is_current(&stamp) {
        if is_prompt_log {
            unknown_prompt_log_as_unsupported(alias, route, &stamp, response)
        } else {
            response
        }
    } else {
        stale_peer_generation_response(request.id.clone(), &stamp)
    }
}

/// A peer older than `prompt_log.*` cannot parse the request and answers
/// `invalid_request`. Translate that to `unsupported` (which clients recognize
/// as a missing server feature) and remember it for the peer's current boot so
/// subsequent polls skip the SSH round trip.
fn unknown_prompt_log_as_unsupported(
    alias: &str,
    route: &PeerRoute,
    stamp: &crate::api::federation_manager::PeerRouteStamp,
    line: String,
) -> String {
    match serde_json::from_str::<ErrorResponse>(&line) {
        Ok(error) if error.error.code == "invalid_request" => {
            route.mark_prompt_log_unsupported(stamp);
            error_response_json(
                error.id,
                "unsupported",
                format!("machine {alias} does not serve prompt history"),
            )
        }
        _ => line,
    }
}

#[cfg(not(unix))]
fn handle_local(request: &Request, _api_tx: &ApiRequestSender) -> String {
    error_response_json(
        request.id.clone(),
        "unsupported",
        "guest access is available on macOS and Linux only".into(),
    )
}

/// Load folder metadata for owner `guest.*` RPCs strictly from the
/// guest-serving (default) session's `agent_groups` authority.
///
/// In the default session, reads via the app loop (preserving ephemeral test
/// stores). In a named session, NEVER reads the named app's separate
/// `agent_groups` (which would fabricate `folder_deleted=true` for live
/// default-session shares); instead reads the default session's persisted
/// `agent-groups/index.json` when present, or returns `None` to omit folder
/// metadata cleanly when that authority is unavailable.
#[cfg(unix)]
fn load_owner_folder_groups(
    api_tx: &ApiRequestSender,
) -> Option<crate::persist::agent_groups::AgentGroupsSnapshot> {
    if crate::guest::session_serves_guests(crate::session::active_name().as_deref()) {
        return super::remote_gate::load_agent_groups_snapshot(api_tx);
    }
    let root = crate::persist::agent_groups::AgentGroupsStore::default_session_root();
    if !root.join("index.json").exists() {
        return None;
    }
    crate::persist::agent_groups::AgentGroupsStore::open(root)
        .try_get_snapshot()
        .ok()
}

/// Runs one `guest.*` call on this machine. Also the owner gate's path for an
/// owner browser with terminal access.
#[cfg(unix)]
pub(super) fn handle_local(request: &Request, api_tx: &ApiRequestSender) -> String {
    use crate::api::schema::{ResponseResult, SuccessResponse};

    let id = request.id.clone();
    let result = match &request.method {
        Method::GuestInviteCreate(params) => match (&params.target, &params.folder_id) {
            (Some(_), Some(_)) => Err((
                "invalid_params",
                "pass either target or folder_id, not both".into(),
            )),
            (None, None) => Err(("invalid_params", "pass target or folder_id".into())),
            (Some(_), None) if params.resolve_folder_name => Err((
                "invalid_params",
                "resolve_folder_name is only valid with folder_id".into(),
            )),
            (Some(raw_target), None) => {
                let target = raw_target.trim();
                if target.is_empty() {
                    Err(("invalid_params", "target must not be empty".into()))
                } else {
                    match super::remote_gate::probe_target(api_tx, None, Some(target)) {
                        Err(response) => return response,
                        Ok(super::remote_gate::Probe { agent: None, .. }) => {
                            Err(("agent_not_found", format!("{target} is not an agent pane")))
                        }
                        Ok(super::remote_gate::Probe {
                            agent: Some(agent),
                            running,
                            ..
                        }) => crate::guest::create_invite_with_sites(
                            &agent,
                            running,
                            &params.name,
                            &params.owner_name,
                            &params.machine_label,
                            params.machine_label_rev.unwrap_or(0),
                            params.ttl_secs,
                            params.share_gram,
                            params.share_sites,
                            &crate::guest::InviteRelay::configured(),
                        )
                        .map(|(invite, url, web_url)| {
                            ResponseResult::GuestInviteCreated {
                                invite,
                                url,
                                web_url,
                            }
                        }),
                    }
                }
            }
            (None, Some(folder_id)) => {
                // Match `folder_id` verbatim without `.trim()` so distinct
                // folder IDs like `"reviews"` and `"reviews "` never collide.
                if folder_id.trim().is_empty() {
                    Err(("invalid_params", "folder_id must not be empty".into()))
                } else {
                    match super::remote_gate::ensure_folder_groups_snapshot(
                        api_tx,
                        folder_id,
                        params.resolve_folder_name,
                    ) {
                        Err(err) => Err(err),
                        Ok((resolved_folder_id, groups)) => {
                            crate::guest::create_folder_invite_with_sites(
                                &groups,
                                &resolved_folder_id,
                                &params.name,
                                &params.owner_name,
                                &params.machine_label,
                                params.machine_label_rev.unwrap_or(0),
                                params.ttl_secs,
                                params.share_gram,
                                params.share_sites,
                                &crate::guest::InviteRelay::configured(),
                            )
                        }
                        .map(
                            |(invite, url, web_url)| ResponseResult::GuestInviteCreated {
                                invite,
                                url,
                                web_url,
                            },
                        ),
                    }
                }
            }
        },
        Method::GuestList(params) => {
            crate::guest::list_with_groups_loader(params.include_folders, || {
                load_owner_folder_groups(api_tx)
            })
            .map(|(guests, invites, link)| ResponseResult::GuestList {
                guests,
                invites,
                link,
            })
        }
        Method::GuestRevoke(params) => {
            match crate::guest::revoke(
                params.guest_id.as_deref(),
                params.invite_id.as_deref(),
                params.person.as_deref(),
            ) {
                Ok(Some(closed_streams)) => Ok(ResponseResult::GuestRevoked {
                    guest_id: params.guest_id.clone(),
                    invite_id: params.invite_id.clone(),
                    person: params.person.clone(),
                    closed_streams,
                }),
                Ok(None) => Err((
                    "guest_not_found",
                    "no guest, invite or person with that id".to_string(),
                )),
                Err(err) => Err(err),
            }
        }
        Method::GuestUpdate(params) => update_guest(params, api_tx),
        Method::GuestRemoveDevice(params) => {
            match crate::guest::remove_device_with_groups_loader(
                &params.guest_id,
                &params.fingerprint,
                || load_owner_folder_groups(api_tx),
            ) {
                Ok(Some((guest, closed_streams))) => Ok(ResponseResult::GuestDeviceRemoved {
                    guest,
                    closed_streams,
                }),
                Ok(None) => Err((
                    "guest_not_found",
                    "no active guest with that id".to_string(),
                )),
                Err(err) => Err(err),
            }
        }
        Method::GuestAudit(params) => {
            crate::guest::read_audit(params.guest_id.as_deref(), params.before_ms, params.limit)
                .map(|entries| ResponseResult::GuestAudit { entries })
        }
        Method::McpGrantCreate(params) => {
            let dir = crate::guest::store::guest_dir();
            let relay_url = crate::config::Config::load().config.guest.relay_url;
            let now = crate::guest::store::now_ms();
            crate::guest::mcp::create_in(&dir, params, relay_url, now).map(|created| {
                ResponseResult::McpGrantCreated {
                    grant_id: created.grant_id,
                    fingerprint: created.fingerprint,
                    host_id: created.host_id,
                    node_pub: created.node_pub,
                    relay_url: created.relay_url,
                    agents: created.agents,
                }
            })
        }
        Method::McpGrantUpdate(params) => {
            let dir = crate::guest::store::guest_dir();
            let now = crate::guest::store::now_ms();
            crate::guest::mcp::update_in(&dir, params, now)
                .map(|grant| ResponseResult::McpGrantUpdated { grant })
        }
        Method::McpGrantList(_) => {
            let dir = crate::guest::store::guest_dir();
            let relay_url = crate::config::Config::load().config.guest.relay_url;
            let now = crate::guest::store::now_ms();
            crate::guest::mcp::list_in(&dir, relay_url, now).map(|listed| {
                ResponseResult::McpGrantList {
                    grants: listed.grants,
                    relay_url: listed.relay_url,
                    link: listed.link,
                }
            })
        }
        Method::McpGrantRevoke(params) => {
            let dir = crate::guest::store::guest_dir();
            let now = crate::guest::store::now_ms();
            crate::guest::mcp::revoke_in(&dir, &params.grant_id, now).map(
                |(grant_id, closed_streams)| ResponseResult::McpGrantRevoked {
                    grant_id,
                    revoked: true,
                    closed_streams,
                },
            )
        }
        _ => unreachable!("maybe_handle only passes guest.* and mcp.grant.* methods"),
    };
    match result {
        Ok(result) => serde_json::to_string(&SuccessResponse { id, result }).unwrap_or_default(),
        Err((code, message)) => error_response_json(id, code, message),
    }
}

/// `guest.update`: exactly one of `share_gram` (with `guest_id`) or
/// `machine_label`, so each call is a single store write. Validates and applies
/// the update first, then fetches `agent_groups` ONLY when the successful
/// response contains folder grants.
#[cfg(unix)]
fn update_guest(
    params: &crate::api::schema::GuestUpdateParams,
    api_tx: &ApiRequestSender,
) -> Result<crate::api::schema::ResponseResult, crate::guest::OwnerError> {
    use crate::api::schema::ResponseResult;
    use crate::guest::store::RelabelScope;
    use crate::guest::Relabeled;

    let invalid = |message: &str| Err(("invalid_params", message.to_string()));
    if let Some(share_sites) = params.share_sites {
        if params.share_gram.is_some() || params.machine_label.is_some() {
            return invalid("give only one of share_gram, share_sites, or machine_label");
        }
        if params.machine_label_rev.is_some() {
            return invalid("machine_label_rev needs machine_label");
        }
        let (Some(guest_id), None) = (&params.guest_id, &params.invite_id) else {
            return invalid("share_sites needs guest_id and no invite_id");
        };
        let updated = crate::guest::store::update_share_sites(
            &crate::guest::store::guest_dir(),
            guest_id,
            share_sites,
        )
        .map_err(|err| ("guest_store_error", err.to_string()))?;
        return match updated {
            Some(record) => Ok(ResponseResult::GuestUpdated {
                guest: record.info(),
            }),
            None => Err((
                "guest_not_found",
                "no active guest with that id".to_string(),
            )),
        };
    }
    match (params.share_gram, &params.machine_label) {
        (Some(_), Some(_)) => invalid("give share_gram or machine_label, not both"),
        (None, None) => invalid("give share_gram or machine_label"),
        (Some(_), None) if params.machine_label_rev.is_some() => {
            invalid("machine_label_rev needs machine_label")
        }
        (Some(share_gram), None) => {
            let (Some(guest_id), None) = (&params.guest_id, &params.invite_id) else {
                return invalid("share_gram needs guest_id and no invite_id");
            };
            match crate::guest::update_with_groups_loader(guest_id, share_gram, || {
                load_owner_folder_groups(api_tx)
            })? {
                Some(guest) => Ok(ResponseResult::GuestUpdated { guest }),
                None => Err((
                    "guest_not_found",
                    "no active guest with that id".to_string(),
                )),
            }
        }
        (None, Some(label)) => {
            let scope = match (&params.guest_id, &params.invite_id) {
                (Some(_), Some(_)) => return invalid("give at most one of guest_id or invite_id"),
                (Some(guest_id), None) => RelabelScope::Guest(guest_id),
                (None, Some(invite_id)) => RelabelScope::Invite(invite_id),
                (None, None) => RelabelScope::All,
            };
            Ok(
                match crate::guest::relabel_with_groups_loader(
                    scope,
                    label,
                    params.machine_label_rev,
                    params.include_folders,
                    || load_owner_folder_groups(api_tx),
                )? {
                    Relabeled::Guest(guest) => ResponseResult::GuestUpdated { guest: *guest },
                    Relabeled::Shares { guests, invites } => {
                        ResponseResult::GuestRelabeled { guests, invites }
                    }
                },
            )
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::api::schema::GuestListParams;
    use std::io::{BufRead as _, BufReader, Write as _};

    fn list_request() -> Request {
        Request {
            id: "gl".into(),
            method: Method::GuestList(GuestListParams::default()),
        }
    }

    #[test]
    fn machine_routing_reaches_only_saved_ssh_machines() {
        let running = Arc::new(AtomicBool::new(true));
        let tcp = PeerRoute::for_test(ConnectionTarget::Tcp {
            addr: "127.0.0.1:9".parse().unwrap(),
            token: None,
        });
        let peers = HashMap::from([("tcp-peer".to_string(), tcp)]);
        for alias in ["tcp-peer", "missing"] {
            let response = route_to_saved_machine(alias, &list_request(), &peers, &running);
            let value: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(value["error"]["code"], "machine_not_found", "{alias}");
        }

        let path = std::env::temp_dir().join(format!(
            "herdr-guest-route-{}-{}",
            std::process::id(),
            crate::guest::store::now_ms()
        ));
        let listener = crate::ipc::bind_local_listener(&path).unwrap();
        let remote = std::thread::spawn(move || {
            use interprocess::local_socket::traits::Listener as _;
            let mut stream = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            writeln!(
                stream,
                r#"{{"id":"gl","result":{{"type":"guest_list","guests":[],"invites":[],"link":{{"state":"up","last_error":null}}}}}}"#
            )
            .unwrap();
            line
        });
        let saved = PeerRoute::for_test(ConnectionTarget::SocketPath(path.clone()));
        let wanted = Arc::new(AtomicBool::new(false));
        let unverified =
            PeerRoute::for_test_unvalidated(ConnectionTarget::SocketPath(path.clone()))
                .with_bridge_wanted(Arc::clone(&wanted));
        let peers = HashMap::from([
            ("studio".to_string(), saved),
            ("pending".to_string(), unverified),
        ]);
        let refused = route_to_saved_machine("pending", &list_request(), &peers, &running);
        assert!(
            refused.contains("federation_identity_unverified"),
            "{refused}"
        );
        assert!(wanted.load(std::sync::atomic::Ordering::Acquire));
        let response = route_to_saved_machine("studio", &list_request(), &peers, &running);
        assert!(response.contains(r#""state":"up""#), "{response}");
        let forwarded: serde_json::Value = serde_json::from_str(&remote.join().unwrap()).unwrap();
        assert_eq!(forwarded["method"], "guest.list");
        assert!(forwarded["params"].get("machine").is_none(), "{forwarded}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn prompt_log_machine_routing_forwards_over_saved_ssh_bridge() {
        use std::os::unix::net::UnixStream;

        let running = Arc::new(AtomicBool::new(true));
        let (api_tx, mut api_rx) = tokio::sync::mpsc::unbounded_channel();
        let (client, server) = UnixStream::pair().unwrap();
        let mut stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server),
        ));
        let parse = |json: &str| serde_json::from_str::<Request>(json).unwrap();

        // Without `machine` the call is left to the app dispatch.
        let mut local = parse(r#"{"id":"pl","method":"prompt_log.list","params":{}}"#);
        assert!(maybe_handle(
            &mut stream,
            &mut local,
            &HashMap::new(),
            &api_tx,
            &running,
            false
        )
        .is_none());

        let path = std::env::temp_dir().join(format!(
            "herdr-prompt-log-route-{}-{}",
            std::process::id(),
            crate::guest::store::now_ms()
        ));
        let listener = crate::ipc::bind_local_listener(&path).unwrap();
        let remote = std::thread::spawn(move || {
            use interprocess::local_socket::traits::Listener as _;
            let mut stream = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            writeln!(
                stream,
                r#"{{"id":"pl","result":{{"type":"prompt_log_list","entries":[],"open":0,"unread":0,"revision":3}}}}"#
            )
            .unwrap();
            line
        });
        let saved = PeerRoute::for_test(ConnectionTarget::SocketPath(path.clone()));
        let peers = HashMap::from([("studio".to_string(), saved)]);
        let mut routed = parse(
            r#"{"id":"pl","method":"prompt_log.list","params":{"include_guests":true,"limit":50,"machine":"studio"}}"#,
        );
        maybe_handle(&mut stream, &mut routed, &peers, &api_tx, &running, false)
            .expect("a machine-routed prompt_log call is handled here")
            .unwrap();

        let mut response = String::new();
        BufReader::new(client).read_line(&mut response).unwrap();
        assert!(response.contains(r#""revision":3"#), "{response}");
        let forwarded: serde_json::Value = serde_json::from_str(&remote.join().unwrap()).unwrap();
        assert_eq!(forwarded["method"], "prompt_log.list");
        assert_eq!(forwarded["params"]["include_guests"], true);
        assert!(forwarded["params"].get("machine").is_none(), "{forwarded}");
        assert!(api_rx.try_recv().is_err(), "nothing reached the local app");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn prompt_log_known_unsupported_peer_short_circuits_without_hitting_bridge() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let running = Arc::new(AtomicBool::new(true));
        let path = std::env::temp_dir().join(format!(
            "herdr-prompt-log-unsupported-{}-{}",
            std::process::id(),
            crate::guest::store::now_ms()
        ));
        let listener = crate::ipc::bind_local_listener(&path).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let remote = std::thread::spawn(move || {
            use interprocess::local_socket::traits::Listener as _;
            let mut stream = listener.accept().unwrap();
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            writeln!(
                stream,
                r#"{{"id":"pl-up","result":{{"type":"prompt_log_list","entries":[],"open":0,"unread":0,"revision":9}}}}"#
            )
            .unwrap();
        });

        let saved = PeerRoute::for_test(ConnectionTarget::SocketPath(path.clone()));
        let mut caps_without = crate::api::default_capabilities().unwrap();
        caps_without.prompt_log = false;
        saved.observe_capabilities(Some(&caps_without));
        let peers = HashMap::from([("pi-burj".to_string(), saved.clone())]);

        let list_req: Request = serde_json::from_str(
            r#"{"id":"pl-list","method":"prompt_log.list","params":{"include_guests":true}}"#,
        )
        .unwrap();
        let mark_req: Request = serde_json::from_str(
            r#"{"id":"pl-mark","method":"prompt_log.mark_read","params":{"all":true}}"#,
        )
        .unwrap();

        for req in [&list_req, &mark_req] {
            let response = route_to_saved_machine("pi-burj", req, &peers, &running);
            let value: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(value["id"], req.id);
            assert_eq!(value["error"]["code"], "unsupported", "{response}");
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "known-unsupported peer must never open a bridge connection"
        );

        // Once a poll reports `prompt_log: true`, forwarding resumes immediately.
        let mut caps_with = crate::api::default_capabilities().unwrap();
        caps_with.prompt_log = true;
        saved.observe_capabilities(Some(&caps_with));
        let upgraded_req: Request =
            serde_json::from_str(r#"{"id":"pl-up","method":"prompt_log.list","params":{}}"#)
                .unwrap();
        let response = route_to_saved_machine("pi-burj", &upgraded_req, &peers, &running);
        assert!(response.contains(r#""revision":9"#), "{response}");
        remote.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn prompt_log_unknown_method_translates_to_unsupported_and_caches_until_reboot() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let running = Arc::new(AtomicBool::new(true));
        let path = std::env::temp_dir().join(format!(
            "herdr-prompt-log-fallback-{}-{}",
            std::process::id(),
            crate::guest::store::now_ms()
        ));
        let listener = crate::ipc::bind_local_listener(&path).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let remote = std::thread::spawn(move || {
            use interprocess::local_socket::traits::Listener as _;
            // Call 1 (old boot): peer does not know `prompt_log.list`.
            let mut s1 = listener.accept().unwrap();
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut line = String::new();
            BufReader::new(&mut s1).read_line(&mut line).unwrap();
            writeln!(
                s1,
                r#"{{"id":"pl-1","error":{{"code":"invalid_request","message":"unknown variant `prompt_log.list`"}}}}"#
            )
            .unwrap();
            // Call 2 (after remote boot change): upgraded peer answers cleanly.
            let mut s2 = listener.accept().unwrap();
            hits_bg.fetch_add(1, Ordering::SeqCst);
            line.clear();
            BufReader::new(&mut s2).read_line(&mut line).unwrap();
            writeln!(
                s2,
                r#"{{"id":"pl-3","result":{{"type":"prompt_log_list","entries":[],"open":0,"unread":0,"revision":1}}}}"#
            )
            .unwrap();
        });

        let saved = PeerRoute::for_test(ConnectionTarget::SocketPath(path.clone()));
        saved.observe_remote_boot(Some("boot-old"));
        let peers = HashMap::from([("legacy".to_string(), saved.clone())]);

        let req1: Request =
            serde_json::from_str(r#"{"id":"pl-1","method":"prompt_log.list","params":{}}"#)
                .unwrap();
        let resp1 = route_to_saved_machine("legacy", &req1, &peers, &running);
        let val1: serde_json::Value = serde_json::from_str(&resp1).unwrap();
        assert_eq!(val1["error"]["code"], "unsupported", "{resp1}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Second call on the same boot short-circuits locally without touching the peer.
        let req2: Request =
            serde_json::from_str(r#"{"id":"pl-2","method":"prompt_log.list","params":{}}"#)
                .unwrap();
        let resp2 = route_to_saved_machine("legacy", &req2, &peers, &running);
        let val2: serde_json::Value = serde_json::from_str(&resp2).unwrap();
        assert_eq!(val2["error"]["code"], "unsupported", "{resp2}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "cached unsupported peer must not be dialed again on the same boot"
        );

        // After the peer restarts on a new boot, the cached unsupported bit resets.
        saved.observe_remote_boot(Some("boot-new"));
        let req3: Request =
            serde_json::from_str(r#"{"id":"pl-3","method":"prompt_log.list","params":{}}"#)
                .unwrap();
        let resp3 = route_to_saved_machine("legacy", &req3, &peers, &running);
        assert!(resp3.contains(r#""revision":1"#), "{resp3}");
        remote.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn wire_folder_invite_and_capability_contract() {
        // Advertises `guest_folder_share: true` on Unix default sessions.
        let caps = serde_json::to_value(crate::api::default_capabilities().unwrap()).unwrap();
        assert_eq!(
            caps["guest_folder_share"],
            serde_json::json!(true),
            "default capabilities must advertise guest_folder_share"
        );
        assert_eq!(
            caps["mcp_grants"],
            serde_json::json!(true),
            "default capabilities must advertise mcp_grants"
        );
        assert_eq!(
            caps["gitmoot_message_show"],
            serde_json::json!(true),
            "default capabilities must advertise gitmoot_message_show"
        );

        // `guest.invite.create` accepts `folder_id` without `target`.
        let req: Request = serde_json::from_value(serde_json::json!({
            "id": "folder-inv",
            "method": "guest.invite.create",
            "params": {
                "folder_id": "f1",
                "name": "alice",
                "owner_name": "Jerry",
                "machine_label": "Mac"
            }
        }))
        .expect("guest.invite.create with folder_id must deserialize");
        let serialized = serde_json::to_value(&req).unwrap();
        assert_eq!(serialized["params"]["folder_id"], "f1");
        assert!(serialized["params"].get("target").is_none());

        // `GuestGrantInfo` decodes a folder grant without single-agent session fields.
        let grant: crate::api::schema::GuestGrantInfo = serde_json::from_value(serde_json::json!({
            "folder_id": "f1",
            "folder_name": "Reviews"
        }))
        .expect("folder GuestGrantInfo must deserialize");
        let grant_json = serde_json::to_value(&grant).unwrap();
        assert_eq!(grant_json["folder_id"], "f1");
        assert_eq!(grant_json["folder_name"], "Reviews");
    }

    /// [12] & [29] & [30]: `guest.invite.create { folder_id, resolve_folder_name: true,
    /// machine: "studio" }` forwards atomically over the saved SSH bridge
    /// (stripping `machine`) while `agent.groups.get` remains `EmptyParams` and
    /// is never overloaded with a `machine` selector.
    #[test]
    fn guest_invite_folder_name_machine_routing_forwards_atomically_over_saved_ssh_bridge() {
        use std::os::unix::net::UnixStream;

        let running = Arc::new(AtomicBool::new(true));
        let (api_tx, mut api_rx) = tokio::sync::mpsc::unbounded_channel();
        let (client, server) = UnixStream::pair().unwrap();
        let mut stream = ApiStream::Local(crate::ipc::LocalStream::from(
            interprocess::os::unix::uds_local_socket::Stream::from(server),
        ));
        let parse = |json: &str| serde_json::from_str::<Request>(json).unwrap();

        let mut local = parse(r#"{"id":"ag-local","method":"agent.groups.get","params":{}}"#);
        assert!(maybe_handle(
            &mut stream,
            &mut local,
            &HashMap::new(),
            &api_tx,
            &running,
            false
        )
        .is_none());

        let path = std::env::temp_dir().join(format!(
            "herdr-groups-route-{}-{}",
            std::process::id(),
            crate::guest::store::now_ms()
        ));
        let listener = crate::ipc::bind_local_listener(&path).unwrap();
        let remote = std::thread::spawn(move || {
            use interprocess::local_socket::traits::Listener as _;
            let mut stream = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            writeln!(
                stream,
                r#"{{"id":"inv-remote","result":{{"type":"guest_invite_created","invite":{{"invite_id":"inv1","name":"bob","grant":{{"terminal_id":"","agent_name":null,"folder_id":"f-remote","folder_name":"Remote Reviews","folder_members":["agent-a"]}},"owner_name":"Jerry","machine_label":"Studio","machine_label_rev":0,"created_ms":1,"expires_ms":2,"used_by":null,"share_gram":false}},"url":"herdrup://x","web_url":"https://x"}}}}"#
            )
            .unwrap();
            line
        });
        let saved = PeerRoute::for_test(ConnectionTarget::SocketPath(path.clone()));
        let peers = HashMap::from([("studio".to_string(), saved)]);
        let mut routed = parse(
            r#"{"id":"inv-remote","method":"guest.invite.create","params":{"folder_id":"Remote Reviews","resolve_folder_name":true,"name":"bob","owner_name":"Jerry","machine_label":"Studio","machine":"studio"}}"#,
        );
        maybe_handle(&mut stream, &mut routed, &peers, &api_tx, &running, false)
            .expect("machine-routed guest.invite.create must be handled here")
            .unwrap();

        let mut response = String::new();
        BufReader::new(client).read_line(&mut response).unwrap();
        assert!(response.contains(r#""f-remote""#), "{response}");
        assert!(response.contains(r#""Remote Reviews""#), "{response}");
        let forwarded: serde_json::Value = serde_json::from_str(&remote.join().unwrap()).unwrap();
        assert_eq!(forwarded["method"], "guest.invite.create");
        assert_eq!(forwarded["params"]["folder_id"], "Remote Reviews");
        assert_eq!(forwarded["params"]["resolve_folder_name"], true);
        assert!(forwarded["params"].get("machine").is_none(), "{forwarded}");
        assert!(api_rx.try_recv().is_err(), "nothing reached the local app");
        let _ = std::fs::remove_file(path);
    }

    /// [28] P1: Legacy `guest.list {}` (with `include_folders` omitted/false)
    /// omits folder grants/invites so older typed owner clients that require
    /// `agent_session` on every grant never fail to decode when a folder share
    /// exists. Opting in with `include_folders: true` returns both scopes.
    #[test]
    fn guest_list_preserves_legacy_projection_unless_include_folders_is_true() {
        let _config = crate::api::server::guest_gate::tests::ConfigHome::new("guest-list-legacy");
        let dir = crate::guest::store::guest_dir();
        let now = crate::guest::store::now_ms();

        // Create one legacy single-agent invite and one folder invite.
        let single = crate::guest::store::create_invite(
            &dir,
            "solo",
            crate::api::schema::GuestGrantInfo {
                terminal_id: "term-1".into(),
                agent_name: Some("alpha".into()),
                agent_kind: Some("claude".into()),
                agent_session: Some(crate::api::schema::AgentSessionInfo {
                    source: "herdr".into(),
                    agent: "claude".into(),
                    kind: crate::agent_resume::AgentSessionRefKind::Id,
                    value: "sess-1".into(),
                }),
                folder_id: None,
                folder_name: None,
                folder_members: None,
                folder_deleted: None,
            },
            "Jerry",
            "Mac",
            0,
            3600,
            false,
            now,
        )
        .unwrap();
        let folder = crate::guest::store::create_invite_with_incarnation(
            &dir,
            "folder-guest",
            crate::api::schema::GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            now,
        )
        .unwrap();

        let (api_tx, mut api_rx) = tokio::sync::mpsc::unbounded_channel();

        // Legacy call (`include_folders` omitted): returns ONLY single-agent
        // shares, every grant has non-null `agent_session`, and does NOT query
        // `agent_groups`.
        let legacy_req = Request {
            id: "gl-legacy".into(),
            method: Method::GuestList(GuestListParams::default()),
        };
        let legacy_resp: serde_json::Value =
            serde_json::from_str(&handle_local(&legacy_req, &api_tx)).unwrap();
        let legacy_invites = legacy_resp["result"]["invites"].as_array().unwrap();
        assert_eq!(legacy_invites.len(), 1, "{legacy_resp}");
        assert_eq!(legacy_invites[0]["invite_id"], single.record.invite_id);
        assert!(legacy_invites[0]["grant"]["agent_session"].is_object());
        assert!(
            api_rx.try_recv().is_err(),
            "legacy guest.list must not query agent_groups"
        );

        // Opt-in call (`include_folders: true`): includes BOTH single-agent and
        // folder shares!
        let responder = std::thread::spawn(move || {
            if let Some(msg) = api_rx.blocking_recv() {
                let _ = msg.respond_to.send(
                    r#"{"id":"guest:groups","result":{"type":"guest_agent_groups","snapshot":{"groups":{"revision":1,"folders":[{"id":"f1","name":"Reviews","order":0,"members":["alpha"]}],"stars":[]},"folder_incarnations":{"f1":"inc-1"}}}}"#.to_string(),
                );
            }
        });
        let full_req = Request {
            id: "gl-full".into(),
            method: Method::GuestList(GuestListParams {
                machine: None,
                include_folders: true,
            }),
        };
        let full_resp: serde_json::Value =
            serde_json::from_str(&handle_local(&full_req, &api_tx)).unwrap();
        responder.join().unwrap();
        let full_invites = full_resp["result"]["invites"].as_array().unwrap();
        assert_eq!(full_invites.len(), 2, "{full_resp}");
        let folder_entry = full_invites
            .iter()
            .find(|inv| inv["invite_id"] == folder.record.invite_id)
            .expect("folder invite present when include_folders=true");
        assert_eq!(folder_entry["grant"]["folder_id"], "f1");
        assert_eq!(
            folder_entry["grant"]["folder_members"],
            serde_json::json!(["alpha"])
        );
    }

    /// [27] P1: Named-session owner RPCs MUST enrich folder metadata from the
    /// default session's `agent-groups` store (or omit metadata when absent)
    /// and NEVER query the named app's `agent_groups` or fabricate
    /// `folder_deleted = true`.
    #[test]
    fn named_session_owner_rpcs_enrich_from_default_session_and_never_fabricate_deleted() {
        struct SessionGuard(Option<std::ffi::OsString>);
        impl Drop for SessionGuard {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => std::env::set_var(crate::session::SESSION_ENV_VAR, v),
                    None => std::env::remove_var(crate::session::SESSION_ENV_VAR),
                }
            }
        }
        let _config =
            crate::api::server::guest_gate::tests::ConfigHome::new("named-session-owner-rpc");
        let _session = SessionGuard(std::env::var_os(crate::session::SESSION_ENV_VAR));
        std::env::set_var(crate::session::SESSION_ENV_VAR, "named-private");

        let dir = crate::guest::store::guest_dir();
        let now = crate::guest::store::now_ms();
        crate::guest::store::create_invite_with_incarnation(
            &dir,
            "folder-guest",
            crate::api::schema::GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            now,
        )
        .unwrap();

        let (api_tx, mut api_rx) = tokio::sync::mpsc::unbounded_channel();
        let req = Request {
            id: "gl-named-1".into(),
            method: Method::GuestList(GuestListParams {
                machine: None,
                include_folders: true,
            }),
        };

        // 1. Default session `agent-groups/index.json` does not exist yet:
        //    named session MUST NOT touch `api_tx` (the named app) and MUST
        //    omit `folder_deleted` / `folder_members` rather than fabricating
        //    `folder_deleted = true`!
        let resp_unavail: serde_json::Value =
            serde_json::from_str(&handle_local(&req, &api_tx)).unwrap();
        assert!(
            api_rx.try_recv().is_err(),
            "named session must never query named app's agent_groups"
        );
        let grant_unavail = &resp_unavail["result"]["invites"][0]["grant"];
        assert_eq!(grant_unavail["folder_id"], "f1");
        assert!(
            grant_unavail.get("folder_deleted").is_none(),
            "must not fabricate folder_deleted=true when default authority is absent: {grant_unavail}"
        );
        assert!(
            grant_unavail.get("folder_members").is_none(),
            "must omit folder_members when default authority is absent: {grant_unavail}"
        );

        // 2. Populate the DEFAULT session's `agent-groups` with live `f1` + `inc-1`:
        //    named session enriches directly from default session's authority!
        let default_groups_root =
            crate::persist::agent_groups::AgentGroupsStore::default_session_root();
        let default_groups =
            crate::persist::agent_groups::AgentGroupsStore::open(default_groups_root);
        default_groups
            .set(
                0,
                vec![crate::api::schema::AgentGroupFolder {
                    id: "f1".into(),
                    name: "Live Reviews".into(),
                    order: 0,
                    members: vec!["alpha".into()],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
        let real_inc = default_groups
            .try_get_snapshot()
            .unwrap()
            .incarnation("f1")
            .unwrap()
            .to_string();
        // Update stored invite incarnation to match default session's live incarnation.
        crate::guest::store::update_store(&dir, |store| {
            store.invites[0].folder_incarnation = Some(real_inc.clone());
            ((), true)
        })
        .unwrap();

        let resp_live: serde_json::Value =
            serde_json::from_str(&handle_local(&req, &api_tx)).unwrap();
        assert!(api_rx.try_recv().is_err());
        let grant_live = &resp_live["result"]["invites"][0]["grant"];
        assert_eq!(grant_live["folder_name"], "Live Reviews");
        assert_eq!(grant_live["folder_members"], serde_json::json!(["alpha"]));
        assert!(
            grant_live.get("folder_deleted").is_none(),
            "live default-session folder must not be reported deleted: {grant_live}"
        );
    }
}
