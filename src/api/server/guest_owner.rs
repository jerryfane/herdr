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
use super::{api_response_outcome, ApiRequestSender};
use crate::api::client::ConnectionTarget;
use crate::api::federation_manager::PeerRoute;
use crate::api::schema::{Method, Request};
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
        Ok(()) => crate::logging::api_request_completed(
            &request.id,
            method,
            api_response_outcome(&response),
            changes_ui,
        ),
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
    if !route.identity_validated() {
        return serde_json::to_string(&federation_identity_unverified_error(
            request.id.clone(),
            alias,
        ))
        .unwrap_or_default();
    }
    let stamp = route.stamp();
    let response = proxy_federated_response(route, &stamp, request, running);
    if route.is_current(&stamp) {
        response
    } else {
        stale_peer_generation_response(request.id.clone(), &stamp)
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

/// Runs one `guest.*` call on this machine. Also the owner gate's path for an
/// owner browser with terminal access.
#[cfg(unix)]
pub(super) fn handle_local(request: &Request, api_tx: &ApiRequestSender) -> String {
    use crate::api::schema::{ResponseResult, SuccessResponse};

    let id = request.id.clone();
    let result = match &request.method {
        Method::GuestInviteCreate(params) => {
            match super::remote_gate::probe_target(api_tx, None, Some(&params.target)) {
                Err(response) => return response,
                Ok(super::remote_gate::Probe { agent: None, .. }) => Err((
                    "agent_not_found",
                    format!("{} is not an agent pane", params.target),
                )),
                Ok(super::remote_gate::Probe {
                    agent: Some(agent),
                    running,
                    ..
                }) => crate::guest::create_invite(
                    &agent,
                    running,
                    &params.name,
                    &params.owner_name,
                    &params.machine_label,
                    params.machine_label_rev.unwrap_or(0),
                    params.ttl_secs,
                    params.share_gram,
                    &crate::guest::InviteRelay::configured(),
                )
                .map(
                    |(invite, url, web_url)| ResponseResult::GuestInviteCreated {
                        invite,
                        url,
                        web_url,
                    },
                ),
            }
        }
        Method::GuestList(_) => {
            crate::guest::list().map(|(guests, invites, link)| ResponseResult::GuestList {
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
        Method::GuestUpdate(params) => update_guest(params),
        Method::GuestRemoveDevice(params) => {
            match crate::guest::remove_device(&params.guest_id, &params.fingerprint) {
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
        _ => unreachable!("maybe_handle only passes guest.* methods"),
    };
    match result {
        Ok(result) => serde_json::to_string(&SuccessResponse { id, result }).unwrap_or_default(),
        Err((code, message)) => error_response_json(id, code, message),
    }
}

/// `guest.update`: exactly one of `share_gram` (with `guest_id`) or
/// `machine_label`, so each call is a single store write.
#[cfg(unix)]
fn update_guest(
    params: &crate::api::schema::GuestUpdateParams,
) -> Result<crate::api::schema::ResponseResult, crate::guest::OwnerError> {
    use crate::api::schema::ResponseResult;
    use crate::guest::store::RelabelScope;
    use crate::guest::Relabeled;

    let invalid = |message: &str| Err(("invalid_params", message.to_string()));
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
            match crate::guest::update(guest_id, share_gram)? {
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
                match crate::guest::relabel(scope, label, params.machine_label_rev)? {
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
        let unverified =
            PeerRoute::for_test_unvalidated(ConnectionTarget::SocketPath(path.clone()));
        let peers = HashMap::from([
            ("studio".to_string(), saved),
            ("pending".to_string(), unverified),
        ]);
        let refused = route_to_saved_machine("pending", &list_request(), &peers, &running);
        assert!(
            refused.contains("federation_identity_unverified"),
            "{refused}"
        );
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
}
