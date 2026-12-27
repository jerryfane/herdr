//! Push notifications for guests. A guest registers its phone through the
//! guest connection; the registration lives in `devices.json` beside the guest
//! store, apart from the owner's devices, and goes when the guest is revoked.
//! Every owner alert about a local agent or a new Gram carries a
//! [`GuestScope`]; after the owner's devices, the same batch goes to the
//! devices of each active guest it concerns: the granted agent's status
//! transitions, and its Grams when the guest has `share_gram`.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::PushConfig;
use crate::persist::agent_groups::{AgentGroupsSnapshot, FolderMemberOccupant};
use crate::persist::devices::RegisteredDevice;
use crate::push::{AlertPlan, PushNotification, Route};

use super::store::{self, GuestRecord};

const DEVICES_FILE: &str = "devices.json";
/// A guest's registrations beyond this many drop the oldest.
const MAX_DEVICES_PER_GUEST: usize = 8;

/// What an alert is about, for finding the guests it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuestScope {
    /// A status transition of this local agent.
    Agent {
        terminal_id: String,
        name: Option<String>,
        kind: String,
    },
    /// A new Gram to the owner, with its display `from` label, server-recorded
    /// sender identity (`sender` + `sender_agent_name`), guest-host cutoff
    /// timestamp, whether it originated in the default session, and the live
    /// folder member occupants captured at send time.
    Gram {
        from: String,
        sender: Option<crate::persist::gram::GramSender>,
        sender_agent_name: Option<String>,
        gram_id: String,
        created_unix_ms: u64,
        sender_default_session: bool,
        folder_member_occupants: Option<BTreeMap<String, Vec<FolderMemberOccupant>>>,
        /// Whether the Gram's provenance is confirmed for folder guests. A
        /// relayed Gram mirrored for single-agent guests alone (an older
        /// coordinator's unconfirmed reply) never reaches a folder guest.
        folder_eligible: bool,
    },
}

/// One guest's registered device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GuestDevice {
    pub guest_id: String,
    #[serde(flatten)]
    pub device: RegisteredDevice,
}

/// Register or replace a device for this guest. The same phone may retain
/// independent registrations and notification preferences for other grants.
pub(crate) fn register(dir: &Path, guest_id: &str, device: RegisteredDevice) -> io::Result<()> {
    store::update_side(dir, DEVICES_FILE, |devices: &mut Vec<GuestDevice>| {
        devices.retain(|existing| {
            existing.guest_id != guest_id || existing.device.device_token != device.device_token
        });
        let own = devices
            .iter()
            .filter(|existing| existing.guest_id == guest_id)
            .count();
        if own >= MAX_DEVICES_PER_GUEST {
            let oldest = devices
                .iter()
                .enumerate()
                .filter(|(_, existing)| existing.guest_id == guest_id)
                .min_by_key(|(_, existing)| existing.device.registered_unix_ms)
                .map(|(index, _)| index);
            if let Some(index) = oldest {
                devices.remove(index);
            }
        }
        devices.push(GuestDevice {
            guest_id: guest_id.to_string(),
            device,
        });
        ((), true)
    })
}

/// Remove one of this guest's devices. Returns whether it was registered.
pub(crate) fn unregister(dir: &Path, guest_id: &str, device_token: &str) -> io::Result<bool> {
    store::update_side(dir, DEVICES_FILE, |devices: &mut Vec<GuestDevice>| {
        let before = devices.len();
        devices.retain(|existing| {
            existing.guest_id != guest_id || existing.device.device_token != device_token
        });
        let removed = devices.len() != before;
        (removed, removed)
    })
}

/// Remove every device of a revoked guest.
pub(crate) fn remove_guest(dir: &Path, guest_id: &str) -> io::Result<()> {
    store::update_side(dir, DEVICES_FILE, |devices: &mut Vec<GuestDevice>| {
        let before = devices.len();
        devices.retain(|existing| existing.guest_id != guest_id);
        ((), devices.len() != before)
    })
}

pub(crate) fn devices(dir: &Path) -> io::Result<Vec<GuestDevice>> {
    store::load_side(dir, DEVICES_FILE)
}

fn remove_tokens(dir: &Path, tokens: &HashSet<String>) -> io::Result<()> {
    store::update_side(dir, DEVICES_FILE, |devices: &mut Vec<GuestDevice>| {
        let before = devices.len();
        devices.retain(|existing| !tokens.contains(&existing.device.device_token));
        ((), devices.len() != before)
    })
}

/// Whether `scope` concerns this guest: its granted agent (same terminal, name
/// and kind), an agent currently in its shared folder (matching incarnation),
/// or a post-acceptance Gram from such an agent while the guest has `share_gram`.
fn reaches(scope: &GuestScope, guest: &GuestRecord, groups: Option<&AgentGroupsSnapshot>) -> bool {
    if guest.revoked {
        return false;
    }
    if let Some(folder_id) = guest.grant.folder_id() {
        let Some(snapshot) = groups else {
            return false;
        };
        let Some(folder) = snapshot.folder_matching(folder_id, guest.folder_incarnation.as_deref())
        else {
            return false;
        };
        return match scope {
            GuestScope::Agent {
                terminal_id,
                name,
                kind,
            } => {
                if let Some(map) = snapshot.folder_member_occupants.as_ref() {
                    map.get(folder_id).is_some_and(|members| {
                        members.iter().any(|entry| {
                            entry.occupant.terminal_id == *terminal_id
                                && entry
                                    .occupant
                                    .agent
                                    .as_deref()
                                    .is_some_and(|a| super::same_kind(a, kind))
                        })
                    })
                } else {
                    name.as_deref()
                        .is_some_and(|name| folder.members.iter().any(|member| member == name))
                }
            }
            GuestScope::Gram {
                sender,
                created_unix_ms,
                sender_default_session,
                folder_member_occupants,
                folder_eligible,
                ..
            } => {
                if !*folder_eligible
                    || !guest.share_gram
                    || !*sender_default_session
                    || *created_unix_ms < guest.created_ms
                {
                    return false;
                }
                let Some(sender) = sender.as_ref() else {
                    return false;
                };
                // Authorize folder Gram pushes strictly by matching recorded
                // sender identity against live folder member occupants (intersected
                // with fresh `folder.members`), NEVER by display/former name alone.
                let effective_members = snapshot
                    .folder_member_occupants
                    .as_ref()
                    .or(folder_member_occupants.as_ref());
                let Some(members) = effective_members.and_then(|map| map.get(folder_id)) else {
                    return false;
                };
                members.iter().any(|entry| {
                    folder.members.iter().any(|m| m == &entry.agent_name)
                        && super::gram::folder_member_matches_sender(&entry.occupant, sender)
                })
            }
        };
    }
    match scope {
        GuestScope::Agent {
            terminal_id,
            name,
            kind,
        } => super::grant_names(&guest.grant, terminal_id, name.as_deref(), kind),
        GuestScope::Gram {
            from,
            sender,
            sender_agent_name,
            created_unix_ms,
            ..
        } => {
            guest.share_gram
                && *created_unix_ms >= guest.created_ms
                && super::grant_sent(
                    &guest.grant,
                    sender_agent_name.as_deref().unwrap_or(from),
                    sender.as_ref(),
                )
        }
    }
}

/// The guest's alert: the owner's title, and for a status change the owner's
/// machine label instead of the workspace context. `herdr_guest` routes a tap
/// into the guest screens.
fn payload(
    notification: &PushNotification,
    scope: &GuestScope,
    guest: &GuestRecord,
    host_id: &str,
) -> String {
    let (kind, body, gram_id) = match scope {
        GuestScope::Agent { .. } => ("status", guest.machine_label.as_str(), None),
        GuestScope::Gram { gram_id, .. } => ("gram", notification.body.as_str(), Some(gram_id)),
    };
    let mut route = serde_json::json!({
        "host_id": host_id,
        "guest_id": guest.guest_id,
        "kind": kind,
    });
    if let Some(gram_id) = gram_id {
        route["gram_id"] = serde_json::json!(gram_id);
    }
    if let Some(folder_id) = guest.grant.folder_id() {
        route["folder_id"] = serde_json::json!(folder_id);
        if let GuestScope::Agent {
            terminal_id, name, ..
        } = scope
        {
            route["target"] = serde_json::json!(terminal_id);
            if let Some(name) = name {
                route["agent_name"] = serde_json::json!(name);
            }
        }
    }
    serde_json::json!({
        "aps": {
            "alert": {"title": notification.title, "body": body},
            "sound": "default",
        },
        "herdr_guest": route,
    })
    .to_string()
}

/// Every guest alert one batch sends: one payload per (alert, guest) with a
/// device that opted into its kind, and that payload's sends per route.
#[cfg(test)]
pub(crate) fn plan<'a>(
    cfg: &PushConfig,
    notifications: &[PushNotification],
    guests: &[GuestRecord],
    devices: &'a [GuestDevice],
    host_id: &str,
) -> AlertPlan<'a> {
    plan_for_session(cfg, notifications, guests, devices, host_id, None, None)
}

/// [`plan`] with live owner folder snapshot and explicit session guard:
/// non-default (named) sessions never route pushes to default-session guests.
pub(crate) fn plan_for_session<'a>(
    cfg: &PushConfig,
    notifications: &[PushNotification],
    guests: &[GuestRecord],
    devices: &'a [GuestDevice],
    host_id: &str,
    groups: Option<&AgentGroupsSnapshot>,
    session: Option<&str>,
) -> AlertPlan<'a> {
    let mut plan = AlertPlan {
        payloads: Vec::new(),
        direct: Vec::new(),
        relayed: Vec::new(),
    };
    if !super::session_serves_guests(session) {
        return plan;
    }
    for notification in notifications {
        let Some(scope) = &notification.guest_scope else {
            continue;
        };
        for guest in guests.iter().filter(|guest| reaches(scope, guest, groups)) {
            let mut sends = devices
                .iter()
                .filter(|registered| registered.guest_id == guest.guest_id)
                .map(|registered| &registered.device)
                .filter(|device| crate::push::device_accepts(device, notification))
                .map(|device| {
                    let route = crate::push::route_device(
                        cfg,
                        &device.platform,
                        device.relay_capability.as_deref(),
                    );
                    (route, device)
                })
                .filter(|(route, _)| *route != Route::Skip)
                .peekable();
            if sends.peek().is_none() {
                continue;
            }
            let index = plan.payloads.len();
            plan.payloads
                .push(payload(notification, scope, guest, host_id));
            for (route, device) in sends {
                match route {
                    Route::Direct => plan.direct.push((index, device)),
                    Route::Relay => plan.relayed.push((index, device)),
                    Route::Skip => {}
                }
            }
        }
    }
    plan
}

/// Deliver `notifications` to the guests they concern. Runs on the push
/// sender thread after the owner's devices; best-effort like them.
pub(crate) fn deliver(cfg: &PushConfig, notifications: &[PushNotification]) {
    let active_session = crate::session::active_name();
    if !super::session_serves_guests(active_session.as_deref()) {
        return;
    }
    if notifications
        .iter()
        .all(|notification| notification.guest_scope.is_none())
    {
        return;
    }
    let dir = store::guest_dir();
    // No guest ever registered: leave the guest directory alone.
    if !dir.join(DEVICES_FILE).exists() {
        return;
    }
    let loaded = devices(&dir).and_then(|devices| {
        if devices.is_empty() {
            return Ok(None);
        }
        // Folder guests' pushes need `folder_guests.json`; while it is
        // unreadable only single-agent guests are pushed to.
        let split = store::load_split_store(&dir)?;
        if let store::FolderPartition::Unreadable(err) = &split.folder {
            tracing::warn!(err = %err, "guest push skipped folder guests: folder guest store unavailable");
        }
        let guests = split.store.guests;
        let (host, _) = store::load_host(&dir)?;
        Ok(Some((devices, guests, host.host_id)))
    });
    let (devices, guests, host_id) = match loaded {
        Ok(Some(loaded)) => loaded,
        Ok(None) => return,
        Err(err) => {
            tracing::warn!(err = %err, "guest push skipped: guest store unavailable");
            return;
        }
    };
    let groups = crate::persist::agent_groups::AgentGroupsStore::open(
        crate::persist::agent_groups::AgentGroupsStore::default_root(),
    )
    .try_get_snapshot()
    .ok();
    let plan = plan_for_session(
        cfg,
        notifications,
        &guests,
        &devices,
        &host_id,
        groups.as_ref(),
        active_session.as_deref(),
    );
    let gone = crate::push::send_plan(cfg, &plan);
    if !gone.is_empty() {
        if let Err(err) = remove_tokens(&dir, &gone) {
            tracing::warn!(err = %err, "failed to prune guest device tokens");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::api::schema::{AgentGroupFolder, AgentGroups, GuestGrantInfo, OccupantIdentity};
    use crate::push::PushKind;

    fn folder_guest(
        guest_id: &str,
        folder_id: &str,
        incarnation: &str,
        share_gram: bool,
    ) -> GuestRecord {
        GuestRecord {
            guest_id: guest_id.into(),
            name: "alice".into(),
            device_pub: "pub".into(),
            fingerprint: "SHA256:1111·2222·3333·4444".into(),
            device: "iPhone".into(),
            grant: GuestGrantInfo::folder(folder_id.into(), "Reviews".into()),
            owner_name: "Jerry".into(),
            machine_label: "Mac Studio".into(),
            machine_label_rev: 0,
            created_ms: 1000,
            last_seen_ms: None,
            last_connected_ms: None,
            revoked: false,
            revoked_ms: None,
            share_gram,
            share_sites: false,
            former_names: vec![],
            former_terminals: vec![],
            terminal_sessions: vec![],
            account: None,
            devices: vec![],
            folder_incarnation: Some(incarnation.into()),
        }
    }

    fn guest_device(guest_id: &str, token: &str) -> GuestDevice {
        GuestDevice {
            guest_id: guest_id.into(),
            device: RegisteredDevice {
                device_token: token.into(),
                platform: "ios".into(),
                notify_needs_input: true,
                notify_dies: true,
                notify_finishes: true,
                notify_finishes_mine_only: false,
                notify_gram: true,
                muted_panes: Default::default(),
                registered_unix_ms: 1,
                relay_capability: Some("cap-token".into()),
            },
        }
    }

    #[test]
    fn folder_guest_receives_push_for_live_folder_members_only() {
        let cfg = PushConfig {
            enabled: true,
            relay_url: "https://push.test".into(),
            ..PushConfig::default()
        };
        let guests = vec![
            folder_guest("g-with-gram", "f1", "inc-1", true),
            folder_guest("g-no-gram", "f1", "inc-1", false),
        ];
        let devices = vec![
            guest_device("g-with-gram", "tok-1"),
            guest_device("g-no-gram", "tok-2"),
        ];
        let groups = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 1,
                folders: vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["agent-in".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([("f1".into(), "inc-1".into())]),
            folder_member_occupants: Some(BTreeMap::from([(
                "f1".into(),
                vec![FolderMemberOccupant {
                    agent_name: "agent-in".into(),
                    occupant: OccupantIdentity {
                        terminal_id: "term-in".into(),
                        agent: Some("omp".into()),
                        session: None,
                        agent_incarnation: None,
                    },
                }],
            )])),
        };

        let notifications = vec![
            PushNotification {
                title: "agent-in is waiting".into(),
                body: "needs answer".into(),
                pane_id: "w1:p1".into(),
                workspace_id: "w1".into(),
                kind: PushKind::NeedsInput,
                guest_scope: Some(GuestScope::Agent {
                    terminal_id: "term-in".into(),
                    name: Some("agent-in".into()),
                    kind: "omp".into(),
                }),
                ask_source: None,
                ask: None,
                turn_origin: None,
            },
            PushNotification {
                title: "agent-out is waiting".into(),
                body: "outside".into(),
                pane_id: "w2:p1".into(),
                workspace_id: "w2".into(),
                kind: PushKind::NeedsInput,
                guest_scope: Some(GuestScope::Agent {
                    terminal_id: "term-out".into(),
                    name: Some("agent-out".into()),
                    kind: "omp".into(),
                }),
                ask_source: None,
                ask: None,
                turn_origin: None,
            },
            PushNotification {
                title: "agent-in".into(),
                body: "gram from member".into(),
                pane_id: String::new(),
                workspace_id: String::new(),
                kind: PushKind::Gram,
                guest_scope: Some(GuestScope::Gram {
                    from: "agent-in".into(),
                    sender: Some(OccupantIdentity {
                        terminal_id: "term-in".into(),
                        agent: Some("omp".into()),
                        session: None,
                        agent_incarnation: None,
                    }),
                    sender_agent_name: Some("agent-in".into()),
                    gram_id: "gram-in".into(),
                    created_unix_ms: 2000,
                    sender_default_session: true,
                    folder_member_occupants: None,
                    folder_eligible: true,
                }),
                ask_source: None,
                ask: None,
                turn_origin: None,
            },
            PushNotification {
                title: "agent-out".into(),
                body: "gram from outsider".into(),
                pane_id: String::new(),
                workspace_id: String::new(),
                kind: PushKind::Gram,
                guest_scope: Some(GuestScope::Gram {
                    from: "agent-out".into(),
                    sender: Some(OccupantIdentity {
                        terminal_id: "term-out".into(),
                        agent: Some("omp".into()),
                        session: None,
                        agent_incarnation: None,
                    }),
                    sender_agent_name: Some("agent-out".into()),
                    gram_id: "gram-out".into(),
                    created_unix_ms: 2000,
                    sender_default_session: true,
                    folder_member_occupants: None,
                    folder_eligible: true,
                }),
                ask_source: None,
                ask: None,
                turn_origin: None,
            },
        ];

        let planned = plan_for_session(
            &cfg,
            &notifications,
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        // Expected: 2 status pushes (both folder guests for agent-in) + 1 gram push (g-with-gram only).
        assert_eq!(planned.payloads.len(), 3, "{:?}", planned.payloads);
        let parsed: Vec<serde_json::Value> = planned
            .payloads
            .iter()
            .map(|p| serde_json::from_str(p).unwrap())
            .collect();
        assert_eq!(parsed[0]["herdr_guest"]["guest_id"], "g-with-gram");
        assert_eq!(parsed[0]["herdr_guest"]["folder_id"], "f1");
        assert_eq!(parsed[0]["herdr_guest"]["target"], "term-in");
        assert_eq!(parsed[0]["herdr_guest"]["agent_name"], "agent-in");
        assert_eq!(parsed[1]["herdr_guest"]["guest_id"], "g-no-gram");
        assert_eq!(parsed[1]["herdr_guest"]["folder_id"], "f1");
        assert_eq!(parsed[2]["herdr_guest"]["guest_id"], "g-with-gram");
        assert_eq!(parsed[2]["herdr_guest"]["kind"], "gram");
        assert_eq!(parsed[2]["herdr_guest"]["gram_id"], "gram-in");
        assert_eq!(parsed[2]["herdr_guest"]["folder_id"], "f1");

        // Removing agent-in or deleting the folder stops all pushes immediately.
        let empty = AgentGroupsSnapshot::default();
        let after_delete = plan_for_session(
            &cfg,
            &notifications,
            &guests,
            &devices,
            "host-1",
            Some(&empty),
            None,
        );
        assert!(after_delete.payloads.is_empty());
    }

    #[test]
    fn folder_gram_push_enforces_acceptance_cutoff_incarnation_and_default_session_isolation() {
        let cfg = PushConfig {
            enabled: true,
            relay_url: "https://push.test".into(),
            ..PushConfig::default()
        };
        let guests = vec![folder_guest("g-folder", "f1", "inc-1", true)];
        let devices = vec![guest_device("g-folder", "tok-1")];
        let groups = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 1,
                folders: vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["agent-in".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([("f1".into(), "inc-1".into())]),
            folder_member_occupants: Some(BTreeMap::from([(
                "f1".into(),
                vec![FolderMemberOccupant {
                    agent_name: "agent-in".into(),
                    occupant: OccupantIdentity {
                        terminal_id: "term-in".into(),
                        agent: Some("omp".into()),
                        session: None,
                        agent_incarnation: None,
                    },
                }],
            )])),
        };
        let make_gram =
            |gram_id: &str, created_unix_ms: u64, sender_default_session: bool| PushNotification {
                title: "agent-in".into(),
                body: "update".into(),
                pane_id: String::new(),
                workspace_id: String::new(),
                kind: PushKind::Gram,
                guest_scope: Some(GuestScope::Gram {
                    from: "agent-in".into(),
                    sender: Some(OccupantIdentity {
                        terminal_id: "term-in".into(),
                        agent: Some("omp".into()),
                        session: None,
                        agent_incarnation: None,
                    }),
                    sender_agent_name: Some("agent-in".into()),
                    gram_id: gram_id.into(),
                    created_unix_ms,
                    sender_default_session,
                    folder_member_occupants: None,
                    folder_eligible: true,
                }),
                ask_source: None,
                ask: None,
                turn_origin: None,
            };
        let agent_status = PushNotification {
            title: "agent-in is waiting".into(),
            body: "needs answer".into(),
            pane_id: "w1:p1".into(),
            workspace_id: "w1".into(),
            kind: PushKind::NeedsInput,
            guest_scope: Some(GuestScope::Agent {
                terminal_id: "term-in".into(),
                name: Some("agent-in".into()),
                kind: "omp".into(),
            }),
            ask_source: None,
            ask: None,
            turn_origin: None,
        };

        // [4] Pre-acceptance Gram (`created_unix_ms < guest.created_ms = 1000`)
        // delayed in the push queue MUST NOT push to the newly accepted folder guest.
        let pre_accept = plan_for_session(
            &cfg,
            &[make_gram("gram-before", 999, true)],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        assert!(
            pre_accept.payloads.is_empty(),
            "pre-acceptance gram must not push: {:?}",
            pre_accept.payloads
        );

        // Post-acceptance Gram (`created_unix_ms >= 1000`) in default session DOES push.
        let post_accept = plan_for_session(
            &cfg,
            &[make_gram("gram-after", 1000, true)],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        assert_eq!(post_accept.payloads.len(), 1);

        // [5] A named daemon (`session = Some("private")`) with the EXACT SAME
        // folder ID & incarnation MUST NOT route ANY agent or Gram pushes to
        // default-session folder guests.
        let named_session = plan_for_session(
            &cfg,
            &[
                agent_status.clone(),
                make_gram("gram-named-daemon", 2000, true),
            ],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            Some("private"),
        );
        assert!(
            named_session.payloads.is_empty(),
            "named daemon must never push to default-session folder guests: {:?}",
            named_session.payloads
        );

        // Non-default-session Gram (`sender_default_session = false`) never pushes either.
        let non_default_gram = plan_for_session(
            &cfg,
            &[make_gram("gram-private-sender", 2000, false)],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        assert!(non_default_gram.payloads.is_empty());

        // [10] Recreated folder with same ID `"f1"` but different incarnation `"inc-2"`
        // stops both agent and Gram pushes immediately.
        let recreated = AgentGroupsSnapshot {
            groups: groups.groups.clone(),
            folder_incarnations: BTreeMap::from([("f1".into(), "inc-2".into())]),
            folder_member_occupants: groups.folder_member_occupants.clone(),
        };
        let after_recreate = plan_for_session(
            &cfg,
            &[agent_status, make_gram("gram-recreated", 2000, true)],
            &guests,
            &devices,
            "host-1",
            Some(&recreated),
            None,
        );
        assert!(after_recreate.payloads.is_empty());

        // [17] An unshared same-session agent spoofing `--from agent-in` MUST
        // NOT trigger a push to the folder guest, while the real shared member
        // sending with a custom display `--from` label DOES push.
        let spoofed = PushNotification {
            title: "agent-in".into(),
            body: "spoofed secret".into(),
            pane_id: String::new(),
            workspace_id: String::new(),
            kind: PushKind::Gram,
            guest_scope: Some(GuestScope::Gram {
                from: "agent-in".into(),
                sender: Some(OccupantIdentity {
                    terminal_id: "term-unshared".into(),
                    agent: Some("omp".into()),
                    session: None,
                    agent_incarnation: None,
                }),
                sender_agent_name: Some("unshared-agent".into()),
                gram_id: "gram-spoof".into(),
                created_unix_ms: 2000,
                sender_default_session: true,
                folder_member_occupants: None,
                folder_eligible: true,
            }),
            ask_source: None,
            ask: None,
            turn_origin: None,
        };
        let spoofed_plan = plan_for_session(
            &cfg,
            &[spoofed],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        assert!(
            spoofed_plan.payloads.is_empty(),
            "spoofed from label must not push to folder guest: {:?}",
            spoofed_plan.payloads
        );

        let custom_label = PushNotification {
            title: "alias".into(),
            body: "real member with custom label".into(),
            pane_id: String::new(),
            workspace_id: String::new(),
            kind: PushKind::Gram,
            guest_scope: Some(GuestScope::Gram {
                from: "custom-display-label".into(),
                sender: Some(OccupantIdentity {
                    terminal_id: "term-in".into(),
                    agent: Some("omp".into()),
                    session: None,
                    agent_incarnation: None,
                }),
                sender_agent_name: Some("agent-in".into()),
                gram_id: "gram-custom".into(),
                created_unix_ms: 2000,
                sender_default_session: true,
                folder_member_occupants: None,
                folder_eligible: true,
            }),
            ask_source: None,
            ask: None,
            turn_origin: None,
        };
        let custom_plan = plan_for_session(
            &cfg,
            &[custom_label],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        assert_eq!(custom_plan.payloads.len(), 1);

        // [9] P1: A Gram from an unshared terminal `term-other` whose former
        // name `"agent-in"` is now held by `term-in` in folder `f1` MUST NOT
        // push to the folder guest!
        let reused_name_gram = PushNotification {
            title: "agent-in".into(),
            body: "from unshared terminal that formerly used name".into(),
            pane_id: String::new(),
            workspace_id: String::new(),
            kind: PushKind::Gram,
            guest_scope: Some(GuestScope::Gram {
                from: "agent-in".into(),
                sender: Some(OccupantIdentity {
                    terminal_id: "term-other".into(),
                    agent: Some("omp".into()),
                    session: None,
                    agent_incarnation: None,
                }),
                sender_agent_name: Some("agent-in".into()),
                gram_id: "gram-reused-name".into(),
                created_unix_ms: 2000,
                sender_default_session: true,
                folder_member_occupants: None,
                folder_eligible: true,
            }),
            ask_source: None,
            ask: None,
            turn_origin: None,
        };
        let reused_plan = plan_for_session(
            &cfg,
            &[reused_name_gram],
            &guests,
            &devices,
            "host-1",
            Some(&groups),
            None,
        );
        assert!(
            reused_plan.payloads.is_empty(),
            "push must match sender terminal identity, not reusable name alone: {:?}",
            reused_plan.payloads
        );
    }

    #[test]
    fn android_guest_device_routes_to_relay_even_when_direct_apns_is_enabled() {
        let cfg = PushConfig {
            enabled: true,
            mode: crate::config::PushMode::Auto,
            key_path: Some("/tmp/AuthKey.p8".into()),
            key_id: Some("ABC123DEFG".into()),
            team_id: Some("TEAM123456".into()),
            topic: Some("com.jerryfane.herdr".into()),
            relay_url: "https://push.herdrup.app".into(),
            ..PushConfig::default()
        };
        let mut guest = folder_guest("g-android", "f1", "inc-1", false);
        guest.grant = GuestGrantInfo {
            terminal_id: "t1".into(),
            agent_name: Some("builder".into()),
            agent_kind: Some("omp".into()),
            agent_session: None,
            folder_id: None,
            folder_name: None,
            folder_members: None,
            folder_deleted: None,
        };
        guest.folder_incarnation = None;
        let mut android_dev = guest_device("g-android", &"a".repeat(64));
        android_dev.device.platform = "android".into();
        android_dev.device.relay_capability = Some("hpr1.androidGuestCap".into());
        let mut unknown_dev = guest_device("g-android", &"b".repeat(64));
        unknown_dev.device.platform = "windows".into();
        unknown_dev.device.relay_capability = Some("hpr1.unknownGuestCap".into());
        let notif = PushNotification {
            title: "builder finished".into(),
            body: "dev".into(),
            pane_id: "w1:p1".into(),
            workspace_id: "w1".into(),
            kind: PushKind::Finished,
            guest_scope: Some(GuestScope::Agent {
                terminal_id: "t1".into(),
                name: Some("builder".into()),
                kind: "omp".into(),
            }),
            ask_source: None,
            ask: None,
            turn_origin: None,
        };
        let devices = [android_dev, unknown_dev];
        let p = plan(&cfg, &[notif], &[guest], &devices, "host-1");
        assert!(
            p.direct.is_empty(),
            "android and unknown guests must not route direct APNs"
        );
        assert_eq!(p.relayed.len(), 1);
        assert_eq!(p.relayed[0].1.platform, "android");
    }
}
