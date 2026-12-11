//! The Gram a guest with `share_gram` sees: the granted agent's Grams to the
//! owner from the moment the guest accepted, and the guest's own posts to the
//! agent. The guest keeps its own read marks in `gram-read.json`; the owner's
//! `read_by_owner` is never touched.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::path::Path;

use crate::persist::agent_groups::AgentGroupsSnapshot;
use crate::persist::gram::{GramDirection, GramItem};

use super::{store, GuestPrincipal};

pub(crate) const DEFAULT_LIST_LIMIT: usize = 100;
pub(crate) const MAX_LIST_LIMIT: usize = 500;
const READ_FILE: &str = "gram-read.json";

/// Read marks per guest id.
type ReadMarks = BTreeMap<String, BTreeSet<String>>;

/// Whether `item` is in the guest's shared Gram: a Gram the granted agent (or
/// an agent currently in the shared folder) itself sent, or the guest's own
/// post to it, created since the guest accepted. For folder grants, `groups`
/// supplies the live folder membership; without `groups` a folder grant fails
/// closed.
pub(crate) fn visible_with_groups(
    guest: &GuestPrincipal,
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    visible_in(
        &guest.guest_id,
        &guest.grant,
        guest.folder_incarnation.as_deref(),
        &guest.former_names,
        &guest.former_terminals,
        &guest.terminal_sessions,
        guest.created_ms,
        &guest.name,
        item,
        groups,
    )
}

/// [`visible_with_groups`] for a stored guest record.
pub(crate) fn visible_to(
    guest: &store::GuestRecord,
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    visible_in(
        &guest.guest_id,
        &guest.grant,
        guest.folder_incarnation.as_deref(),
        &guest.former_names,
        &guest.former_terminals,
        &guest.terminal_sessions,
        guest.created_ms,
        &guest.name,
        item,
        groups,
    )
}

#[allow(clippy::too_many_arguments)]
fn visible_in(
    guest_id: &str,
    grant: &crate::api::schema::GuestGrantInfo,
    folder_incarnation: Option<&str>,
    former_names: &[store::FormerName],
    former_terminals: &[store::FormerTerminal],
    terminal_sessions: &[crate::api::schema::AgentSessionInfo],
    created_ms: u64,
    name: &str,
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    if item.guest_cutoff_unix_ms() < created_ms {
        return false;
    }
    if let Some(folder_id) = grant.folder_id() {
        let Some(folder) =
            groups.and_then(|snapshot| snapshot.folder_matching(folder_id, folder_incarnation))
        else {
            return false;
        };
        let in_folder = |agent: &str| folder.members.iter().any(|member| member == agent);
        return match item.direction {
            GramDirection::AgentToOwner => {
                // Fail closed on any Gram not explicitly recorded by the
                // guest-serving (default) daemon session, and authorize using
                // the server-recorded sender identity (`sender_agent_name` +
                // `sender`), keeping `from` strictly for display so an unshared
                // same-session agent cannot spoof a folder member via `--from`.
                item.sender_default_session == Some(true)
                    && item
                        .sender
                        .as_ref()
                        .is_some_and(|sender| sender.agent.is_some())
                    && item.sender_agent_name.as_deref().is_some_and(in_folder)
            }
            GramDirection::OwnerToAgent => {
                // Bind visibility strictly to the posting guest's authenticated
                // `guest_id`, never display `from`, so two guests sharing a
                // display name cannot see each other's posts.
                item.to.as_deref().is_some_and(in_folder)
                    && item.posted_by_guest_id.as_deref() == Some(guest_id)
            }
        };
    }
    if grant.agent_name.is_none() {
        return false;
    }
    // The agent's name now, or a name it had when the Gram was created.
    let names_agent = |agent: &str| {
        grant.agent_name.as_deref() == Some(agent)
            || former_names
                .iter()
                .any(|former| former.name == agent && item.guest_cutoff_unix_ms() < former.until_ms)
    };
    let _ = name;
    match item.direction {
        // Sent by the agent: from its terminal since it holds it, or from
        // one it left while it held that one.
        GramDirection::AgentToOwner => {
            names_agent(item.sender_agent_name.as_deref().unwrap_or(&item.from))
                && super::sent_while_granted(
                    grant,
                    terminal_sessions,
                    former_terminals,
                    item.sender.as_ref(),
                )
        }
        GramDirection::OwnerToAgent => {
            // Never fall back to display `from` when `posted_by_guest_id` is
            // absent, so a lost binding can never turn into a display-name match.
            item.to.as_deref().is_some_and(names_agent)
                && item.posted_by_guest_id.as_deref() == Some(guest_id)
        }
    }
}

/// Whether an active guest, sharing the Gram or not, could see `item`.
pub(crate) fn any_guest_may_see(
    guests: &[store::GuestRecord],
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    guests
        .iter()
        .any(|guest| !guest.revoked && visible_to(guest, item, groups))
}

/// Whether an active guest sharing the Gram can see `item`.
pub(crate) fn any_guest_sees(
    guests: &[store::GuestRecord],
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    guests
        .iter()
        .any(|guest| !guest.revoked && guest.share_gram && visible_to(guest, item, groups))
}

/// Whether a relayed Gram should be retained in the bounded folder witness log:
/// either an active folder guest could see it right now, OR an active folder
/// guest for a LIVE folder incarnation exists whose acceptance cutoff
/// (`created_ms`) precedes this default-session agent Gram so adding that agent
/// to the shared folder later can backfill its post-acceptance relayed Grams.
///
/// Distinguishes known deletion (`groups = Some(snapshot)` with no matching
/// incarnation -> do not consume witness budget) from an unavailable snapshot
/// (`groups = None` -> retain conservatively).
pub(crate) fn should_witness_relayed_for_folders(
    folder_guests: &[store::GuestRecord],
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    any_guest_may_see(folder_guests, item, groups)
        || (item.direction == GramDirection::AgentToOwner
            && item.sender_default_session == Some(true)
            && item
                .sender
                .as_ref()
                .is_some_and(|sender| sender.agent.is_some())
            && item.sender_agent_name.is_some()
            && folder_guests.iter().any(|guest| {
                let Some(folder_id) = guest.grant.folder_id() else {
                    return false;
                };
                if guest.revoked || item.guest_cutoff_unix_ms() < guest.created_ms {
                    return false;
                }
                match groups {
                    Some(snapshot) => snapshot
                        .folder_matching(folder_id, guest.folder_incarnation.as_deref())
                        .is_some(),
                    None => true,
                }
            }))
}

/// The guest's Gram: this machine's store and, on a Gram-relay remote, the
/// copies kept for guests, oldest first.
pub(crate) fn items(guest: &GuestPrincipal) -> Vec<GramItem> {
    let mut items = crate::persist::gram::load();
    match super::mirror::load(&guest.dir) {
        Ok(copies) => items.extend(copies),
        Err(err) => tracing::warn!(err = %err, "guest gram copies unavailable"),
    }
    items.sort_by_key(|item| item.created_unix_ms);
    items
}

/// `gram.list` for a guest: newest first, `limit` (default 100, at most 500)
/// messages strictly older than `before_id`, and whether older ones remain.
/// Errors name the invalid parameter.
pub(crate) fn list(
    guest: &GuestPrincipal,
    items: &[GramItem],
    groups: Option<&AgentGroupsSnapshot>,
    limit: Option<usize>,
    before_id: Option<&str>,
) -> Result<(Vec<serde_json::Value>, bool), &'static str> {
    let limit = limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if !(1..=MAX_LIST_LIMIT).contains(&limit) {
        return Err("limit must be 1 to 500");
    }
    // The store keeps messages oldest first.
    let mut newest_first = items
        .iter()
        .rev()
        .filter(|item| visible_with_groups(guest, item, groups));
    if let Some(before_id) = before_id {
        if !newest_first.any(|item| item.id == before_id) {
            return Err("before_id is not a message in this list");
        }
    }
    let read = read_ids(&guest.dir, &guest.guest_id).map_err(|_| "guest read marks unavailable")?;
    let mut page = Vec::new();
    for item in newest_first.by_ref() {
        if page.len() == limit {
            return Ok((page, true));
        }
        page.push(view(item, &read));
    }
    Ok((page, false))
}

/// The fields a guest sees: no claim, owner read state or store identity.
fn view(item: &GramItem, read: &BTreeSet<String>) -> serde_json::Value {
    let own_post = item.direction == GramDirection::OwnerToAgent;
    let mut view = serde_json::json!({
        "id": item.id,
        "direction": item.direction,
        "from": item.from,
        "text": item.text,
        "created_unix_ms": item.created_unix_ms,
        "read": own_post || read.contains(&item.id),
    });
    if own_post {
        if let Some(to) = &item.to {
            view["to"] = serde_json::json!(to);
        }
    }
    if let Some(file) = &item.file {
        view["file"] = serde_json::json!({
            "name": file.name,
            "size": file.size,
            "mime": file.mime,
            "sha256": file.sha256,
        });
    }
    if let Some(file) = &item.expired_file {
        view["expired_file"] = serde_json::json!({
            "name": file.name,
            "size": file.size,
            "mime": file.mime,
            "sha256": file.sha256,
        });
    }
    view
}

fn read_ids(dir: &Path, guest_id: &str) -> io::Result<BTreeSet<String>> {
    let mut marks: ReadMarks = store::load_side(dir, READ_FILE)?;
    Ok(marks.remove(guest_id).unwrap_or_default())
}

/// Mark `ids` read for this guest. Marks of messages no longer in
/// `visible_ids` (deleted since) are dropped, so the file stays bounded.
pub(crate) fn mark_read(
    dir: &Path,
    guest_id: &str,
    ids: &[String],
    visible_ids: &HashSet<&str>,
) -> io::Result<()> {
    store::update_side(dir, READ_FILE, |marks: &mut ReadMarks| {
        let entry = marks.entry(guest_id.to_string()).or_default();
        let before = entry.clone();
        entry.extend(ids.iter().cloned());
        entry.retain(|id| visible_ids.contains(id.as_str()));
        ((), *entry != before)
    })
}

/// Drop a revoked guest's read marks.
pub(crate) fn forget(dir: &Path, guest_id: &str) -> io::Result<()> {
    store::update_side(dir, READ_FILE, |marks: &mut ReadMarks| {
        ((), marks.remove(guest_id).is_some())
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::api::schema::{AgentGroupFolder, AgentGroups, GuestGrantInfo, OccupantIdentity};
    use crate::persist::gram::GramSender;

    fn folder_guest(
        guest_id: &str,
        folder_id: &str,
        incarnation: &str,
        created_ms: u64,
    ) -> store::GuestRecord {
        store::GuestRecord {
            guest_id: guest_id.into(),
            name: "alice".into(),
            device_pub: "pub".into(),
            fingerprint: "SHA256:1111·2222·3333·4444".into(),
            device: "iPhone".into(),
            grant: GuestGrantInfo::folder(folder_id.into(), "Reviews".into()),
            owner_name: "Jerry".into(),
            machine_label: "Mac".into(),
            machine_label_rev: 0,
            created_ms,
            last_seen_ms: None,
            last_connected_ms: None,
            revoked: false,
            revoked_ms: None,
            share_gram: true,
            former_names: vec![],
            former_terminals: vec![],
            terminal_sessions: vec![],
            account: None,
            devices: vec![],
            folder_incarnation: Some(incarnation.into()),
        }
    }

    fn base_item(id: &str, from: &str, created_unix_ms: u64) -> GramItem {
        GramItem {
            id: id.into(),
            direction: GramDirection::AgentToOwner,
            from: from.into(),
            to: None,
            text: "secret".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms,
            read_by_owner: false,
            file: None,
            expired_file: None,
            origin_id: String::new(),
            sender: Some(GramSender {
                terminal_id: "term-1".into(),
                agent: Some("claude".into()),
                session: None,
                agent_incarnation: None,
            }),
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session: Some(true),
            sender_agent_name: Some("shared-agent".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            local_received_unix_ms: None,
        }
    }

    fn groups_with(folder_id: &str, incarnation: &str, members: &[&str]) -> AgentGroupsSnapshot {
        AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 1,
                folders: vec![AgentGroupFolder {
                    id: folder_id.into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: members.iter().map(|m| (*m).to_string()).collect(),
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([(folder_id.into(), incarnation.into())]),
        }
    }

    /// [17] P1: Folder Gram authorization checks recorded `sender_agent_name`,
    /// never display `from`, so an unshared agent spoofing `--from shared-agent`
    /// is rejected while the real shared member with a custom display label passes.
    #[test]
    fn folder_gram_visibility_rejects_spoofed_from_display_label() {
        let guest = folder_guest("g1", "f1", "inc-1", 1_000);
        let groups = groups_with("f1", "inc-1", &["shared-agent"]);

        let mut spoofed = base_item("m-spoof", "shared-agent", 2_000);
        spoofed.sender = Some(OccupantIdentity {
            terminal_id: "term-unshared".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: None,
        });
        spoofed.sender_agent_name = Some("unshared-agent".into());
        assert!(
            !visible_to(&guest, &spoofed, Some(&groups)),
            "unshared sender spoofing from=shared-agent must be hidden"
        );

        let mut custom_label = base_item("m-custom", "display-alias", 2_000);
        custom_label.sender_agent_name = Some("shared-agent".into());
        assert!(
            visible_to(&guest, &custom_label, Some(&groups)),
            "real shared member with custom display label must stay visible"
        );
    }

    /// [19] P1: Cutoff comparisons use `local_received_unix_ms` (guest host clock)
    /// rather than coordinator `created_unix_ms`.
    #[test]
    fn relayed_gram_cutoff_compares_local_received_clock_not_coordinator_clock() {
        let guest = folder_guest("g1", "f1", "inc-1", 5_000);
        let groups = groups_with("f1", "inc-1", &["shared-agent"]);

        // Coordinator clock is far ahead (+10 min), but message was sent BEFORE acceptance.
        let mut pre_accept_future_coord = base_item("m-pre", "shared-agent", 605_000);
        pre_accept_future_coord.local_received_unix_ms = Some(4_999);
        assert!(!visible_to(&guest, &pre_accept_future_coord, Some(&groups)));

        // Coordinator clock is far behind (0), but message was sent AFTER acceptance.
        let mut post_accept_past_coord = base_item("m-post", "shared-agent", 1);
        post_accept_past_coord.local_received_unix_ms = Some(5_000);
        assert!(visible_to(&guest, &post_accept_past_coord, Some(&groups)));
    }

    /// [26] P1: An `OwnerToAgent` post without `posted_by_guest_id` (lost binding)
    /// must NEVER fall back to display-name matching for a single-agent guest.
    #[test]
    fn lost_post_binding_never_falls_back_to_display_name_match() {
        let single_guest = store::GuestRecord {
            grant: GuestGrantInfo {
                terminal_id: "term-1".into(),
                agent_name: Some("shared-agent".into()),
                agent_kind: Some("claude".into()),
                agent_session: None,
                folder_id: None,
                folder_name: None,
                folder_members: None,
                folder_deleted: None,
            },
            folder_incarnation: None,
            ..folder_guest("g-single", "f1", "inc-1", 1_000)
        };
        let mut untagged_post = base_item("m-post", "alice (via HerdrUp)", 2_000);
        untagged_post.direction = GramDirection::OwnerToAgent;
        untagged_post.to = Some("shared-agent".into());
        untagged_post.sender = None;
        untagged_post.posted_by_guest_id = None;
        assert!(
            !visible_to(&single_guest, &untagged_post, None),
            "untagged OwnerToAgent post must not match by display name"
        );
    }

    /// [35] P2: Deleted folder incarnations stop consuming the prospective
    /// relayed witness budget, while an unavailable snapshot retains conservatively.
    #[test]
    fn should_witness_relayed_skips_known_deleted_folder_and_retains_on_unavailable_snapshot() {
        let guest = folder_guest("g1", "f1", "inc-1", 1_000);
        let mut item = base_item("m-other", "other-agent", 2_000);
        item.sender_agent_name = Some("other-agent".into());

        // Live folder incarnation -> witness prospectively so adding `other-agent`
        // later can backfill.
        let live_groups = groups_with("f1", "inc-1", &["shared-agent"]);
        assert!(should_witness_relayed_for_folders(
            std::slice::from_ref(&guest),
            &item,
            Some(&live_groups)
        ));

        // Known deleted / recreated folder incarnation -> MUST NOT consume budget!
        let deleted_groups = groups_with("f1", "inc-2", &["shared-agent"]);
        assert!(!should_witness_relayed_for_folders(
            std::slice::from_ref(&guest),
            &item,
            Some(&deleted_groups)
        ));
        let empty_groups = AgentGroupsSnapshot::default();
        assert!(!should_witness_relayed_for_folders(
            std::slice::from_ref(&guest),
            &item,
            Some(&empty_groups)
        ));

        // Snapshot unavailable (`None`) -> retain conservatively!
        assert!(should_witness_relayed_for_folders(&[guest], &item, None));
    }
}
