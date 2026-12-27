//! The Gram a guest with `share_gram` sees: the granted agent's Grams to the
//! owner from the moment the guest accepted, and the guest's own posts to the
//! agent. The guest keeps its own read marks in `gram-read.json`; the owner's
//! `read_by_owner` is never touched.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::path::Path;

use crate::api::schema::OccupantIdentity;
use crate::persist::agent_groups::AgentGroupsSnapshot;
use crate::persist::gram::{GramDirection, GramItem};

use super::{store, GuestPrincipal};

pub(crate) const DEFAULT_LIST_LIMIT: usize = 100;
pub(crate) const MAX_LIST_LIMIT: usize = 500;
const READ_FILE: &str = "gram-read.json";

/// Whether a live folder member occupant matches a Gram's recorded sender
/// identity: same non-empty `terminal_id`, same agent kind, and compatible
/// conversation session / runtime incarnation. Never falls back to display name
/// alone, so another terminal reusing a former name never exposes an unshared
/// terminal's history, while renaming a live member preserves its history.
pub(crate) fn folder_member_matches_sender(
    member: &OccupantIdentity,
    sender: &OccupantIdentity,
) -> bool {
    let m_tid = member.terminal_id.trim();
    let s_tid = sender.terminal_id.trim();
    if m_tid.is_empty() || s_tid.is_empty() || m_tid != s_tid {
        return false;
    }
    let same_kind = match (member.agent.as_deref(), sender.agent.as_deref()) {
        (Some(a), Some(b)) => super::same_kind(a, b),
        _ => false,
    };
    if !same_kind {
        return false;
    }
    let s_sess = sender
        .session
        .as_ref()
        .filter(|s| !s.value.trim().is_empty());
    let m_sess = member
        .session
        .as_ref()
        .filter(|s| !s.value.trim().is_empty());
    match (s_sess, m_sess) {
        (Some(s_sess), Some(m_sess)) => {
            s_sess.agent == m_sess.agent
                && s_sess.kind == m_sess.kind
                && s_sess.value == m_sess.value
        }
        (Some(_), None) | (None, Some(_)) => {
            // Allow matching when one side lacked a reported harness session
            // yet (e.g. sent before hook reported session) ONLY if both sides
            // carry an identical runtime incarnation token.
            match (
                sender
                    .agent_incarnation
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty()),
                member
                    .agent_incarnation
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty()),
            ) {
                (Some(s_inc), Some(m_inc)) => s_inc == m_inc,
                _ => false,
            }
        }
        (None, None) => match (
            sender
                .agent_incarnation
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty()),
            member
                .agent_incarnation
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty()),
        ) {
            (Some(s_inc), Some(m_inc)) => s_inc == m_inc,
            _ => true,
        },
    }
}

/// Attribute a pre-upgrade single-agent `OwnerToAgent` post (which lacked
/// `posted_by_guest_id`) ONLY when it unambiguously matches exactly one active
/// single-agent guest's display label, agent name / former-name window, and
/// `[created_ms, revoked_ms]` lifetime window. Never attributes folder posts
/// or ambiguous/revoked-overlapping posts.
fn match_unique_legacy_guest(
    single_guests: &[store::GuestRecord],
    item: &GramItem,
) -> Option<String> {
    if item.direction != GramDirection::OwnerToAgent || item.posted_by_guest_id.is_some() {
        return None;
    }
    let to = item.to.as_deref()?;
    let ts = item.guest_cutoff_unix_ms();
    let matches: Vec<&store::GuestRecord> = single_guests
        .iter()
        .filter(|guest| {
            !guest.grant.is_folder()
                && ts >= guest.created_ms
                && guest.revoked_ms.is_none_or(|rev| ts <= rev)
                && super::post_from(&guest.name) == item.from
                && (guest.grant.agent_name.as_deref() == Some(to)
                    || guest
                        .former_names
                        .iter()
                        .any(|former| former.name == to && ts < former.until_ms))
        })
        .collect();
    match matches.as_slice() {
        [only] if !only.revoked => Some(only.guest_id.clone()),
        _ => None,
    }
}

/// Idempotent durable migration for pre-upgrade and post-rollback legacy
/// single-agent guest posts stored without `posted_by_guest_id` in `gram_dir`
/// and `guest_dir`'s Legacy mirror and witness logs.
///
/// Modern-authored and already-evaluated posts are tracked in `gram-auth.json`
/// and `legacy-gram-mirror-auth.json`, so modern posts with lost bindings NEVER
/// fall back to display-name matching, while genuinely new posts written while
/// rolled back to a base binary still migrate cleanly on re-upgrade.
pub(crate) fn ensure_legacy_single_agent_posts_migrated(guest_dir: &Path, gram_dir: &Path) {
    if !guest_dir.join("guests.json").exists() {
        return;
    }
    let Ok(loaded_store) = store::load_legacy_store(guest_dir) else {
        return;
    };
    let single_guests: Vec<store::GuestRecord> = loaded_store
        .guests
        .into_iter()
        .filter(|guest| !guest.grant.is_folder())
        .collect();
    if single_guests.is_empty() {
        return;
    }
    let _ = crate::persist::gram::migrate_legacy_guest_posts_in(gram_dir, |item| {
        match_unique_legacy_guest(&single_guests, item)
    });
    let _ = super::mirror::migrate_legacy_guest_posts(guest_dir, |item| {
        match_unique_legacy_guest(&single_guests, item)
    });
}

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
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    if item.guest_cutoff_unix_ms() < created_ms {
        return false;
    }
    if let Some(folder_id) = grant.folder_id() {
        let Some(snapshot) = groups else {
            return false;
        };
        let Some(folder) = snapshot.folder_matching(folder_id, folder_incarnation) else {
            return false;
        };
        let in_folder = |agent: &str| folder.members.iter().any(|member| member == agent);
        let live_members = snapshot
            .folder_member_occupants
            .as_ref()
            .map(|map| map.get(folder_id).map(Vec::as_slice).unwrap_or(&[]));
        return match item.direction {
            GramDirection::AgentToOwner => {
                // Fail closed on any Gram not explicitly recorded by the
                // guest-serving (default) daemon session, and authorize by
                // matching the recorded sender occupant (`terminal_id` + agent
                // kind + session/incarnation) against the folder's live member
                // terminals rather than display/former name alone.
                let Some(members) = live_members else {
                    return false;
                };
                item.sender_default_session == Some(true)
                    && item.sender.as_ref().is_some_and(|sender| {
                        members
                            .iter()
                            .any(|member| folder_member_matches_sender(&member.occupant, sender))
                    })
            }
            GramDirection::OwnerToAgent => {
                // Bind visibility strictly to the posting guest's authenticated
                // `guest_id`, never display `from`, so two guests sharing a
                // display name cannot see each other's posts.
                if item.posted_by_guest_id.as_deref() != Some(guest_id) {
                    return false;
                }
                if let (Some(members), Some(tid)) = (
                    live_members,
                    item.recipient_terminal_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|tid| !tid.is_empty()),
                ) {
                    // If the original recipient terminal is still a live member
                    // of the folder (even after rename!), keep the post visible.
                    if members.iter().any(|m| m.occupant.terminal_id == tid) {
                        return true;
                    }
                    // If the original recipient exited and its name stays in
                    // the folder without a *different* live terminal claiming
                    // that name, keep the guest's own post visible.
                    if let Some(to) = item.to.as_deref() {
                        let taken_by_other = members
                            .iter()
                            .any(|m| m.agent_name == to && m.occupant.terminal_id != tid);
                        return !taken_by_other && in_folder(to);
                    }
                    return false;
                }
                item.to.as_deref().is_some_and(in_folder)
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

/// Disk-only folder copy retention predicate used by `prune_mirror_for_session`
/// (which runs outside the app loop without live terminal occupants): retains a
/// folder copy while at least one active sharing folder guest holds a live
/// matching folder incarnation whose acceptance cutoff precedes the item (and
/// for guest posts, matches the guest's `guest_id`). Once all sharing folder
/// guests are revoked, have `share_gram = false`, or their folder is deleted,
/// returns `false` so copies are pruned.
pub(crate) fn any_folder_guest_may_keep_copy_without_live_roster(
    folder_guests: &[store::GuestRecord],
    item: &GramItem,
    groups: &AgentGroupsSnapshot,
) -> bool {
    folder_guests.iter().any(|guest| {
        if guest.revoked || !guest.share_gram {
            return false;
        }
        let Some(folder_id) = guest.grant.folder_id() else {
            return false;
        };
        if item.guest_cutoff_unix_ms() < guest.created_ms {
            return false;
        }
        if groups
            .folder_matching(folder_id, guest.folder_incarnation.as_deref())
            .is_none()
        {
            return false;
        }
        match item.direction {
            GramDirection::AgentToOwner => {
                item.sender_default_session == Some(true)
                    && item
                        .sender
                        .as_ref()
                        .is_some_and(|sender| sender.agent.is_some())
            }
            GramDirection::OwnerToAgent => {
                item.posted_by_guest_id.as_deref() == Some(guest.guest_id.as_str())
            }
        }
    })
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
        // When live terminal roster is unavailable (e.g. disk-only cleanup in
        // `prune_mirror_for_session` after toggling Gram sharing off), retain a
        // folder guest's own bound `OwnerToAgent` witness while its folder
        // incarnation still exists so a pre-rename post is not lost before
        // sharing is turned back on.
        || (item.direction == GramDirection::OwnerToAgent
            && item.has_bound_recipient()
            && groups.is_none_or(|snapshot| snapshot.folder_member_occupants.is_none())
            && folder_guests.iter().any(|guest| {
                let Some(folder_id) = guest.grant.folder_id() else {
                    return false;
                };
                !guest.revoked
                    && item.posted_by_guest_id.as_deref() == Some(guest.guest_id.as_str())
                    && item.guest_cutoff_unix_ms() >= guest.created_ms
                    && match groups {
                        Some(snapshot) => snapshot
                            .folder_matching(folder_id, guest.folder_incarnation.as_deref())
                            .is_some(),
                        None => true,
                    }
            }))
}

/// The guest's Gram: this machine's store and, on a Gram-relay remote, the
/// copies kept in this guest's own mirror partition (strictly isolated between
/// single-agent `Legacy` and folder `Folder` partitions), sorted
/// deterministically by `(created_unix_ms, id)` oldest first.
pub(crate) fn items(guest: &GuestPrincipal) -> Vec<GramItem> {
    ensure_legacy_single_agent_posts_migrated(&guest.dir, &crate::persist::gram::store_dir());
    let mut items = crate::persist::gram::load();
    let partition = super::mirror::MirrorPartition::for_grant(&guest.grant);
    match super::mirror::load_in(&guest.dir, partition) {
        Ok(copies) => items.extend(copies),
        Err(err) => tracing::warn!(err = %err, "guest gram copies unavailable"),
    }
    items.sort_by(super::mirror::cmp_items);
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
            share_sites: false,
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
            recipient_occupant: None,
            local_received_unix_ms: None,
            recipient_bound_on_coordinator: false,
            bound_to: None,
        }
    }

    fn groups_with(folder_id: &str, incarnation: &str, members: &[&str]) -> AgentGroupsSnapshot {
        use crate::persist::agent_groups::FolderMemberOccupant;
        let occupants = members
            .iter()
            .map(|m| FolderMemberOccupant {
                agent_name: (*m).to_string(),
                occupant: OccupantIdentity {
                    terminal_id: "term-1".into(),
                    agent: Some("claude".into()),
                    session: None,
                    agent_incarnation: None,
                },
            })
            .collect();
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
            folder_member_occupants: Some(BTreeMap::from([(folder_id.into(), occupants)])),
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

    /// [5] P1: Pre-upgrade single-agent guest posts (which lacked
    /// `posted_by_guest_id`) are migrated once on upgrade for both local
    /// `gram.json` and Legacy mirror/witness files, WITHOUT reintroducing a
    /// display-name fallback for post-upgrade records whose binding is missing.
    #[test]
    fn pre_upgrade_single_agent_posts_migrated_once_without_new_display_fallback() {
        let guest_dir = store::tests::TempDir::new("legacy-guest-gram-migrate");
        let gram_dir = store::tests::TempDir::new("legacy-gram-store-migrate");
        std::fs::create_dir_all(&gram_dir.0).unwrap();
        let dev = [0x61u8; 32];
        let grant = GuestGrantInfo {
            terminal_id: "t-1".into(),
            agent_name: Some("shared-agent".into()),
            agent_kind: Some("claude".into()),
            agent_session: Some(crate::api::schema::AgentSessionInfo {
                source: "herdr".into(),
                agent: "claude".into(),
                kind: crate::agent_resume::AgentSessionRefKind::Id,
                value: "sess-1".into(),
            }),
            folder_id: None,
            folder_name: None,
            folder_deleted: None,
            folder_members: None,
        };
        let now = store::now_ms();
        let inv = store::create_invite(
            &guest_dir.0,
            "alice",
            grant,
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            now,
        )
        .unwrap();
        let hello = serde_json::json!({
            "v": 1,
            "invite_id": inv.record.invite_id,
            "secret": inv.secret,
            "device": "iPhone",
        });
        let store::AdmitOutcome::Accepted { guest, .. } = store::admit_in(
            &guest_dir.0,
            &dev,
            &hello,
            &super::super::AccountHello::Absent,
            now + 500,
        )
        .unwrap() else {
            panic!("expected guest accepted");
        };

        // Pre-upgrade local post without `posted_by_guest_id`.
        let mut legacy_local = base_item("pre-local-1", "alice (via HerdrUp)", now + 1_000);
        legacy_local.direction = GramDirection::OwnerToAgent;
        legacy_local.to = Some("shared-agent".into());
        legacy_local.sender = None;
        legacy_local.sender_default_session = None;
        legacy_local.sender_agent_name = None;
        legacy_local.posted_by_guest_id = None;
        std::fs::write(
            gram_dir.0.join("gram.json"),
            serde_json::to_vec_pretty(&[legacy_local]).unwrap(),
        )
        .unwrap();

        // Pre-upgrade mirrored + witnessed post without `posted_by_guest_id`.
        let mut legacy_mirror = base_item("pre-mirror-1", "alice (via HerdrUp)", now + 1_100);
        legacy_mirror.direction = GramDirection::OwnerToAgent;
        legacy_mirror.to = Some("shared-agent".into());
        legacy_mirror.sender = None;
        legacy_mirror.sender_default_session = None;
        legacy_mirror.sender_agent_name = None;
        legacy_mirror.posted_by_guest_id = None;
        super::super::mirror::add_in(
            &guest_dir.0,
            super::super::mirror::MirrorPartition::Legacy,
            legacy_mirror.clone(),
            None,
        )
        .unwrap();
        super::super::mirror::witness_in(
            &guest_dir.0,
            super::super::mirror::MirrorPartition::Legacy,
            legacy_mirror,
        )
        .unwrap();
        // Simulate pre-upgrade base binary storage: base binaries never wrote
        // `legacy-gram-mirror-auth.json`.
        let _ = std::fs::remove_file(guest_dir.0.join("legacy-gram-mirror-auth.json"));

        // Run upgrade migration.
        ensure_legacy_single_agent_posts_migrated(&guest_dir.0, &gram_dir.0);

        let migrated_local = crate::persist::gram::try_load_in(&gram_dir.0).unwrap();
        assert_eq!(
            migrated_local[0].posted_by_guest_id.as_deref(),
            Some(guest.guest_id.as_str())
        );
        assert!(
            visible_to(&guest, &migrated_local[0], None),
            "migrated pre-upgrade local post must remain visible to its single-agent guest"
        );
        let migrated_mirror = super::super::mirror::load_in(
            &guest_dir.0,
            super::super::mirror::MirrorPartition::Legacy,
        )
        .unwrap();
        assert_eq!(
            migrated_mirror[0].posted_by_guest_id.as_deref(),
            Some(guest.guest_id.as_str())
        );
        assert!(visible_to(&guest, &migrated_mirror[0], None));

        // [2] P1: Rollback scenario!
        // 1. Base binary rewrites `gram-mirror.json` & `gram-witnessed.json`
        //    stripping `posted_by_guest_id` from `pre-mirror-1` AND appends a
        //    brand-new rollback-era single-agent post (`rollback-mirror-1` +
        //    `rollback-local-1`) without `posted_by_guest_id`.
        let mut stripped_mirror: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(guest_dir.0.join("gram-mirror.json")).unwrap())
                .unwrap();
        for row in &mut stripped_mirror {
            row.as_object_mut().unwrap().remove("posted_by_guest_id");
        }
        let mut rollback_mirror =
            base_item("rollback-mirror-1", "alice (via HerdrUp)", now + 1_500);
        rollback_mirror.direction = GramDirection::OwnerToAgent;
        rollback_mirror.to = Some("shared-agent".into());
        rollback_mirror.sender = None;
        rollback_mirror.sender_default_session = None;
        rollback_mirror.sender_agent_name = None;
        rollback_mirror.posted_by_guest_id = None;
        stripped_mirror.push(serde_json::to_value(&rollback_mirror).unwrap());
        std::fs::write(
            guest_dir.0.join("gram-mirror.json"),
            serde_json::to_vec_pretty(&stripped_mirror).unwrap(),
        )
        .unwrap();

        let mut rollback_local = base_item("rollback-local-1", "alice (via HerdrUp)", now + 1_600);
        rollback_local.direction = GramDirection::OwnerToAgent;
        rollback_local.to = Some("shared-agent".into());
        rollback_local.sender = None;
        rollback_local.sender_default_session = None;
        rollback_local.sender_agent_name = None;
        rollback_local.posted_by_guest_id = None;
        let mut raw_local: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(gram_dir.0.join("gram.json")).unwrap()).unwrap();
        raw_local.push(serde_json::to_value(&rollback_local).unwrap());
        std::fs::write(
            gram_dir.0.join("gram.json"),
            serde_json::to_vec_pretty(&raw_local).unwrap(),
        )
        .unwrap();

        // Re-upgrade: BOTH the stripped `pre-mirror-1` (via `legacy-gram-mirror-auth.json`)
        // AND the newly written `rollback-local-1` / `rollback-mirror-1` MUST be visible!
        ensure_legacy_single_agent_posts_migrated(&guest_dir.0, &gram_dir.0);
        let reloaded_local = crate::persist::gram::try_load_in(&gram_dir.0).unwrap();
        assert!(
            reloaded_local
                .iter()
                .find(|i| i.id == "rollback-local-1")
                .is_some_and(|i| visible_to(&guest, i, None)),
            "post-rollback legacy local post must migrate and stay visible on re-upgrade"
        );
        let reloaded_mirror = super::super::mirror::load_in(
            &guest_dir.0,
            super::super::mirror::MirrorPartition::Legacy,
        )
        .unwrap();
        assert!(
            reloaded_mirror
                .iter()
                .find(|i| i.id == "pre-mirror-1")
                .is_some_and(|i| visible_to(&guest, i, None)),
            "stripped legacy mirror post must retain authorship via legacy-gram-mirror-auth.json"
        );
        assert!(
            reloaded_mirror
                .iter()
                .find(|i| i.id == "rollback-mirror-1")
                .is_some_and(|i| visible_to(&guest, i, None)),
            "post-rollback legacy mirror post must migrate and stay visible on re-upgrade"
        );

        // 2. Modern post authored by upgraded daemon (`append_in`) with missing
        //    `posted_by_guest_id` is tracked in `gram-auth.json` as modern and
        //    must NEVER fall back to display-name matching!
        let mut modern_lost = base_item("modern-lost-1", "alice (via HerdrUp)", now + 2_000);
        modern_lost.direction = GramDirection::OwnerToAgent;
        modern_lost.to = Some("shared-agent".into());
        modern_lost.sender = None;
        modern_lost.sender_default_session = None;
        modern_lost.sender_agent_name = None;
        modern_lost.posted_by_guest_id = None;
        crate::persist::gram::append_in(&gram_dir.0, modern_lost).unwrap();

        ensure_legacy_single_agent_posts_migrated(&guest_dir.0, &gram_dir.0);
        let reloaded = crate::persist::gram::try_load_in(&gram_dir.0).unwrap();
        let modern = reloaded.iter().find(|i| i.id == "modern-lost-1").unwrap();
        assert_eq!(modern.posted_by_guest_id, None);
        assert!(
            !visible_to(&guest, modern, None),
            "modern post with lost binding must never fall back to display name"
        );
    }

    /// [9] P1: Reusing an agent name on a different terminal must NEVER expose
    /// the earlier unshared terminal's Gram history to a folder guest, and
    /// renaming a live folder member MUST keep its earlier Gram history visible.
    #[test]
    fn folder_gram_matches_live_sender_identity_not_reusable_name() {
        use crate::persist::agent_groups::FolderMemberOccupant;

        let guest = folder_guest("g1", "f1", "inc-1", 1_000);

        // 1. Unshared `term-unshared` sent a Gram under `"shared-agent"`.
        //    Later `term-unshared` exits/renames and `term-new` takes
        //    `"shared-agent"` and joins folder `f1`.
        let mut unshared_gram = base_item("m-old-unshared", "shared-agent", 2_000);
        unshared_gram.sender = Some(OccupantIdentity {
            terminal_id: "term-unshared".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot:1".into()),
        });
        unshared_gram.sender_agent_name = Some("shared-agent".into());

        let groups_reused_name = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 2,
                folders: vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["shared-agent".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([("f1".into(), "inc-1".into())]),
            folder_member_occupants: Some(BTreeMap::from([(
                "f1".into(),
                vec![FolderMemberOccupant {
                    agent_name: "shared-agent".into(),
                    occupant: OccupantIdentity {
                        terminal_id: "term-new".into(),
                        agent: Some("claude".into()),
                        session: None,
                        agent_incarnation: Some("boot:2".into()),
                    },
                }],
            )])),
        };
        assert!(
            !visible_to(&guest, &unshared_gram, Some(&groups_reused_name)),
            "reusing an agent name on a different terminal must NOT expose another terminal's Gram history"
        );

        // 2. Folder member `term-member` sent a Gram under `"old-member-name"`,
        //    then was renamed to `"new-member-name"` while staying in `f1`.
        let mut member_gram = base_item("m-member-before-rename", "old-member-name", 2_500);
        member_gram.sender = Some(OccupantIdentity {
            terminal_id: "term-member".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot:9".into()),
        });
        member_gram.sender_agent_name = Some("old-member-name".into());

        let groups_after_rename = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 3,
                folders: vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["new-member-name".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([("f1".into(), "inc-1".into())]),
            folder_member_occupants: Some(BTreeMap::from([(
                "f1".into(),
                vec![FolderMemberOccupant {
                    agent_name: "new-member-name".into(),
                    occupant: OccupantIdentity {
                        terminal_id: "term-member".into(),
                        agent: Some("claude".into()),
                        session: None,
                        agent_incarnation: Some("boot:9".into()),
                    },
                }],
            )])),
        };
        assert!(
            visible_to(&guest, &member_gram, Some(&groups_after_rename)),
            "renaming a live folder member must preserve visibility of its earlier Gram history"
        );
    }
}
