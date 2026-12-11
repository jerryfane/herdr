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
    if item.created_unix_ms < created_ms {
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
                // guest-serving (default) daemon session, isolating named
                // sessions that share `gram.json`.
                item.sender_default_session == Some(true)
                    && in_folder(&item.from)
                    && item
                        .sender
                        .as_ref()
                        .is_some_and(|sender| sender.agent.is_some())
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
                .any(|former| former.name == agent && item.created_unix_ms < former.until_ms)
    };
    match item.direction {
        // Sent by the agent: from its terminal since it holds it, or from
        // one it left while it held that one.
        GramDirection::AgentToOwner => {
            names_agent(&item.from)
                && super::sent_while_granted(
                    grant,
                    terminal_sessions,
                    former_terminals,
                    item.sender.as_ref(),
                )
        }
        GramDirection::OwnerToAgent => {
            let authored_by_guest = match item.posted_by_guest_id.as_deref() {
                Some(author_id) => author_id == guest_id,
                None => item.from == super::post_from(name),
            };
            item.to.as_deref().is_some_and(names_agent) && authored_by_guest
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

/// Whether a relayed Gram should be retained in the bounded `gram-witnessed.json`
/// witness log: either an active guest could see it right now, OR an active
/// folder guest exists whose acceptance cutoff (`created_ms`) precedes this
/// default-session agent Gram so adding that agent to the shared folder later
/// can backfill its post-acceptance relayed Grams.
pub(crate) fn should_witness_relayed(
    guests: &[store::GuestRecord],
    item: &GramItem,
    groups: Option<&AgentGroupsSnapshot>,
) -> bool {
    any_guest_may_see(guests, item, groups)
        || (item.direction == GramDirection::AgentToOwner
            && item.sender_default_session == Some(true)
            && item
                .sender
                .as_ref()
                .is_some_and(|sender| sender.agent.is_some())
            && guests.iter().any(|guest| {
                !guest.revoked
                    && guest.grant.is_folder()
                    && item.created_unix_ms >= guest.created_ms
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
