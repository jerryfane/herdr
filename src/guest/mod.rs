//! Guest access: one outside person uses one shared agent through the HerdrUp
//! guest relay. This module owns the guest store, invites, admission, the
//! audit log and the live-session registry. The relay client lives in `link`;
//! the per-request gate lives in `crate::api::server::guest_gate`. A guest may
//! bind a share to their HerdrUp account to use it from each of their devices
//! ([`account`]). The owner's own browsers use the same relay with owner
//! grants ([`owner`]); their gate is `crate::api::server::owner_gate`.
//!
//! The interface functions below are the contract with `link`, which is the
//! only production caller of `host_info`, `link_wanted`, `admit`, `serve`,
//! `refresh_account` and `subscribe_changes`.

pub(crate) mod account;
#[cfg(test)]
mod account_tests;
pub(crate) mod audit;
pub(crate) mod gram;
pub(crate) mod link;
pub(crate) mod mcp;
pub(crate) mod mirror;
pub(crate) mod owner;
#[cfg(test)]
mod owner_tests;
pub(crate) mod push;
pub(crate) mod store;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::api::schema::{
    AgentInfo, GuestAuditEntry, GuestAuditEvent, GuestAuditFile, GuestGrantInfo, GuestInfo,
    GuestInviteInfo, GuestLinkInfo, GuestLinkState,
};
use crate::persist::agent_groups::{AgentGroupsSnapshot, AgentGroupsStore};
use store::{
    AccountHello, AdmitOutcome, DeviceRemoval, RelabelScope, RevokeTarget, Revoked, ShortInvite,
};

pub struct GuestHostInfo {
    pub host_id: String,
    pub relay_secret: String,
    pub node_secret: [u8; 32],
    // Contract field; the link's Noise responder derives it from the secret.
    #[allow(dead_code)]
    pub node_public: [u8; 32],
    pub relay_url: String,
}

/// Creates the node key and `host.json` on first use.
pub(crate) fn host_info() -> std::io::Result<GuestHostInfo> {
    let (host, node_secret) = store::load_host(&store::guest_dir())?;
    Ok(GuestHostInfo {
        host_id: host.host_id,
        relay_secret: host.relay_secret,
        node_public: store::x25519_public(&node_secret),
        node_secret,
        relay_url: crate::config::Config::load().config.guest.relay_url,
    })
}

/// At least one non-revoked guest, one unexpired, unused invite, or one live
/// owner grant (see [`store::link_wanted_in`]). Expiry does not fire
/// [`subscribe_changes`]; poll this on a timer too.
pub(crate) fn link_wanted() -> bool {
    store::link_wanted_in(&store::guest_dir(), store::now_ms())
}

/// Guest access belongs to the default session (`session` is `None`). Every
/// session reads the same guest store in the config directory, so the same
/// relay identity, and the relay keeps one socket per host id: a link from a
/// named session replaces the default session's link and the two evict each
/// other (#345). The server holding the link serves every guest, so only the
/// default session links and only it creates invites.
pub(crate) fn session_serves_guests(session: Option<&str>) -> bool {
    session.is_none()
}

/// An invite from a named session would be admitted by the default session's
/// link and served by its server, which does not have the agent.
fn invite_session_check(session: Option<&str>) -> Result<(), OwnerError> {
    if session_serves_guests(session) {
        return Ok(());
    }
    Err((
        "unsupported",
        format!(
            "guest access is served by the default session only; share an agent from the \
             default session, not named session {:?}",
            session.unwrap_or_default()
        ),
    ))
}

/// An admitted guest, bound to one agent grant for one API connection.
#[derive(Debug, Clone)]
pub struct GuestPrincipal {
    pub(crate) guest_id: String,
    pub(crate) name: String,
    pub(crate) fingerprint: String,
    pub(crate) grant: GuestGrantInfo,
    pub(crate) dir: PathBuf,
    /// When the guest accepted: it sees the agent's Grams from here on.
    pub(crate) created_ms: u64,
    /// Names the agent had before the owner renamed it.
    pub(crate) former_names: Vec<store::FormerName>,
    /// Terminals the agent ran in before it was recreated in another one.
    pub(crate) former_terminals: Vec<store::FormerTerminal>,
    /// The sessions the agent ran in its terminal since the grant moved there.
    pub(crate) terminal_sessions: Vec<crate::api::schema::AgentSessionInfo>,
    /// For dynamic folder grants: server-maintained folder incarnation bound at
    /// invite creation.
    pub(crate) folder_incarnation: Option<String>,
}

impl GuestPrincipal {
    fn from_record(record: &store::GuestRecord, dir: PathBuf) -> Self {
        Self {
            guest_id: record.guest_id.clone(),
            name: record.name.clone(),
            fingerprint: record.fingerprint.clone(),
            grant: record.grant.clone(),
            dir,
            created_ms: record.created_ms,
            former_names: record.former_names.clone(),
            former_terminals: record.former_terminals.clone(),
            terminal_sessions: record.terminal_sessions.clone(),
            folder_incarnation: record.folder_incarnation.clone(),
        }
    }

    /// `record` as used from the device with `fingerprint`: the redeeming
    /// device, or another device of an account-bound share's person.
    fn on_device(record: &store::GuestRecord, dir: PathBuf, fingerprint: String) -> Self {
        Self {
            fingerprint,
            ..Self::from_record(record, dir)
        }
    }

    /// This guest with its grant and rename history as stored now, as a new
    /// connection's admission would read them; `None` once the guest was
    /// revoked or removed, its record holds another device's key, or the
    /// owner removed this device from the share.
    pub(crate) fn current(&self) -> Option<Self> {
        let record = store::active_record(&self.dir, &self.guest_id)?;
        record
            .admits_fingerprint(&self.fingerprint)
            .then(|| Self::on_device(&record, self.dir.clone(), self.fingerprint.clone()))
    }

    /// Registers this connection as live, so revoking the guest (or removing
    /// this device) closes it.
    pub(crate) fn register_live(&self) -> LiveSession {
        let device = device_live_key(&self.guest_id, &self.fingerprint);
        register_live_keys(&[self.guest_id.as_str(), device.as_str()])
    }

    /// Whether the guest shares the agent's Gram now. Read from the store on
    /// every call, so `guest.update` applies to sessions already admitted.
    pub(crate) fn shares_gram(&self) -> bool {
        store::shares_gram(&self.dir, &self.guest_id)
    }

    pub(crate) fn shares_sites(&self) -> bool {
        store::shares_sites(&self.dir, &self.guest_id)
    }

    /// `<name> (via HerdrUp): `, prefixed to every prompt.
    pub(crate) fn label(&self) -> String {
        store::guest_label(&self.name)
    }

    /// `<name> (via HerdrUp)`, the sender of the guest's Gram posts.
    pub(crate) fn post_from(&self) -> String {
        post_from(&self.name)
    }

    /// Record one audit event. Audit failures are logged, never fatal.
    pub(crate) fn audit(
        &self,
        event: GuestAuditEvent,
        method: Option<&str>,
        text: Option<String>,
        file: Option<GuestAuditFile>,
    ) {
        self.audit_for_agent(event, method, text, file, &self.grant.terminal_id, None);
    }

    /// Record one audit event targeting a specific resolved agent (used by
    /// folder grants to record `folder_id`, resolved `terminal_id`, and
    /// `agent_name`). Audit failures are logged, never fatal.
    pub(crate) fn audit_for_agent(
        &self,
        event: GuestAuditEvent,
        method: Option<&str>,
        text: Option<String>,
        file: Option<GuestAuditFile>,
        terminal_id: &str,
        agent_name: Option<&str>,
    ) {
        let entry = GuestAuditEntry {
            ts_ms: store::now_ms(),
            guest_id: self.guest_id.clone(),
            name: self.name.clone(),
            fingerprint: self.fingerprint.clone(),
            event,
            pane: terminal_id.to_string(),
            folder_id: self.grant.folder_id.clone(),
            agent_name: agent_name.map(str::to_string),
            method: method.map(str::to_string),
            text,
            file,
        };
        if let Err(err) = audit::append(&self.dir, &entry) {
            tracing::warn!(err = %err, "guest audit log write failed");
        }
    }
}

fn same_kind(a: &str, b: &str) -> bool {
    match (
        crate::detect::parse_agent_label(a),
        crate::detect::parse_agent_label(b),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// `<name> (via HerdrUp)`, the sender of a guest's Gram posts.
pub(crate) fn post_from(name: &str) -> String {
    store::guest_label(name).trim_end_matches(": ").to_string()
}

/// The grant names the agent with this name and kind in this terminal. The
/// harness session may change: a restarted agent keeps its guest. The name
/// follows the owner's renames (see [`follow_rename`]). Folder grants never
/// match single-agent helpers.
pub(crate) fn grant_names(
    grant: &GuestGrantInfo,
    terminal_id: &str,
    name: Option<&str>,
    kind: &str,
) -> bool {
    !grant.is_folder()
        && grant.agent_name.is_some()
        && grant.agent_name.as_deref() == name
        && grant_holds(grant, terminal_id, kind)
}

/// The grant's terminal and agent kind, whatever the agent is called.
fn grant_holds(grant: &GuestGrantInfo, terminal_id: &str, kind: &str) -> bool {
    !grant.is_folder() && grant.terminal_id == terminal_id && same_kind(kind, grant.kind())
}

/// A Gram to the owner came from the granted agent: sent from its terminal,
/// by an agent of its kind, under its name. A Gram with no recorded local
/// sender (relayed, remote, sent without a pane, or older) never qualifies,
/// whatever its `from` says.
pub(crate) fn grant_sent(
    grant: &GuestGrantInfo,
    from: &str,
    sender: Option<&crate::persist::gram::GramSender>,
) -> bool {
    grant.agent_name.as_deref() == Some(from) && sent_from_grant(grant, sender)
}

/// The recorded sender is the grant's terminal and agent kind.
pub(crate) fn sent_from_grant(
    grant: &GuestGrantInfo,
    sender: Option<&crate::persist::gram::GramSender>,
) -> bool {
    sender.is_some_and(|sender| {
        sender
            .agent
            .as_deref()
            .is_some_and(|kind| grant_holds(grant, &sender.terminal_id, kind))
    })
}

/// A Gram was sent by the granted agent, with the grant's kind: from the
/// grant's terminal, or from a terminal it left. A terminal the grant
/// followed the agent to (see [`follow_recreated_agents`]) counts only for
/// the sessions the agent ran there since, as this machine recorded them
/// when the Gram was sent (`GramSender::session`): before the agent came,
/// that terminal held another conversation. No timestamp is compared, so a
/// coordinator's clock cannot widen or narrow this.
pub(crate) fn sent_while_granted(
    grant: &GuestGrantInfo,
    terminal_sessions: &[crate::api::schema::AgentSessionInfo],
    former_terminals: &[store::FormerTerminal],
    sender: Option<&crate::persist::gram::GramSender>,
) -> bool {
    let Some(sender) = sender else {
        return false;
    };
    if !sender
        .agent
        .as_deref()
        .is_some_and(|kind| same_kind(kind, grant.kind()))
    {
        return false;
    }
    let sent_in = |sessions: &[crate::api::schema::AgentSessionInfo]| {
        sessions.is_empty()
            || sender
                .session
                .as_ref()
                .is_some_and(|session| sessions.contains(session))
    };
    if sender.terminal_id == grant.terminal_id {
        return sent_in(terminal_sessions);
    }
    former_terminals
        .iter()
        .any(|former| former.terminal_id == sender.terminal_id && sent_in(&former.sessions))
}

/// The owner renamed the agent in `terminal_id` from `old` to `new`. Its
/// guests and pending invites follow it: the grant is the terminal's agent,
/// not the name, so a guest keeps access without a new invite, and another
/// agent that takes `old` later gets nothing. With no `old` (the name was
/// cleared, or the agent lost it when it exited), the terminal's grants
/// follow from the last name they knew it by.
pub(crate) fn follow_rename(terminal_id: &str, old: Option<&str>, new: &str, kind: &str) {
    let dir = store::guest_dir();
    // No guest was ever invited here: leave the guest directory alone.
    if old == Some(new) || !dir.join("guests.json").exists() {
        return;
    }
    match store::rename_grants(&dir, terminal_id, old, new, kind, store::now_ms()) {
        Ok(true) => notify_changes(),
        Ok(false) => {}
        Err(err) => tracing::warn!(err = %err, "guest grant rename failed"),
    }
}

/// The agent `name` of kind `kind` in `terminal_id` sends a Gram from
/// harness session `session`, as this machine sees it run there. A guest
/// grant that followed this agent to that terminal takes the session first,
/// so its Gram (and a relayed Gram's copy) is the guest's at once after the
/// agent restarted there, not only once the guest probed it (#387-f2).
pub(crate) fn note_sending_session(
    terminal_id: &str,
    name: Option<&str>,
    kind: Option<&str>,
    session: Option<&crate::api::schema::AgentSessionInfo>,
) {
    let (Some(name), Some(kind), Some(session)) = (name, kind, session) else {
        return;
    };
    let dir = store::guest_dir();
    // No guest was ever invited here: leave the guest directory alone.
    if !dir.join("guests.json").exists() {
        return;
    }
    match store::note_terminal_session(&dir, terminal_id, name, kind, session) {
        Ok(true) => notify_changes(),
        Ok(false) => {}
        Err(err) => tracing::warn!(err = %err, "guest grant session record failed"),
    }
}

/// A terminal holding an agent session, as this server sees it now.
pub(crate) struct SessionHolder {
    pub terminal_id: String,
    pub session: crate::api::schema::AgentSessionInfo,
    /// The agent kind in the terminal when a grant may move there: a live
    /// local agent, not archived and not being transferred. `None` still
    /// holds the session.
    pub kind: Option<String>,
    /// The agent's name there.
    pub name: Option<String>,
}

/// The terminal the grant's agent was recreated in: the grant's terminal is
/// not in `terminals` (live or archived), and exactly one holder has the
/// grant's exact harness session, with the grant's agent kind. Two holders
/// of the session, or another kind there, leave the grant where it is.
fn recreated_in<'a>(
    grant: &GuestGrantInfo,
    terminals: &std::collections::HashSet<String>,
    holders: &'a [SessionHolder],
) -> Option<&'a SessionHolder> {
    if grant.is_folder() || terminals.contains(&grant.terminal_id) {
        return None;
    }
    let grant_session = grant.agent_session.as_ref()?;
    let mut holding = holders
        .iter()
        .filter(|holder| &holder.session == grant_session);
    let holder = holding.next()?;
    if holding.next().is_some() {
        return None;
    }
    holder
        .kind
        .as_deref()
        .is_some_and(|kind| same_kind(kind, grant.kind()))
        .then_some(holder)
}

/// The owner recreated agents in new terminals, resuming their harness
/// sessions (or the server restarted without some terminals). A guest grant or
/// pending invite whose terminal is gone follows its agent session to the one
/// terminal now holding it; see [`recreated_in`] for when it stays. `terminals`
/// holds every live and archived terminal id, `holders` every terminal with
/// an agent session. Only the default session serves guests: a named
/// session's terminals are not the store's, so it never moves a grant.
pub(crate) fn follow_recreated_agents(
    terminals: &std::collections::HashSet<String>,
    holders: &[SessionHolder],
) {
    let dir = store::guest_dir();
    // No guest was ever invited here: leave the guest directory alone.
    if !session_serves_guests(crate::session::active_name().as_deref())
        || !dir.join("guests.json").exists()
    {
        return;
    }
    let rebound = store::rebind_grants(&dir, store::now_ms(), |grant| {
        recreated_in(grant, terminals, holders)
    });
    match rebound {
        Ok(rebound) if rebound.is_empty() => {}
        Ok(rebound) => {
            for moved in &rebound {
                tracing::info!(
                    id = %moved.id,
                    invite = moved.invite,
                    from = %moved.from,
                    to = %moved.to,
                    "guest grant followed its agent session to a new terminal"
                );
            }
            notify_changes();
        }
        Err(err) => tracing::warn!(err = %err, "guest grants did not follow recreated agents"),
    }
}

// Short-lived per-connection value; the contract shape stays unboxed.
#[allow(clippy::large_enum_variant)]
pub enum Admission {
    /// `account` is set for an account-bound share (see [`AccountSession`]).
    Admitted {
        principal: GuestPrincipal,
        reply: serde_json::Value,
        account: Option<AccountSession>,
    },
    Refused(&'static str),
}

/// Who an account-bound session belongs to: a guest share or an owner
/// grant. Its statement is refreshed against that record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountHolder {
    Guest(String),
    Owner(String),
}

/// An admitted account-bound session: it ends at `deadline_ms` unless the
/// device sends a newer statement in-band ([`refresh_account`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSession {
    pub(crate) holder: AccountHolder,
    pub(crate) device_pub: [u8; 32],
    /// Unix ms: the statement's `exp` plus the allowed skew (for an owner
    /// grant, never past the grant's expiry).
    pub(crate) deadline_ms: u64,
}

impl AccountSession {
    /// Time left until the deadline.
    pub(crate) fn left(&self) -> Duration {
        Duration::from_millis(self.deadline_ms.saturating_sub(store::now_ms()))
    }
}

/// Who a relay connection serves: a guest on its share, or the owner's
/// browser on an owner grant.
// One per connection and moved, not stored.
#[allow(clippy::large_enum_variant)]
pub enum Principal {
    Guest(GuestPrincipal),
    Owner(owner::OwnerPrincipal),
    Mcp(mcp::McpPrincipal),
}

/// Message-1 payload in, message-2 payload out. A hello with
/// `"mode": "owner"` is checked against owner grants only; any other hello
/// against guest shares only, even when one key holds both.
pub(crate) fn admit(
    device_pub: [u8; 32],
    hello: &serde_json::Value,
) -> link::host::Admission<Principal> {
    admit_principal_in(
        store::guest_dir(),
        &account::Env::PRODUCTION,
        device_pub,
        hello,
    )
}

pub(crate) fn admit_principal_in(
    dir: PathBuf,
    env: &account::Env<'_>,
    device_pub: [u8; 32],
    hello: &serde_json::Value,
) -> link::host::Admission<Principal> {
    use link::host::Admission as Link;
    match hello.get("mode").and_then(serde_json::Value::as_str) {
        Some("owner") => {
            return match owner::admit_in(&dir, env, device_pub, hello, store::now_ms()) {
                Ok(admitted) => Link::Admitted {
                    principal: Principal::Owner(admitted.principal),
                    reply: admitted.reply,
                    account: Some(admitted.account),
                },
                Err(code) => Link::Refused(code),
            };
        }
        Some("mcp") => {
            return match mcp::admit_in(&dir, device_pub, store::now_ms()) {
                Ok(admitted) => Link::Admitted {
                    principal: Principal::Mcp(admitted.principal),
                    reply: admitted.reply,
                    account: None,
                },
                Err(code) => Link::Refused(code),
            };
        }
        _ => {}
    }
    match admit_with(dir, env, device_pub, hello) {
        Admission::Admitted {
            principal,
            reply,
            account,
        } => Link::Admitted {
            principal: Principal::Guest(principal),
            reply,
            account,
        },
        Admission::Refused(code) => Link::Refused(code),
    }
}

/// A guest hello in `dir`, with the production account service.
#[cfg(test)]
pub(crate) fn admit_in(dir: PathBuf, device_pub: [u8; 32], hello: &serde_json::Value) -> Admission {
    admit_with(dir, &account::Env::PRODUCTION, device_pub, hello)
}

/// Checks a hello's `account` statement for this host and device. Absent
/// for a plain hello, which never reads the account settings or keys.
fn account_hello(
    dir: &std::path::Path,
    env: &account::Env<'_>,
    device_pub: &[u8; 32],
    hello: &serde_json::Value,
    now: u64,
) -> AccountHello {
    let jws = match hello.get("account") {
        None | Some(serde_json::Value::Null) => return AccountHello::Absent,
        Some(serde_json::Value::String(jws)) => jws,
        Some(_) => return AccountHello::Refused(account::codes::INVALID),
    };
    let settings = (env.settings)();
    if !settings.enabled {
        return AccountHello::Refused(account::codes::DISABLED);
    }
    let host = match store::load_host(dir) {
        Ok((host, _)) => host,
        Err(err) => {
            tracing::warn!(err = %err, "guest host identity unavailable; refusing statement");
            return AccountHello::Refused(account::codes::INVALID);
        }
    };
    match account::check(
        dir,
        &settings,
        env.fetch_keys,
        &host.host_id,
        device_pub,
        jws,
        now,
    ) {
        Ok(verified) => AccountHello::Verified(verified),
        Err(code) => AccountHello::Refused(code),
    }
}

pub(crate) fn admit_with(
    dir: PathBuf,
    env: &account::Env<'_>,
    device_pub: [u8; 32],
    hello: &serde_json::Value,
) -> Admission {
    admit_with_groups(dir, env, device_pub, hello, None)
}

pub(crate) fn admit_with_groups(
    dir: PathBuf,
    env: &account::Env<'_>,
    device_pub: [u8; 32],
    hello: &serde_json::Value,
    groups: Option<&AgentGroupsSnapshot>,
) -> Admission {
    let now = store::now_ms();
    let statement = account_hello(&dir, env, &device_pub, hello, now);
    let outcome = match store::admit_in_with_folder_check(
        &dir,
        &device_pub,
        hello,
        &statement,
        now,
        |folder_id, incarnation| {
            // Runs inside the guest-store lock right before consuming the
            // invite, so when no synthetic snapshot was injected by tests we
            // load the live `agent-groups` snapshot here rather than checking a
            // stale pre-lock snapshot.
            if let Some(snapshot) = groups {
                snapshot.folder_matching(folder_id, incarnation).is_some()
            } else {
                AgentGroupsStore::open(AgentGroupsStore::default_session_root())
                    .try_get_snapshot()
                    .ok()
                    .is_some_and(|snapshot| {
                        snapshot.folder_matching(folder_id, incarnation).is_some()
                    })
            }
        },
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            tracing::warn!(err = %err, "guest store unavailable; refusing guest");
            return Admission::Refused("unknown");
        }
    };
    let (record, event, added) = match outcome {
        AdmitOutcome::Refused(error) => return Admission::Refused(error),
        AdmitOutcome::Accepted {
            guest,
            replaced,
            short,
        } => {
            // Close the replaced grants' live sessions now, not at their next
            // request, and stop pushing to them.
            for guest_id in &replaced {
                revoke_live(guest_id);
                forget_guest(&dir, guest_id);
            }
            if let Some(short) = short {
                delete_short_invite(&dir, short);
            }
            notify_changes();
            (guest, Some(GuestAuditEvent::Accepted), None)
        }
        AdmitOutcome::Returning {
            guest,
            connected,
            added,
        } => (
            guest,
            connected.then_some(GuestAuditEvent::Connected),
            added,
        ),
    };
    let principal = GuestPrincipal::on_device(&record, dir, store::fingerprint(&device_pub));
    if let Some(device) = &added {
        principal.audit(
            GuestAuditEvent::DeviceAdded,
            None,
            (!device.device.is_empty()).then(|| device.device.clone()),
            None,
        );
        (env.notify_owner)(device_added_alert(&record, device));
        notify_changes();
    }
    if let Some(event) = event {
        principal.audit(event, None, None, None);
    }
    let account = match (&record.account, &statement) {
        (Some(_), AccountHello::Verified(verified)) => Some(AccountSession {
            holder: AccountHolder::Guest(record.guest_id.clone()),
            device_pub,
            deadline_ms: verified.deadline_ms,
        }),
        _ => None,
    };
    let mut reply = serde_json::json!({
        "ok": true,
        "guest_id": record.guest_id,
        "name": record.name,
        "machine_label": record.machine_label,
        "owner_name": record.owner_name,
        "agent": {"name": record.grant.agent_name, "target": record.grant.terminal_id},
        // `multi_request`: the connection serves further requests after a
        // reply (see `serve_session` in the API's guest gate).
        "features": {"gram": record.share_gram, "push": true, "multi_request": true},
    });
    if let Some(folder_id) = record.grant.folder_id() {
        let loaded_post;
        let snapshot = match groups {
            Some(snapshot) => Some(snapshot),
            None => {
                loaded_post = AgentGroupsStore::open(AgentGroupsStore::default_session_root())
                    .try_get_snapshot()
                    .ok();
                loaded_post.as_ref()
            }
        };
        let live_folder = snapshot.and_then(|snapshot| {
            snapshot.folder_matching(folder_id, record.folder_incarnation.as_deref())
        });
        let folder_name = live_folder
            .map(|folder| folder.name.as_str())
            .or(record.grant.folder_name.as_deref())
            .unwrap_or(folder_id);
        reply["folder"] = serde_json::json!({
            "id": folder_id,
            "name": folder_name,
            "deleted": live_folder.is_none(),
        });
        reply["features"]["folder"] = serde_json::json!(true);
    }
    // An account-bound session ends at this deadline unless the guest sends
    // `{"t":"account.refresh","account":"<jws>"}` before it.
    if let Some(session) = &account {
        reply["account"] = serde_json::json!({"deadline_unix": session.deadline_ms / 1000});
    }
    Admission::Admitted {
        principal,
        reply,
        account,
    }
}

/// The owner's alert for a device a person added to an account-bound share.
fn device_added_alert(
    record: &store::GuestRecord,
    device: &store::AccountDevice,
) -> crate::push::PushNotification {
    let target = if let Some(folder_id) = record.grant.folder_id() {
        let folder_name = record.grant.folder_name.as_deref().unwrap_or(folder_id);
        format!("folder {folder_name}")
    } else {
        record
            .grant
            .agent_name
            .as_deref()
            .unwrap_or(&record.grant.terminal_id)
            .to_string()
    };
    let device_name = if device.device.is_empty() {
        "A new device"
    } else {
        device.device.as_str()
    };
    crate::push::PushNotification {
        title: format!("{} added a device", record.name),
        body: format!(
            "{device_name} ({}) can now use {target}",
            device.fingerprint
        ),
        pane_id: String::new(),
        workspace_id: String::new(),
        kind: crate::push::PushKind::GuestDevice,
        guest_scope: None,
        ask_source: None,
        ask: None,
        turn_origin: None,
    }
}

/// `account.refresh` on a live account-bound session: the new deadline when
/// the statement is valid for the session's account and device and the
/// device is still on the share (or its owner grant is still live), else the
/// code that ends the session.
pub(crate) fn refresh_account(session: &AccountSession, jws: &str) -> Result<u64, &'static str> {
    refresh_account_in(&store::guest_dir(), &account::Env::PRODUCTION, session, jws)
}

pub(crate) fn refresh_account_in(
    dir: &std::path::Path,
    env: &account::Env<'_>,
    session: &AccountSession,
    jws: &str,
) -> Result<u64, &'static str> {
    let guest_id = match &session.holder {
        AccountHolder::Guest(guest_id) => guest_id,
        AccountHolder::Owner(grant_id) => {
            return owner::refresh_in(
                dir,
                env,
                grant_id,
                &session.device_pub,
                jws,
                store::now_ms(),
            )
        }
    };
    let hello = serde_json::json!({ "account": jws });
    let verified = match account_hello(dir, env, &session.device_pub, &hello, store::now_ms()) {
        AccountHello::Verified(verified) => verified,
        AccountHello::Refused(code) => return Err(code),
        AccountHello::Absent => return Err(account::codes::REQUIRED),
    };
    store::account_session_holds(dir, guest_id, &session.device_pub, &verified)?;
    Ok(verified.deadline_ms)
}

/// Run one API connection as `principal`. Blocks until the connection's
/// session ends (see `features.multi_request`), then closes the stream.
pub(crate) fn serve(principal: Principal, stream: std::os::unix::net::UnixStream) {
    match principal {
        Principal::Guest(guest) => crate::api::serve_guest_stream(guest, stream),
        Principal::Owner(owner) => crate::api::serve_owner_stream(owner, stream),
        Principal::Mcp(mcp) => crate::api::serve_mcp_stream(mcp, stream),
    }
}

#[derive(Clone, Serialize)]
pub struct LinkStatus {
    pub state: &'static str,
    pub last_error: Option<String>,
}

static LINK_STATUS: Mutex<Option<LinkStatus>> = Mutex::new(None);
/// Signalled on every [`LINK_STATUS`] change.
static LINK_CHANGED: Condvar = Condvar::new();
/// How long a new invite waits for the relay link before storing its short
/// link: the relay accepts invites only from a host that has connected.
const SHORT_INVITE_LINK_WAIT: Duration = Duration::from_secs(5);

pub(crate) fn set_link_status(status: LinkStatus) {
    *LINK_STATUS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(status);
    LINK_CHANGED.notify_all();
}

/// Whether the relay link is up, waiting up to `timeout` for it to come up.
fn wait_link_up(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut status = LINK_STATUS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    loop {
        if status.as_ref().is_some_and(|status| status.state == "up") {
            return true;
        }
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
        else {
            return false;
        };
        status = LINK_CHANGED
            .wait_timeout(status, left)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0;
    }
}

fn link_info() -> GuestLinkInfo {
    let status = LINK_STATUS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(status) = status else {
        return GuestLinkInfo {
            state: GuestLinkState::Off,
            last_error: None,
        };
    };
    let state = match status.state {
        "connecting" => GuestLinkState::Connecting,
        "up" => GuestLinkState::Up,
        "retrying" => GuestLinkState::Retrying,
        _ => GuestLinkState::Off,
    };
    GuestLinkInfo {
        state,
        last_error: status.last_error,
    }
}

static SUBSCRIBERS: Mutex<Vec<mpsc::Sender<()>>> = Mutex::new(Vec::new());

/// Fires when guests, invites or owner grants change (created, accepted,
/// renewed, revoked).
pub(crate) fn subscribe_changes() -> mpsc::Receiver<()> {
    let (tx, rx) = mpsc::channel();
    SUBSCRIBERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(tx);
    rx
}

#[cfg(test)]
thread_local! {
    /// [`notify_changes`] calls made on this thread: subscribers are global,
    /// so tests running in parallel count their own notifications here.
    pub(crate) static NOTIFIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn notify_changes() {
    #[cfg(test)]
    NOTIFIED.with(|count| count.set(count.get() + 1));
    SUBSCRIBERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|subscriber| subscriber.send(()).is_ok());
}

/// Live guest connections per guest id, and per guest device
/// ([`device_live_key`]). Revoke trips every flag; gates and stream watchers
/// check theirs and close with `guest_revoked`.
static LIVE: Mutex<Option<HashMap<String, Vec<Weak<AtomicBool>>>>> = Mutex::new(None);

pub(crate) struct LiveSession {
    revoked: Arc<AtomicBool>,
}

impl LiveSession {
    pub(crate) fn revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// A view of this session's revocation flag that does not keep the
    /// session live (it never counts against the connection cap).
    pub(crate) fn watch(&self) -> LiveRevocationWatch {
        LiveRevocationWatch(Arc::downgrade(&self.revoked))
    }
}

/// See [`LiveSession::watch`]. Once the session is gone, its flag can no
/// longer report a revoke; callers also check the store.
pub(crate) struct LiveRevocationWatch(Weak<AtomicBool>);

impl LiveRevocationWatch {
    pub(crate) fn tripped(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|revoked| revoked.load(Ordering::Acquire))
    }
}

#[cfg(test)]
pub(crate) fn register_live(guest_id: &str) -> LiveSession {
    register_live_keys(&[guest_id])
}

/// The live-registry key of one device of a guest.
fn device_live_key(guest_id: &str, fingerprint: &str) -> String {
    format!("{guest_id}\n{fingerprint}")
}

/// One live connection under `key`, or `None` while `cap` connections are
/// already live there. Counted and registered under one lock, so two
/// connections at once cannot both take the last slot.
fn register_live_capped(key: &str, cap: usize) -> Option<LiveSession> {
    let revoked = Arc::new(AtomicBool::new(false));
    let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let sessions = live
        .get_or_insert_with(HashMap::new)
        .entry(key.to_string())
        .or_default();
    sessions.retain(|session| session.strong_count() > 0);
    if sessions.len() >= cap {
        return None;
    }
    sessions.push(Arc::downgrade(&revoked));
    Some(LiveSession { revoked })
}

/// One live connection, closed by revoking any of `keys`.
fn register_live_keys(keys: &[&str]) -> LiveSession {
    let revoked = Arc::new(AtomicBool::new(false));
    let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let live = live.get_or_insert_with(HashMap::new);
    // Drop ended connections, and keys (guests, devices) with none left.
    live.retain(|_, sessions| {
        sessions.retain(|session| session.strong_count() > 0);
        !sessions.is_empty()
    });
    for key in keys {
        live.entry((*key).to_string())
            .or_default()
            .push(Arc::downgrade(&revoked));
    }
    LiveSession { revoked }
}

/// Closes the live connections registered under `key`; returns how many.
fn revoke_live(key: &str) -> usize {
    let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(sessions) = live.as_mut().and_then(|live| live.remove(key)) else {
        return 0;
    };
    sessions
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|flag| !flag.swap(true, Ordering::AcqRel))
        .count()
}

/// Owner RPC failure: an API error code and message.
pub(crate) type OwnerError = (&'static str, String);

fn io_error(err: std::io::Error) -> OwnerError {
    ("guest_store_failed", err.to_string())
}

/// The relay a new invite's links point at, how long its short link waits
/// for the relay link to come up, and whether the invite offers binding the
/// share to the guest's account (`acct: 1`).
pub(crate) struct InviteRelay {
    pub url: String,
    pub link_wait: Duration,
    pub accounts: bool,
}

impl InviteRelay {
    /// `[guest] relay_url` and `[guest] accounts`, waiting
    /// [`SHORT_INVITE_LINK_WAIT`].
    pub(crate) fn configured() -> Self {
        let guest = crate::config::Config::load().config.guest;
        Self {
            url: guest.relay_url,
            link_wait: SHORT_INVITE_LINK_WAIT,
            accounts: guest.accounts,
        }
    }
}

/// Validate common invite parameters (`session`, `name`, `owner_name`,
/// `machine_label`, `ttl_secs`).
fn validate_invite_params(
    name: &str,
    owner_name: &str,
    machine_label: &str,
    ttl_secs: Option<u64>,
) -> Result<u64, OwnerError> {
    invite_session_check(crate::session::active_name().as_deref())?;
    if !store::valid_guest_name(name) {
        return Err((
            "guest_invalid_name",
            "guest name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$".into(),
        ));
    }
    for (field, value) in [("owner_name", owner_name), ("machine_label", machine_label)] {
        check_label(field, value)?;
    }
    let ttl_secs = ttl_secs.unwrap_or(store::DEFAULT_INVITE_TTL_SECS);
    if !(store::MIN_INVITE_TTL_SECS..=store::MAX_INVITE_TTL_SECS).contains(&ttl_secs) {
        return Err((
            "invalid_params",
            format!(
                "ttl_secs must be {} to {}",
                store::MIN_INVITE_TTL_SECS,
                store::MAX_INVITE_TTL_SECS
            ),
        ));
    }
    Ok(ttl_secs)
}

/// `guest.invite.create` after the app resolved `agent` and its live check.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_invite(
    agent: &AgentInfo,
    running: bool,
    name: &str,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: Option<u64>,
    share_gram: bool,
    relay: &InviteRelay,
) -> Result<(GuestInviteInfo, String, String), OwnerError> {
    create_invite_with_sites(
        agent,
        running,
        name,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        false,
        relay,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_invite_with_sites(
    agent: &AgentInfo,
    running: bool,
    name: &str,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: Option<u64>,
    share_gram: bool,
    share_sites: bool,
    relay: &InviteRelay,
) -> Result<(GuestInviteInfo, String, String), OwnerError> {
    let ttl_secs = validate_invite_params(name, owner_name, machine_label, ttl_secs)?;
    let grant = invite_grant(agent, running)?;
    create_invite_with_grant(
        grant,
        None,
        name,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        share_sites,
        relay,
        None,
    )
}

/// `guest.invite.create` for a dynamic owner folder (`folder_id`). Validates
/// `folder_id` exists in live `groups` (default session only) and binds the
/// invite to the folder's server-maintained incarnation token.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_folder_invite(
    groups: &AgentGroupsSnapshot,
    folder_id: &str,
    name: &str,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: Option<u64>,
    share_gram: bool,
    relay: &InviteRelay,
) -> Result<(GuestInviteInfo, String, String), OwnerError> {
    create_folder_invite_with_sites(
        groups,
        folder_id,
        name,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        false,
        relay,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_folder_invite_with_sites(
    groups: &AgentGroupsSnapshot,
    folder_id: &str,
    name: &str,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: Option<u64>,
    share_gram: bool,
    share_sites: bool,
    relay: &InviteRelay,
) -> Result<(GuestInviteInfo, String, String), OwnerError> {
    let ttl_secs = validate_invite_params(name, owner_name, machine_label, ttl_secs)?;
    let Some(folder) = groups
        .groups
        .folders
        .iter()
        .find(|folder| folder.id == folder_id)
    else {
        return Err((
            "folder_not_found",
            format!("no folder with id {folder_id:?}"),
        ));
    };
    let Some(incarnation) = groups.incarnation(folder_id).map(str::to_string) else {
        return Err((
            "guest_store_failed",
            "folder incarnation unavailable".into(),
        ));
    };
    let grant = GuestGrantInfo::folder(folder.id.clone(), folder.name.clone());
    create_invite_with_grant(
        grant,
        Some(incarnation),
        name,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        share_sites,
        relay,
        Some(groups),
    )
}

#[allow(clippy::too_many_arguments)]
fn create_invite_with_grant(
    grant: GuestGrantInfo,
    folder_incarnation: Option<String>,
    name: &str,
    owner_name: &str,
    machine_label: &str,
    machine_label_rev: u64,
    ttl_secs: u64,
    share_gram: bool,
    share_sites: bool,
    relay: &InviteRelay,
    groups: Option<&AgentGroupsSnapshot>,
) -> Result<(GuestInviteInfo, String, String), OwnerError> {
    let dir = store::guest_dir();
    let (host, node_secret) = store::load_host(&dir).map_err(io_error)?;
    let invite = store::create_invite_with_incarnation_and_sites(
        &dir,
        name,
        grant,
        folder_incarnation,
        owner_name,
        machine_label,
        machine_label_rev,
        ttl_secs,
        share_gram,
        share_sites,
        store::now_ms(),
    )
    .map_err(io_error)?;
    notify_changes();
    let (url, web_url) = share_links(&dir, relay, &host, &node_secret, &invite);
    let mut info = invite.record.info();
    if let Some(groups) = groups {
        enrich_folder_grant(
            &mut info.grant,
            invite.record.folder_incarnation.as_deref(),
            groups,
        );
    }
    Ok((info, url, web_url))
}

/// The app link and the web link for a new invite: the short web link when
/// the relay stored the sealed invite, else the long one. The relay stores
/// invites only for a host that has connected, and the link may have started
/// dialling just now for this invite, so the request waits up to `link_wait`
/// for the link to come up.
fn share_links(
    dir: &std::path::Path,
    relay: &InviteRelay,
    host: &store::HostIdentity,
    node_secret: &[u8; 32],
    invite: &store::NewInvite,
) -> (String, String) {
    let (relay_url, link_wait) = (relay.url.as_str(), relay.link_wait);
    let payload = store::invite_payload(
        relay_url,
        host,
        &store::x25519_public(node_secret),
        invite,
        relay.accounts,
    );
    let (url, long_web_url) = store::invite_links(relay_url, &payload);
    if !wait_link_up(link_wait) {
        tracing::warn!("guest relay link is not up; trying the short invite link anyway");
    }
    let web_url = publish_short_invite(dir, relay_url, host, &invite.record, &payload)
        .unwrap_or(long_web_url);
    (url, web_url)
}

/// Store the sealed invite on the relay for a short web link. `None`, after a
/// warning, when the relay refuses or is unreachable: the long link always
/// works, and an old relay has no invite store.
fn publish_short_invite(
    dir: &std::path::Path,
    relay_url: &str,
    host: &store::HostIdentity,
    record: &store::InviteRecord,
    payload: &str,
) -> Option<String> {
    let relay = relay_url.trim_end_matches('/');
    let published = match link::invite::publish(
        relay,
        host,
        record.expires_ms / 1000,
        payload.as_bytes(),
    ) {
        Ok(published) => published,
        Err(error) => {
            tracing::warn!(error = %error, "short invite link unavailable; sharing the long link");
            return None;
        }
    };
    let short = ShortInvite {
        id: published.id,
        relay: relay.to_owned(),
    };
    match store::set_invite_short(dir, &record.invite_id, short.clone()) {
        Ok(true) => Some(published.web_url),
        // Revoked before its link was even handed out.
        Ok(false) => {
            delete_short_invite(dir, short);
            None
        }
        Err(err) => {
            tracing::warn!(err = %err, "short invite not recorded; sharing the long link");
            delete_short_invite(dir, short);
            None
        }
    }
}

/// Drop a short invite's relay blob, best effort, off the caller's thread.
fn delete_short_invite(dir: &std::path::Path, short: ShortInvite) {
    let host = match store::load_host(dir) {
        Ok((host, _)) => host,
        Err(err) => {
            tracing::warn!(err = %err, "guest keys unavailable; short invite blob kept until it expires");
            return;
        }
    };
    let spawned = crate::thread_spawn::Builder::new()
        .name("herdr-guest-invite-delete".into())
        .spawn(move || {
            if let Err(error) = link::invite::delete(&short.relay, &host, &short.id) {
                tracing::warn!(error = %error, "short invite blob deletion failed; it expires on the relay");
            }
        });
    if let Err(err) = spawned {
        tracing::warn!(err = %err, "short invite blob deletion not started");
    }
}

/// The grant for a live, named, local agent with a stable harness session,
/// checked like `herdr machine grant`.
fn invite_grant(agent: &AgentInfo, running: bool) -> Result<GuestGrantInfo, OwnerError> {
    if agent.machine_id.is_some() {
        return Err((
            "agent_not_found",
            "target is a federated agent; pass `machine` to invite on its machine".into(),
        ));
    }
    let not_ready = |why: &str| ("agent_not_ready", format!("agent {}: {why}", agent.pane_id));
    if agent.archived.is_some() || agent.session_transfer.is_some() {
        return Err(not_ready("archived or transferring"));
    }
    if !running {
        return Err(not_ready("not running in its pane"));
    }
    let Some(agent_name) = agent.name.clone() else {
        return Err(not_ready("name the agent before sharing it"));
    };
    let Some(agent_session) = agent.agent_session.clone() else {
        return Err(not_ready("no stable harness session yet"));
    };
    Ok(GuestGrantInfo {
        terminal_id: agent.terminal_id.clone(),
        agent_name: Some(agent_name),
        agent_kind: agent.agent.clone(),
        agent_session: Some(agent_session),
        folder_id: None,
        folder_name: None,
        folder_members: None,
        folder_deleted: None,
    })
}

/// Overlay live folder name, current member list, and deletion flag from
/// `groups` onto a folder grant for owner-facing RPC responses, matching both
/// `folder_id` and `folder_incarnation`.
pub(crate) fn enrich_folder_grant(
    grant: &mut GuestGrantInfo,
    folder_incarnation: Option<&str>,
    groups: &AgentGroupsSnapshot,
) {
    let Some(folder_id) = grant.folder_id.as_deref() else {
        return;
    };
    if let Some(folder) = groups.folder_matching(folder_id, folder_incarnation) {
        grant.folder_name = Some(folder.name.clone());
        grant.folder_members = Some(folder.members.clone());
        grant.folder_deleted = None;
    } else {
        grant.folder_members = Some(Vec::new());
        grant.folder_deleted = Some(true);
    }
}

#[cfg(test)]
pub(crate) fn list() -> Result<(Vec<GuestInfo>, Vec<GuestInviteInfo>, GuestLinkInfo), OwnerError> {
    list_with_groups_loader(true, || None)
}

pub(crate) fn list_with_groups_loader(
    include_folders: bool,
    load_groups: impl FnOnce() -> Option<AgentGroupsSnapshot>,
) -> Result<(Vec<GuestInfo>, Vec<GuestInviteInfo>, GuestLinkInfo), OwnerError> {
    let (guests, invites) = list_in(&store::guest_dir(), include_folders, load_groups)?;
    Ok((guests, invites, link_info()))
}

/// The shares and invites in `dir`. Single-agent ones come from `guests.json`
/// alone, so a damaged `folder_guests.json` fails only `include_folders`.
fn list_in(
    dir: &std::path::Path,
    include_folders: bool,
    load_groups: impl FnOnce() -> Option<AgentGroupsSnapshot>,
) -> Result<(Vec<GuestInfo>, Vec<GuestInviteInfo>), OwnerError> {
    let split = store::load_split_store(dir).map_err(io_error)?;
    if include_folders {
        split.folder.require().map_err(io_error)?;
    }
    let store = split.store;
    let has_folder = include_folders
        && (store.guests.iter().any(|guest| guest.grant.is_folder())
            || store.invites.iter().any(|invite| invite.grant.is_folder()));
    let groups = has_folder.then(load_groups).flatten();
    let guests: Vec<GuestInfo> = store
        .guests
        .iter()
        .filter(|record| include_folders || !record.grant.is_folder())
        .map(|record| {
            let mut info = record.info();
            if let Some(groups) = groups.as_ref() {
                enrich_folder_grant(
                    &mut info.grant,
                    record.folder_incarnation.as_deref(),
                    groups,
                );
            }
            info
        })
        .collect();
    let invites: Vec<GuestInviteInfo> = store
        .invites
        .iter()
        .filter(|record| include_folders || !record.grant.is_folder())
        .map(|record| {
            let mut info = record.info();
            if let Some(groups) = groups.as_ref() {
                enrich_folder_grant(
                    &mut info.grant,
                    record.folder_incarnation.as_deref(),
                    groups,
                );
            }
            info
        })
        .collect();
    Ok((guests, invites))
}

/// Revoke a guest, every share of a person, or delete an invite. Returns the
/// live connections closed, or `None` for an unknown id or person.
pub(crate) fn revoke(
    guest_id: Option<&str>,
    invite_id: Option<&str>,
    person: Option<&str>,
) -> Result<Option<usize>, OwnerError> {
    let target = match (guest_id, invite_id, person) {
        (Some(guest_id), None, None) => RevokeTarget::Guest(guest_id),
        (None, Some(invite_id), None) => RevokeTarget::Invite(invite_id),
        (None, None, Some(person)) => RevokeTarget::Person(person),
        _ => {
            return Err((
                "invalid_params",
                "pass exactly one of guest_id, invite_id or person".into(),
            ))
        }
    };
    revoke_at(store::guest_dir(), target)
}

pub(crate) fn revoke_at(
    dir: PathBuf,
    target: RevokeTarget<'_>,
) -> Result<Option<usize>, OwnerError> {
    let Some(revoked) = store::revoke_in(&dir, target, store::now_ms()).map_err(io_error)? else {
        return Ok(None);
    };
    notify_changes();
    let (records, incomplete) = match revoked {
        Revoked::Guest(record) => (vec![record], None),
        Revoked::Person(records) => (records, None),
        Revoked::PersonIncomplete {
            revoked,
            uncommitted,
            error,
        } => (revoked, Some((uncommitted, error))),
        Revoked::Invite(invite) => {
            if let Some(short) = invite.short {
                delete_short_invite(&dir, short);
            }
            return Ok(Some(0));
        }
    };
    let mut closed = 0;
    for record in records {
        closed += revoke_live(&record.guest_id);
        forget_guest(&dir, &record.guest_id);
        GuestPrincipal::from_record(&record, dir.clone()).audit(
            GuestAuditEvent::Revoked,
            None,
            None,
            None,
        );
    }
    // One partition's shares are revoked and closed, but the other's could not
    // be: never report the person as fully revoked.
    if let Some((uncommitted, err)) = incomplete {
        let (done, failed) = match uncommitted {
            store::StorePartition::Folder => ("single-agent", "folder"),
            store::StorePartition::SingleAgent => ("folder", "single-agent"),
        };
        return Err((
            "guest_store_failed",
            format!(
                "revoked this person's {done} shares ({closed} live connections closed), \
                 but their {failed} shares could not be revoked: {err}"
            ),
        ));
    }
    Ok(Some(closed))
}

/// `guest.remove_device`: drop one device from an account-bound share for
/// good and close its live connections. `Ok(None)` when no active guest has
/// this id. Loads `agent_groups` lazily only when the returned share is a
/// folder grant.
pub(crate) fn remove_device_with_groups_loader(
    guest_id: &str,
    fingerprint: &str,
    load_groups: impl FnOnce() -> Option<AgentGroupsSnapshot>,
) -> Result<Option<(GuestInfo, usize)>, OwnerError> {
    let Some((record, closed)) =
        remove_device_record_at(&store::guest_dir(), guest_id, fingerprint)?
    else {
        return Ok(None);
    };
    let mut info = record.info();
    if info.grant.is_folder() {
        if let Some(groups) = load_groups() {
            enrich_folder_grant(
                &mut info.grant,
                record.folder_incarnation.as_deref(),
                &groups,
            );
        }
    }
    Ok(Some((info, closed)))
}

#[cfg(test)]
pub(crate) fn remove_device_at(
    dir: &std::path::Path,
    guest_id: &str,
    fingerprint: &str,
) -> Result<Option<(GuestInfo, usize)>, OwnerError> {
    Ok(remove_device_record_at(dir, guest_id, fingerprint)?
        .map(|(record, closed)| (record.info(), closed)))
}

/// Removing a device that was removed before answers success again without
/// another audit entry or change notification.
fn remove_device_record_at(
    dir: &std::path::Path,
    guest_id: &str,
    fingerprint: &str,
) -> Result<Option<(store::GuestRecord, usize)>, OwnerError> {
    let removal =
        store::remove_device_in(dir, guest_id, fingerprint, store::now_ms()).map_err(io_error)?;
    let record = match removal {
        DeviceRemoval::Removed(record) => record,
        DeviceRemoval::AlreadyRemoved(record) => return Ok(Some((*record, 0))),
        DeviceRemoval::UnknownGuest => return Ok(None),
        DeviceRemoval::UnknownDevice => {
            return Err((
                "guest_device_not_found",
                "this guest has no device with that fingerprint".into(),
            ))
        }
        DeviceRemoval::PlainShare => {
            return Err((
                "guest_not_account_bound",
                "this share is bound to one device; revoke the guest instead".into(),
            ))
        }
    };
    notify_changes();
    let closed = revoke_live(&device_live_key(guest_id, fingerprint));
    GuestPrincipal::on_device(&record, dir.to_path_buf(), fingerprint.to_owned()).audit(
        GuestAuditEvent::DeviceRemoved,
        None,
        None,
        None,
    );
    Ok(Some((*record, closed)))
}

/// Drop a revoked guest's push devices and Gram read marks.
fn forget_guest(dir: &std::path::Path, guest_id: &str) {
    if let Err(err) = push::remove_guest(dir, guest_id) {
        tracing::warn!(err = %err, "guest push devices removal failed");
    }
    if let Err(err) = gram::forget(dir, guest_id) {
        tracing::warn!(err = %err, "guest gram read marks removal failed");
    }
    prune_mirror(dir);
}

/// Drop the Gram copies no active sharing guest can see any more, and the
/// witnessed records no active guest could. Runs strictly in the guest-serving
/// (default) session and skips pruning if `agent_groups` is unavailable/corrupt
/// rather than treating a damaged index as "all folders deleted".
fn prune_mirror(dir: &std::path::Path) {
    let store = AgentGroupsStore::open(AgentGroupsStore::default_root());
    prune_mirror_for_session(dir, crate::session::active_name().as_deref(), &store);
}

pub(crate) fn prune_mirror_for_session(
    dir: &std::path::Path,
    session: Option<&str>,
    groups_store: &AgentGroupsStore,
) {
    if !session_serves_guests(session) {
        return;
    }
    gram::ensure_legacy_single_agent_posts_migrated(dir, &crate::persist::gram::store_dir());
    // Destructive cleanup needs each partition's store file present and
    // readable: one absent (e.g. mid-restore) or unreadable is unknown, never
    // "no guests", so its copies and witnesses are kept.
    if let Ok(Some(legacy_store)) = store::load_existing_legacy_store(dir) {
        let single_guests: Vec<_> = legacy_store
            .guests
            .into_iter()
            .filter(|guest| !guest.grant.is_folder())
            .collect();
        if let Err(err) = mirror::prune_in(dir, mirror::MirrorPartition::Legacy, |item| {
            gram::any_guest_sees(&single_guests, item, None)
        }) {
            tracing::warn!(err = %err, "legacy guest gram copies prune failed");
        }
        if let Err(err) =
            mirror::forget_witnessed_in(dir, mirror::MirrorPartition::Legacy, |item| {
                gram::any_guest_may_see(&single_guests, item, None)
            })
        {
            tracing::warn!(err = %err, "legacy guest gram witness prune failed");
        }
    } else {
        tracing::warn!("legacy guest gram copies prune skipped: guests store unavailable");
    }

    // Folder mirror cleanup requires an existing, readable `agent-groups`
    // snapshot and `folder_guests.json` so a missing (`NotFound` during
    // restoration) or unreadable store is NEVER mistaken for "all folders
    // deleted", without blocking legacy single-agent cleanup above.
    let folder_store = match store::load_existing_folder_store(dir) {
        Ok(Some(store)) => store,
        Ok(None) => {
            tracing::warn!("folder guest gram copies prune skipped: folder guest store is absent");
            return;
        }
        Err(err) => {
            tracing::warn!(err = %err, "folder guest gram copies prune failed");
            return;
        }
    };
    let groups = match groups_store.try_get_existing_snapshot() {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => {
            tracing::warn!("folder guest gram copies prune skipped: agent groups index is absent");
            return;
        }
        Err(err) => {
            tracing::warn!(
                err = %err,
                "folder guest gram copies prune skipped: agent groups unavailable"
            );
            return;
        }
    };
    let folder_guests: Vec<_> = folder_store
        .guests
        .into_iter()
        .filter(|guest| guest.grant.is_folder())
        .collect();
    if let Err(err) = mirror::prune_in(dir, mirror::MirrorPartition::Folder, |item| {
        gram::any_folder_guest_may_keep_copy_without_live_roster(&folder_guests, item, &groups)
    }) {
        tracing::warn!(err = %err, "folder guest gram copies prune failed");
    }
    if let Err(err) = mirror::forget_witnessed_in(dir, mirror::MirrorPartition::Folder, |item| {
        gram::should_witness_relayed_for_folders(&folder_guests, item, Some(&groups))
    }) {
        tracing::warn!(err = %err, "folder guest gram witness prune failed");
    }
}

/// `guest.update`: turn Gram sharing on or off for an active guest. `None`
/// when no active guest has this id. Loads `agent_groups` lazily only when the
/// updated record is a folder grant.
pub(crate) fn update_with_groups_loader(
    guest_id: &str,
    share_gram: bool,
    load_groups: impl FnOnce() -> Option<AgentGroupsSnapshot>,
) -> Result<Option<GuestInfo>, OwnerError> {
    let Some(record) = update_record_at(&store::guest_dir(), guest_id, share_gram)? else {
        return Ok(None);
    };
    let mut info = record.info();
    if info.grant.is_folder() {
        if let Some(groups) = load_groups() {
            enrich_folder_grant(
                &mut info.grant,
                record.folder_incarnation.as_deref(),
                &groups,
            );
        }
    }
    Ok(Some(info))
}

#[cfg(test)]
pub(crate) fn update_at(
    dir: &std::path::Path,
    guest_id: &str,
    share_gram: bool,
) -> Result<Option<GuestInfo>, OwnerError> {
    Ok(update_record_at(dir, guest_id, share_gram)?.map(|record| record.info()))
}

fn update_record_at(
    dir: &std::path::Path,
    guest_id: &str,
    share_gram: bool,
) -> Result<Option<store::GuestRecord>, OwnerError> {
    let updated = store::update_share_gram(dir, guest_id, share_gram).map_err(io_error)?;
    if updated.is_some() {
        notify_changes();
    }
    if !share_gram {
        prune_mirror(dir);
    }
    Ok(updated)
}

/// `owner_name` and `machine_label`: 1 to 64 printable characters.
fn check_label(field: &str, value: &str) -> Result<(), OwnerError> {
    if value.trim().is_empty() || value.chars().count() > 64 || value.chars().any(char::is_control)
    {
        return Err((
            "invalid_params",
            format!("{field} must be 1 to 64 printable characters"),
        ));
    }
    Ok(())
}

/// What `guest.update {machine_label}` relabeled.
#[derive(Debug)]
pub(crate) enum Relabeled {
    /// The one guest of [`RelabelScope::Guest`].
    Guest(Box<GuestInfo>),
    /// The guests and pending invites of [`RelabelScope::Invite`] or
    /// [`RelabelScope::All`].
    Shares {
        guests: Vec<GuestInfo>,
        invites: Vec<GuestInviteInfo>,
    },
}

/// `guest.update {machine_label}`: relabel this machine for the shares in
/// `scope`. Guests see it in their next hello reply. A pending invite's links
/// keep the old label; whoever accepts it gets the new one. With `rev`, only
/// records holding a lower revision change (`store::relabel`); the others
/// still come back, as they are. Loads `agent_groups` lazily only when the
/// successful response contains at least one folder grant.
pub(crate) fn relabel_with_groups_loader(
    scope: RelabelScope<'_>,
    machine_label: &str,
    rev: Option<u64>,
    include_folders: bool,
    load_groups: impl FnOnce() -> Option<AgentGroupsSnapshot>,
) -> Result<Relabeled, OwnerError> {
    relabel_at_with_groups_loader(
        &store::guest_dir(),
        scope,
        machine_label,
        rev,
        include_folders,
        load_groups,
    )
}

#[cfg(test)]
pub(crate) fn relabel_at(
    dir: &std::path::Path,
    scope: RelabelScope<'_>,
    machine_label: &str,
    rev: Option<u64>,
) -> Result<Relabeled, OwnerError> {
    relabel_at_with_groups_loader(dir, scope, machine_label, rev, false, || None)
}

fn relabel_at_with_groups_loader(
    dir: &std::path::Path,
    scope: RelabelScope<'_>,
    machine_label: &str,
    rev: Option<u64>,
    include_folders: bool,
    load_groups: impl FnOnce() -> Option<AgentGroupsSnapshot>,
) -> Result<Relabeled, OwnerError> {
    check_label("machine_label", machine_label)?;
    let (guests, invites) =
        store::relabel(dir, scope, machine_label, rev, store::now_ms()).map_err(io_error)?;
    let mutated_any = !guests.is_empty() || !invites.is_empty();
    let relabeled = match scope {
        RelabelScope::Guest(_) => {
            let record = guests.first().ok_or((
                "guest_not_found",
                "no active guest with that id".to_string(),
            ))?;
            let mut info = record.info();
            if info.grant.is_folder() {
                if let Some(groups) = load_groups() {
                    enrich_folder_grant(
                        &mut info.grant,
                        record.folder_incarnation.as_deref(),
                        &groups,
                    );
                }
            }
            Relabeled::Guest(Box::new(info))
        }
        RelabelScope::Invite(_) if invites.is_empty() => {
            return Err((
                "guest_not_found",
                "no pending invite with that id".to_string(),
            ));
        }
        RelabelScope::Invite(_) | RelabelScope::All => {
            let filter_folders = matches!(scope, RelabelScope::All) && !include_folders;
            let visible_guests: Vec<_> = guests
                .iter()
                .filter(|record| !filter_folders || !record.grant.is_folder())
                .collect();
            let visible_invites: Vec<_> = invites
                .iter()
                .filter(|record| !filter_folders || !record.grant.is_folder())
                .collect();
            let has_folder = visible_guests.iter().any(|record| record.grant.is_folder())
                || visible_invites
                    .iter()
                    .any(|record| record.grant.is_folder());
            let groups = has_folder.then(load_groups).flatten();
            let guests = visible_guests
                .into_iter()
                .map(|record| {
                    let mut info = record.info();
                    if let Some(groups) = groups.as_ref() {
                        enrich_folder_grant(
                            &mut info.grant,
                            record.folder_incarnation.as_deref(),
                            groups,
                        );
                    }
                    info
                })
                .collect();
            let invites = visible_invites
                .into_iter()
                .map(|record| {
                    let mut info = record.info();
                    if let Some(groups) = groups.as_ref() {
                        enrich_folder_grant(
                            &mut info.grant,
                            record.folder_incarnation.as_deref(),
                            groups,
                        );
                    }
                    info
                })
                .collect();
            Relabeled::Shares { guests, invites }
        }
    };
    if mutated_any {
        notify_changes();
    }
    Ok(relabeled)
}

pub(crate) fn read_audit(
    guest_id: Option<&str>,
    before_ms: Option<u64>,
    limit: Option<usize>,
) -> Result<Vec<GuestAuditEntry>, OwnerError> {
    let limit = limit.unwrap_or(audit::DEFAULT_READ_LIMIT);
    if !(1..=audit::MAX_READ_LIMIT).contains(&limit) {
        return Err((
            "invalid_params",
            format!("limit must be 1 to {}", audit::MAX_READ_LIMIT),
        ));
    }
    audit::read(&store::guest_dir(), guest_id, before_ms, limit).map_err(io_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn agent() -> AgentInfo {
        serde_json::from_value(json!({
            "terminal_id": "term_1", "name": "llm-opt", "agent_status": "idle",
            "agent_session": {"source": "herdr", "agent": "pi", "kind": "id", "value": "s-1"},
            "workspace_id": "w", "tab_id": "t", "pane_id": "w1:p1",
            "focused": false, "revision": 1
        }))
        .unwrap()
    }

    #[test]
    fn invites_need_a_live_named_local_agent_with_a_session() {
        assert!(invite_grant(&agent(), true).is_ok());
        assert_eq!(
            invite_grant(&agent(), false).unwrap_err().0,
            "agent_not_ready"
        );
        let mut unnamed = agent();
        unnamed.name = None;
        assert_eq!(
            invite_grant(&unnamed, true).unwrap_err().0,
            "agent_not_ready"
        );
        let mut sessionless = agent();
        sessionless.agent_session = None;
        assert_eq!(
            invite_grant(&sessionless, true).unwrap_err().0,
            "agent_not_ready"
        );
        let mut remote = agent();
        remote.machine_id = Some("studio".into());
        assert_eq!(
            invite_grant(&remote, true).unwrap_err().0,
            "agent_not_found"
        );
        let mut archived = agent();
        archived.archived = Some(crate::api::schema::AgentArchivedInfo {
            at: "2026-09-28T00:00:00Z".into(),
            by: "owner".into(),
            reason: None,
        });
        assert_eq!(
            invite_grant(&archived, true).unwrap_err().0,
            "agent_not_ready"
        );
    }

    #[test]
    fn only_the_default_session_creates_invites() {
        assert!(invite_session_check(None).is_ok());
        let (code, message) = invite_session_check(Some("hd-engine-smoke")).unwrap_err();
        assert_eq!(code, "unsupported");
        assert!(message.contains("default session"), "{message}");
        assert!(message.contains("\"hd-engine-smoke\""), "{message}");
    }

    #[test]
    fn guest_list_never_exposes_secrets_or_keys() {
        let _lock = crate::config::test_config_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = store::tests::TempDir::new("list-secrets");
        let config_home = root.0.parent().unwrap().to_path_buf();
        let previous = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
        // A local stub relay and no link wait: the test never reaches the
        // production relay.
        let stub = link::invite::tests::StubInviteRelay::start(201);
        let relay = InviteRelay {
            url: stub.url.clone(),
            link_wait: Duration::ZERO,
            accounts: false,
        };
        let (invite, url, _) = create_invite(
            &agent(),
            true,
            "plotarmordev",
            "Jerry",
            "Mac",
            0,
            None,
            false,
            &relay,
        )
        .unwrap();
        let secret = url.rsplit('#').next().unwrap().to_string();
        let payload: serde_json::Value =
            serde_json::from_slice(&store::b64url_decode(&secret).unwrap()).unwrap();
        let hello = json!({"v": 1, "invite_id": invite.invite_id, "secret": payload["secret"], "device": "iPhone"});
        assert!(matches!(
            admit([6; 32], &hello),
            link::host::Admission::Admitted {
                principal: Principal::Guest(_),
                ..
            }
        ));
        let pending = create_invite(
            &agent(),
            true,
            "second",
            "Jerry",
            "Mac",
            0,
            None,
            false,
            &relay,
        )
        .unwrap();
        let (guests, invites, link) = list().unwrap();
        let rendered = serde_json::to_string(&(guests, invites, link)).unwrap();
        let dir = store::guest_dir();
        let host: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("host.json")).unwrap()).unwrap();
        let stored = std::fs::read_to_string(dir.join("guests.json")).unwrap();
        match previous {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        assert!(rendered.contains(&pending.0.invite_id));
        assert!(rendered.contains(&store::fingerprint(&[6; 32])));
        for secret in [
            payload["secret"].as_str().unwrap(),
            host["relay_secret"].as_str().unwrap(),
            &store::b64url(&[6; 32]),
            "secret_sha256",
            "device_pub",
        ] {
            assert!(!rendered.contains(secret), "guest.list leaked {secret}");
        }
        assert!(
            stored.contains("secret_sha256"),
            "the store keeps only the hash"
        );
    }

    #[test]
    fn admission_reply_and_revocation_of_live_sessions() {
        let dir = store::tests::TempDir::new("admit-reply");
        let invite = store::create_invite(
            &dir.0,
            "plotarmordev",
            store::tests::grant(),
            "Jerry",
            "Jerry's Mac Studio",
            0,
            3600,
            false,
            store::now_ms(),
        )
        .unwrap();
        let hello = json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPhone"});
        let Admission::Admitted {
            principal,
            reply,
            account: None,
        } = admit_in(dir.0.clone(), [3; 32], &hello)
        else {
            panic!("accepted");
        };
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["name"], "plotarmordev");
        assert_eq!(reply["owner_name"], "Jerry");
        assert_eq!(reply["machine_label"], "Jerry's Mac Studio");
        assert_eq!(reply["agent"]["name"], "llm-opt");
        assert_eq!(reply["agent"]["target"], "term_1");
        assert!(matches!(
            admit_in(dir.0.clone(), [3; 32], &hello),
            Admission::Refused("invite_used")
        ));
        let live = register_live(&principal.guest_id);
        let other = register_live("someone-else");
        assert_eq!(revoke_live(&principal.guest_id), 1);
        assert!(live.revoked());
        assert!(!other.revoked());
        let entries = audit::read(&dir.0, Some(&principal.guest_id), None, 10).unwrap();
        assert_eq!(entries[0].event, GuestAuditEvent::Accepted);
    }

    fn invite_in(dir: &std::path::Path, share_gram: bool) -> store::NewInvite {
        store::create_invite(
            dir,
            "plotarmordev",
            store::tests::grant(),
            "Jerry",
            "Mac",
            0,
            3600,
            share_gram,
            store::now_ms(),
        )
        .unwrap()
    }

    fn accept_in(
        dir: &std::path::Path,
        invite: &store::NewInvite,
        device: u8,
    ) -> serde_json::Value {
        let hello = json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPhone"});
        match admit_in(dir.to_path_buf(), [device; 32], &hello) {
            Admission::Admitted { reply, .. } => reply,
            Admission::Refused(error) => panic!("refused: {error}"),
        }
    }

    #[test]
    fn hello_features_follow_share_gram_from_the_invite_and_updates() {
        let dir = store::tests::TempDir::new("features");
        let shared = accept_in(&dir.0, &invite_in(&dir.0, true), 1);
        assert_eq!(
            shared["features"],
            json!({"gram": true, "push": true, "multi_request": true})
        );

        let reply = accept_in(&dir.0, &invite_in(&dir.0, false), 2);
        assert_eq!(
            reply["features"],
            json!({"gram": false, "push": true, "multi_request": true})
        );
        let guest_id = reply["guest_id"].as_str().unwrap();
        let returning = || match admit_in(dir.0.clone(), [2; 32], &json!({"v": 1})) {
            Admission::Admitted { reply, .. } => reply,
            Admission::Refused(error) => panic!("refused: {error}"),
        };

        let updated = update_at(&dir.0, guest_id, true).unwrap().unwrap();
        assert!(updated.share_gram);
        assert_eq!(
            returning()["features"],
            json!({"gram": true, "push": true, "multi_request": true})
        );

        update_at(&dir.0, guest_id, false).unwrap().unwrap();
        assert_eq!(returning()["features"]["gram"], false);

        revoke_at(dir.0.clone(), RevokeTarget::Guest(guest_id)).unwrap();
        assert!(update_at(&dir.0, guest_id, true).unwrap().is_none());
        assert!(update_at(&dir.0, "unknown", true).unwrap().is_none());
    }

    #[test]
    fn relabel_validates_like_invites_and_reaches_the_next_hello() {
        let dir = store::tests::TempDir::new("relabel");
        for bad in ["", "   ", "a\nb", &"x".repeat(65)] {
            let err = relabel_at(&dir.0, RelabelScope::All, bad, None).unwrap_err();
            assert_eq!(err.0, "invalid_params", "{bad:?}");
        }
        let refused = |scope| relabel_at(&dir.0, scope, "Mac", None).unwrap_err().0;
        assert_eq!(refused(RelabelScope::Guest("unknown")), "guest_not_found");
        assert_eq!(refused(RelabelScope::Invite("unknown")), "guest_not_found");

        let first = accept_in(&dir.0, &invite_in(&dir.0, false), 1);
        let second = accept_in(&dir.0, &invite_in(&dir.0, false), 2);
        assert_eq!(first["machine_label"], "Mac");
        let first_id = first["guest_id"].as_str().unwrap();
        let second_id = second["guest_id"].as_str().unwrap();
        let pending = invite_in(&dir.0, false);
        let other = invite_in(&dir.0, false);
        let returning = |device: u8| match admit_in(dir.0.clone(), [device; 32], &json!({"v": 1})) {
            Admission::Admitted { reply, .. } => reply["machine_label"].clone(),
            Admission::Refused(error) => panic!("refused: {error}"),
        };
        let shares = |scope, label| match relabel_at(&dir.0, scope, label, None).unwrap() {
            Relabeled::Shares { guests, invites } => (guests, invites),
            Relabeled::Guest(guest) => panic!("one guest: {guest:?}"),
        };

        // One guest.
        let Relabeled::Guest(guest) =
            relabel_at(&dir.0, RelabelScope::Guest(first_id), "Studio", None).unwrap()
        else {
            panic!("the guest");
        };
        assert_eq!(guest.guest_id, first_id);
        assert_eq!(guest.machine_label, "Studio");
        assert_eq!(returning(1), "Studio");
        assert_eq!(returning(2), "Mac");

        // One pending invite: the guest who accepts it gets the new label.
        let (guests, invites) = shares(RelabelScope::Invite(&pending.record.invite_id), "Laptop");
        assert!(guests.is_empty());
        assert_eq!(invites.len(), 1);
        assert_eq!(accept_in(&dir.0, &pending, 3)["machine_label"], "Laptop");
        // A used invite is no longer pending.
        assert_eq!(
            refused(RelabelScope::Invite(&pending.record.invite_id)),
            "guest_not_found"
        );

        // The whole host: every active guest and pending invite, not revoked ones.
        revoke_at(dir.0.clone(), RevokeTarget::Guest(second_id)).unwrap();
        let (guests, invites) = shares(RelabelScope::All, "Jerry's Mac");
        let ids: Vec<_> = guests.iter().map(|guest| guest.guest_id.as_str()).collect();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(!ids.contains(&second_id));
        assert_eq!(invites.len(), 1);
        assert_eq!(invites[0].invite_id, other.record.invite_id);
        assert!(guests
            .iter()
            .all(|guest| guest.machine_label == "Jerry's Mac"));
        assert_eq!(returning(1), "Jerry's Mac");
        assert_eq!(returning(3), "Jerry's Mac");
        assert_eq!(accept_in(&dir.0, &other, 4)["machine_label"], "Jerry's Mac");
    }

    #[test]
    fn relabel_rev_never_reverts_a_newer_label() {
        let dir = store::tests::TempDir::new("relabel-rev");
        let guest = accept_in(&dir.0, &invite_in(&dir.0, false), 1);
        let guest_id = guest["guest_id"].as_str().unwrap();
        let pending = invite_in(&dir.0, false);
        let stored_guest = |dir: &std::path::Path| {
            store::load_store(dir)
                .unwrap()
                .guests
                .into_iter()
                .find(|guest| guest.guest_id == guest_id)
                .unwrap()
        };
        let shares = |label, rev| match relabel_at(&dir.0, RelabelScope::All, label, rev).unwrap() {
            Relabeled::Shares { guests, invites } => (guests, invites),
            Relabeled::Guest(guest) => panic!("one guest: {guest:?}"),
        };

        let (guests, invites) = shares("Studio", Some(20));
        assert_eq!(
            (
                guests[0].machine_label.as_str(),
                guests[0].machine_label_rev
            ),
            ("Studio", 20)
        );
        assert_eq!(
            (
                invites[0].machine_label.as_str(),
                invites[0].machine_label_rev
            ),
            ("Studio", 20)
        );

        // An older rev arriving late changes no record and still succeeds,
        // reporting the current label and rev.
        let (guests, invites) = shares("Old", Some(10));
        assert_eq!(
            (
                guests[0].machine_label.as_str(),
                guests[0].machine_label_rev
            ),
            ("Studio", 20)
        );
        assert_eq!(
            (
                invites[0].machine_label.as_str(),
                invites[0].machine_label_rev
            ),
            ("Studio", 20)
        );
        let Relabeled::Guest(one) =
            relabel_at(&dir.0, RelabelScope::Guest(guest_id), "Old", Some(19)).unwrap()
        else {
            panic!("the guest");
        };
        assert_eq!(
            (one.machine_label.as_str(), one.machine_label_rev),
            ("Studio", 20)
        );
        assert_eq!(stored_guest(&dir.0).machine_label, "Studio");
        assert_eq!(
            stored_invite(&dir.0, &pending.record.invite_id).machine_label,
            "Studio"
        );

        // The same rev again is an idempotent resend.
        let (guests, _) = shares("Other", Some(20));
        assert_eq!(
            (
                guests[0].machine_label.as_str(),
                guests[0].machine_label_rev
            ),
            ("Studio", 20)
        );

        // No rev overwrites unconditionally and keeps the stored rev.
        let (guests, invites) = shares("Plain", None);
        assert_eq!(
            (
                guests[0].machine_label.as_str(),
                guests[0].machine_label_rev
            ),
            ("Plain", 20)
        );
        assert_eq!(
            (
                invites[0].machine_label.as_str(),
                invites[0].machine_label_rev
            ),
            ("Plain", 20)
        );

        // A newer rev applies; redemption carries the invite's rev over.
        shares("Newest", Some(30));
        let accepted = accept_in(&dir.0, &pending, 2);
        assert_eq!(accepted["machine_label"], "Newest");
        let redeemed = store::load_store(&dir.0)
            .unwrap()
            .guests
            .into_iter()
            .find(|guest| Some(guest.guest_id.as_str()) == accepted["guest_id"].as_str())
            .unwrap();
        assert_eq!(redeemed.machine_label_rev, 30);
        assert_eq!(stored_guest(&dir.0).machine_label_rev, 30);
    }

    #[test]
    fn invite_rev_carries_over_on_redemption() {
        let dir = store::tests::TempDir::new("invite-rev");
        let invite = store::create_invite(
            &dir.0,
            "plotarmordev",
            store::tests::grant(),
            "Jerry",
            "Mac",
            42,
            3600,
            false,
            store::now_ms(),
        )
        .unwrap();
        assert_eq!(invite.record.info().machine_label_rev, 42);
        let accepted = accept_in(&dir.0, &invite, 1);
        let guest = store::load_store(&dir.0).unwrap().guests.remove(0);
        assert_eq!(Some(guest.guest_id.as_str()), accepted["guest_id"].as_str());
        assert_eq!(guest.info().machine_label_rev, 42);
        // A relabel at or below the inherited rev leaves it alone.
        let Relabeled::Guest(same) = relabel_at(
            &dir.0,
            RelabelScope::Guest(&guest.guest_id),
            "Old",
            Some(42),
        )
        .unwrap() else {
            panic!("the guest");
        };
        assert_eq!(
            (same.machine_label.as_str(), same.machine_label_rev),
            ("Mac", 42)
        );
    }

    fn device(token: &str) -> crate::persist::devices::RegisteredDevice {
        crate::persist::devices::RegisteredDevice {
            notify_finishes_mine_only: false,
            device_token: token.to_string(),
            platform: "ios".to_string(),
            notify_needs_input: true,
            notify_dies: true,
            notify_finishes: true,
            notify_gram: true,
            muted_panes: Vec::new(),
            registered_unix_ms: 0,
            relay_capability: None,
        }
    }

    fn device_owners(dir: &std::path::Path) -> Vec<(String, String)> {
        push::devices(dir)
            .unwrap()
            .into_iter()
            .map(|registered| (registered.guest_id, registered.device.device_token))
            .collect()
    }

    #[test]
    fn revoking_or_replacing_a_guest_deletes_its_push_devices() {
        let dir = store::tests::TempDir::new("push-revoke");
        let first = accept_in(&dir.0, &invite_in(&dir.0, true), 1);
        let second = accept_in(&dir.0, &invite_in(&dir.0, true), 2);
        let (first, second) = (
            first["guest_id"].as_str().unwrap().to_string(),
            second["guest_id"].as_str().unwrap().to_string(),
        );
        push::register(&dir.0, &first, device("aa")).unwrap();
        push::register(&dir.0, &second, device("bb")).unwrap();
        assert_eq!(device_owners(&dir.0).len(), 2);

        revoke_at(dir.0.clone(), RevokeTarget::Guest(&first)).unwrap();
        assert_eq!(device_owners(&dir.0), vec![(second.clone(), "bb".into())]);

        // A new invite accepted on the same device replaces the old grant.
        let replacement = accept_in(&dir.0, &invite_in(&dir.0, true), 2);
        assert_ne!(replacement["guest_id"], second.as_str());
        assert!(device_owners(&dir.0).is_empty());
    }

    /// The links `create_invite` hands out for `invite`, with the relay at
    /// `relay_url`, not waiting for the relay link.
    fn links_in(
        dir: &std::path::Path,
        relay_url: &str,
        invite: &store::NewInvite,
    ) -> (String, String) {
        links_waiting(dir, relay_url, invite, Duration::ZERO)
    }

    fn links_waiting(
        dir: &std::path::Path,
        relay_url: &str,
        invite: &store::NewInvite,
        link_wait: Duration,
    ) -> (String, String) {
        let (host, node_secret) = store::load_host(dir).unwrap();
        let relay = InviteRelay {
            url: relay_url.to_owned(),
            link_wait,
            accounts: false,
        };
        share_links(dir, &relay, &host, &node_secret, invite)
    }

    fn link_status(state: &'static str) {
        set_link_status(LinkStatus {
            state,
            last_error: None,
        });
    }

    /// The relay stores invites only for a host whose link has connected: a
    /// new invite waits for a connecting link, and past the bound still tries
    /// once and shares the long link.
    #[test]
    fn a_new_invite_waits_for_the_relay_link_before_storing_its_short_link() {
        let dir = store::tests::TempDir::new("short-link-wait");
        let relay = link::invite::tests::StubInviteRelay::start_with(|| {
            let up = LINK_STATUS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|status| status.state == "up");
            if up {
                201
            } else {
                401
            }
        });

        link_status("connecting");
        let invite = invite_in(&dir.0, false);
        let comes_up = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(200));
            link_status("up");
        });
        let (_, web_url) = links_waiting(&dir.0, &relay.url, &invite, Duration::from_secs(5));
        comes_up.join().unwrap();
        assert_eq!(relay.next().method, "PUT");
        assert_eq!(
            web_url.len(),
            relay.url.len() + "/i/".len() + 34,
            "{web_url}"
        );

        link_status("connecting");
        let invite = invite_in(&dir.0, false);
        let started = Instant::now();
        let (url, web_url) = links_waiting(&dir.0, &relay.url, &invite, Duration::from_millis(300));
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(relay.next().method, "PUT", "one attempt past the bound");
        let payload = url.strip_prefix("herdrup://guest-invite#").unwrap();
        assert_eq!(web_url, format!("{}/i/{payload}", relay.url));
        assert!(
            relay
                .received
                .recv_timeout(Duration::from_millis(300))
                .is_err(),
            "no retry"
        );
        link_status("off");
    }

    /// A relay that never answers the short invite's PUT gets it once more,
    /// then the owner gets the long link and the log one warning.
    #[test]
    fn a_short_invite_put_without_an_answer_is_retried_once_then_warns_once() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("capture").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let dir = store::tests::TempDir::new("short-link-retry");
        let relay = link::invite::tests::StubInviteRelay::start_replying(|| {
            link::invite::tests::Reply::HangUp
        });
        let invite = invite_in(&dir.0, false);
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let (url, web_url) =
            tracing::subscriber::with_default(subscriber, || links_in(&dir.0, &relay.url, &invite));

        let payload = url.strip_prefix("herdrup://guest-invite#").unwrap();
        assert_eq!(web_url, format!("{}/i/{payload}", relay.url));
        let (first, retry) = (relay.next(), relay.next());
        assert_eq!(
            (first.method.as_str(), retry.method.as_str()),
            ("PUT", "PUT")
        );
        assert_eq!(retry.body, first.body);
        assert!(
            relay
                .received
                .recv_timeout(Duration::from_millis(300))
                .is_err(),
            "one retry only"
        );
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            log.matches("short invite link unavailable").count(),
            1,
            "{log}"
        );
    }

    fn stored_invite(dir: &std::path::Path, invite_id: &str) -> store::InviteRecord {
        store::load_store(dir)
            .unwrap()
            .invites
            .into_iter()
            .find(|invite| invite.invite_id == invite_id)
            .unwrap()
    }

    #[test]
    fn the_short_link_opens_to_the_long_links_payload_and_is_deleted_on_redemption() {
        let dir = store::tests::TempDir::new("short-link");
        let relay = link::invite::tests::StubInviteRelay::start(201);
        let invite = invite_in(&dir.0, false);
        let (url, web_url) = links_in(&dir.0, &relay.url, &invite);
        let put = relay.next();
        assert_eq!(put.method, "PUT");

        // The app link stays the long v1 form; the blob holds its exact bytes.
        let payload =
            store::b64url_decode(url.strip_prefix("herdrup://guest-invite#").unwrap()).unwrap();
        let segment = web_url.strip_prefix(&format!("{}/i/", relay.url)).unwrap();
        let (id, key) = segment.split_at(12);
        let key = store::b64url_decode(key).unwrap();
        assert_eq!(
            link::invite::tests::open(&key, id, &put.body).as_deref(),
            Some(&payload[..])
        );
        let (host, _) = store::load_host(&dir.0).unwrap();
        assert_eq!(put.headers["x-herdr-host"], host.host_id);
        assert_eq!(
            put.headers["x-herdr-expires"],
            (invite.record.expires_ms / 1000).to_string()
        );
        assert_eq!(
            stored_invite(&dir.0, &invite.record.invite_id).short,
            Some(ShortInvite {
                id: id.to_string(),
                relay: relay.url.clone(),
            })
        );

        accept_in(&dir.0, &invite, 1);
        let delete = relay.next();
        assert_eq!(delete.method, "DELETE");
        assert_eq!(delete.path, format!("/v1/invite/{id}"));
        assert_eq!(
            delete.headers["authorization"],
            format!("Bearer {}", host.relay_secret)
        );
        assert_eq!(stored_invite(&dir.0, &invite.record.invite_id).short, None);
    }

    #[test]
    fn a_relay_that_refuses_the_blob_gets_the_long_link() {
        let dir = store::tests::TempDir::new("short-fallback");
        for status in [404, 500] {
            let relay = link::invite::tests::StubInviteRelay::start(status);
            let invite = invite_in(&dir.0, false);
            let (url, web_url) = links_in(&dir.0, &relay.url, &invite);
            relay.next();
            let payload = url.strip_prefix("herdrup://guest-invite#").unwrap();
            assert_eq!(web_url, format!("{}/i/{payload}", relay.url));
            assert_eq!(stored_invite(&dir.0, &invite.record.invite_id).short, None);
        }
    }

    #[test]
    fn revoking_a_short_invite_deletes_its_blob_on_the_relay_it_went_to() {
        let dir = store::tests::TempDir::new("short-revoke");
        let relay = link::invite::tests::StubInviteRelay::start(201);
        let invite = invite_in(&dir.0, false);
        let (_, web_url) = links_in(&dir.0, &format!("{}/", relay.url), &invite);
        relay.next();
        let id = &web_url[web_url.len() - 34..][..12];
        assert_eq!(
            revoke_at(
                dir.0.clone(),
                RevokeTarget::Invite(&invite.record.invite_id)
            )
            .unwrap(),
            Some(0)
        );
        let delete = relay.next();
        assert_eq!(delete.method, "DELETE");
        assert_eq!(delete.path, format!("/v1/invite/{id}"));
        let (host, _) = store::load_host(&dir.0).unwrap();
        assert_eq!(delete.headers["x-herdr-host"], host.host_id);
    }

    #[test]
    fn folder_share_invite_payload_hello_reply_replacement_and_legacy_compat() {
        use crate::api::schema::{AgentGroupFolder, AgentGroups};
        use std::collections::BTreeMap;

        let dir = store::tests::TempDir::new("folder-share-core");
        let groups = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 1,
                folders: vec![
                    AgentGroupFolder {
                        id: "f-rev".into(),
                        name: "Reviews".into(),
                        order: 0,
                        members: vec!["llm-opt".into()],
                    },
                    AgentGroupFolder {
                        id: "f-ops".into(),
                        name: "Ops".into(),
                        order: 1,
                        members: vec!["other-agent".into()],
                    },
                ],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([
                ("f-rev".into(), "inc-rev".into()),
                ("f-ops".into(), "inc-ops".into()),
            ]),
            folder_member_occupants: None,
        };

        // Create two folder invites on the same host and verify sealed payload shape.
        let (host, node_secret) = store::load_host(&dir.0).unwrap();
        let node_pub = store::x25519_public(&node_secret);
        let f1_grant = GuestGrantInfo::folder("f-rev".into(), "Reviews".into());
        let f2_grant = GuestGrantInfo::folder("f-ops".into(), "Ops".into());

        let inv1 = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            f1_grant.clone(),
            Some("inc-rev".into()),
            "Jerry",
            "Mac Studio",
            0,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();
        let payload1: serde_json::Value = serde_json::from_str(&store::invite_payload(
            "https://guest.example",
            &host,
            &node_pub,
            &inv1,
            true,
        ))
        .unwrap();
        assert_eq!(payload1["folder_id"], "f-rev");
        assert_eq!(payload1["folder_name"], "Reviews");
        assert!(payload1["agent_name"].is_null());
        assert_eq!(payload1["acct"], 1);

        // Single-agent invite payload stays byte-for-byte free of folder fields.
        let single_inv = invite_in(&dir.0, false);
        let single_payload: serde_json::Value = serde_json::from_str(&store::invite_payload(
            "https://guest.example",
            &host,
            &node_pub,
            &single_inv,
            false,
        ))
        .unwrap();
        assert!(single_payload.get("folder_id").is_none());
        assert!(single_payload.get("folder_name").is_none());
        assert_eq!(single_payload["agent_name"], "llm-opt");

        // Accept f1 invite: hello reply reports live folder metadata and features.folder = true.
        let hello1 = json!({"v": 1, "invite_id": inv1.record.invite_id, "secret": inv1.secret, "device": "iPhone"});
        let Admission::Admitted {
            principal: p1,
            reply: r1,
            ..
        } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [9; 32],
            &hello1,
            Some(&groups),
        )
        else {
            panic!("f1 invite should be admitted");
        };
        assert_eq!(
            r1["folder"],
            json!({"id": "f-rev", "name": "Reviews", "deleted": false})
        );
        assert_eq!(
            r1["features"],
            json!({"gram": true, "push": true, "multi_request": true, "folder": true})
        );

        // Accepting a DIFFERENT folder invite on the same device keeps BOTH grants active!
        let inv2 = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            f2_grant,
            Some("inc-ops".into()),
            "Jerry",
            "Mac Studio",
            0,
            3600,
            false,
            store::now_ms(),
        )
        .unwrap();
        let hello2 = json!({"v": 1, "invite_id": inv2.record.invite_id, "secret": inv2.secret, "device": "iPhone"});
        let Admission::Admitted {
            principal: p2,
            reply: r2,
            ..
        } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [9; 32],
            &hello2,
            Some(&groups),
        )
        else {
            panic!("f2 invite should be admitted");
        };
        assert_eq!(r2["folder"]["id"], "f-ops");
        assert!(p1.current().is_some(), "f1 grant must NOT be revoked by f2");
        assert!(p2.current().is_some());

        // Returning hello reflects live folder rename AND fallback on folder delete.
        let renamed_groups = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 2,
                folders: vec![AgentGroupFolder {
                    id: "f-rev".into(),
                    name: "Code Reviews".into(),
                    order: 0,
                    members: vec!["llm-opt".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([("f-rev".into(), "inc-rev".into())]),
            folder_member_occupants: None,
        };
        let Admission::Admitted {
            reply: r1_renamed, ..
        } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [9; 32],
            &json!({"v": 1, "guest_id": p1.guest_id}),
            Some(&renamed_groups),
        )
        else {
            panic!("returning f1 guest should be admitted");
        };
        assert_eq!(
            r1_renamed["folder"],
            json!({"id": "f-rev", "name": "Code Reviews", "deleted": false})
        );
        let Admission::Admitted {
            reply: r2_deleted, ..
        } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [9; 32],
            &json!({"v": 1, "guest_id": p2.guest_id}),
            Some(&renamed_groups),
        )
        else {
            panic!("returning f2 guest should still complete hello with deleted=true");
        };
        assert_eq!(
            r2_deleted["folder"],
            json!({"id": "f-ops", "name": "Ops", "deleted": true})
        );

        // Re-inviting the SAME folder replaces ONLY the old f1 grant, leaving f2 intact.
        let inv1_re = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            f1_grant,
            Some("inc-rev".into()),
            "Jerry",
            "Mac Studio",
            0,
            3600,
            false,
            store::now_ms(),
        )
        .unwrap();
        let hello1_re = json!({"v": 1, "invite_id": inv1_re.record.invite_id, "secret": inv1_re.secret, "device": "iPhone"});
        let Admission::Admitted {
            principal: p1_re, ..
        } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [9; 32],
            &hello1_re,
            Some(&groups),
        )
        else {
            panic!("re-invite for f1 should be admitted");
        };
        assert!(p1.current().is_none(), "old f1 grant should be replaced");
        assert!(p1_re.current().is_some());
        assert!(p2.current().is_some(), "f2 grant must stay active");

        // Legacy single-agent guests.json without any folder fields deserializes cleanly.
        let legacy_json = json!({
            "guests": [{
                "guest_id": "legacy-g1",
                "name": "oldfriend",
                "device_pub": store::b64url(&[7; 32]),
                "fingerprint": store::fingerprint(&[7; 32]),
                "device": "iPhone",
                "grant": {
                    "terminal_id": "term_legacy",
                    "agent_name": "legacy-agent",
                    "agent_kind": "pi",
                    "agent_session": {"source": "herdr", "agent": "pi", "kind": "id", "value": "s-old"}
                },
                "owner_name": "Jerry",
                "machine_label": "Old Mac",
                "created_ms": 1000,
                "last_seen_ms": 2000,
                "revoked": false,
                "share_gram": false
            }],
            "invites": []
        });
        let legacy_dir = store::tests::TempDir::new("folder-legacy");
        store::ensure_dir(&legacy_dir.0).unwrap();
        store::write_private(
            &legacy_dir.0.join("guests.json"),
            serde_json::to_string(&legacy_json).unwrap().as_bytes(),
        )
        .unwrap();
        let loaded = store::load_store(&legacy_dir.0).unwrap();
        assert_eq!(loaded.guests.len(), 1);
        assert!(!loaded.guests[0].grant.is_folder());
        assert_eq!(loaded.guests[0].grant.terminal_id, "term_legacy");
        assert_eq!(
            loaded.guests[0].grant.agent_session.as_ref().unwrap().value,
            "s-old"
        );
        let Admission::Admitted {
            reply: legacy_reply,
            ..
        } = admit_in(legacy_dir.0.clone(), [7; 32], &json!({"v": 1}))
        else {
            panic!("legacy single-agent guest must still be admitted");
        };
        assert!(legacy_reply.get("folder").is_none());
        assert!(legacy_reply["features"].get("folder").is_none());
        assert_eq!(legacy_reply["agent"]["name"], "legacy-agent");
    }

    #[test]
    fn folder_share_account_bound_multi_device_and_remove_device() {
        use crate::api::schema::{AgentGroupFolder, AgentGroups};
        use std::collections::BTreeMap;

        let dir = store::tests::TempDir::new("folder-acct");
        let (host, _) = store::load_host(&dir.0).unwrap();
        let groups = AgentGroupsSnapshot {
            groups: AgentGroups {
                revision: 1,
                folders: vec![AgentGroupFolder {
                    id: "f-team".into(),
                    name: "Team".into(),
                    order: 0,
                    members: vec!["llm-opt".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: BTreeMap::from([("f-team".into(), "inc-team".into())]),
            folder_member_occupants: None,
        };
        let inv = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            GuestGrantInfo::folder("f-team".into(), "Team".into()),
            Some("inc-team".into()),
            "Jerry",
            "Mac Studio",
            0,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();

        let issuer = account::tests::Issuer::new("k1");
        let keys = account::tests::KeyServer::serving(issuer.jwks());
        let settings = || account::Settings {
            enabled: true,
            ..account::tests::settings()
        };
        let fetch = |issuer_url: &str| keys.fetch(issuer_url);
        let notify = |_alert: crate::push::PushNotification| {};
        let env = account::Env {
            settings: &settings,
            fetch_keys: &fetch,
            notify_owner: &notify,
        };
        let dev1 = [11u8; 32];
        let dev2 = [22u8; 32];
        let jws1 = issuer.statement(&host.host_id, &dev1, "sub-FolderAlice-012345678");
        let jws2 = issuer.statement(&host.host_id, &dev2, "sub-FolderAlice-012345678");

        // Device 1 accepts once and binds the folder share to the account.
        let Admission::Admitted {
            principal: p1,
            reply: r1,
            account: Some(_),
        } = admit_with_groups(
            dir.0.clone(),
            &env,
            dev1,
            &json!({
                "v": 1,
                "invite_id": inv.record.invite_id,
                "secret": inv.secret,
                "device": "iPhone",
                "account": jws1,
            }),
            Some(&groups),
        )
        else {
            panic!("account-bound folder invite should be admitted on device 1");
        };
        assert_eq!(r1["folder"]["id"], "f-team");
        assert_eq!(r1["features"]["folder"], true);

        // Device 2 (same account, zero new invites!) connects immediately to the same folder share.
        let Admission::Admitted {
            principal: p2,
            reply: r2,
            account: Some(_),
        } = admit_with_groups(
            dir.0.clone(),
            &env,
            dev2,
            &json!({"v": 1, "guest_id": p1.guest_id, "device": "iPad", "account": jws2}),
            Some(&groups),
        )
        else {
            panic!("device 2 on same account should auto-join the folder share");
        };
        assert_eq!(p2.guest_id, p1.guest_id);
        assert_eq!(r2["folder"]["id"], "f-team");

        // Owner removes device 2 -> device 2 is refused, device 1 keeps access.
        let fp2 = store::fingerprint(&dev2);
        let removed = remove_device_at(&dir.0, &p1.guest_id, &fp2)
            .unwrap()
            .unwrap();
        assert!(removed
            .0
            .devices
            .iter()
            .any(|d| d.fingerprint == fp2 && d.removed));
        assert!(matches!(
            admit_with_groups(
                dir.0.clone(),
                &env,
                dev2,
                &json!({"v": 1, "guest_id": p1.guest_id, "account": jws2}),
                Some(&groups),
            ),
            Admission::Refused(account::codes::DEVICE_REMOVED)
        ));
        assert!(matches!(
            admit_with_groups(
                dir.0.clone(),
                &env,
                dev1,
                &json!({"v": 1, "guest_id": p1.guest_id, "account": jws1}),
                Some(&groups),
            ),
            Admission::Admitted { .. }
        ));
    }

    /// [8] P1: Destructive guest mirror/witness pruning MUST run only in the
    /// default guest-serving session, and MUST NOT treat a corrupt/unreadable
    /// `agent-groups/index.json` as "all folders deleted".
    #[test]
    fn prune_mirror_skips_named_session_and_corrupt_agent_groups() {
        use crate::api::schema::AgentGroupFolder;
        use crate::persist::gram::{GramDirection, GramItem, GramSender};

        let dir = store::tests::TempDir::new("prune-guard");
        let groups_root = AgentGroupsStore::ephemeral_root();
        let groups_store = AgentGroupsStore::open(groups_root.clone());
        groups_store
            .set(
                0,
                vec![AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["llm-opt".into()],
                }],
                vec![],
                |_| true,
            )
            .unwrap();
        let snap = groups_store.try_get_snapshot().unwrap();
        let inc = snap.incarnation("f1").unwrap().to_string();

        let inv = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some(inc),
            "Jerry",
            "Mac Studio",
            0,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();
        let hello = json!({"v": 1, "invite_id": inv.record.invite_id, "secret": inv.secret, "device": "iPhone"});
        let Admission::Admitted { .. } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [41; 32],
            &hello,
            Some(&snap),
        ) else {
            panic!("folder guest must be admitted");
        };

        let item = GramItem {
            id: "relay-keep-1".into(),
            direction: GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: "important relayed update".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: store::now_ms() + 1000,
            read_by_owner: false,
            file: None,
            expired_file: None,
            origin_id: String::new(),
            sender: Some(GramSender {
                terminal_id: "term_1".into(),
                agent: Some("pi".into()),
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
            sender_agent_name: Some("llm-opt".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: None,
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };
        mirror::add_in(&dir.0, mirror::MirrorPartition::Folder, item.clone(), None).unwrap();
        mirror::witness_in(&dir.0, mirror::MirrorPartition::Folder, item).unwrap();

        // 1. Named session with an empty/different `agent_groups` store MUST NOT
        // prune the default session's folder mirror or witness.
        let named_groups_root = AgentGroupsStore::ephemeral_root();
        let named_groups = AgentGroupsStore::open(named_groups_root.clone());
        prune_mirror_for_session(&dir.0, Some("private-session"), &named_groups);
        assert_eq!(mirror::load(&dir.0).unwrap().len(), 1);
        assert_eq!(mirror::witnessed(&dir.0).unwrap().len(), 1);

        // 2. Default session with a corrupt `agent-groups/index.json` MUST NOT
        // treat the unreadable file as "all folders deleted" and wipe history.
        std::fs::write(groups_root.join("index.json"), b"{corrupt json").unwrap();
        prune_mirror_for_session(&dir.0, None, &groups_store);
        assert_eq!(mirror::load(&dir.0).unwrap().len(), 1);
        assert_eq!(mirror::witnessed(&dir.0).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&groups_root);
        let _ = std::fs::remove_dir_all(&named_groups_root);
    }

    /// [23] P2: A stale folder invite (from a deleted incarnation) MUST be
    /// rejected BEFORE consuming the invite and MUST NOT revoke a live grant
    /// for a replacement folder sharing the same `folder_id`.
    #[test]
    fn stale_folder_invite_is_rejected_without_consuming_or_revoking_replacement_grant() {
        let dir = store::tests::TempDir::new("stale-folder-invite");
        let groups_v1 = AgentGroupsSnapshot {
            groups: crate::api::schema::AgentGroups {
                revision: 1,
                folders: vec![crate::api::schema::AgentGroupFolder {
                    id: "f1".into(),
                    name: "Reviews".into(),
                    order: 0,
                    members: vec!["llm-opt".into()],
                }],
                stars: vec![],
            },
            folder_incarnations: std::collections::BTreeMap::from([("f1".into(), "inc-1".into())]),
            folder_member_occupants: None,
        };
        let groups_v2 = AgentGroupsSnapshot {
            groups: groups_v1.groups.clone(),
            folder_incarnations: std::collections::BTreeMap::from([("f1".into(), "inc-2".into())]),
            folder_member_occupants: None,
        };

        let stale_invite = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();
        let fresh_invite = store::create_invite_with_incarnation(
            &dir.0,
            "alice",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-2".into()),
            "Jerry",
            "Mac",
            0,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();

        // Admit the valid replacement-incarnation invite on device [70; 32].
        let Admission::Admitted {
            principal: live_grant,
            ..
        } = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [70; 32],
            &json!({
                "v": 1,
                "invite_id": fresh_invite.record.invite_id,
                "secret": fresh_invite.secret,
                "device": "iPhone"
            }),
            Some(&groups_v2),
        )
        else {
            panic!("fresh invite must be admitted");
        };

        // Attempting to redeem the stale inc-1 invite on the SAME device while
        // `groups_v2` is active MUST fail closed before consuming the invite or
        // revoking `live_grant`!
        let refused = admit_with_groups(
            dir.0.clone(),
            &account::Env::PRODUCTION,
            [70; 32],
            &json!({
                "v": 1,
                "invite_id": stale_invite.record.invite_id,
                "secret": stale_invite.secret,
                "device": "iPhone"
            }),
            Some(&groups_v2),
        );
        assert!(matches!(refused, Admission::Refused("folder_deleted")));

        let stored = store::load_store(&dir.0).unwrap();
        let stale_rec = stored
            .invites
            .iter()
            .find(|inv| inv.invite_id == stale_invite.record.invite_id)
            .unwrap();
        assert!(
            stale_rec.used_by.is_none(),
            "stale invite must not be consumed when rejected"
        );
        let live_rec = stored
            .guests
            .iter()
            .find(|guest| guest.guest_id == live_grant.guest_id)
            .unwrap();
        assert!(
            !live_rec.revoked,
            "valid replacement folder grant must NOT be revoked by stale invite"
        );
        assert_eq!(live_rec.folder_incarnation.as_deref(), Some("inc-2"));
    }

    /// [25] P1: Folder-only relayed copies and witnesses live in dedicated
    /// `folder-gram-*` files untouched by the previous binary, so a rollback
    /// that prunes legacy `gram-mirror.json` / `gram-witnessed.json` against
    /// `guests.json` cannot erase folder-only relayed history.
    #[test]
    fn rollback_legacy_mirror_prune_preserves_folder_only_relayed_history() {
        use crate::persist::gram::{GramDirection, GramFile, GramItem, GramSender};
        use sha2::{Digest as _, Sha256};

        let dir = store::tests::TempDir::new("rollback-folder-mirror");
        let bytes = b"folder-only-attachment";
        let sha: String = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let item = GramItem {
            id: "relay-folder-only-1".into(),
            direction: GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: "folder update".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: store::now_ms(),
            read_by_owner: false,
            file: Some(GramFile {
                name: "report.txt".into(),
                size: bytes.len() as u64,
                mime: "text/plain".into(),
                sha256: sha,
            }),
            expired_file: None,
            origin_id: String::new(),
            sender: Some(GramSender {
                terminal_id: "term_1".into(),
                agent: Some("pi".into()),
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
            sender_agent_name: Some("llm-opt".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: Some(store::now_ms()),
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };

        mirror::witness_in(&dir.0, mirror::MirrorPartition::Folder, item.clone()).unwrap();
        mirror::add_in(
            &dir.0,
            mirror::MirrorPartition::Folder,
            item.clone(),
            Some(bytes),
        )
        .unwrap();

        // Legacy files are completely untouched (base binary never sees folder-only copies).
        assert!(!dir.0.join("gram-mirror.json").exists());
        assert!(!dir.0.join("gram-witnessed.json").exists());
        assert!(dir.0.join("folder-gram-mirror.json").exists());
        assert!(dir.0.join("folder-gram-witnessed.json").exists());

        // Simulate the base binary running a full prune of its legacy mirror & witness files.
        mirror::prune_in(&dir.0, mirror::MirrorPartition::Legacy, |_| false).unwrap();
        mirror::forget_witnessed_in(&dir.0, mirror::MirrorPartition::Legacy, |_| false).unwrap();

        // Upgraded binary still sees the folder-only copy, witness, and file bytes intact!
        assert_eq!(mirror::load(&dir.0).unwrap().len(), 1);
        assert_eq!(mirror::witnessed(&dir.0).unwrap().len(), 1);
        assert_eq!(
            mirror::read_file(&dir.0, &item.id, 0, bytes.len() as u64).unwrap(),
            bytes
        );
    }

    /// [8] P1: Host-wide relabel (`RelabelScope::All`) always updates both
    /// legacy and folder stores, while omitting folder rows from
    /// `GuestRelabeled` unless `include_folders: true` so legacy typed owner
    /// clients keep decoding cleanly.
    #[test]
    fn host_wide_relabel_omits_folders_unless_include_folders_is_true() {
        let dir = store::tests::TempDir::new("relabel-include-folders");
        let dev = [0x71u8; 32];
        let single_inv = store::create_invite(
            &dir.0,
            "alice-single",
            GuestGrantInfo {
                terminal_id: "term_1".into(),
                agent_name: Some("llm-opt".into()),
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
            },
            "Jerry",
            "Old Mac",
            1,
            3600,
            false,
            store::now_ms(),
        )
        .unwrap();
        let folder_inv = store::create_invite_with_incarnation(
            &dir.0,
            "alice-folder",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Old Mac",
            1,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();
        let folder_pending_inv = store::create_invite_with_incarnation(
            &dir.0,
            "bob-folder-pending",
            GuestGrantInfo::folder("f1".into(), "Reviews".into()),
            Some("inc-1".into()),
            "Jerry",
            "Old Mac",
            1,
            3600,
            true,
            store::now_ms(),
        )
        .unwrap();
        let redeem = |inv: &store::NewInvite| {
            serde_json::json!({
                "v": 1,
                "invite_id": inv.record.invite_id,
                "secret": inv.secret,
                "device": "iPhone",
            })
        };
        store::admit_in(
            &dir.0,
            &dev,
            &redeem(&single_inv),
            &AccountHello::Absent,
            store::now_ms(),
        )
        .unwrap();
        store::admit_in(
            &dir.0,
            &dev,
            &redeem(&folder_inv),
            &AccountHello::Absent,
            store::now_ms(),
        )
        .unwrap();

        // 1. Default (`include_folders = false`): omits folder rows from response,
        //    while still updating BOTH legacy and folder stores on disk.
        let Relabeled::Shares { guests, invites } = relabel_at_with_groups_loader(
            &dir.0,
            store::RelabelScope::All,
            "New Mac",
            Some(2),
            false,
            || None,
        )
        .unwrap() else {
            panic!("expected Relabeled::Shares");
        };
        assert_eq!(guests.len(), 1);
        assert!(!guests[0].grant.is_folder());
        assert!(guests[0].grant.agent_session.is_some());
        assert_eq!(guests[0].machine_label, "New Mac");
        assert!(
            invites.is_empty(),
            "pending folder invite must be omitted when include_folders=false"
        );
        // Verify folder guest & pending folder invite WERE updated on disk!
        let stored = store::load_store(&dir.0).unwrap();
        let stored_folder_guest = stored.guests.iter().find(|g| g.grant.is_folder()).unwrap();
        assert_eq!(stored_folder_guest.machine_label, "New Mac");
        let stored_folder_inv = stored
            .invites
            .iter()
            .find(|i| i.invite_id == folder_pending_inv.record.invite_id)
            .unwrap();
        assert_eq!(stored_folder_inv.machine_label, "New Mac");

        // 2. Opt-in (`include_folders = true`): includes BOTH legacy and folder rows.
        let Relabeled::Shares { guests, invites } = relabel_at_with_groups_loader(
            &dir.0,
            store::RelabelScope::All,
            "Studio Mac",
            Some(3),
            true,
            || None,
        )
        .unwrap() else {
            panic!("expected Relabeled::Shares");
        };
        assert_eq!(guests.len(), 2);
        assert!(guests.iter().any(|g| g.grant.is_folder()));
        assert_eq!(invites.len(), 1);
        assert!(invites[0].grant.is_folder());
    }

    /// [19] P3: Legacy mirror cleanup proceeds even when `agent-groups` index
    /// is corrupt/unreadable, while Folder cleanup still fails safe.
    #[test]
    fn prune_mirror_prunes_legacy_even_when_folder_index_is_corrupt() {
        let dir = store::tests::TempDir::new("prune-legacy-corrupt-groups");
        let groups_root = AgentGroupsStore::ephemeral_root();
        std::fs::create_dir_all(&groups_root).unwrap();
        std::fs::write(groups_root.join("index.json"), b"{corrupt").unwrap();
        let groups_store = AgentGroupsStore::open(groups_root.clone());
        // A read, empty guests.json is authoritative; an absent one defers.
        std::fs::create_dir_all(&dir.0).unwrap();
        std::fs::write(dir.0.join("guests.json"), b"{}").unwrap();

        let item = crate::persist::gram::GramItem {
            id: "relay-corrupt-1".into(),
            direction: crate::persist::gram::GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: "update".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: store::now_ms(),
            read_by_owner: false,
            file: None,
            expired_file: None,
            origin_id: String::new(),
            sender: None,
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session: Some(true),
            sender_agent_name: Some("llm-opt".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: Some(store::now_ms()),
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };
        mirror::add_in(&dir.0, mirror::MirrorPartition::Legacy, item.clone(), None).unwrap();
        mirror::add_in(&dir.0, mirror::MirrorPartition::Folder, item, None).unwrap();

        prune_mirror_for_session(&dir.0, None, &groups_store);

        assert!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Legacy)
                .unwrap()
                .is_empty(),
            "Legacy partition must be pruned even when agent-groups index is corrupt"
        );
        assert_eq!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .len(),
            1,
            "Folder partition must fail safe when agent-groups index is corrupt"
        );
        let _ = std::fs::remove_dir_all(&groups_root);
    }

    /// [16] P2: A missing `agent-groups/index.json` (`NotFound` during
    /// restoration) must be treated as unavailable for destructive Folder
    /// mirror cleanup so folder copies and witnesses are NOT erased, whereas an
    /// explicit empty `index.json` written on folder deletion DOES prune them.
    #[test]
    fn prune_mirror_skips_folder_cleanup_when_index_json_is_missing() {
        let dir = store::tests::TempDir::new("prune-folder-missing-index");
        let groups_root = AgentGroupsStore::ephemeral_root();
        let _ = std::fs::remove_dir_all(&groups_root);
        let groups_store = AgentGroupsStore::open(groups_root.clone());

        let item = crate::persist::gram::GramItem {
            id: "relay-missing-idx-1".into(),
            direction: crate::persist::gram::GramDirection::AgentToOwner,
            from: "llm-opt".into(),
            to: None,
            text: "keep me during restore".into(),
            grabbed_by: None,
            grabbed_unix_ms: None,
            created_unix_ms: store::now_ms(),
            read_by_owner: false,
            file: None,
            expired_file: None,
            origin_id: String::new(),
            sender: Some(crate::persist::gram::GramSender {
                terminal_id: "t1".into(),
                agent: Some("claude".into()),
                session: None,
                agent_incarnation: Some("boot:1".into()),
            }),
            relayed_from: None,
            relayed_pane_id: None,
            relayed_sender: None,
            recipient_identity: None,
            reply_to: None,
            reply_preview: None,
            notification: None,
            sender_default_session: Some(true),
            sender_agent_name: Some("llm-opt".into()),
            posted_by_guest_id: None,
            recipient_terminal_id: None,
            recipient_occupant: None,
            local_received_unix_ms: Some(store::now_ms()),
            recipient_bound_on_coordinator: false,
            bound_to: None,
        };
        mirror::add_in(&dir.0, mirror::MirrorPartition::Folder, item.clone(), None).unwrap();
        mirror::witness_in(&dir.0, mirror::MirrorPartition::Folder, item.clone()).unwrap();
        mirror::add_in(&dir.0, mirror::MirrorPartition::Legacy, item, None).unwrap();

        // 1. `index.json` is absent -> Folder copies and witnesses MUST survive!
        prune_mirror_for_session(&dir.0, None, &groups_store);
        assert_eq!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .len(),
            1,
            "missing index.json must NOT erase Folder mirror copies"
        );
        assert_eq!(
            mirror::witnessed_with_gen_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .len(),
            1,
            "missing index.json must NOT erase Folder witnesses"
        );

        // 2. Real folder deletion writes an explicit empty `index.json`, but
        //    `folder_guests.json` is still absent (mid-restore): unknown, not
        //    "no folder guests" -> Folder copies and witnesses MUST survive.
        groups_store
            .set(0, Vec::new(), Vec::new(), |_| true)
            .unwrap();
        prune_mirror_for_session(&dir.0, None, &groups_store);
        assert_eq!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .len(),
            1,
            "an absent folder_guests.json must NOT erase Folder mirror copies"
        );
        assert_eq!(
            mirror::witnessed_with_gen_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .len(),
            1,
            "an absent folder_guests.json must NOT erase Folder witnesses"
        );
        assert_eq!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Legacy)
                .unwrap()
                .len(),
            1,
            "an absent guests.json must NOT erase Legacy mirror copies"
        );

        // 3. Both guest stores read as empty and an explicit empty
        //    `index.json` -> NOW prune!
        store::write_private(&dir.0.join("folder_guests.json"), b"{}").unwrap();
        store::write_private(&dir.0.join("guests.json"), b"{}").unwrap();
        prune_mirror_for_session(&dir.0, None, &groups_store);
        assert!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Legacy)
                .unwrap()
                .is_empty(),
            "an empty guests.json must prune Legacy mirror copies"
        );
        assert!(
            mirror::load_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .is_empty(),
            "explicit empty index.json must prune Folder mirror copies"
        );
        assert!(
            mirror::witnessed_with_gen_in(&dir.0, mirror::MirrorPartition::Folder)
                .unwrap()
                .is_empty(),
            "explicit empty index.json must prune Folder witnesses"
        );
        let _ = std::fs::remove_dir_all(&groups_root);
    }

    /// With `folder_guests.json` unreadable, every owner and guest operation
    /// `guests.json` resolves succeeds and persists, and every one that needs
    /// folder records fails closed without rewriting `folder_guests.json`.
    #[test]
    fn damaged_folder_store_fails_only_operations_that_need_it() {
        use store::{AccountHello, AdmitOutcome, DeviceRemoval, RelabelScope, RevokeTarget};
        type Op<'a> = Box<dyn Fn() -> Result<(), String> + 'a>;
        let root = store::tests::TempDir::new("damaged-folder-table");
        let dir = root.0.clone();
        let now = store::now_ms();
        let io = |err: std::io::Error| err.to_string();
        let owner = |err: OwnerError| err.1;
        let single = |name: &str, terminal: &str| {
            let mut grant = store::tests::grant();
            grant.terminal_id = terminal.into();
            store::create_invite(&dir, name, grant, "Jerry", "Mac", 0, 3600, true, now)
        };
        let folder_invite = || {
            store::create_invite_with_incarnation(
                &dir,
                "folder",
                GuestGrantInfo::folder("f1".into(), "Reviews".into()),
                Some("inc-1".into()),
                "Jerry",
                "Mac",
                0,
                3600,
                true,
                now,
            )
        };
        let redeem = |invite: &store::NewInvite, device: [u8; 32]| {
            let hello = json!({"v": 1, "invite_id": invite.record.invite_id, "secret": invite.secret, "device": "iPhone"});
            store::admit_in(&dir, &device, &hello, &AccountHello::Absent, now).map_err(io)
        };
        let accepted = |outcome: AdmitOutcome| match outcome {
            AdmitOutcome::Accepted { guest, .. } => Ok(guest),
            other => Err(format!("{other:?}")),
        };
        let returning = |device: [u8; 32], guest_id: Option<&str>| {
            let mut hello = json!({"v": 1, "device": "iPhone"});
            if let Some(guest_id) = guest_id {
                hello["guest_id"] = json!(guest_id);
            }
            store::admit_in(&dir, &device, &hello, &AccountHello::Absent, now + 1).map_err(io)
        };

        let (plain_dev, folder_dev, bound_dev, two_dev, added_dev) =
            ([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]);
        let guest =
            accepted(redeem(&single("plain", "term_1").unwrap(), plain_dev).unwrap()).unwrap();
        let bound =
            accepted(redeem(&single("bound", "term_3").unwrap(), bound_dev).unwrap()).unwrap();
        for terminal in ["term_1", "term_2"] {
            accepted(redeem(&single("two", terminal).unwrap(), two_dev).unwrap()).unwrap();
        }
        let pending = single("pending", "term_1").unwrap();
        let folder_guest =
            accepted(redeem(&folder_invite().unwrap(), folder_dev).unwrap()).unwrap();
        let folder_pending = folder_invite().unwrap();
        // Bind `bound` to an account holding one more device.
        let added_fp = store::fingerprint(&added_dev);
        store::update_legacy_store(&dir, |stored| {
            let record = stored
                .guests
                .iter_mut()
                .find(|record| record.guest_id == bound.guest_id)
                .unwrap();
            record.account = Some("sub-bound-0123456789".into());
            record.devices.push(store::AccountDevice {
                device_pub: store::b64url(&added_dev),
                fingerprint: added_fp.clone(),
                device: "iPad".into(),
                added_ms: now,
                last_seen_ms: None,
                removed: false,
                removed_ms: None,
            });
            ((), true)
        })
        .unwrap();

        let folder_path = dir.join("folder_guests.json");
        std::fs::write(&folder_path, b"{corrupt-folder-store").unwrap();
        let damaged = std::fs::read(&folder_path).unwrap();
        let legacy = || store::load_legacy_store(&dir).unwrap();
        let legacy_guest = |id: &str| {
            legacy()
                .guests
                .into_iter()
                .find(|record| record.guest_id == id)
                .unwrap()
        };
        let persisted =
            |ok: bool, what: &str| ok.then_some(()).ok_or(format!("not stored: {what}"));
        let short = || store::ShortInvite {
            id: "abcdefghijkl".into(),
            relay: "https://relay.example".into(),
        };

        // (operation, needs folder records, run it)
        let ops: Vec<(&str, bool, Op<'_>)> = vec![
            (
                "list with folders",
                true,
                Box::new(|| list_in(&dir, true, || None).map(drop).map_err(owner)),
            ),
            (
                "folder invite create",
                true,
                Box::new(|| folder_invite().map(drop).map_err(io)),
            ),
            (
                "folder invite redeem",
                true,
                Box::new(|| redeem(&folder_pending, [9; 32]).map(drop)),
            ),
            (
                "host-wide relabel",
                true,
                Box::new(|| {
                    relabel_at(&dir, RelabelScope::All, "Everywhere", Some(9))
                        .map(drop)
                        .map_err(owner)
                }),
            ),
            (
                "folder guest relabel",
                true,
                Box::new(|| {
                    relabel_at(
                        &dir,
                        RelabelScope::Guest(&folder_guest.guest_id),
                        "Folder",
                        Some(9),
                    )
                    .map(drop)
                    .map_err(owner)
                }),
            ),
            (
                "folder share_gram",
                true,
                Box::new(|| {
                    store::update_share_gram(&dir, &folder_guest.guest_id, false)
                        .map(drop)
                        .map_err(io)
                }),
            ),
            (
                "folder invite short link",
                true,
                Box::new(|| {
                    store::set_invite_short(&dir, &folder_pending.record.invite_id, short())
                        .map(drop)
                        .map_err(io)
                }),
            ),
            (
                "folder explicit reconnect",
                true,
                Box::new(|| returning(folder_dev, Some(&folder_guest.guest_id)).map(drop)),
            ),
            (
                "folder selector-less reconnect",
                true,
                Box::new(|| returning(folder_dev, None).map(drop)),
            ),
            (
                "folder remove device",
                true,
                Box::new(|| {
                    store::remove_device_in(
                        &dir,
                        &folder_guest.guest_id,
                        &folder_guest.fingerprint,
                        now,
                    )
                    .map(drop)
                    .map_err(io)
                }),
            ),
            (
                "folder guest revoke",
                true,
                Box::new(|| {
                    store::revoke_in(&dir, RevokeTarget::Guest(&folder_guest.guest_id), now)
                        .map(drop)
                        .map_err(io)
                }),
            ),
            (
                "folder invite revoke",
                true,
                Box::new(|| {
                    store::revoke_in(
                        &dir,
                        RevokeTarget::Invite(&folder_pending.record.invite_id),
                        now,
                    )
                    .map(drop)
                    .map_err(io)
                }),
            ),
            (
                "folder-only person revoke",
                true,
                Box::new(|| {
                    store::revoke_in(&dir, RevokeTarget::Person(folder_guest.person()), now)
                        .map(drop)
                        .map_err(io)
                }),
            ),
            (
                "host-wide relabel left guests.json alone",
                false,
                Box::new(|| {
                    persisted(
                        legacy()
                            .guests
                            .iter()
                            .all(|record| record.machine_label != "Everywhere"),
                        "no partial host-wide relabel",
                    )
                }),
            ),
            (
                "default list",
                false,
                Box::new(|| {
                    let (guests, invites) = list_in(&dir, false, || None).map_err(owner)?;
                    persisted(
                        guests.iter().any(|info| info.guest_id == guest.guest_id)
                            && invites
                                .iter()
                                .any(|info| info.invite_id == pending.record.invite_id),
                        "listed",
                    )
                }),
            ),
            (
                "single-agent invite create",
                false,
                Box::new(|| {
                    let invite = single("new", "term_1").map_err(io)?;
                    persisted(
                        legacy()
                            .invites
                            .iter()
                            .any(|record| record.invite_id == invite.record.invite_id),
                        "invite",
                    )
                }),
            ),
            (
                "single-agent invite redeem",
                false,
                Box::new(|| {
                    let invite = single("redeem", "term_4").map_err(io)?;
                    let redeemed = accepted(redeem(&invite, [6; 32])?)?;
                    persisted(
                        legacy()
                            .guests
                            .iter()
                            .any(|record| record.guest_id == redeemed.guest_id),
                        "redeemed guest",
                    )
                }),
            ),
            (
                "single-agent guest relabel",
                false,
                Box::new(|| {
                    relabel_at(
                        &dir,
                        RelabelScope::Guest(&guest.guest_id),
                        "Studio",
                        Some(7),
                    )
                    .map_err(owner)?;
                    persisted(
                        legacy_guest(&guest.guest_id).machine_label == "Studio",
                        "label",
                    )
                }),
            ),
            (
                "single-agent invite relabel",
                false,
                Box::new(|| {
                    relabel_at(
                        &dir,
                        RelabelScope::Invite(&pending.record.invite_id),
                        "Studio",
                        Some(7),
                    )
                    .map_err(owner)?;
                    persisted(
                        legacy().invites.iter().any(|record| {
                            record.invite_id == pending.record.invite_id
                                && record.machine_label == "Studio"
                        }),
                        "invite label",
                    )
                }),
            ),
            (
                "single-agent share_gram off",
                false,
                Box::new(|| {
                    store::update_share_gram(&dir, &guest.guest_id, false)
                        .map_err(io)?
                        .ok_or("unknown guest")?;
                    persisted(!legacy_guest(&guest.guest_id).share_gram, "gram off")
                }),
            ),
            (
                "single-agent share_gram on",
                false,
                Box::new(|| {
                    store::update_share_gram(&dir, &guest.guest_id, true)
                        .map_err(io)?
                        .ok_or("unknown guest")?;
                    persisted(legacy_guest(&guest.guest_id).share_gram, "gram on")
                }),
            ),
            (
                "single-agent invite short link",
                false,
                Box::new(|| {
                    let recorded =
                        store::set_invite_short(&dir, &pending.record.invite_id, short())
                            .map_err(io)?;
                    persisted(
                        recorded
                            && legacy().invites.iter().any(|record| {
                                record.invite_id == pending.record.invite_id
                                    && record.short.is_some()
                            }),
                        "short link",
                    )
                }),
            ),
            (
                "explicit reconnect",
                false,
                Box::new(|| match returning(plain_dev, Some(&guest.guest_id))? {
                    AdmitOutcome::Returning { .. } => Ok(()),
                    other => Err(format!("{other:?}")),
                }),
            ),
            (
                "selector-less reconnect",
                false,
                Box::new(|| match returning(plain_dev, None)? {
                    AdmitOutcome::Returning { guest: back, .. }
                        if back.guest_id == guest.guest_id =>
                    {
                        Ok(())
                    }
                    other => Err(format!("{other:?}")),
                }),
            ),
            (
                "ambiguous selector-less reconnect",
                false,
                Box::new(|| match returning(two_dev, None)? {
                    AdmitOutcome::Refused("guest_selection_required") => Ok(()),
                    other => Err(format!("{other:?}")),
                }),
            ),
            (
                "account device removal",
                false,
                Box::new(|| {
                    match store::remove_device_in(&dir, &bound.guest_id, &added_fp, now)
                        .map_err(io)?
                    {
                        DeviceRemoval::Removed(_) => persisted(
                            legacy_guest(&bound.guest_id)
                                .devices
                                .iter()
                                .any(|device| device.fingerprint == added_fp && device.removed),
                            "device removed",
                        ),
                        other => Err(format!("{other:?}")),
                    }
                }),
            ),
            (
                "single-agent invite revoke",
                false,
                Box::new(|| {
                    store::revoke_in(&dir, RevokeTarget::Invite(&pending.record.invite_id), now)
                        .map_err(io)?
                        .ok_or("unknown invite")?;
                    persisted(
                        legacy()
                            .invites
                            .iter()
                            .all(|record| record.invite_id != pending.record.invite_id),
                        "invite deleted",
                    )
                }),
            ),
            (
                "single-agent guest revoke",
                false,
                Box::new(|| {
                    store::revoke_in(&dir, RevokeTarget::Guest(&bound.guest_id), now)
                        .map_err(io)?
                        .ok_or("unknown guest")?;
                    persisted(legacy_guest(&bound.guest_id).revoked, "guest revoked")
                }),
            ),
            (
                "person revoke",
                false,
                Box::new(|| {
                    match store::revoke_in(&dir, RevokeTarget::Person(guest.person()), now)
                        .map_err(io)?
                    {
                        Some(store::Revoked::PersonIncomplete { .. }) => {
                            persisted(legacy_guest(&guest.guest_id).revoked, "person revoked")
                        }
                        other => Err(format!("{other:?}")),
                    }
                }),
            ),
        ];

        let mut failures = Vec::new();
        for (name, needs_folder, op) in &ops {
            match (needs_folder, op()) {
                (false, Err(err)) => failures.push(format!("{name}: {err}")),
                (true, Ok(())) => {
                    failures.push(format!("{name}: succeeded without folder records"))
                }
                _ => {}
            }
            if std::fs::read(&folder_path).unwrap() != damaged {
                failures.push(format!("{name}: rewrote folder_guests.json"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
