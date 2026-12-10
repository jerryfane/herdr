use serde::{Deserialize, Serialize};

use super::agents::AgentSessionInfo;

/// Runtime identity of the agent occupying a pane: its terminal's public id,
/// the agent kind running there at the time (for example `claude`), and the
/// harness session observed then.
///
/// Shared across Gram persistence (`GramSender` / `recipient_identity`),
/// reply/visibility checks, and `agent.prompt`'s `expected_occupant` delivery
/// pin so renaming an agent preserves identity while replacing the terminal,
/// agent harness, or harness session fails closed everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OccupantIdentity {
    #[serde(default)]
    pub terminal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<AgentSessionInfo>,
}

/// Reason a live pane occupant failed to match an [`OccupantIdentity`] pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OccupantMismatch {
    /// Expected identity had no non-empty `terminal_id`, `agent`, or `session`.
    UnverifiableExpected,
    /// Target pane now hosts a different terminal id.
    TerminalChanged,
    /// Target pane is no longer running an agent.
    NotRunningAgent,
    /// Target pane now hosts a different agent kind or harness session.
    AgentOrSessionChanged,
}

impl OccupantIdentity {
    /// Whether this record carries at least one non-empty identifying field
    /// (`terminal_id`, `agent`, or `session.value`). An empty pin cannot verify
    /// an occupant and fails closed.
    pub fn has_verifiable_identity(&self) -> bool {
        !self.terminal_id.trim().is_empty()
            || self
                .agent
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
            || self
                .session
                .as_ref()
                .is_some_and(|session| !session.value.trim().is_empty())
    }

    /// Verify that a live pane occupant (`actual`, currently running an agent
    /// iff `actual_is_agent`) still matches this expected identity.
    pub fn verify_live(
        &self,
        actual: &OccupantIdentity,
        actual_is_agent: bool,
    ) -> Result<(), OccupantMismatch> {
        if !self.has_verifiable_identity() {
            return Err(OccupantMismatch::UnverifiableExpected);
        }
        let expected_terminal = self.terminal_id.trim();
        if !expected_terminal.is_empty() && actual.terminal_id.trim() != expected_terminal {
            return Err(OccupantMismatch::TerminalChanged);
        }
        if !actual_is_agent {
            return Err(OccupantMismatch::NotRunningAgent);
        }
        if let Some(expected_agent) = self
            .agent
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if actual.agent.as_deref().map(str::trim) != Some(expected_agent) {
                return Err(OccupantMismatch::AgentOrSessionChanged);
            }
        }
        if let Some(expected_session) = self
            .session
            .as_ref()
            .filter(|session| !session.value.trim().is_empty())
        {
            let Some(current) = actual.session.as_ref() else {
                return Err(OccupantMismatch::AgentOrSessionChanged);
            };
            if current.agent != expected_session.agent
                || current.kind != expected_session.kind
                || current.value != expected_session.value
            {
                return Err(OccupantMismatch::AgentOrSessionChanged);
            }
        }
        Ok(())
    }

    /// Convenience boolean wrapper around [`Self::verify_live`].
    pub fn matches_live(&self, actual: &OccupantIdentity, actual_is_agent: bool) -> bool {
        self.verify_live(actual, actual_is_agent).is_ok()
    }

    /// Strip a federated `<alias>/` prefix from `terminal_id` before forwarding
    /// to that peer. Returns `Err` if `terminal_id` carries a different alias
    /// prefix.
    pub fn strip_peer_prefix(&self, alias: &str) -> Result<Self, &'static str> {
        let mut normalized = self.clone();
        let trimmed = normalized.terminal_id.trim();
        if let Some((prefix, rest)) = trimmed.split_once('/') {
            if prefix != alias || rest.is_empty() {
                return Err("expected_occupant terminal_id belongs to a different peer");
            }
            normalized.terminal_id = rest.to_string();
        }
        Ok(normalized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_resume::AgentSessionRefKind;

    fn session(agent: &str, value: &str) -> AgentSessionInfo {
        AgentSessionInfo {
            source: "herdr".into(),
            agent: agent.to_string(),
            kind: AgentSessionRefKind::Id,
            value: value.to_string(),
        }
    }

    #[test]
    fn verify_live_checks_terminal_agent_and_session_and_fails_closed_on_empty() {
        let empty = OccupantIdentity {
            terminal_id: "   ".into(),
            agent: None,
            session: None,
        };
        let live = OccupantIdentity {
            terminal_id: "t1".into(),
            agent: Some("claude".into()),
            session: Some(session("claude", "sess-1")),
        };
        assert_eq!(
            empty.verify_live(&live, true),
            Err(OccupantMismatch::UnverifiableExpected)
        );
        assert_eq!(live.verify_live(&live, true), Ok(()));
        assert_eq!(
            live.verify_live(&live, false),
            Err(OccupantMismatch::NotRunningAgent)
        );

        let other_term = OccupantIdentity {
            terminal_id: "t2".into(),
            ..live.clone()
        };
        assert_eq!(
            live.verify_live(&other_term, true),
            Err(OccupantMismatch::TerminalChanged)
        );

        let codex = OccupantIdentity {
            agent: Some("codex".into()),
            ..live.clone()
        };
        assert_eq!(
            live.verify_live(&codex, true),
            Err(OccupantMismatch::AgentOrSessionChanged)
        );

        let other_session = OccupantIdentity {
            session: Some(session("claude", "sess-2")),
            ..live.clone()
        };
        assert_eq!(
            live.verify_live(&other_session, true),
            Err(OccupantMismatch::AgentOrSessionChanged)
        );
    }

    #[test]
    fn strip_peer_prefix_removes_matching_alias_and_rejects_foreign_alias() {
        let pinned = OccupantIdentity {
            terminal_id: "studio/t1".into(),
            agent: Some("claude".into()),
            session: None,
        };
        let stripped = pinned.strip_peer_prefix("studio").unwrap();
        assert_eq!(stripped.terminal_id, "t1");
        assert!(pinned.strip_peer_prefix("other").is_err());
    }
}
