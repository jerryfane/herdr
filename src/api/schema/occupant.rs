use serde::{Deserialize, Serialize};

use super::agents::AgentSessionInfo;

/// Runtime identity of the agent occupying a pane: its terminal's public id,
/// the agent kind running there at the time (for example `claude`), the
/// harness session observed then, and a per-pane runtime incarnation token
/// (`<boot_id>:<epoch>`) for state-only harnesses without native session ids.
///
/// Shared across Gram persistence (`GramSender` / `recipient_identity`),
/// reply/visibility checks, and `agent.prompt_pinned` / `agent.prompt`'s
/// `expected_occupant` delivery pin so renaming an agent preserves identity
/// while replacing the terminal, agent harness, harness session, or state-only
/// incarnation fails closed everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OccupantIdentity {
    #[serde(default)]
    pub terminal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<AgentSessionInfo>,
    /// Verifiable runtime occupant incarnation token (`<boot_id>:<epoch>`),
    /// bumped whenever an agent process starts, changes, or exits in the
    /// terminal. Enforced when `session` is absent so same-harness replacements
    /// of state-only agents (e.g. Gemini CLI) cannot match an earlier pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_incarnation: Option<String>,
}

/// Reason a live pane occupant failed to match an [`OccupantIdentity`] pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OccupantMismatch {
    /// Expected identity had neither a non-empty `session.value` nor a
    /// non-empty `agent_incarnation`.
    UnverifiableExpected,
    /// Target pane now hosts a different terminal id.
    TerminalChanged,
    /// Target pane is no longer running an agent.
    NotRunningAgent,
    /// Target pane now hosts a different agent kind, harness session, or
    /// runtime incarnation.
    AgentOrSessionChanged,
}

impl OccupantIdentity {
    /// Whether this record carries a verifiable conversation/incarnation token
    /// (`session.value` or `agent_incarnation`). A pin with only `terminal_id`
    /// and/or `agent` cannot distinguish a fresh same-harness replacement in
    /// the same terminal and therefore fails closed.
    pub fn has_verifiable_identity(&self) -> bool {
        let has_session = self
            .session
            .as_ref()
            .is_some_and(|session| !session.value.trim().is_empty());
        let has_incarnation = !self.terminal_id.trim().is_empty()
            && self
                .agent_incarnation
                .as_deref()
                .is_some_and(|token| !token.trim().is_empty());
        has_session || has_incarnation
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
        } else if let Some(expected_incarnation) = self
            .agent_incarnation
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            if expected_terminal.is_empty() {
                return Err(OccupantMismatch::UnverifiableExpected);
            }
            if actual.agent_incarnation.as_deref().map(str::trim) != Some(expected_incarnation) {
                return Err(OccupantMismatch::AgentOrSessionChanged);
            }
        } else {
            return Err(OccupantMismatch::UnverifiableExpected);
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
    fn verify_live_checks_terminal_agent_session_and_incarnation_and_fails_closed() {
        let empty = OccupantIdentity {
            terminal_id: "   ".into(),
            agent: None,
            session: None,
            agent_incarnation: None,
        };
        let unverifiable_no_session_or_incarnation = OccupantIdentity {
            terminal_id: "t1".into(),
            agent: Some("gemini".into()),
            session: None,
            agent_incarnation: None,
        };
        let live = OccupantIdentity {
            terminal_id: "t1".into(),
            agent: Some("claude".into()),
            session: Some(session("claude", "sess-1")),
            agent_incarnation: Some("boot-1:1".into()),
        };
        assert_eq!(
            empty.verify_live(&live, true),
            Err(OccupantMismatch::UnverifiableExpected)
        );
        assert_eq!(
            unverifiable_no_session_or_incarnation.verify_live(
                &OccupantIdentity {
                    terminal_id: "t1".into(),
                    agent: Some("gemini".into()),
                    session: None,
                    agent_incarnation: Some("boot-1:2".into()),
                },
                true
            ),
            Err(OccupantMismatch::UnverifiableExpected)
        );
        assert_eq!(live.verify_live(&live, true), Ok(()));
        // Native session matches even across a daemon restart/resume that rotates boot/incarnation.
        let resumed_same_session = OccupantIdentity {
            agent_incarnation: Some("boot-2:1".into()),
            ..live.clone()
        };
        assert_eq!(live.verify_live(&resumed_same_session, true), Ok(()));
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

        // State-only harness (no native session): incarnation distinguishes replacement instances.
        let gemini_v1 = OccupantIdentity {
            terminal_id: "t1".into(),
            agent: Some("gemini".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        };
        let gemini_v2 = OccupantIdentity {
            terminal_id: "t1".into(),
            agent: Some("gemini".into()),
            session: None,
            agent_incarnation: Some("boot-1:2".into()),
        };
        assert_eq!(gemini_v1.verify_live(&gemini_v1, true), Ok(()));
        assert_eq!(
            gemini_v1.verify_live(&gemini_v2, true),
            Err(OccupantMismatch::AgentOrSessionChanged)
        );

        // An incarnation-only pin without `terminal_id` fails closed and cannot
        // match another terminal even if the incarnation token string matches.
        let incarnation_without_terminal = OccupantIdentity {
            terminal_id: "   ".into(),
            agent: Some("gemini".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        };
        assert!(!incarnation_without_terminal.has_verifiable_identity());
        assert_eq!(
            incarnation_without_terminal.verify_live(&gemini_v1, true),
            Err(OccupantMismatch::UnverifiableExpected)
        );
        let other_terminal_same_incarnation = OccupantIdentity {
            terminal_id: "t2".into(),
            agent: Some("gemini".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        };
        assert_eq!(
            incarnation_without_terminal.verify_live(&other_terminal_same_incarnation, true),
            Err(OccupantMismatch::UnverifiableExpected)
        );
    }

    #[test]
    fn strip_peer_prefix_removes_matching_alias_and_rejects_foreign_alias() {
        let pinned = OccupantIdentity {
            terminal_id: "studio/t1".into(),
            agent: Some("claude".into()),
            session: None,
            agent_incarnation: Some("boot-1:1".into()),
        };
        let stripped = pinned.strip_peer_prefix("studio").unwrap();
        assert_eq!(stripped.terminal_id, "t1");
        assert!(pinned.strip_peer_prefix("other").is_err());
    }
}
