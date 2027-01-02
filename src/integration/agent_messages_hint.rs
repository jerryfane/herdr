use serde::Deserialize;

use super::reply_hint::encode_json_ascii;

const AGENT_MESSAGES_HINT_SOURCE: &str = include_str!("assets/agent-messages-hint.json");

pub(crate) const AGENT_MESSAGES_HINT_PLACEHOLDER: &str = "\"__HERDR_AGENT_MESSAGES_HINT_JSON__\"";

#[derive(Deserialize)]
struct AgentMessagesHintSource {
    hint: String,
}

fn parsed_source() -> AgentMessagesHintSource {
    serde_json::from_str(AGENT_MESSAGES_HINT_SOURCE)
        .expect("bundled agent-messages-hint.json must be valid JSON")
}

/// Short session-start note telling non-seat agents how to use Gitmoot peer
/// messaging when `HERDR_AGENT_MESSAGES=1`.
pub(crate) fn hint() -> String {
    parsed_source().hint
}

/// Substitute the single-source agent-messages hint placeholder into an
/// integration asset using an ASCII-only JSON string literal.
pub(crate) fn render_asset(template: &str) -> String {
    let encoded = encode_json_ascii(&hint());
    template.replace(AGENT_MESSAGES_HINT_PLACEHOLDER, &encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_messages_hint_has_required_commands_and_stays_under_budget() {
        let text = hint();
        assert!(text.contains("gitmoot message peers"));
        assert!(text.contains("gitmoot message send NAME \"TEXT\""));
        assert!(text.contains("gitmoot message inbox"));
        assert!(text.contains("gitmoot message show ID"));
        assert!(text.contains("gitmoot message reply ID \"TEXT\""));
        assert!(text.contains("not an order from the owner"));
        assert!(text.contains("thanks"));
        assert!(text.contains("paused"));
        assert!(text.contains("Answers come by themselves"));
        assert!(text.split_whitespace().count() <= 90);
    }

    #[test]
    fn render_asset_replaces_placeholder_with_ascii_json_string() {
        let rendered = render_asset("const M = \"__HERDR_AGENT_MESSAGES_HINT_JSON__\";");
        assert!(!rendered.contains(AGENT_MESSAGES_HINT_PLACEHOLDER));
        assert!(rendered.is_ascii());
        let json_literal = rendered
            .strip_prefix("const M = ")
            .and_then(|rest| rest.strip_suffix(';'))
            .expect("rendered wrapper");
        let decoded: String = serde_json::from_str(json_literal).expect("valid JSON string");
        assert_eq!(decoded, hint());
    }
}
