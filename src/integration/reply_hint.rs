use serde::Deserialize;

const REPLY_HINT_SOURCE: &str = include_str!("assets/reply-hint.json");

pub(crate) const REPLY_HINT_PLACEHOLDER: &str = "\"__HERDR_REPLY_HINT_JSON__\"";

#[derive(Deserialize)]
struct ReplyHintSource {
    common: String,
    extra: String,
}

fn parsed_source() -> ReplyHintSource {
    serde_json::from_str(REPLY_HINT_SOURCE).expect("bundled reply-hint.json must be valid JSON")
}

/// Full reply hint for agents that do not already document `:::stats`,
/// `:::steps`, and `:::tree` in their built-in system prompt.
pub(crate) fn full_hint() -> String {
    let source = parsed_source();
    format!("{}\n{}", source.common, source.extra)
}

/// Delta reply hint for OMP, which already documents `:::stats`, `:::steps`,
/// `:::tree`, tables, and SVG in its built-in system prompt.
pub(crate) fn omp_hint() -> String {
    parsed_source().common
}

/// Substitute the single-source hint placeholder into an integration asset.
pub(crate) fn render_asset(template: &str, hint: &str) -> String {
    let encoded = serde_json::to_string(hint).expect("reply hint string must serialize to JSON");
    template.replace(REPLY_HINT_PLACEHOLDER, &encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_hint_combines_common_and_extra_under_budget() {
        let full = full_hint();
        let omp = omp_hint();

        assert!(full.starts_with(&omp));
        assert!(full.contains(":::chart "));
        assert!(full.contains(":::stats"));
        assert!(full.contains(":::steps"));
        assert!(full.contains(":::tree"));
        assert!(full.contains("absolute paths"));

        assert!(omp.contains(":::chart "));
        assert!(!omp.contains(":::stats"));
        assert!(!omp.contains(":::steps"));
        assert!(!omp.contains(":::tree"));

        // Keep both variants concise (well under ~250 tokens).
        assert!(full.split_whitespace().count() <= 160);
        assert!(omp.split_whitespace().count() <= 130);
    }

    #[test]
    fn render_asset_replaces_placeholder_with_valid_json_string() {
        let rendered = render_asset("const H = \"__HERDR_REPLY_HINT_JSON__\";", &omp_hint());
        assert!(!rendered.contains(REPLY_HINT_PLACEHOLDER));
        let json_literal = rendered
            .strip_prefix("const H = ")
            .and_then(|rest| rest.strip_suffix(';'))
            .expect("rendered wrapper");
        let decoded: String = serde_json::from_str(json_literal).expect("valid JSON string");
        assert_eq!(decoded, omp_hint());
    }
}
