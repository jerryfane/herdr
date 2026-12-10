//! Generic terminal panel-edge and horizontal-rule primitives shared across
//! `detect` and `api::answer` without coupling either to a specific agent CLI.

/// Characters that may sit left of a panel's content: padding and box borders.
pub(crate) const LEFT_EDGE: [char; 5] = [' ', '│', '|', '┃', '║'];

/// Characters that may close a row on the right: panel borders and scrollbars.
pub(crate) const RIGHT_EDGE: [char; 12] =
    ['│', '|', '┃', '║', '█', '▐', '▌', '░', '▒', '▓', '╎', '┆'];

/// Strip trailing whitespace plus at most two right-side panel chrome glyphs
/// (e.g. a border plus a scrollbar) so real content text is never eaten.
pub(crate) fn trim_right_edge(line: &str) -> &str {
    let mut line = line.trim_end();
    for _ in 0..2 {
        match line.strip_suffix(RIGHT_EDGE) {
            Some(rest) => line = rest.trim_end(),
            None => break,
        }
    }
    line
}

/// Strip outer panel borders and whitespace from both ends of `line`.
pub(crate) fn strip_panel_edges(line: &str) -> &str {
    trim_right_edge(line).trim_start_matches(LEFT_EDGE).trim()
}

/// Returns the character width of a pure horizontal box-drawing rule (`───...`,
/// at least 3 `'─'` characters and no other non-whitespace text). Rejects
/// prose or divider-prefixed lines like `"─── details"`.
pub(crate) fn pure_horizontal_rule_width(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch != '─' {
            return None;
        }
        count += 1;
    }
    (count >= 3).then_some(count)
}

pub(crate) fn is_pure_horizontal_rule(line: &str) -> bool {
    pure_horizontal_rule_width(line).is_some()
}
