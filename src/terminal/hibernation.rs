//! A hibernated agent pane: its processes were stopped while idle, and the pane
//! keeps its history and resume plan until input wakes it.

use std::time::Instant;

/// Lines of the saved history kept as plain text for the hibernated pane's
/// placeholder.
const PREVIEW_LINES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hibernation {
    pub since_unix_ms: u64,
    /// The pane's scrollback as ANSI, replayed into the relaunched terminal.
    pub history: Option<String>,
    /// The tail of `history` as plain text, shown while the pane has no terminal.
    pub preview: String,
    /// How the agent resumes into the same session.
    pub plan: crate::agent_resume::AgentResumePlan,
    pub phase: HibernationPhase,
    /// When the last wake gave up. Not persisted.
    pub failed_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HibernationPhase {
    /// The agent was asked to stop; the old terminal's exit has not arrived yet.
    /// A wake asked for now starts once it does.
    Draining { wake_requested: bool },
    /// Stopped, waiting for input.
    Hibernated,
    /// Relaunch `attempt` (1-based) started at `launched_at`. `agent_seen`
    /// records that the agent was observed running in this attempt.
    /// `state_seq` is the agent status sequence when it started: only a
    /// status changed after it ends the wake.
    Waking {
        attempt: u8,
        launched_at: Instant,
        agent_seen: bool,
        state_seq: u64,
    },
    /// Relaunch attempt `next_attempt` is due at `at`.
    RetryWait { next_attempt: u8, at: Instant },
}

impl Hibernation {
    pub fn new(
        since_unix_ms: u64,
        history: Option<String>,
        plan: crate::agent_resume::AgentResumePlan,
        phase: HibernationPhase,
    ) -> Self {
        let preview = history.as_deref().map(plain_preview).unwrap_or_default();
        Self {
            since_unix_ms,
            history,
            preview,
            plan,
            phase,
            failed_at: None,
        }
    }

    /// The agent is stopped or not yet back: input cannot reach it.
    pub fn is_waking(&self) -> bool {
        matches!(
            self.phase,
            HibernationPhase::Waking { .. } | HibernationPhase::RetryWait { .. }
        ) || matches!(
            self.phase,
            HibernationPhase::Draining {
                wake_requested: true
            }
        )
    }
}

/// The newest `max_bytes` of `history`, starting at a line boundary.
pub fn truncate_history_tail(history: String, max_bytes: usize) -> Option<String> {
    if history.len() <= max_bytes {
        return Some(history);
    }
    let mut start = history.len() - max_bytes;
    while !history.is_char_boundary(start) {
        start += 1;
    }
    let newline = history[start..].find('\n')?;
    let tail = &history[start + newline + 1..];
    (!tail.is_empty()).then(|| tail.to_owned())
}

/// The last lines of an ANSI history as plain text: escape sequences and
/// carriage returns removed.
pub fn plain_preview(ansi: &str) -> String {
    let mut start = ansi.len();
    for _ in 0..=PREVIEW_LINES {
        match ansi[..start].rfind('\n') {
            Some(index) => start = index,
            None => {
                start = 0;
                break;
            }
        }
    }
    if start > 0 {
        start += 1;
    }
    strip_escapes(&ansi[start..])
}

pub(crate) fn strip_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => match chars.next() {
                // CSI: parameters and intermediates, then one final byte.
                Some('[') => {
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC, DCS, and string controls: up to BEL or ST.
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Charset designation takes one more byte.
                Some('(' | ')' | '*' | '+') => {
                    chars.next();
                }
                _ => {}
            },
            '\r' => {}
            '\n' | '\t' => out.push(ch),
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_keeps_the_newest_whole_lines() {
        let history = "first line\r\nsecond line\r\nthird\r\n".to_string();
        assert_eq!(
            truncate_history_tail(history.clone(), 64).as_deref(),
            Some(history.as_str())
        );
        assert_eq!(
            truncate_history_tail(history, 16).as_deref(),
            Some("third\r\n")
        );
    }

    #[test]
    fn truncation_never_splits_a_character() {
        let history = "ééééé\nok\n".to_string();
        assert_eq!(truncate_history_tail(history, 6).as_deref(), Some("ok\n"));
    }

    #[test]
    fn preview_drops_escape_sequences_and_keeps_text() {
        let ansi = "\u{1b}[1;31mred\u{1b}[0m text\r\n\u{1b}]0;title\u{7}next \u{1b}(Bline";
        assert_eq!(plain_preview(ansi), "red text\nnext line");
    }

    #[test]
    fn preview_keeps_only_the_last_lines() {
        let ansi: String = (0..PREVIEW_LINES + 10)
            .map(|line| format!("line {line}\r\n"))
            .collect();
        let preview = plain_preview(&ansi);
        assert_eq!(preview.lines().count(), PREVIEW_LINES);
        assert_eq!(preview.lines().last(), Some("line 509"));
    }
}
