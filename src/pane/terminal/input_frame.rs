//! The visible screen with its colours and cursor, for reading an agent's
//! input line and what it prints above it.

use super::{history, GhosttyPaneTerminal};

/// One whole frame of the live screen.
pub(crate) struct InputFrame {
    /// The screen's rows as ANSI text, top first, separated by `\r\n`; blank
    /// rows at the bottom are left out.
    pub(crate) ansi: String,
    /// Column and row; `None` while the cursor is hidden.
    pub(crate) cursor: Option<(u16, u16)>,
}

impl GhosttyPaneTerminal {
    /// The screen at the bottom of the scrollback, wherever the viewport is.
    /// `None` while the program is in the middle of drawing a frame.
    pub(crate) fn input_frame(&self) -> Option<InputFrame> {
        let core = self.core.lock().ok()?;
        let terminal = &core.terminal;
        if terminal
            .mode_get(crate::ghostty::MODE_SYNCHRONIZED_OUTPUT)
            .unwrap_or(false)
        {
            return None;
        }
        let total = terminal.total_rows().ok()?;
        let visible = usize::from(terminal.rows().ok()?);
        let ansi = history::read_rows_ansi(terminal, total.saturating_sub(visible)..total).ok()?;
        let cursor = if terminal
            .mode_get(crate::ghostty::MODE_CURSOR_VISIBLE)
            .ok()?
        {
            Some((terminal.cursor_x().ok()?, terminal.cursor_y().ok()?))
        } else {
            None
        };
        Some(InputFrame { ansi, cursor })
    }
}
