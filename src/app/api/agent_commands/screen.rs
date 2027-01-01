//! Reads omp's screen: whether its input line is free, and what a command
//! printed above it. Pure functions over one rendered frame at a time.

use std::collections::HashMap;
use std::time::Duration;

use unicode_width::UnicodeWidthChar;

use crate::pane::InputFrame;

/// A new line that stayed this long is finished.
const SETTLED: Duration = Duration::from_millis(400);
/// How long the input line must be gone before it counts as a window.
const WINDOW_AFTER: Duration = Duration::from_millis(600);
/// How long a model or thinking change may still print its confirmation.
const PRINT_GRACE: Duration = Duration::from_secs(1);
/// How long a printed answer may wait for the session file to agree with it.
const RECORD_GRACE: Duration = Duration::from_millis(1500);
const MAX_OUTPUT_CHARS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Input {
    Empty,
    /// Something is typed in it.
    Draft,
    /// A window, a question or the setup is in its place.
    Absent,
}

struct Cell {
    ch: char,
    col: usize,
    /// Only colours with a fixed value: a theme's own sixteen are `None`.
    fg: Option<[u8; 3]>,
}

pub(super) struct Screen {
    rows: Vec<Vec<Cell>>,
    cursor: Option<(usize, usize)>,
}

impl Screen {
    pub(super) fn new(frame: &InputFrame) -> Self {
        Self {
            rows: parse_rows(&frame.ansi),
            cursor: frame.cursor.map(|(x, y)| (usize::from(x), usize::from(y))),
        }
    }

    fn text(&self, row: usize) -> String {
        let text: String = self
            .rows
            .get(row)
            .into_iter()
            .flatten()
            .map(|cell| cell.ch)
            .collect();
        text.trim_end().to_owned()
    }

    fn is_rule(&self, row: usize) -> bool {
        self.text(row).starts_with('─')
    }

    /// The input line, and the first screen row that belongs to it.
    ///
    /// omp draws it in the shape its owner picked (`composer.shape`); each
    /// shape has its own mark left of the cursor. omp hides the cursor while
    /// a window is open.
    fn composer(&self) -> (Input, usize) {
        let Some((x, y)) = self.cursor else {
            return (Input::Absent, 0);
        };
        let above = y.saturating_sub(1);
        let empty_row = Vec::new();
        let row = self.rows.get(y).unwrap_or(&empty_row);
        let left: String = row
            .iter()
            .take_while(|cell| cell.col < x)
            .map(|cell| cell.ch)
            .collect();
        let starts = |row: usize, mark: char| self.text(row).starts_with(mark);
        // A longer draft's next row is indented to the first one's text.
        let continues = |indent: &str| {
            self.text(y + 1)
                .strip_prefix(indent)
                .is_some_and(|rest| !rest.starts_with(' ') && !rest.is_empty())
        };
        let (top, more_rows) = match left.trim() {
            "╰─" => (above, starts(above, '│') || continues("   ")),
            "❯" => (if self.is_rule(above) { above } else { y }, continues("  ")),
            "▎" => (y, starts(above, '▎') || starts(y + 1, '▎')),
            "▐" => (y, starts(above, '▐') || starts(y + 1, '▐')),
            // This shape has no mark, only a rule above and below.
            text if y > 0 && self.is_rule(above) && self.is_rule(y + 1) => {
                (above, !text.is_empty())
            }
            text if has_mark(text) => return (Input::Draft, y),
            _ => return (Input::Absent, 0),
        };
        let right = row.iter().skip_while(|cell| cell.col < x);
        if more_rows || !free_of_text(right) {
            (Input::Draft, top)
        } else {
            (Input::Empty, top)
        }
    }

    pub(super) fn input(&self) -> Input {
        self.composer().0
    }

    /// What stands above the input line.
    fn above(&self, top: usize, command: &str) -> Above {
        let mut rows: Vec<String> = (0..top).map(|row| self.text(row)).collect();
        while rows.last().is_some_and(|row| row.trim().is_empty()) {
            rows.pop();
        }
        // The row nearest the input line is omp's own while it works
        // ("⎋ Working…"), with the session's title at its right end.
        let mut busy = false;
        if let Some(last) = rows.pop() {
            let message = match last.rfind("          ") {
                Some(gap) => last[..gap].trim_end(),
                None => last.as_str(),
            };
            busy = message.ends_with('…');
            if !busy {
                rows.push(message.to_owned());
            }
        }
        let mut lines = Vec::with_capacity(rows.len());
        for row in &rows {
            clean_row(row, &mut lines);
        }
        for line in &mut lines {
            if line == command {
                line.clear();
            }
        }
        Above { lines, busy }
    }
}

struct Above {
    /// Printed lines without frames; an empty one separates two blocks.
    lines: Vec<String>,
    /// omp is working.
    busy: bool,
}

fn has_mark(left: &str) -> bool {
    ["╰─ ", "❯ ", "▎ ", "▐ "]
        .iter()
        .any(|mark| left.starts_with(mark))
}

/// Whether nothing is typed in the cells right of the cursor. omp may show a
/// hint at the right end, or its guess of the next message in a dim colour.
fn free_of_text<'a>(cells: impl Iterator<Item = &'a Cell>) -> bool {
    let cells: Vec<&Cell> = cells.collect();
    let text: String = cells.iter().map(|cell| cell.ch).collect();
    let text = text.trim_end();
    let text = text
        .strip_suffix("─╯")
        .or_else(|| text.strip_suffix('╯'))
        .or_else(|| text.strip_suffix('│'))
        .unwrap_or(text)
        .trim_end();
    if text.is_empty() || text.starts_with("  ") {
        return true;
    }
    let typed = text.find("   ").unwrap_or(text.len());
    let mut colours = cells
        .iter()
        .take(text[..typed].chars().count())
        .filter(|cell| cell.ch != ' ')
        .map(|cell| cell.fg);
    let Some(Some(first)) = colours.next() else {
        return false;
    };
    is_dim(first) && colours.all(|colour| colour == Some(first))
}

/// Between a dark and a light background's text colours.
fn is_dim([red, green, blue]: [u8; 3]) -> bool {
    let luminance = 0.299 * f32::from(red) + 0.587 * f32::from(green) + 0.114 * f32::from(blue);
    (0.325..=0.75).contains(&(luminance / 255.0))
}

fn is_frame(ch: char) -> bool {
    ('\u{2500}'..='\u{257f}').contains(&ch)
}

/// Appends `row` without its frame, title rules and padding.
fn clean_row(row: &str, lines: &mut Vec<String>) {
    let text = row.trim();
    if text.chars().all(|ch| is_frame(ch) || ch == ' ') {
        lines.push(String::new());
        return;
    }
    // How long the last answer took.
    if text.starts_with('⏱') {
        return;
    }
    let inner = if text.starts_with('╭')
        || (text.starts_with(['├', '╰']) && text.ends_with(['┤', '╯']))
    {
        // "╭─ Title ───╮" starts a block of its own.
        lines.push(String::new());
        text.trim_matches(is_frame).trim()
    } else if let Some(inner) = text.strip_prefix('│') {
        let inner = inner.strip_suffix('│').unwrap_or(inner).trim_end();
        inner.strip_prefix(' ').unwrap_or(inner)
    } else {
        let row = row.trim_end();
        row.strip_prefix(' ').unwrap_or(row)
    };
    // Key hints such as "⎋ to close".
    lines.push(if inner.trim_start().starts_with('⎋') {
        String::new()
    } else {
        inner.to_owned()
    });
}

/// Which of `lines` were not in `before`, keeping order: everything outside
/// their longest common subsequence. Empty lines never count.
fn added(before: &[String], lines: &[String]) -> Vec<bool> {
    let before: Vec<&str> = before
        .iter()
        .map(String::as_str)
        .filter(|line| !line.is_empty())
        .collect();
    let width = lines.len() + 1;
    let mut common = vec![0u16; (before.len() + 1) * width];
    for old in (0..before.len()).rev() {
        for new in (0..lines.len()).rev() {
            common[old * width + new] = if before[old] == lines[new] {
                common[(old + 1) * width + new + 1] + 1
            } else {
                common[(old + 1) * width + new].max(common[old * width + new + 1])
            };
        }
    }
    let mut added: Vec<bool> = lines.iter().map(|line| !line.is_empty()).collect();
    let (mut old, mut new) = (0, 0);
    while old < before.len() && new < lines.len() {
        if before[old] == lines[new] {
            added[new] = false;
            old += 1;
            new += 1;
        } else if common[(old + 1) * width + new] >= common[old * width + new + 1] {
            old += 1;
        } else {
            new += 1;
        }
    }
    added
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Done(Option<String>),
    Window,
    Sent,
}

/// Follows the screen after a command was typed, until it shows the answer.
pub(super) struct Watch {
    command: String,
    /// What stood above the input line before the command, and what the
    /// running answer added since.
    known: Vec<String>,
    previous: Vec<String>,
    /// When each new line was first seen.
    seen: HashMap<String, Duration>,
    /// omp was writing an answer when the command was typed.
    during_answer: bool,
    absent_since: Option<Duration>,
    recorded_at: Option<Duration>,
    output: Option<String>,
}

impl Watch {
    pub(super) fn new(before: &Screen, command: &str) -> Self {
        let above = before.above(before.composer().1, command);
        Self {
            command: command.to_owned(),
            known: above.lines.clone(),
            previous: above.lines,
            seen: HashMap::new(),
            during_answer: above.busy,
            absent_since: None,
            recorded_at: None,
            output: None,
        }
    }

    /// Takes the screen `now` after the command was typed. `recorded` says
    /// whether the session file has the change; `None` for a command that
    /// makes none.
    pub(super) fn step(
        &mut self,
        screen: &Screen,
        now: Duration,
        recorded: Option<bool>,
    ) -> Option<Outcome> {
        if recorded == Some(true) {
            self.recorded_at.get_or_insert(now);
        }
        let (input, top) = screen.composer();
        if input == Input::Absent {
            let since = *self.absent_since.get_or_insert(now);
            return (now.saturating_sub(since) >= WINDOW_AFTER).then_some(Outcome::Window);
        }
        self.absent_since = None;
        let Above { lines, busy } = screen.above(top, &self.command);
        if self.during_answer {
            self.follow_answer(&lines);
        }
        let printed = self.printed(&lines, now);
        self.previous = lines;
        // An idle omp that started to work has not finished the command, and
        // what it prints meanwhile may be an answer.
        let working = busy && !self.during_answer && self.recorded_at.is_none();
        self.output = printed.text.filter(|_| !working);
        if working || input == Input::Draft {
            return None;
        }
        let settled_at = printed.settled_at.filter(|_| self.output.is_some());
        let done = match (recorded, self.recorded_at, settled_at) {
            (None, _, settled) => settled.is_some(),
            (Some(_), Some(_), Some(_)) => true,
            (Some(_), Some(recorded_at), None) => now.saturating_sub(recorded_at) >= PRINT_GRACE,
            (Some(_), None, Some(settled_at)) => now.saturating_sub(settled_at) >= RECORD_GRACE,
            (Some(_), None, None) => false,
        };
        done.then(|| Outcome::Done(self.output.take()))
    }

    /// The outcome once the time is up.
    pub(super) fn finish(self) -> Outcome {
        if self.absent_since.is_some() {
            Outcome::Window
        } else if self.output.is_some() || self.recorded_at.is_some() {
            Outcome::Done(self.output)
        } else {
            Outcome::Sent
        }
    }

    /// The answer omp is writing grows its last line between two frames: that
    /// block and everything above it is not the command's.
    fn follow_answer(&mut self, lines: &[String]) {
        let gone = added(lines, &self.previous);
        let grew = |line: &String| {
            self.previous
                .iter()
                .zip(&gone)
                .any(|(old, gone)| *gone && line.len() > old.len() && line.starts_with(old))
        };
        let fresh = added(&self.previous, lines);
        let Some(growing) = (0..lines.len())
            .rev()
            .find(|&index| fresh[index] && grew(&lines[index]))
        else {
            return;
        };
        let end = lines[growing..]
            .iter()
            .position(String::is_empty)
            .map_or(lines.len(), |length| growing + length);
        let new = added(&self.known, lines);
        self.known = lines
            .iter()
            .enumerate()
            .filter(|(index, _)| *index < end || !new[*index])
            .map(|(_, line)| line.clone())
            .collect();
    }

    fn printed(&mut self, lines: &[String], now: Duration) -> Printed {
        let new = added(&self.known, lines);
        let mut blocks: Vec<String> = Vec::new();
        let mut settled_at = Some(Duration::ZERO);
        let mut start = 0;
        for block in lines.split(String::is_empty) {
            let new = &new[start..start + block.len()];
            start += block.len() + 1;
            // While omp writes, lines under a known one continue its answer.
            if block.is_empty() || (self.during_answer && !new[0]) {
                continue;
            }
            let mut text = String::new();
            let mut block_settled = Some(Duration::ZERO);
            for (line, _) in block.iter().zip(new).filter(|(_, new)| **new) {
                let first = match self.seen.get(line) {
                    Some(first) => *first,
                    None => {
                        self.seen.insert(line.clone(), now);
                        now
                    }
                };
                block_settled = block_settled
                    .filter(|_| now.saturating_sub(first) >= SETTLED)
                    .map(|settled| settled.max(first + SETTLED));
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(line);
            }
            if text.is_empty() || (self.during_answer && block_settled.is_none()) {
                continue;
            }
            settled_at = settled_at.zip(block_settled).map(|(a, b)| a.max(b));
            blocks.push(text);
        }
        let text = blocks.join("\n\n");
        Printed {
            text: (!text.is_empty()).then(|| text.chars().take(MAX_OUTPUT_CHARS).collect()),
            settled_at,
        }
    }
}

struct Printed {
    text: Option<String>,
    /// When its last line settled; `None` while one has not.
    settled_at: Option<Duration>,
}

/// Splits ANSI text into rows of cells. Colours carry over to the next row,
/// as they do on a terminal.
fn parse_rows(ansi: &str) -> Vec<Vec<Cell>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut col = 0;
    let mut fg = None;
    let mut chars = ansi.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\n' => {
                rows.push(std::mem::take(&mut row));
                col = 0;
            }
            '\x1b' => match chars.next() {
                Some('[') => {
                    let mut params = String::new();
                    let end = chars.find(|ch| {
                        let end = ('\x40'..='\x7e').contains(ch);
                        if !end {
                            params.push(*ch);
                        }
                        end
                    });
                    if end == Some('m') {
                        apply_sgr(&params, &mut fg);
                    }
                }
                // A hyperlink: up to BEL or ESC \.
                Some(']') => {
                    let end = chars.find(|ch| matches!(ch, '\x07' | '\x1b'));
                    if end == Some('\x1b') {
                        chars.next();
                    }
                }
                _ => {}
            },
            ch => {
                let Some(width) = ch.width() else {
                    continue;
                };
                row.push(Cell { ch, col, fg });
                col += width;
            }
        }
    }
    rows.push(row);
    rows
}

fn apply_sgr(params: &str, fg: &mut Option<[u8; 3]>) {
    let mut codes = params
        .split([';', ':'])
        .map(|code| code.parse::<u16>().unwrap_or(0));
    while let Some(code) = codes.next() {
        match code {
            0 | 39 | 30..=37 | 90..=97 => *fg = None,
            38 | 48 | 58 => {
                let colour = match codes.next() {
                    Some(5) => codes.next().and_then(palette_colour),
                    Some(2) => {
                        let mut part = || codes.next().and_then(|part| u8::try_from(part).ok());
                        match (part(), part(), part()) {
                            (Some(red), Some(green), Some(blue)) => Some([red, green, blue]),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                if code == 38 {
                    *fg = colour;
                }
            }
            _ => {}
        }
    }
}

/// The fixed part of the 256 colours: the 6x6x6 cube and the grey ramp.
fn palette_colour(index: u16) -> Option<[u8; 3]> {
    const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];
    match index {
        16..=231 => {
            let index = usize::from(index - 16);
            Some([CUBE[index / 36], CUBE[index / 6 % 6], CUBE[index % 6]])
        }
        232..=255 => {
            let grey = u8::try_from(8 + (index - 232) * 10).ok()?;
            Some([grey; 3])
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "screen_tests.rs"]
mod tests;
