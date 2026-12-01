use std::collections::BTreeMap;

use super::*;
use crate::agent_transcript::ask_form::{parse, Block};

const FORM: &str = r#"<form><p>Intro</p>
<fieldset><legend>Database</legend>
<label><input type="radio" name="db" value="pg" checked> Postgres</label>
<label><input type="radio" name="db" value="my"> MySQL</label>
<label><input type="radio" name="db" value="x" disabled> Oracle</label>
<label><input type="radio" name="db" value="sq"> SQLite</label>
</fieldset>
<fieldset><legend>Tools</legend>
<label><input type="checkbox" name="tools" value="ci" checked> CI</label>
<label><input type="checkbox" name="tools" value="tf"> Terraform</label>
<label><input type="checkbox" name="tools" value="nx"> Nix</label>
</fieldset>
<label>Region <select name="region"><option value="us">US</option><option value="eu" disabled>EU</option><option value="ap">AP</option></select></label>
<label>Notes <input name="notes" value="draft"></label>
</form>"#;

fn values(pairs: &[(&str, AskFormValue)]) -> BTreeMap<String, AskFormValue> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()))
        .collect()
}

fn options(list: &[&str]) -> AskFormValue {
    AskFormValue {
        options: Some(list.iter().map(|value| (*value).to_owned()).collect()),
        ..AskFormValue::default()
    }
}

#[test]
fn stops_follow_dialog_ts() {
    let form = parse(FORM);
    assert_eq!(
        stops(&form),
        [
            Stop::Option {
                field: 0,
                option: 0
            },
            Stop::Option {
                field: 0,
                option: 1
            },
            Stop::Option {
                field: 0,
                option: 3
            },
            Stop::Other { field: 0 },
            Stop::Option {
                field: 1,
                option: 0
            },
            Stop::Option {
                field: 1,
                option: 1
            },
            Stop::Option {
                field: 1,
                option: 2
            },
            Stop::Other { field: 1 },
            Stop::Select { field: 2 },
            Stop::Text { field: 3 },
            Stop::Submit,
        ]
    );
}

#[test]
fn invalid_values_name_the_field() {
    let form = parse(FORM);
    let message = |pairs: &[(&str, AskFormValue)]| plan(&form, &values(pairs)).unwrap_err().message;
    assert_eq!(message(&[("nope", options(&[]))]), "nope: unknown field");
    assert_eq!(
        message(&[("db", options(&["pg", "my"]))]),
        "db: choose only one option"
    );
    assert_eq!(
        message(&[("db", options(&["x"]))]),
        "db: option \"x\" is disabled"
    );
    assert_eq!(
        message(&[("db", options(&["zz"]))]),
        "db: unknown option \"zz\""
    );
    assert_eq!(
        message(&[(
            "region",
            AskFormValue {
                other: Some("y".into()),
                ..AskFormValue::default()
            }
        )]),
        "region: this field has no Other answer"
    );
    let required = parse(r#"<form><input name="who" required></form>"#);
    let error = plan(&required, &BTreeMap::new()).unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.message.as_str()),
        ("ask_form_invalid", "who: Required")
    );
}

#[test]
fn the_screen_check_wants_the_untouched_form() {
    let form = parse(FORM);
    let start = "agent: Two quick choices\n\
        Database\n\
        ❯ ◉ Postgres\n    ○ MySQL\n    ○ Oracle\n    ○ SQLite\n    ○ Other: type your own\n\
        Tools\n    ☑ CI\n    ☐ Terraform\n    ☐ Nix\n    ☐ Other: type your own\n  Submit";
    assert_eq!(start_state(start, &form), Ok(0));
    let moved = start.replace("❯ ◉ Postgres\n    ○ MySQL", "  ◉ Postgres\n❯ ○ MySQL");
    assert_eq!(start_state(&moved, &form), Err(NotAtStart::FocusNotFirst));
    let changed = start.replace("☐ Terraform", "☑ Terraform");
    assert_eq!(
        start_state(&changed, &form),
        Err(NotAtStart::OptionsChanged)
    );
    let typed = start.replacen("○ Other: type your own", "○ Other: Mongo", 1);
    assert_eq!(start_state(&typed, &form), Err(NotAtStart::OptionsChanged));
    assert_eq!(
        start_state("$ omp\n> ", &form),
        Err(NotAtStart::NoPanel),
        "no form on screen"
    );
}

fn screen(rows: &[&str]) -> String {
    rows.join("\n")
}

fn text(value: &str) -> AskFormValue {
    AskFormValue {
        text: Some(value.into()),
        ..AskFormValue::default()
    }
}

/// A model of omp's terminal form (`dialog.ts` with its `Input` and
/// `Editor`), drawn as omp draws it, wrapping labels at `width`.
struct Dialog {
    form: ParsedForm,
    stops: Vec<Stop>,
    focus: usize,
    checked: Vec<Vec<usize>>,
    other: Vec<String>,
    /// Text fields: lines and caret (line, column in chars).
    lines: Vec<Vec<String>>,
    caret: Vec<(usize, usize)>,
    /// A textarea editor's scroll offset (visual rows), kept across frames.
    scroll: Vec<std::cell::Cell<usize>>,
    width: usize,
    keys: Vec<String>,
    submitted: Option<Vec<(String, Option<FormValue>)>>,
    errors: Vec<Option<String>>,
    /// omp's own Submit check, standing in for `pattern`: (field, message).
    refuse: Option<(usize, String)>,
    /// Keys after this many are swallowed (someone else holds the form).
    frozen_after: Option<usize>,
    /// omp opened the form on a page of context ahead of its first stop
    /// (the pane too short for both; `#followFocus` false, dialog.ts:290-296,
    /// :598-603): page 1 of 2 shows no stop until ↑/↓, Space or Enter brings
    /// the focus's page into view without acting (dialog.ts:486-500).
    context_page: bool,
    /// A draft in the composer holds the keys (omp's input guard): ↑/↓
    /// release it and do nothing else; other keys edit the draft
    /// (dialog.ts:468-472).
    draft: bool,
    /// ↑/↓ do not release the draft.
    draft_sticks: bool,
    /// The composer shows a draft under the panel (held or released).
    has_draft: bool,
    /// Reads after a release or reveal that still show the previous frame
    /// (omp has not redrawn yet).
    redraw_lag: usize,
    stale: Option<(String, usize)>,
    /// Draw with omp's ascii symbol preset (`|` borders and rails, `>`
    /// cursor, `(o)`/`[x]` markers; pi-tui theme/symbols.ts:1200-1400).
    ascii: bool,
    /// Each key or paste with the stop it reached.
    received: Vec<(String, Stop)>,
    /// Pastes lose their last character (the terminal mangled the input).
    paste_drops_last: bool,
    /// After a paste, the read with this index fails (`pane_not_found`).
    fail_read_after_paste: Option<usize>,
    reads_since_paste: Option<usize>,
}

impl Dialog {
    fn new(html: &str) -> Self {
        let form = parse(html);
        let stops = stops(&form);
        let count = form.fields.len();
        let mut dialog = Self {
            stops,
            focus: 0,
            checked: vec![Vec::new(); count],
            other: vec![String::new(); count],
            lines: vec![Vec::new(); count],
            caret: vec![(0, 0); count],
            scroll: (0..count).map(|_| std::cell::Cell::new(0)).collect(),
            width: 200,
            keys: Vec::new(),
            submitted: None,
            errors: vec![None; count],
            refuse: None,
            frozen_after: None,
            context_page: false,
            draft: false,
            draft_sticks: false,
            has_draft: false,
            redraw_lag: 0,
            stale: None,
            ascii: false,
            paste_drops_last: false,
            fail_read_after_paste: None,
            reads_since_paste: None,
            received: Vec::new(),
            form,
        };
        for (index, field) in dialog.form.fields.iter().enumerate() {
            match &field.kind {
                FieldKind::Choice(choice) => dialog.checked[index] = choice.initial_checked(),
                // omp ≥ 18.18.6 opens prefilled fields with the caret at the start.
                // omp ≥ 18.18.6 opens prefilled fields with the caret at the start.
                FieldKind::Text(input) => {
                    dialog.lines[index] = input.value.split('\n').map(str::to_owned).collect()
                }
            }
        }
        dialog
    }

    /// omp 18.18.3: single-line inputs open with the caret at the end.
    fn caret_at_end(mut self) -> Self {
        for (index, field) in self.form.fields.iter().enumerate() {
            if let FieldKind::Text(input) = &field.kind {
                if !input.multiline {
                    self.caret[index] = (0, self.lines[index][0].chars().count());
                }
            }
        }
        self
    }

    /// The textarea editor's inner width: the panel's width less its
    /// `│ `/` │` frame and the field's `  │ ` (`#textFieldLines`).
    fn editor_width(&self) -> usize {
        self.width.saturating_sub(8).max(4)
    }

    fn field_of(&self) -> Option<usize> {
        self.stops[self.focus].field()
    }

    fn move_stop(&mut self, delta: isize) {
        self.focus = (self.focus as isize + delta).clamp(0, self.stops.len() as isize - 1) as usize;
    }

    /// `#moveField(-1)`: the previous field's first stop.
    fn move_field_back(&mut self) {
        let field = self.field_of();
        let mut index = self.focus;
        while index > 0 && self.stops[index].field() == field {
            index -= 1;
        }
        let target = self.stops[index].field();
        while index > 0 && self.stops[index - 1].field() == target {
            index -= 1;
        }
        self.focus = index;
    }

    fn move_field(&mut self) {
        let field = self.field_of();
        while self.focus + 1 < self.stops.len() && self.stops[self.focus].field() == field {
            self.focus += 1;
        }
    }

    fn choice(&self, field: usize) -> &Choice {
        self.form.fields[field].choice().unwrap()
    }

    fn press(&mut self, key: &str) {
        if self
            .frozen_after
            .is_some_and(|limit| self.keys.len() >= limit)
        {
            return;
        }
        self.keys.push(key.to_owned());
        self.received.push((key.to_owned(), self.stops[self.focus]));
        if self.draft {
            if matches!(key, "up" | "down") && !self.draft_sticks {
                self.redraw_later();
                self.draft = false;
            }
            return;
        }
        if self.context_page {
            match key {
                "up" | "down" | "space" | "enter" => {
                    self.redraw_later();
                    self.context_page = false;
                    return;
                }
                "tab" | "shift+tab" => self.context_page = false,
                _ => return,
            }
        }
        if key == "tab" {
            self.move_field();
            return;
        }
        if key == "shift+tab" {
            self.move_field_back();
            return;
        }
        match self.stops[self.focus] {
            Stop::Text { field } => self.text_key(field, key),
            Stop::Select { field } => match key {
                "up" => self.move_stop(-1),
                "down" => self.move_stop(1),
                "left" | "right" => {
                    let choice = self.choice(field).clone();
                    let current = self.checked[field]
                        .first()
                        .copied()
                        .map_or(-1, |c| c as isize);
                    let delta: isize = if key == "right" { 1 } else { -1 };
                    let mut index = current + delta;
                    while index >= 0 && (index as usize) < choice.options.len() {
                        if !choice.options[index as usize].disabled {
                            self.checked[field] = vec![index as usize];
                            break;
                        }
                        index += delta;
                    }
                }
                "enter" => self.move_field(),
                _ => {}
            },
            Stop::Other { field } => match key {
                "up" => self.move_stop(-1),
                "down" => self.move_stop(1),
                "enter" => {
                    if !self.choice(field).multi && !self.other[field].trim().is_empty() {
                        self.checked[field].clear();
                    }
                    self.move_field();
                }
                // Other is an `Input` whose caret follows typing: at the end.
                "ctrl+u" => self.other[field].clear(),
                _ => {}
            },
            Stop::Option { field, option } => match key {
                "up" => self.move_stop(-1),
                "down" => self.move_stop(1),
                "space" => self.toggle(field, option),
                "enter" => {
                    if !self.choice(field).multi {
                        self.toggle(field, option);
                    }
                    self.move_field();
                }
                _ => {}
            },
            Stop::Submit => match key {
                "up" => self.move_stop(-1),
                "down" => self.move_stop(1),
                "enter" => self.submit(),
                _ => {}
            },
        }
    }

    fn toggle(&mut self, field: usize, option: usize) {
        if self.choice(field).multi {
            if let Some(at) = self.checked[field].iter().position(|o| *o == option) {
                self.checked[field].remove(at);
            } else {
                self.checked[field].push(option);
                self.checked[field].sort_unstable();
            }
        } else {
            self.checked[field] = vec![option];
        }
    }

    fn text_key(&mut self, field: usize, key: &str) {
        let multiline =
            matches!(&self.form.fields[field].kind, FieldKind::Text(input) if input.multiline);
        let (mut line, mut col) = self.caret[field];
        let lines = &mut self.lines[field];
        let len = |text: &str| text.chars().count();
        let byte = |text: &str, col: usize| {
            text.char_indices()
                .nth(col)
                .map_or(text.len(), |(at, _)| at)
        };
        match key {
            "up" if !multiline || line == 0 => return self.move_stop(-1),
            "down" if !multiline || line + 1 == lines.len() => return self.move_stop(1),
            "up" => line -= 1,
            "down" => line += 1,
            "enter" if !multiline => return self.move_field(),
            "ctrl+e" => col = len(&lines[line]),
            "ctrl+u" if col > 0 => {
                let at = byte(&lines[line], col);
                lines[line].replace_range(..at, "");
                col = 0;
            }
            "ctrl+u" if multiline && line > 0 => {
                let current = lines.remove(line);
                line -= 1;
                col = len(&lines[line]);
                lines[line].push_str(&current);
            }
            "ctrl+k" if col < len(&lines[line]) => {
                let at = byte(&lines[line], col);
                lines[line].truncate(at);
            }
            "ctrl+k" if multiline && line + 1 < lines.len() => {
                let next = lines.remove(line + 1);
                lines[line].push_str(&next);
            }
            _ => {}
        }
        col = col.min(len(&lines[line]));
        self.caret[field] = (line, col);
    }

    fn paste(&mut self, text: &str) {
        if self
            .frozen_after
            .is_some_and(|limit| self.keys.len() >= limit)
        {
            return;
        }
        self.keys.push(format!("text:{text}"));
        self.reads_since_paste = Some(0);
        self.received
            .push((format!("text:{text}"), self.stops[self.focus]));
        let mut chars: Vec<char> = text.chars().collect();
        if self.paste_drops_last {
            chars.pop();
        }
        let text: &str = &chars.into_iter().collect::<String>();
        match self.stops[self.focus] {
            Stop::Other { field } => {
                self.other[field].push_str(text);
                if !self.choice(field).multi && !self.other[field].trim().is_empty() {
                    self.checked[field].clear();
                }
            }
            Stop::Text { field } => {
                let (line, col) = self.caret[field];
                let current = &self.lines[field][line];
                let at = current
                    .char_indices()
                    .nth(col)
                    .map_or(current.len(), |(at, _)| at);
                let (before, after) = (current[..at].to_owned(), current[at..].to_owned());
                let mut pasted: Vec<String> = format!("{before}{text}")
                    .split('\n')
                    .map(str::to_owned)
                    .collect();
                let last = pasted.len() - 1;
                let caret = (line + last, pasted[last].chars().count());
                pasted[last].push_str(&after);
                self.lines[field].splice(line..=line, pasted);
                self.caret[field] = caret;
            }
            _ => {}
        }
    }

    fn values(&self) -> Vec<Option<FormValue>> {
        self.form
            .fields
            .iter()
            .enumerate()
            .map(|(index, field)| match &field.kind {
                FieldKind::Choice(choice) => {
                    let other = &self.other[index];
                    let chosen = !other.trim().is_empty()
                        && (choice.multi || self.checked[index].is_empty());
                    choice_value(
                        choice,
                        &self.checked[index],
                        chosen.then_some(other.as_str()),
                    )
                }
                FieldKind::Text(input) => Some(text_value(input, &self.lines[index].join("\n"))),
            })
            .collect()
    }

    fn submit(&mut self) {
        if let Some((field, message)) = self.refuse.clone() {
            self.errors[field] = Some(message);
            self.focus = self
                .stops
                .iter()
                .position(|stop| stop.field() == Some(field))
                .unwrap();
            return;
        }
        self.submitted = Some(self.form.submission(&self.values()));
    }

    fn wrap(&self, text: &str, indent: usize) -> Vec<String> {
        let width = self.width.saturating_sub(indent).max(4);
        let mut rows = vec![String::new()];
        for word in text.split(' ') {
            let last = rows.last_mut().unwrap();
            if !last.is_empty() && last.chars().count() + 1 + word.chars().count() > width {
                rows.push(word.to_owned());
            } else {
                if !last.is_empty() {
                    last.push(' ');
                }
                last.push_str(word);
            }
        }
        rows
    }

    /// Keep showing the current frame for `redraw_lag` reads.
    fn redraw_later(&mut self) {
        if self.redraw_lag > 0 {
            self.stale = Some((self.render(), self.redraw_lag));
        }
    }

    /// omp's footer while a draft holds the keys (`#guardHint`).
    /// The panel's divider and one-row footer (dialog.ts:362-366): the
    /// guard's hint while a draft holds the keys, else the key hints.
    fn footer(&self, out: &mut Vec<String>) {
        out.push("├───────┤".into());
        if self.draft {
            out.push("│ ↑/↓ answer · typing edits your prompt · ⎋ cancel".into());
        } else {
            out.push("│ ⏎ choose · ↑/↓ move · ⇥ next field · ⎋ cancel".into());
        }
    }

    fn render(&self) -> String {
        if self.context_page {
            self.render_context()
        } else {
            self.render_page()
        }
    }

    /// Page 1 of 2: the form's leading context, no stop.
    fn render_context(&self) -> String {
        let mut out = vec![
            "❯ an earlier prompt in the chat".to_owned(),
            "╭─ Ask · 1/2 ─╮".to_owned(),
        ];
        'context: for section in &self.form.sections {
            for block in &section.blocks {
                match block {
                    Block::Field(_) => break 'context,
                    Block::Text { text, .. } => out.push(format!("│ {}", one_line(text))),
                    _ => {}
                }
            }
        }
        self.footer(&mut out);
        out.push("╰───────╯".into());
        self.composer(&mut out);
        out.join("\n")
    }

    /// The composer under the panel, with the draft typed before the form
    /// opened (it stays there once released).
    fn composer(&self, out: &mut Vec<String>) {
        if self.has_draft {
            out.push("❯ half-written note for later".into());
        }
    }

    fn render_page(&self) -> String {
        let mut out = vec![
            "❯ an earlier prompt in the chat".to_owned(),
            "╭─ Ask ─╮".to_owned(),
        ];
        for section in &self.form.sections {
            if !section.title.is_empty() {
                out.push(format!("│ {}", section.title));
            }
            for block in &section.blocks {
                match block {
                    Block::Field(index) => self.render_field(*index, &mut out),
                    Block::Text { text, .. } => out.push(format!("│ {}", one_line(text))),
                    _ => {}
                }
            }
        }
        let cursor = if self.stops[self.focus] == Stop::Submit {
            "❯ "
        } else {
            "  "
        };
        out.push(format!("│ {cursor}Submit"));
        self.footer(&mut out);
        out.push("╰───────╯".into());
        self.composer(&mut out);
        out.join("\n")
    }

    fn cursor(&self, stop: Stop) -> &'static str {
        if self.stops[self.focus] == stop {
            "❯ "
        } else {
            "  "
        }
    }

    fn label_rows(&self, index: usize, stop: Stop, suffix: &str, out: &mut Vec<String>) {
        let field = &self.form.fields[index];
        let mut rows = self.wrap(&one_line(&field.label), 4);
        *rows.last_mut().unwrap() += suffix;
        for (row, text) in rows.iter().enumerate() {
            let lead = if row == 0 { self.cursor(stop) } else { "  " };
            out.push(format!("│ {lead}{text}"));
        }
    }

    fn render_field(&self, index: usize, out: &mut Vec<String>) {
        let field = &self.form.fields[index];
        let star = if field.required { " *" } else { "" };
        match &field.kind {
            FieldKind::Text(input) => {
                let stop = Stop::Text { field: index };
                self.label_rows(index, stop, star, out);
                let lines = &self.lines[index];
                let height = input.height();
                let value = lines.join("\n");
                let focused = self.stops[self.focus] == stop;
                // As `#textFieldLines`: focused, the input or editor viewport
                // (scrolled to keep the caret in view); unfocused, the value
                // from its first line, `…` past the height, or the
                // placeholder when empty.
                let mut rows: Vec<String> = if focused && input.multiline && !value.is_empty() {
                    // Lines wrap at the field width; the viewport keeps the
                    // caret's row in view like `#updateScrollOffset`.
                    let width = self.editor_width();
                    let mut visual = Vec::new();
                    let mut caret_row = 0;
                    for (line_index, line) in lines.iter().enumerate() {
                        // omp's wrapping, as ported (checked against real
                        // omp by `the_wrap_port_matches_omp_screens`).
                        let parts: Vec<String> = if line.chars().count() <= width {
                            vec![line.clone()]
                        } else {
                            word_wrap_line(line, width)
                        };
                        if line_index == self.caret[index].0 {
                            caret_row =
                                visual.len() + (self.caret[index].1 / width).min(parts.len() - 1);
                        }
                        visual.extend(parts);
                    }
                    let mut offset = self.scroll[index].get();
                    if caret_row < offset {
                        offset = caret_row;
                    } else if caret_row >= offset + height {
                        offset = caret_row + 1 - height;
                    }
                    offset = offset.min(visual.len().saturating_sub(height));
                    self.scroll[index].set(offset);
                    visual.into_iter().skip(offset).take(height).collect()
                } else if value.is_empty() && focused && input.multiline {
                    // omp's Editor with the hardware cursor: the placeholder
                    // flush right when 2 cells stay free before it, else
                    // nothing (`hintTail`, editor.ts:1627-1630).
                    let width = self.editor_width();
                    let shown = input.placeholder.chars().count();
                    if input.placeholder.is_empty() || width < shown + 2 {
                        vec![String::new()]
                    } else {
                        vec![format!(
                            "{}{}",
                            " ".repeat(width - shown),
                            input.placeholder
                        )]
                    }
                } else if value.is_empty() {
                    vec![input.placeholder.clone()]
                } else {
                    lines.clone()
                };
                if rows.len() > height {
                    rows.truncate(height);
                    if !focused {
                        rows[height - 1] = "…".into();
                    }
                }
                rows.resize(height, String::new());
                // The panel pads every row to the field's inner width and
                // closes it with ` │` (overlay-box.ts `row`).
                let width = self.editor_width();
                for row in rows {
                    let pad = width.saturating_sub(row.chars().count());
                    out.push(format!("│   │ {row}{} │", " ".repeat(pad)));
                }
            }
            FieldKind::Choice(choice) if choice.is_dropdown() => {
                let stop = Stop::Select { field: index };
                let current = self.checked[index].first().copied();
                let value =
                    current.map_or("—".to_owned(), |c| one_line(&choice.options[c].label));
                let position = current.map_or(String::new(), |c| {
                    format!("  {}/{}", c + 1, choice.options.len())
                });
                if one_line(&field.label).is_empty() {
                    out.push(format!(
                        "│ {}‹ {value} ›{position}{star}",
                        self.cursor(stop)
                    ));
                } else {
                    self.label_rows(index, stop, star, out);
                    out.push(format!("│   │ ‹ {value} ›{position}"));
                }
            }
            FieldKind::Choice(choice) => {
                let (on, off) = if choice.multi {
                    ("☑", "☐")
                } else {
                    ("◉", "○")
                };
                for (option, entry) in choice.options.iter().enumerate() {
                    let stop = Stop::Option {
                        field: index,
                        option,
                    };
                    let marker = if self.checked[index].contains(&option) {
                        on
                    } else {
                        off
                    };
                    let rows = self.wrap(&one_line(&entry.label), 6);
                    for (row, text) in rows.iter().enumerate() {
                        if row == 0 {
                            out.push(format!("│ {}{marker} {text}", self.cursor(stop)));
                        } else {
                            out.push(format!("│     {text}"));
                        }
                    }
                }
                if choice.other {
                    let stop = Stop::Other { field: index };
                    let other = &self.other[index];
                    let chosen = !other.trim().is_empty()
                        && (choice.multi || self.checked[index].is_empty());
                    let marker = if chosen { on } else { off };
                    let shown = if other.is_empty() {
                        if self.stops[self.focus] == stop {
                            " type your own"
                        } else {
                            "type your own"
                        }
                        .to_owned()
                    } else {
                        other.clone()
                    };
                    out.push(format!("│ {}{marker} Other: {shown}", self.cursor(stop)));
                }
            }
        }
        if let Some(error) = &self.errors[index] {
            out.push(format!("│     {error}"));
        }
    }
}

/// A screen drawn with omp's unicode preset, redrawn with its ascii one.
fn ascii_preset(screen: &str) -> String {
    let mut out = String::with_capacity(screen.len());
    for ch in screen.chars() {
        match ch {
            '│' => out.push('|'),
            '❯' => out.push('>'),
            '◉' => out.push_str("(o)"),
            '○' => out.push_str("( )"),
            '☑' => out.push_str("[x]"),
            '☐' => out.push_str("[ ]"),
            '╭' | '╮' | '╰' | '╯' | '├' | '┤' => out.push('+'),
            '─' => out.push('-'),
            other => out.push(other),
        }
    }
    out
}

impl FormPane for Dialog {
    fn read_screen(&mut self) -> Result<String, ErrorBody> {
        if let Some(reads) = self.reads_since_paste.as_mut() {
            if Some(*reads) == self.fail_read_after_paste {
                return Err(ErrorBody {
                    code: "pane_not_found".into(),
                    message: "pane w1:p1 not found".into(),
                });
            }
            *reads += 1;
        }
        if let Some((frame, left)) = self.stale.take() {
            if left > 1 {
                self.stale = Some((frame.clone(), left - 1));
            }
            return Ok(frame);
        }
        Ok(if self.ascii {
            ascii_preset(&self.render())
        } else {
            self.render()
        })
    }

    fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
        match action {
            Action::Keys(keys) => keys.iter().for_each(|key| self.press(key)),
            Action::Text(text) => self.paste(text),
        }
        Ok(())
    }

    fn pause(&mut self) {}
}

/// Plan and drive `values` into `dialog`; the data it submitted.
fn answer(
    dialog: &mut Dialog,
    values: BTreeMap<String, AskFormValue>,
) -> Result<Vec<(String, Option<FormValue>)>, ErrorBody> {
    let form = dialog.form.clone();
    let plan = plan(&form, &values)?;
    drive(dialog, &form, &plan)?;
    let submitted = dialog.submitted.clone().expect("the form was submitted");
    assert_eq!(
        submitted, plan.expected,
        "omp submits what the plan expects"
    );
    Ok(submitted)
}

fn value(submitted: &[(String, Option<FormValue>)], name: &str) -> Option<FormValue> {
    submitted
        .iter()
        .find(|(candidate, _)| candidate == name)
        .and_then(|(_, value)| value.clone())
}

fn list(items: &[&str]) -> Option<FormValue> {
    Some(FormValue::List(
        items.iter().map(|item| (*item).to_owned()).collect(),
    ))
}

fn txt(value: &str) -> Option<FormValue> {
    Some(FormValue::Text(value.to_owned()))
}

#[test]
fn accepting_the_recommendations_submits_the_defaults() {
    let mut dialog = Dialog::new(FORM);
    let submitted = answer(&mut dialog, BTreeMap::new()).unwrap();
    assert_eq!(value(&submitted, "db"), txt("pg"));
    assert_eq!(value(&submitted, "tools"), list(&["ci"]));
    assert_eq!(value(&submitted, "region"), txt("us"));
    assert_eq!(value(&submitted, "notes"), txt("draft"));
    assert_eq!(
        dialog.keys.first().map(String::as_str),
        Some("up"),
        "↑ releases a composer draft"
    );
    assert_eq!(dialog.keys.last().map(String::as_str), Some("enter"));
}

#[test]
fn every_control_type_is_driven() {
    let mut dialog = Dialog::new(FORM);
    let submitted = answer(
        &mut dialog,
        values(&[
            ("db", options(&["sq"])),
            (
                "tools",
                AskFormValue {
                    options: Some(vec!["tf".into()]),
                    other: Some("just".into()),
                    text: None,
                },
            ),
            ("region", options(&["ap"])),
            ("notes", text("ship friday")),
        ]),
    )
    .unwrap();
    assert_eq!(value(&submitted, "db"), txt("sq"));
    assert_eq!(value(&submitted, "tools"), list(&["tf", "just"]));
    assert_eq!(value(&submitted, "region"), txt("ap"));
    assert_eq!(value(&submitted, "notes"), txt("ship friday"));
}

#[test]
fn radio_other_replaces_the_option() {
    let mut dialog = Dialog::new(FORM);
    let other = AskFormValue {
        options: Some(Vec::new()),
        other: Some(" CockroachDB ".into()),
        text: None,
    };
    let submitted = answer(&mut dialog, values(&[("db", other)])).unwrap();
    assert_eq!(value(&submitted, "db"), txt("CockroachDB"));
}

/// #392 F1: omp 18.18.3 opens inputs with the caret at the end; the clear
/// does not depend on where it is.
#[test]
fn text_is_replaced_whatever_the_starting_caret() {
    for mut dialog in [Dialog::new(FORM), Dialog::new(FORM).caret_at_end()] {
        let submitted = answer(&mut dialog, values(&[("notes", text("ship friday"))])).unwrap();
        assert_eq!(value(&submitted, "notes"), txt("ship friday"));
    }
    let mut dialog = Dialog::new(FORM).caret_at_end();
    let submitted = answer(&mut dialog, values(&[("notes", text(""))])).unwrap();
    assert_eq!(value(&submitted, "notes"), txt(""));
}

/// #392 F2: text and dropdowns changed in the terminal are set back.
#[test]
fn edited_text_and_dropdowns_are_reset() {
    let mut dialog = Dialog::new(FORM);
    dialog.lines[3] = vec!["changed".into()];
    dialog.checked[2] = vec![2];
    let submitted = answer(&mut dialog, BTreeMap::new()).unwrap();
    assert_eq!(value(&submitted, "region"), txt("us"));
    assert_eq!(value(&submitted, "notes"), txt("draft"));
}

/// #392 N1: a dropdown whose default is a disabled option ahead of the
/// enabled ones is still set to the answer.
#[test]
fn a_dropdown_starting_on_a_disabled_option_is_set() {
    let html = r#"<form><label>Size <select name="s"><option value="a" disabled selected>A</option><option value="b">B</option><option value="c">C</option></select></label></form>"#;
    let mut dialog = Dialog::new(html);
    let submitted = answer(&mut dialog, values(&[("s", options(&["b"]))])).unwrap();
    assert_eq!(value(&submitted, "s"), txt("b"));
    let mut dialog = Dialog::new(html);
    let submitted = answer(&mut dialog, values(&[("s", options(&["c"]))])).unwrap();
    assert_eq!(value(&submitted, "s"), txt("c"));
}

/// #392 N2: labels omp wraps over several rows are still found.
#[test]
fn wrapped_labels_are_followed() {
    let html = r#"<form><label>Please describe your preferred deployment environment in detail <input name="env" value="x"></label>
        <label>Which of the regions should we deploy to first <select name="r"><option>eu</option><option>us</option></select></label>
        <label><input type="radio" name="p" value="a" checked> A long option label that the form wraps onto a second row</label>
        <label><input type="radio" name="p" value="b"> Short</label></form>"#;
    let mut dialog = Dialog::new(html);
    dialog.width = 24;
    assert_eq!(start_state(&dialog.render(), &dialog.form), Ok(0));
    let submitted = answer(
        &mut dialog,
        values(&[
            ("env", text("prod")),
            ("r", options(&["us"])),
            ("p", options(&["b"])),
        ]),
    )
    .unwrap();
    assert_eq!(value(&submitted, "env"), txt("prod"));
    assert_eq!(value(&submitted, "r"), txt("us"));
    assert_eq!(value(&submitted, "p"), txt("b"));
}

/// A present entry without `options` (`"tools": {}`) means none chosen:
/// only a missing name keeps the default.
#[test]
fn a_present_entry_without_options_unticks_a_checkbox_group() {
    let mut dialog = Dialog::new(FORM);
    let submitted = answer(&mut dialog, values(&[("tools", AskFormValue::default())])).unwrap();
    assert_eq!(value(&submitted, "tools"), list(&[]));

    let required = parse(
        r#"<form><label><input type="checkbox" name="t" value="a" checked required> A</label>
        <label><input type="checkbox" name="t" value="b"> B</label></form>"#,
    );
    let error = plan(&required, &values(&[("t", AskFormValue::default())])).unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.message.as_str()),
        ("ask_form_invalid", "t: Select at least one")
    );
    // Missing keeps the default, which satisfies `required`.
    assert!(plan(&required, &BTreeMap::new()).is_ok());
}

#[test]
fn a_present_radio_entry_without_options_needs_other() {
    let form = parse(FORM);
    let error = plan(&form, &values(&[("db", AskFormValue::default())])).unwrap_err();
    assert_eq!(error.message, "db: choose one option or Other");
}

/// A field that does not show what was sent stops the drive before Submit.
#[test]
fn a_form_that_stops_responding_is_never_submitted() {
    for limit in [1, 3, 6, 10] {
        let mut dialog = Dialog::new(FORM);
        dialog.frozen_after = Some(limit);
        let form = dialog.form.clone();
        let plan = plan(
            &form,
            &values(&[("db", options(&["sq"])), ("notes", text("x"))]),
        )
        .unwrap();
        let error = drive(&mut dialog, &form, &plan).unwrap_err().body;
        assert_eq!(error.code, "ask_form_moved", "{limit}");
        assert_eq!(dialog.submitted, None, "{limit}");
    }
}

/// #392 F7: omp checks `pattern` itself; its refusal is read off the screen.
#[test]
fn a_refused_submission_is_read_from_the_screen() {
    let html = r#"<form><label>Code <input name="code" pattern="[A-Z]{3}"></label></form>"#;
    let mut dialog = Dialog::new(html);
    dialog.refuse = Some((0, "Must match [A-Z]{3}".into()));
    let form = dialog.form.clone();
    let plan = plan(&form, &values(&[("code", text("abcd"))])).unwrap();
    drive(&mut dialog, &form, &plan).unwrap();
    assert_eq!(dialog.submitted, None);
    assert_eq!(
        submit_error(&dialog.render(), &form),
        Some(("code".to_owned(), "Must match [A-Z]{3}".to_owned()))
    );
    assert_eq!(submit_error(&Dialog::new(html).render(), &form), None);
}

/// #392 F9: what omp recorded is compared by value, not by spelling.
#[test]
fn recorded_data_is_compared_by_value() {
    let expected = vec![
        ("n".to_owned(), Some(FormValue::Number(2.0f64.powi(-25)))),
        ("t".to_owned(), txt("ship")),
        ("l".to_owned(), list(&["a", "b"])),
        ("none".to_owned(), None),
    ];
    let recorded = |json: serde_json::Value| json.as_object().unwrap().clone();
    assert!(submission_matches(
        &expected,
        // As omp writes it: JS spells 2^-25 `2.9802322387695312e-8`.
        &recorded(
            serde_json::from_str(
                r#"{"n": 2.9802322387695312e-8, "t": " ship ", "l": ["a", "b"], "hidden": "x"}"#
            )
            .unwrap()
        )
    ));
    assert!(!submission_matches(
        &expected,
        &recorded(serde_json::json!({"n": 3e-8, "t": "ship", "l": ["a", "b"]}))
    ));
    assert!(!submission_matches(
        &expected,
        &recorded(serde_json::json!({"n": 2.0f64.powi(-25), "t": "ship", "l": ["b", "a"]}))
    ));
    assert!(!submission_matches(
        &expected,
        &recorded(
            serde_json::json!({"n": 2.0f64.powi(-25), "t": "ship", "l": ["a", "b"], "none": "x"})
        )
    ));
}

/// #392 F3: labels sharing a long prefix are told apart; focus on the third
/// is not the first stop.
#[test]
fn the_screen_check_needs_the_whole_label() {
    let form = parse(
        r#"<form><label><input type="radio" name="r" value="a"> abcdefghijkl A</label>
        <label><input type="radio" name="r" value="b"> abcdefghijkl B</label>
        <label><input type="radio" name="r" value="c"> abcdefghijkl C</label></form>"#,
    );
    let rows = |focus: usize| {
        let mut lines = vec!["Ask".to_owned()];
        for (index, letter) in ["A", "B", "C"].iter().enumerate() {
            let cursor = if index == focus { "❯ " } else { "  " };
            lines.push(format!("│ {cursor}○ abcdefghijkl {letter}   │"));
        }
        lines.push("│   ○ Other: type your own │".into());
        lines.join("\n")
    };
    assert_eq!(start_state(&rows(0), &form), Ok(0));
    assert_eq!(start_state(&rows(2), &form), Err(NotAtStart::FocusNotFirst));
}

/// #392 F4: an option of the agent's own labelled "Other: …" is a label,
/// not the synthetic Other row.
#[test]
fn an_option_labelled_other_is_an_ordinary_row() {
    let form = parse(
        r#"<form><label><input type="radio" name="r" value="a" checked> A</label>
        <label><input type="radio" name="r" value="s"> Other: skip</label></form>"#,
    );
    assert!(!choice_other(&form));
    assert_eq!(
        start_state(&screen(&["❯ ◉ A", "  ○ Other: skip", "  Submit"]), &form),
        Ok(0)
    );
}

fn choice_other(form: &ParsedForm) -> bool {
    form.fields[0].choice().unwrap().other
}

/// #392 F5: Other can be the first stop (every option disabled).
#[test]
fn other_can_be_the_first_stop() {
    let form = parse(
        r#"<form><label><input type="radio" name="r" value="a" disabled> A</label>
        <label><input type="radio" name="r" value="b" disabled> B</label></form>"#,
    );
    assert_eq!(stops(&form)[0], Stop::Other { field: 0 });
    // Focused and empty, omp draws a cursor block before the placeholder.
    let start = screen(&["  ○ A", "  ○ B", "❯ ○ Other:  type your own", "  Submit"]);
    assert_eq!(start_state(&start, &form), Ok(0));
    let typed = screen(&["  ○ A", "  ○ B", "❯ ○ Other: x", "  Submit"]);
    assert_eq!(start_state(&typed, &form), Err(NotAtStart::OptionsChanged));
}

/// #392 r3: numbers compare exactly; near-zero values are not each other.
#[test]
fn near_zero_numbers_are_not_confused() {
    let expected = vec![("n".to_owned(), Some(FormValue::Number(1e-30)))];
    let recorded = |json: &str| {
        serde_json::from_str::<serde_json::Value>(json)
            .unwrap()
            .as_object()
            .unwrap()
            .clone()
    };
    assert!(submission_matches(&expected, &recorded(r#"{"n": 1e-30}"#)));
    assert!(!submission_matches(&expected, &recorded(r#"{"n": 0}"#)));
    assert!(!submission_matches(&expected, &recorded(r#"{"n": 1e-17}"#)));
    let zero = vec![("n".to_owned(), Some(FormValue::Number(0.0)))];
    assert!(submission_matches(&zero, &recorded(r#"{"n": 0}"#)));
    assert!(!submission_matches(&zero, &recorded(r#"{"n": 5e-324}"#)));
}

/// The owner's shape (xreal-desk): two radio groups and a prefilled,
/// multi-line "edit freely" textarea.
const VOICE_OVER: &str = r#"<form><fieldset><legend>Voice</legend>
<label><input type="radio" name="voice" value="warm" checked> Warm</label>
<label><input type="radio" name="voice" value="crisp"> Crisp</label></fieldset>
<fieldset><legend>Pace</legend>
<label><input type="radio" name="pace" value="slow"> Slow</label>
<label><input type="radio" name="pace" value="normal" checked> Normal</label></fieldset>
<fieldset><legend>Script</legend><label>Voice-over text (edit freely) <textarea name="vo" rows="4">Meet the new desk.
It remembers how you work.</textarea></label></fieldset></form>"#;

const VO_PREFILL: &str = "Meet the new desk.\nIt remembers how you work.";

/// A textarea the values leave out is passed with Tab, never edited, and its
/// prefill is what omp submits.
#[test]
fn an_untouched_textarea_is_kept() {
    for values_in in [BTreeMap::new(), values(&[("pace", options(&["slow"]))])] {
        let mut dialog = Dialog::new(VOICE_OVER);
        let submitted = answer(&mut dialog, values_in).unwrap();
        assert_eq!(value(&submitted, "vo"), txt(VO_PREFILL));
        let at_textarea: Vec<&str> = dialog
            .received
            .iter()
            .filter(|(_, stop)| *stop == Stop::Text { field: 2 })
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(at_textarea, ["tab"], "only Tab reaches the textarea");
    }
}

/// An edit made in the terminal before the app answered is submitted as it
/// is, and confirmation does not call it answered.
#[test]
fn a_terminal_edited_textarea_is_reported_unconfirmed() {
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.lines[2] = vec![
        "Meet the new desk.".into(),
        "Edited in the terminal.".into(),
    ];
    let form = dialog.form.clone();
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    drive(&mut dialog, &form, &planned).unwrap();
    let submitted = dialog.submitted.clone().expect("submitted");
    let recorded: serde_json::Map<String, serde_json::Value> = submitted
        .iter()
        .filter_map(|(name, value)| {
            let value = match value.as_ref()? {
                FormValue::Text(text) => serde_json::Value::String(text.clone()),
                FormValue::Number(number) => serde_json::json!(number),
                FormValue::List(items) => serde_json::json!(items),
            };
            Some((name.clone(), value))
        })
        .collect();
    assert_eq!(
        value(&submitted, "vo"),
        txt("Meet the new desk.\nEdited in the terminal.")
    );
    assert!(!submission_matches(&planned.expected, &recorded));
}

/// A changed textarea is emptied (wherever the caret is, whatever it holds
/// out of view) and gets exactly the new text.
#[test]
fn a_changed_textarea_is_replaced() {
    let new = "Line one.\nLine two.\nLine three.";
    for (content, caret) in [
        (
            vec![
                "Meet the new desk.".to_owned(),
                "It remembers how you work.".to_owned(),
            ],
            (0, 0),
        ),
        (
            vec![
                "Meet the new desk.".to_owned(),
                "It remembers how you work.".to_owned(),
            ],
            (1, 7),
        ),
        // Blank lines hiding a retained line below the viewport.
        (
            std::iter::repeat_n(String::new(), 20)
                .chain(["retained-secret".to_owned()])
                .collect(),
            (0, 0),
        ),
        (
            std::iter::repeat_n(String::new(), 20)
                .chain(["retained-secret".to_owned()])
                .collect(),
            (10, 0),
        ),
    ] {
        let mut dialog = Dialog::new(VOICE_OVER);
        dialog.lines[2] = content;
        dialog.caret[2] = caret;
        let submitted = answer(
            &mut dialog,
            values(&[("voice", options(&["crisp"])), ("vo", text(new))]),
        )
        .unwrap();
        assert_eq!(value(&submitted, "vo"), txt(new), "caret {caret:?}");
        assert_eq!(value(&submitted, "voice"), txt("crisp"));
    }
}

/// Too much to count, or an answer that does not fit the editor, is
/// `ask_form_invalid` and nothing is submitted; a draft too long to count is
/// left untouched.
#[test]
fn a_textarea_too_long_to_edit_is_invalid() {
    let too_long = "vo: too long to edit from the app; answer in the terminal";
    let mut dialog = Dialog::new(VOICE_OVER);
    let long: Vec<String> = (0..60).map(|line| format!("line{line}")).collect();
    dialog.lines[2] = long.clone();
    dialog.caret[2] = (30, 0);
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("vo", text("short"))])).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(
        (error.code.as_str(), error.message.as_str()),
        ("ask_form_invalid", too_long)
    );
    assert_eq!(dialog.lines[2], long, "the draft is untouched");
    assert_eq!(dialog.submitted, None);

    // More lines than the editor shows: refused before anything is sent.
    let form = parse(VOICE_OVER);
    let error = plan(&form, &values(&[("vo", text("1\n2\n3\n4\n5"))])).unwrap_err();
    assert_eq!(error.message, too_long);

    // One long paragraph that wraps past the editor's rows.
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.width = 30;
    let paragraph = "word ".repeat(60);
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("vo", text(paragraph.trim()))])).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(
        (error.code.as_str(), error.message.as_str()),
        ("ask_form_invalid", too_long)
    );
    assert_eq!(dialog.submitted, None);
}

/// The editor not showing what was typed stops before Submit.
#[test]
fn a_textarea_reading_mismatch_is_moved() {
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.paste_drops_last = true;
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("vo", text("New text."))])).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(error.code, "ask_form_moved");
    assert_eq!(dialog.submitted, None);
    assert!(
        !dialog.keys.iter().any(|key| key == "escape"),
        "Esc would cancel the ask"
    );
}

/// A textarea that is the form's first stop has no stop before it to prove
/// the caret reached its first line: changing it is refused, keeping it works.
#[test]
fn a_first_field_textarea_is_kept_but_not_edited() {
    let html = r#"<form><label>Notes <textarea name="n">draft</textarea></label>
        <label><input type="radio" name="r" value="a" checked> A</label>
        <label><input type="radio" name="r" value="b"> B</label></form>"#;
    let form = parse(html);
    let error = plan(&form, &values(&[("n", text("new"))])).unwrap_err();
    assert_eq!(
        error.message,
        "n: the form's first field cannot be edited from the app; answer in the terminal"
    );
    let mut dialog = Dialog::new(html);
    let submitted = answer(&mut dialog, values(&[("r", options(&["b"]))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt("draft"));
}

const WITH_PLACEHOLDER: &str = r#"<form><label><input type="radio" name="r" value="a" checked> A</label>
<label><input type="radio" name="r" value="b"> B</label>
<label>Notes <textarea name="n" placeholder="Say something">old draft
second line</textarea></label></form>"#;

/// #394 F1: the placeholder omp draws flush right in an emptied editor reads
/// as empty, so the draft is replaced.
#[test]
fn review_replacement_with_real_right_aligned_placeholder() {
    let mut dialog = Dialog::new(WITH_PLACEHOLDER);
    let submitted = answer(&mut dialog, values(&[("n", text("New notes."))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt("New notes."));
}

/// #394 F1: emptying a textarea that has a placeholder works.
#[test]
fn review_empty_answer_with_placeholder() {
    let mut dialog = Dialog::new(WITH_PLACEHOLDER);
    let submitted = answer(&mut dialog, values(&[("n", text(""))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt(""));
}

/// #394 F1: an answer equal to the placeholder is text, not the placeholder.
#[test]
fn an_answer_equal_to_the_placeholder_is_text() {
    let mut dialog = Dialog::new(WITH_PLACEHOLDER);
    let submitted = answer(&mut dialog, values(&[("n", text("Say something"))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt("Say something"));
}

/// #394 F2: CRLF and lone CR line breaks are normalized, not refused.
#[test]
fn review_crlf_textarea_answer() {
    let form = parse(WITH_PLACEHOLDER);
    for raw in ["Line one\r\nLine two", "Line one\rLine two"] {
        let planned = plan(&form, &values(&[("n", text(raw))])).unwrap();
        assert_eq!(
            value(&planned.expected, "n"),
            txt("Line one\nLine two"),
            "{raw:?}"
        );
        let mut dialog = Dialog::new(WITH_PLACEHOLDER);
        let submitted = answer(&mut dialog, values(&[("n", text(raw))])).unwrap();
        assert_eq!(value(&submitted, "n"), txt("Line one\nLine two"));
    }
    let error = plan(&form, &values(&[("n", text("bell\u{7}"))])).unwrap_err();
    assert_eq!(error.message, "n: control characters are not allowed");
}

/// #394 F3: a backend read error while reading the typed answer back is
/// reported as itself.
#[test]
fn review_backend_read_error_is_preserved() {
    for fail_at in [0, 1] {
        let mut dialog = Dialog::new(VOICE_OVER);
        dialog.fail_read_after_paste = Some(fail_at);
        let form = dialog.form.clone();
        let planned = plan(&form, &values(&[("vo", text("Short."))])).unwrap();
        let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
        assert_eq!(error.code, "pane_not_found", "{error:?}");
        assert_eq!(dialog.submitted, None);
    }
}

/// #394 r2: a placeholder with a double space is read exactly, not
/// collapsed, so the emptied editor is recognised.
#[test]
fn a_double_space_placeholder_is_read_exactly() {
    let html = WITH_PLACEHOLDER.replace("Say something", "Say  something");
    let mut dialog = Dialog::new(&html);
    let submitted = answer(&mut dialog, values(&[("n", text("New notes."))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt("New notes."));
    let mut dialog = Dialog::new(&html);
    let submitted = answer(&mut dialog, values(&[("n", text(""))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt(""));
}

/// #394 r2: a literal answer with a leading space is text, never the
/// placeholder.
#[test]
fn a_leading_space_answer_is_text() {
    let mut dialog = Dialog::new(WITH_PLACEHOLDER);
    let submitted = answer(&mut dialog, values(&[("n", text(" Say something"))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt(" Say something"));
}

/// #394 r2: a placeholder too long for the editor is not drawn (omp does not
/// truncate it); the emptied editor is blank.
#[test]
fn a_placeholder_longer_than_the_editor_is_not_drawn() {
    let long = "p".repeat(40);
    let html = WITH_PLACEHOLDER.replace("Say something", &long);
    let mut dialog = Dialog::new(&html);
    dialog.width = 40;
    let submitted = answer(&mut dialog, values(&[("n", text("Short."))])).unwrap();
    assert_eq!(value(&submitted, "n"), txt("Short."));
    assert_eq!(empty_rows(&long, 32, 2), vec![" ".repeat(32); 2]);
    assert_eq!(empty_rows("ab", 4, 1), vec!["  ab".to_owned()]);
    assert_eq!(
        empty_rows("abc", 4, 1),
        vec!["    ".to_owned()],
        "one free cell is too few"
    );
}

/// #394 r2: an answer drawn exactly like the empty editor's placeholder
/// (possible when the placeholder ends in spaces) cannot be confirmed: it is
/// refused before the draft is touched.
#[test]
fn an_answer_drawn_like_the_placeholder_is_invalid() {
    let html = WITH_PLACEHOLDER.replace("Say something", "Say something  ");
    let mut dialog = Dialog::new(&html);
    dialog.width = 40;
    let width = dialog.editor_width();
    let lookalike = format!(
        "{}Say something",
        " ".repeat(width - "Say something  ".len())
    );
    let mut rows = layout_rows(&lookalike, width);
    rows.resize(4, " ".repeat(width));
    assert_eq!(rows, empty_rows("Say something  ", width, 4));
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("n", text(&lookalike))])).unwrap();
    let before = dialog.lines[1].clone();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(
        (error.code.as_str(), error.message.as_str()),
        (
            "ask_form_invalid",
            "n: answer looks like the placeholder; answer in the terminal"
        )
    );
    assert_eq!(dialog.lines[1], before, "the draft is untouched");
    assert_eq!(dialog.submitted, None);
}

const OMP_WRAP: &str = include_str!("omp-18.18.6-textarea-wrap.json");

fn shown_chars(line: &str) -> usize {
    line.chars().count()
}

/// The answer rows of a focused textarea, as `editor_rows` reads them from
/// a captured screen line.
fn captured_row(line: &str) -> String {
    let rest = line
        .trim_start()
        .strip_prefix("│   │ ")
        .expect("framed row");
    let rest = rest
        .trim_end_matches(' ')
        .strip_suffix('│')
        .expect("closed row");
    rest.strip_suffix(' ').expect("frame space").to_owned()
}

/// #394 r3: the port of omp's `wordWrapLine` reproduces omp 18.18.6's
/// screens byte for byte: full-width lines, a word straddling the edge, a
/// word longer than the row, a long word after a short one, CJK, ASCII then
/// CJK, emoji, emoji at the edge, spaces at the wrap point, combining marks,
/// two paragraphs. Captured from real omp in a 111-cell, 10-row textarea
/// (`textarea-smoke-394r3/`). A ZWJ emoji sequence is drawn wider by the
/// terminal than omp lays it out, so no port can match it: those answers
/// are refused (`emoji_sequences_are_refused_in_textareas`).
#[test]
fn the_wrap_port_matches_omp_screens() {
    let fixtures: serde_json::Value = serde_json::from_str(OMP_WRAP).unwrap();
    let width = fixtures["width"].as_u64().unwrap() as usize;
    let mut checked = 0;
    for case in fixtures["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let text = case["text"].as_str().unwrap();
        let lines: Vec<&str> = case["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row.as_str().unwrap())
            .collect();
        if name == "combining" {
            // omp lays `e` + U+0301 out as one cell, as the port does, but
            // the terminal reads it back precomposed (`é`): such answers are
            // refused (`combined_characters_are_refused_in_textareas`).
            assert!(shown_chars(lines[0]) < cells(lines[0]) + 1);
            continue;
        }
        if name == "zwj-emoji" {
            // Each 👩‍💻 took four cells on the terminal's grid against omp's two:
            // the row overflows the panel.
            let last = shown_chars(lines[lines.len() - 1]);
            assert!(
                lines.iter().any(|line| shown_chars(line) != last),
                "the terminal draws ZWJ sequences off omp's grid"
            );
            continue;
        }
        let shown: Vec<String> = lines.iter().map(|line| captured_row(line)).collect();
        let mut want = layout_rows(text, width);
        want.resize(shown.len(), " ".repeat(width));
        assert_eq!(want, shown, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 15);
}

/// #394 r3: an answer that wraps but fits the editor's rows is typed and
/// confirmed: 40 characters in a 32-cell, 4-row editor.
#[test]
fn a_wrapping_answer_that_fits_is_accepted() {
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.width = 40;
    assert_eq!(dialog.editor_width(), 32);
    let answer_text = "The new desk remembers how you work best.";
    let submitted = answer(&mut dialog, values(&[("vo", text(answer_text))])).unwrap();
    assert_eq!(value(&submitted, "vo"), txt(answer_text));
    // Two paragraphs that wrap within the four rows.
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.width = 40;
    let two = "Meet the new desk, built to last.\nIt keeps your notes close by.";
    let submitted = answer(&mut dialog, values(&[("vo", text(two))])).unwrap();
    assert_eq!(value(&submitted, "vo"), txt(two));
}

/// #394 r3: wrapping past the editor's rows is still refused before the
/// draft is touched.
#[test]
fn a_wrapping_answer_past_the_rows_is_too_long() {
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.width = 40;
    let before = dialog.lines[2].clone();
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("vo", text(&"word ".repeat(40)))])).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(
        error.message,
        "vo: too long to edit from the app; answer in the terminal"
    );
    assert_eq!(dialog.lines[2], before);
}

/// #394 r3: characters built from several code points (ZWJ emoji, a letter
/// plus a separate accent) cannot be confirmed on screen; precomposed
/// letters, CJK and single-code-point emoji can.
#[test]
fn combined_characters_are_refused_in_textareas() {
    let form = parse(VOICE_OVER);
    let refused = "vo: combined characters (emoji sequences, separate accent marks) cannot be checked on screen; answer in the terminal";
    for answer_text in ["Coding 👩\u{200d}💻 today", "Cafe\u{301}"] {
        let error = plan(&form, &values(&[("vo", text(answer_text))])).unwrap_err();
        assert_eq!(error.message, refused, "{answer_text:?}");
    }
    assert!(plan(&form, &values(&[("vo", text("Café 漢字 🙂"))])).is_ok());
}

/// #395: with omp's ascii symbol preset (`|` panel borders and field rail)
/// a textarea is still read and replaced.
#[test]
fn a_textarea_is_replaced_under_the_ascii_preset() {
    let mut dialog = Dialog::new(VOICE_OVER);
    dialog.ascii = true;
    let new = "Line one.\nLine two.";
    let submitted = answer(
        &mut dialog,
        values(&[("voice", options(&["crisp"])), ("vo", text(new))]),
    )
    .unwrap();
    assert_eq!(value(&submitted, "vo"), txt(new));
    assert_eq!(value(&submitted, "voice"), txt("crisp"));
}

/// Screens of a real omp 18.18.6 drawn with its ascii symbol preset
/// (`symbolPreset: ascii`), captured through a scratch herdr server.
const OMP_ASCII: &str = include_str!("omp-18.18.6-ascii-textarea.json");

/// #395: on a real ascii-preset screen the untouched form is recognised at
/// its start and the focused textarea's raw rows are read.
#[test]
fn a_real_ascii_preset_screen_is_read() {
    let fixture: serde_json::Value = serde_json::from_str(OMP_ASCII).unwrap();
    let form = parse(fixture["html"].as_str().unwrap());
    let start = fixture["start_screen"].as_str().unwrap();
    assert_eq!(start_state(start, &form), Ok(0), "{start}");
    let focused = fixture["textarea_focused_screen"].as_str().unwrap();
    let field = form
        .fields
        .iter()
        .position(|field| field.name == "notes")
        .unwrap();
    let FieldKind::Text(input) = &form.fields[field].kind else {
        unreachable!()
    };
    let rows = editor_rows(focused, &form, field, input.height()).expect("textarea rows");
    let width = cells(&rows[0]);
    let mut want = layout_rows(fixture["textarea_text"].as_str().unwrap(), width);
    want.resize(input.height(), " ".repeat(width));
    assert_eq!(rows, want);
}

/// #396: omp draws a validation error under the whole textarea; the row
/// after its last editor row is read, not the one after its first.
#[test]
fn an_error_under_a_textarea_is_read() {
    let html = r#"<form><label><input type="radio" name="r" value="a" checked> A</label>
<label><input type="radio" name="r" value="b"> B</label>
<label>Notes <textarea name="n" rows="4" required>keep me</textarea></label></form>"#;
    let mut dialog = Dialog::new(html);
    // Emptied in the terminal before the app answered.
    dialog.lines[1] = vec![String::new()];
    dialog.refuse = Some((1, "Required".into()));
    let form = dialog.form.clone();
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    drive(&mut dialog, &form, &planned).unwrap();
    assert_eq!(dialog.submitted, None);
    assert_eq!(
        submit_error(&dialog.render(), &form),
        Some(("n".to_owned(), "Required".to_owned()))
    );
}

/// #396: the same on the real screen after omp refused the form's required
/// textarea, emptied in the terminal, with the app's answer that kept it.
#[test]
fn a_real_required_error_under_a_textarea_is_read() {
    let fixture: serde_json::Value = serde_json::from_str(OMP_ASCII).unwrap();
    let form = parse(fixture["html"].as_str().unwrap());
    let screen = fixture["required_refused_screen"].as_str().unwrap();
    assert_eq!(
        submit_error(screen, &form),
        Some(("notes".to_owned(), "Required".to_owned()))
    );
}

/// The textarea reader and the label/option readers share one set of frame
/// glyphs: every preset's `boxRound.vertical` is a row edge for both.
#[test]
fn every_preset_frame_is_a_row_edge() {
    use super::super::selector::RIGHT_EDGE;
    for glyph in BOX_VERTICAL {
        assert!(LEFT_EDGE.contains(&glyph), "{glyph}");
        assert!(RIGHT_EDGE.contains(&glyph), "{glyph}");
    }
}

/// Owner report (6d7a283): a form opened in a pane too short for its
/// context and its first stop shows page 1 of context, with the focus on
/// page 2. herdr brings the focus into view with ↑ and answers it.
#[test]
fn a_form_opened_on_a_context_page_is_answered() {
    let mut dialog = Dialog::new(FORM);
    dialog.context_page = true;
    dialog.redraw_lag = 2;
    let screen = dialog.render();
    assert_eq!(
        start_state(&screen, &dialog.form),
        Err(NotAtStart::FocusOffPage { page: 1, pages: 2 })
    );
    let submitted = answer(&mut dialog, BTreeMap::new()).unwrap();
    assert_eq!(value(&submitted, "db"), txt("pg"));
    assert_eq!(dialog.keys[0], "up", "↑ only revealed the focus");
}

/// The reveal never acts on a form someone moved in the terminal and then
/// paged back to its context: once the focus shows, it is not the first
/// stop, and nothing else is sent.
#[test]
fn a_moved_form_paged_back_is_still_refused() {
    let mut dialog = Dialog::new(FORM);
    dialog.focus = 2;
    dialog.context_page = true;
    // omp redraws a little after the key: one ↑ was sent, not another.
    dialog.redraw_lag = 2;
    let form = dialog.form.clone();
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(error.code, "ask_form_moved");
    assert!(
        error
            .message
            .contains("the focus is not on the first field"),
        "{}",
        error.message
    );
    assert_eq!(dialog.keys, ["up"]);
    assert_eq!(dialog.submitted, None);
}

/// Real omp 18.18.8 screens of forms shaped like the ones the owner could
/// not answer from the app (6d7a283: the same layout, neutral text), opened
/// in a phone-sized pane: page 1 is context, the focus on a later page;
/// `after_up_screen` is the same form after one ↑. The last one leads with
/// a textarea.
const OMP_CONTEXT_PAGE: [&str; 3] = [
    include_str!("omp-18.18.8-context-page-52x30.json"),
    include_str!("omp-18.18.8-context-page-52x24.json"),
    include_str!("omp-18.18.8-context-page-textarea-52x22.json"),
];

#[test]
fn real_forms_opened_on_a_context_page_are_answered() {
    for fixture in OMP_CONTEXT_PAGE {
        let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let size = fixture["pane"].as_str().unwrap();
        let form = parse(fixture["html"].as_str().unwrap());
        let opened = fixture["opened_screen"].as_str().unwrap();
        let revealed = fixture["after_up_screen"].as_str().unwrap();
        let mut pane = Screens::new(&[opened, revealed]);
        let planned = plan(&form, &BTreeMap::new()).unwrap();
        // The screens stop changing after ↑, so the drive ends somewhere in
        // the form; what matters is that it got past the start check.
        let _ = drive(&mut pane, &form, &planned);
        assert_eq!(pane.sent.first(), Some(&Action::Keys(vec!["up"])), "{size}");
        assert!(pane.sent.len() > 2, "{size}: {:?}", pane.sent);
    }
}

#[test]
fn real_context_pages_read_as_the_focus_off_page() {
    for fixture in OMP_CONTEXT_PAGE {
        let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let size = fixture["pane"].as_str().unwrap();
        let form = parse(fixture["html"].as_str().unwrap());
        let opened = fixture["opened_screen"].as_str().unwrap();
        assert!(
            matches!(
                start_state(opened, &form),
                Err(NotAtStart::FocusOffPage { page: 1, .. })
            ),
            "{size}: {opened}"
        );
        let revealed = fixture["after_up_screen"].as_str().unwrap();
        assert_eq!(start_state(revealed, &form), Ok(0), "{size}: {revealed}");
    }
}

/// `ask_form_moved` says which check failed (owner report: the message
/// alone could not tell a moved focus from a misread screen).
#[test]
fn the_refusal_says_which_check_failed() {
    let fixture: serde_json::Value = serde_json::from_str(OMP_CONTEXT_PAGE[0]).unwrap();
    let form = parse(fixture["html"].as_str().unwrap());
    let revealed = fixture["after_up_screen"].as_str().unwrap();
    // Someone moved to the second option in the terminal.
    let moved = revealed
        .replacen("│ ❯ ◉", "│   ◉", 1)
        .replacen("│   ○", "│ ❯ ○", 1);
    let mut pane = Screens::new(&[&moved]);
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    let error = drive(&mut pane, &form, &planned).unwrap_err().body;
    assert_eq!(error.code, "ask_form_moved");
    assert!(
        error
            .message
            .contains(": the focus is not on the first field "),
        "{}",
        error.message
    );
    assert!(pane.sent.is_empty(), "{:?}", pane.sent);
}

/// A pane that shows `screens[0]` until the first action, then the next
/// screens in turn (the last one repeats).
struct Screens {
    screens: Vec<String>,
    shown: usize,
    sent: Vec<Action>,
}

impl Screens {
    fn new(screens: &[&str]) -> Self {
        Self {
            screens: screens.iter().map(|screen| (*screen).to_owned()).collect(),
            shown: 0,
            sent: Vec::new(),
        }
    }
}

impl FormPane for Screens {
    fn read_screen(&mut self) -> Result<String, ErrorBody> {
        Ok(self.screens[self.shown].clone())
    }

    fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
        self.sent.push(action.clone());
        self.shown = (self.shown + 1).min(self.screens.len() - 1);
        Ok(())
    }

    fn pause(&mut self) {}
}

/// Review #405: a form opened on a context page while a draft sits in the
/// composer. The first ↑ only releases the draft; once the footer shows it
/// released, a second ↑ brings the focus into view, then the form is
/// answered. Each ↑ is sent once, after omp redrew.
#[test]
fn a_draft_and_a_context_page_are_each_passed_once() {
    let mut dialog = Dialog::new(FORM);
    dialog.draft = true;
    dialog.has_draft = true;
    dialog.context_page = true;
    dialog.redraw_lag = 2;
    let screen = dialog.render();
    assert!(draft_holds_keys(&screen), "{screen}");
    let submitted = answer(&mut dialog, BTreeMap::new()).unwrap();
    assert_eq!(value(&submitted, "db"), txt("pg"));
    assert_eq!(dialog.keys[..2], ["up", "up"], "release, then reveal");
    // The drive sends no fallback ↑ after a release it saw.
    assert_ne!(dialog.keys[2], "up", "{:?}", dialog.keys);
}

/// A draft on an ordinary page: one ↑ releases it, nothing else is needed.
#[test]
fn a_draft_is_released_once() {
    let mut dialog = Dialog::new(FORM);
    dialog.draft = true;
    dialog.has_draft = true;
    dialog.redraw_lag = 2;
    answer(&mut dialog, BTreeMap::new()).unwrap();
    assert_eq!(dialog.keys[0], "up");
    assert_ne!(dialog.keys[1], "up", "{:?}", dialog.keys);
}

/// A draft that keeps the keys after ↑ stops the drive with its own
/// reason; ↑ is not repeated and nothing reaches the draft.
#[test]
fn a_draft_that_keeps_the_keys_stops_the_drive() {
    let mut dialog = Dialog::new(FORM);
    dialog.draft = true;
    dialog.has_draft = true;
    dialog.draft_sticks = true;
    dialog.context_page = true;
    let form = dialog.form.clone();
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err();
    assert_eq!(error.moved, Some(Moved::DraftHeld));
    assert_eq!(error.body.code, "ask_form_moved");
    assert_eq!(dialog.keys, ["up"]);
}

/// The check that failed travels apart from the message, so the log never
/// depends on the message's wording (which may quote a textarea).
#[test]
fn a_moved_drive_carries_its_check() {
    let mut dialog = Dialog::new(FORM);
    dialog.focus = 2;
    let form = dialog.form.clone();
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err();
    assert_eq!(
        error.moved,
        Some(Moved::NotAtStart(NotAtStart::FocusNotFirst))
    );
}

/// A real omp 18.18.8 form opened in a 52x30 pane while a draft sat in the
/// composer (the panel, then the composer and status line under it): the
/// guard's footer on the context page, then (after one ↑)
/// the context page released, then (after another) the focus's page.
const OMP_DRAFT_CONTEXT_PAGE: &str = include_str!("omp-18.18.8-context-page-draft-52x30.json");

#[test]
fn a_real_draft_on_a_context_page_is_released_then_revealed() {
    let fixture: serde_json::Value = serde_json::from_str(OMP_DRAFT_CONTEXT_PAGE).unwrap();
    let form = parse(fixture["html"].as_str().unwrap());
    let opened = fixture["opened_screen"].as_str().unwrap();
    let released = fixture["after_release_screen"].as_str().unwrap();
    let revealed = fixture["after_reveal_screen"].as_str().unwrap();
    assert!(draft_holds_keys(opened), "{opened}");
    assert!(!draft_holds_keys(released), "{released}");
    assert!(matches!(
        start_state(released, &form),
        Err(NotAtStart::FocusOffPage { page: 1, .. })
    ));
    assert_eq!(start_state(revealed, &form), Ok(0));
    let mut pane = Screens::new(&[opened, released, revealed]);
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    let _ = drive(&mut pane, &form, &planned);
    let up = Action::Keys(vec!["up"]);
    assert_eq!(pane.sent[..2], [up.clone(), up.clone()], "{:?}", pane.sent);
    assert_ne!(pane.sent.get(2), Some(&up), "{:?}", pane.sent);
}

/// Review #405 r2: omp's guard hint as words in the form's own text is not
/// the guard (only the panel's footer row is): no draft is released, the
/// drive's single opening ↑ is the only one, and the form is answered.
#[test]
fn the_guard_hint_in_the_form_text_is_not_a_draft() {
    let html = FORM.replace(
        "<p>Intro</p>",
        "<p>↑/↓ answer · typing edits your prompt</p>",
    );
    let mut dialog = Dialog::new(&html);
    let screen = dialog.render();
    assert!(
        screen.contains("│ ↑/↓ answer · typing edits your prompt\n"),
        "{screen}"
    );
    assert!(!draft_holds_keys(&screen), "{screen}");
    let submitted = answer(&mut dialog, BTreeMap::new()).unwrap();
    assert_eq!(value(&submitted, "db"), txt("pg"));
    assert_eq!(dialog.keys[0], "up");
    assert_ne!(dialog.keys[1], "up", "{:?}", dialog.keys);
}

/// The same words in the composer under the panel (or anywhere outside
/// its footer row) on a real omp 18.18.8 screen are not the guard either.
#[test]
fn the_guard_hint_outside_the_footer_is_not_a_draft() {
    let fixture: serde_json::Value = serde_json::from_str(OMP_DRAFT_CONTEXT_PAGE).unwrap();
    let form = parse(fixture["html"].as_str().unwrap());
    let opened = fixture["opened_screen"].as_str().unwrap();
    assert!(draft_holds_keys(opened), "{opened}");
    let revealed = fixture["after_reveal_screen"].as_str().unwrap().replace(
        "❯ half-written note for later",
        "❯ ↑/↓ answer · typing edits your prompt",
    );
    assert!(!draft_holds_keys(&revealed), "{revealed}");
    let mut pane = Screens::new(&[&revealed]);
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    // The screen never changes, so the drive ends in the form; it must get
    // there past the start check, not stop on a draft.
    let moved = drive(&mut pane, &form, &planned)
        .err()
        .and_then(|error| error.moved);
    assert_ne!(moved, Some(Moved::DraftHeld));
    let up = Action::Keys(vec!["up"]);
    assert_eq!(pane.sent.first(), Some(&up), "{:?}", pane.sent);
    assert_ne!(pane.sent.get(1), Some(&up), "{:?}", pane.sent);
    assert!(pane.sent.len() > 1, "{:?}", pane.sent);
}

// ─── omp 19.2+ folded HTML form simulator & tests ────────────────────────────

const OMP19_OTHER_ROW: isize = -1;

#[derive(Clone, Copy)]
enum Omp19Enter {
    Answer,
    First,
    Last,
}

/// Faithful in-memory model + terminal painter of omp 19.2+'s HTML form dialog
/// (`packages/coding-agent/src/ui/forms/html-form/model.ts` +
/// `packages/coding-agent/src/ui/styles/forms/html-form.ts` +
/// `packages/coding-agent/src/ui/styles/panels/common.ts`).
struct Omp19Dialog {
    form: ParsedForm,
    /// `Some(field_idx)` or `None` for the Submit row.
    active: Option<usize>,
    /// Highlighted row of the active choice field: option index or `OMP19_OTHER_ROW`.
    row: isize,
    checked: Vec<Vec<usize>>,
    other: Vec<String>,
    other_cursor: Vec<usize>,
    other_chosen: Vec<bool>,
    text: Vec<String>,
    text_cursor: Vec<usize>,
    focused: bool,
    width: usize,
    terminal_rows: usize,
    countdown_secs: Option<usize>,
    redraw_lag: usize,
    stale: Option<(String, usize)>,
    wrap_width: usize,
    keys: Vec<String>,
    submitted: Option<Vec<(String, Option<FormValue>)>>,
}

impl Omp19Dialog {
    fn new(html: &str) -> Self {
        let form = parse(html);
        let count = form.fields.len();
        let mut checked = vec![Vec::new(); count];
        let mut text = vec![String::new(); count];
        for (i, field) in form.fields.iter().enumerate() {
            match &field.kind {
                FieldKind::Choice(choice) => checked[i] = choice.initial_checked(),
                FieldKind::Text(input) => text[i] = input.value.clone(),
            }
        }
        let mut dialog = Self {
            form,
            active: None,
            row: 0,
            checked,
            other: vec![String::new(); count],
            other_cursor: vec![0; count],
            other_chosen: vec![false; count],
            text,
            text_cursor: vec![0; count],
            focused: true,
            width: 80,
            terminal_rows: 40,
            countdown_secs: None,
            redraw_lag: 0,
            stale: None,
            wrap_width: 71,
            keys: Vec::new(),
            submitted: None,
        };
        let first = (0..dialog.form.fields.len()).find(|&i| dialog.reachable(i));
        if let Some(first) = first {
            dialog.enter(first, Omp19Enter::Answer);
        }
        dialog
    }

    fn rows_of_field(&self, index: usize) -> Vec<isize> {
        let FieldKind::Choice(choice) = &self.form.fields[index].kind else {
            return Vec::new();
        };
        let mut out: Vec<isize> = choice
            .options
            .iter()
            .enumerate()
            .filter(|(_, o)| !o.disabled)
            .map(|(i, _)| i as isize)
            .collect();
        if choice.other && !choice.is_dropdown() {
            out.push(OMP19_OTHER_ROW);
        }
        out
    }

    fn reachable(&self, index: usize) -> bool {
        matches!(self.form.fields[index].kind, FieldKind::Text(_))
            || !self.rows_of_field(index).is_empty()
    }

    fn field_from(&self, from: isize, delta: isize) -> Option<usize> {
        let mut idx = from + delta;
        while idx >= 0 && (idx as usize) < self.form.fields.len() {
            if self.reachable(idx as usize) {
                return Some(idx as usize);
            }
            idx += delta;
        }
        None
    }

    fn enter(&mut self, index: usize, at: Omp19Enter) {
        let mut row = 0isize;
        if let FieldKind::Choice(choice) = &self.form.fields[index].kind {
            let rows = self.rows_of_field(index);
            if choice.is_dropdown() {
                row = self.checked[index]
                    .first()
                    .copied()
                    .map(|i| i as isize)
                    .or_else(|| rows.first().copied())
                    .unwrap_or(0);
            } else {
                row = match at {
                    Omp19Enter::First => *rows.first().unwrap_or(&0),
                    Omp19Enter::Last => *rows.last().unwrap_or(&0),
                    Omp19Enter::Answer => {
                        let has_other = choice.other
                            && !self.other[index].trim().is_empty()
                            && (choice.multi || self.checked[index].is_empty());
                        rows.iter()
                            .copied()
                            .find(|&opt| opt >= 0 && self.checked[index].contains(&(opt as usize)))
                            .unwrap_or_else(|| {
                                if has_other {
                                    OMP19_OTHER_ROW
                                } else {
                                    *rows.first().unwrap_or(&0)
                                }
                            })
                    }
                };
            }
        }
        self.active = Some(index);
        self.row = row;
    }

    fn next_field(&mut self) {
        let Some(active) = self.active else {
            return;
        };
        match self.field_from(active as isize, 1) {
            Some(target) => self.enter(target, Omp19Enter::Answer),
            None => self.active = None,
        }
    }

    fn prev_field(&mut self) {
        let from = self
            .active
            .map_or(self.form.fields.len() as isize, |i| i as isize);
        match self.field_from(from, -1) {
            Some(target) => self.enter(target, Omp19Enter::Answer),
            None => {
                if let Some(active) = self.active {
                    self.enter(active, Omp19Enter::Answer);
                }
            }
        }
    }

    fn move_step(&mut self, delta: isize) {
        if let Some(active) = self.active {
            let is_dd = self.form.fields[active]
                .choice()
                .is_some_and(Choice::is_dropdown);
            if !is_dd {
                let rows = self.rows_of_field(active);
                if let Some(pos) = rows.iter().position(|&r| r == self.row) {
                    let next = pos as isize + delta;
                    if next >= 0 && (next as usize) < rows.len() {
                        self.row = rows[next as usize];
                        return;
                    }
                }
            }
        }
        let from = self
            .active
            .map_or(self.form.fields.len() as isize, |i| i as isize);
        match self.field_from(from, delta) {
            Some(target) => self.enter(
                target,
                if delta < 0 {
                    Omp19Enter::Last
                } else {
                    Omp19Enter::First
                },
            ),
            None if delta > 0 && self.active.is_some() => self.active = None,
            None => {}
        }
    }

    fn pick(&mut self, field: usize, option: usize) {
        let FieldKind::Choice(choice) = &self.form.fields[field].kind else {
            return;
        };
        if choice.options.get(option).is_none_or(|o| o.disabled) {
            return;
        }
        if choice.multi {
            if let Some(pos) = self.checked[field].iter().position(|&o| o == option) {
                self.checked[field].remove(pos);
            } else {
                self.checked[field].push(option);
                self.checked[field].sort_unstable();
            }
        } else {
            self.checked[field] = vec![option];
            self.other_chosen[field] = false;
        }
    }

    fn value(&self, index: usize) -> Option<FormValue> {
        match &self.form.fields[index].kind {
            FieldKind::Text(input) => Some(text_value(input, &self.text[index])),
            FieldKind::Choice(choice) => choice_value(
                choice,
                &self.checked[index],
                self.other_chosen[index].then_some(self.other[index].as_str()),
            ),
        }
    }

    fn answered(&self, index: usize) -> bool {
        let value = self.value(index);
        let non_empty = match &value {
            None => false,
            Some(FormValue::Text(t)) => !t.is_empty(),
            Some(FormValue::List(items)) => !items.is_empty(),
            Some(FormValue::Number(_)) => true,
        };
        non_empty && field_error(&self.form.fields[index], value.as_ref()).is_none()
    }

    fn progress(&self) -> Option<String> {
        let named: Vec<usize> = (0..self.form.fields.len())
            .filter(|&i| !self.form.fields[i].name.is_empty() && self.reachable(i))
            .collect();
        if named.len() < 2 {
            return None;
        }
        let done = named.iter().filter(|&&i| self.answered(i)).count();
        Some(format!("{done} of {} answered", named.len()))
    }

    fn question(&self, index: usize) -> String {
        let field = &self.form.fields[index];
        if !field.label.is_empty() {
            return one_line(&field.label);
        }
        for section in &self.form.sections {
            let mut caption = String::new();
            for block in &section.blocks {
                match block {
                    Block::Field(i) if *i == index => {
                        if !caption.is_empty() {
                            return one_line(&caption);
                        }
                        if !section.title.is_empty() {
                            return one_line(&section.title);
                        }
                        return field.name.clone();
                    }
                    Block::Text { text, .. } => caption = text.clone(),
                    _ => caption.clear(),
                }
            }
        }
        field.name.clone()
    }

    fn sim_wrap_line(line: &str, width: usize) -> Vec<String> {
        use unicode_segmentation::UnicodeSegmentation;
        let all: Vec<(usize, &str, usize)> = line
            .grapheme_indices(true)
            .map(|(at, g)| (at, g, cells(g)))
            .collect();
        let total: usize = all.iter().map(|(_, _, w)| *w).sum();
        if total <= width || width == 0 {
            return vec![line.to_owned()];
        }
        let is_ws = |g: &str| g.chars().all(char::is_whitespace);
        let mut chunks = Vec::new();
        let mut start = 0;
        let mut row_width = 0;
        let mut word_end = 0;
        let mut i = 0;
        while i < all.len() {
            let blank = is_ws(all[i].1);
            let mut j = i;
            let mut token_width = 0;
            while j < all.len() && is_ws(all[j].1) == blank {
                token_width += all[j].2;
                j += 1;
            }
            let token_start = all[i].0;
            let token_end = if j < all.len() { all[j].0 } else { line.len() };
            if blank {
                if row_width + token_width <= width {
                    row_width += token_width;
                } else if j >= all.len() {
                    chunks.push(line[start..word_end].to_owned());
                    return chunks;
                } else {
                    chunks.push(line[start..word_end].to_owned());
                    start = token_end;
                    row_width = 0;
                    word_end = token_end;
                }
            } else if row_width + token_width <= width {
                row_width += token_width;
                word_end = token_end;
            } else if token_width <= width {
                chunks.push(line[start..word_end].to_owned());
                start = token_start;
                row_width = token_width;
                word_end = token_end;
            } else {
                for (k, &(at, g, w)) in all.iter().enumerate().take(j).skip(i) {
                    if row_width + w > width && row_width > 0 {
                        let text_end = if k == i { word_end } else { at };
                        chunks.push(line[start..text_end].to_owned());
                        start = at;
                        row_width = 0;
                    }
                    row_width += w;
                    word_end = at + g.len();
                }
            }
            i = j;
        }
        chunks.push(line[start..].to_owned());
        chunks
    }

    fn textarea_visual_rows(text: &str, wrap_w: usize) -> Vec<(usize, usize, String)> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        for line in text.split('\n') {
            let chunks = Self::sim_wrap_line(line, wrap_w.max(1));
            let mut pos = 0usize;
            for chunk in chunks {
                let start = offset + pos;
                let text_end = start + chunk.len();
                out.push((start, text_end, chunk.clone()));
                pos += chunk.len();
                while pos < line.len() && line[pos..].starts_with(char::is_whitespace) {
                    let ch = line[pos..].chars().next().unwrap();
                    pos += ch.len_utf8();
                }
            }
            offset += line.len() + 1;
        }
        out
    }

    fn caret_row_of(rows: &[(usize, usize, String)], cursor: usize) -> usize {
        for (i, &(start, text_end, _)) in rows.iter().enumerate() {
            let next_start = rows.get(i + 1).map_or(usize::MAX, |r| r.0);
            if cursor >= start && (cursor <= text_end || cursor < next_start) {
                return i;
            }
        }
        rows.len().saturating_sub(1)
    }

    fn submit(&mut self) {
        let data: Vec<Option<FormValue>> =
            (0..self.form.fields.len()).map(|i| self.value(i)).collect();
        self.submitted = Some(self.form.submission(&data));
    }

    fn press(&mut self, key: &str) {
        self.keys.push(key.to_owned());
        if !self.focused {
            return;
        }
        if self.redraw_lag > 0 && self.stale.is_none() {
            self.stale = Some((self.render(), self.redraw_lag));
        }
        let Some(active) = self.active else {
            match key {
                "enter" => self.submit(),
                "tab" => self.focused = false,
                "shift+tab" => self.prev_field(),
                "up" => self.move_step(-1),
                _ => {}
            }
            return;
        };
        if key == "tab" {
            self.next_field();
            return;
        }
        if key == "shift+tab" {
            self.prev_field();
            return;
        }
        match self.form.fields[active].kind.clone() {
            FieldKind::Text(input) => match key {
                "up" | "down" => {
                    if input.multiline {
                        let rows = Self::textarea_visual_rows(&self.text[active], self.wrap_width);
                        let r = Self::caret_row_of(&rows, self.text_cursor[active]);
                        let target = r as isize + if key == "up" { -1 } else { 1 };
                        if target >= 0 && (target as usize) < rows.len() {
                            self.text_cursor[active] = rows[target as usize].0;
                            return;
                        }
                    }
                    self.move_step(if key == "up" { -1 } else { 1 });
                }
                "ctrl+e" => self.text_cursor[active] = self.text[active].len(),
                "ctrl+u" => {
                    let c = self.text_cursor[active].min(self.text[active].len());
                    self.text[active] = self.text[active][c..].to_owned();
                    self.text_cursor[active] = 0;
                }
                "enter" => self.next_field(),
                _ => {}
            },
            FieldKind::Choice(choice) if choice.is_dropdown() => {
                let options = self.rows_of_field(active);
                let chosen = self.checked[active]
                    .first()
                    .copied()
                    .map(|i| i as isize)
                    .or_else(|| options.first().copied())
                    .unwrap_or(0);
                let at = options.iter().position(|&o| o == chosen).unwrap_or(0) as isize;
                match key {
                    "left" | "right" => {
                        let next_pos = (at + if key == "left" { -1 } else { 1 })
                            .clamp(0, options.len() as isize - 1)
                            as usize;
                        let opt = options[next_pos] as usize;
                        self.pick(active, opt);
                        self.row = opt as isize;
                    }
                    "up" => self.move_step(-1),
                    "down" => self.move_step(1),
                    "enter" => self.next_field(),
                    _ => {}
                }
            }
            FieldKind::Choice(choice) => {
                if key == "up" || key == "down" {
                    self.move_step(if key == "up" { -1 } else { 1 });
                    return;
                }
                if self.row == OMP19_OTHER_ROW {
                    match key {
                        "ctrl+e" => self.other_cursor[active] = self.other[active].len(),
                        "ctrl+u" => {
                            let c = self.other_cursor[active].min(self.other[active].len());
                            self.other[active] = self.other[active][c..].to_owned();
                            self.other_cursor[active] = 0;
                        }
                        "enter" => {
                            if !choice.multi && !self.other[active].trim().is_empty() {
                                self.checked[active].clear();
                                self.other_chosen[active] = true;
                            }
                            self.next_field();
                        }
                        _ => {}
                    }
                    return;
                }
                match key {
                    "space" => self.pick(active, self.row as usize),
                    "enter" => {
                        if !choice.multi || self.checked[active].is_empty() {
                            self.pick(active, self.row as usize);
                        }
                        self.next_field();
                    }
                    _ => {}
                }
            }
        }
    }

    fn paste(&mut self, text: &str) {
        self.keys.push(format!("text:{text}"));
        if !self.focused {
            return;
        }
        let Some(active) = self.active else {
            return;
        };
        match &self.form.fields[active].kind {
            FieldKind::Text(input) => {
                let flat = if input.multiline {
                    text.replace("\r\n", "\n").replace('\r', "\n")
                } else {
                    text.replace("\r\n", " ").replace(['\r', '\n'], " ")
                };
                let c = self.text_cursor[active].min(self.text[active].len());
                self.text[active].insert_str(c, &flat);
                self.text_cursor[active] = c + flat.len();
            }
            FieldKind::Choice(choice) if !choice.is_dropdown() && self.row == OMP19_OTHER_ROW => {
                let flat = text.replace("\r\n", " ").replace(['\r', '\n'], " ");
                let c = self.other_cursor[active].min(self.other[active].len());
                self.other[active].insert_str(c, &flat);
                self.other_cursor[active] = c + flat.len();
                let typed = !self.other[active].trim().is_empty();
                if choice.multi {
                    self.other_chosen[active] = typed || self.other_chosen[active];
                } else if typed {
                    self.checked[active].clear();
                    self.other_chosen[active] = true;
                }
            }
            _ => {}
        }
    }

    fn truncate_cells(text: &str, max: usize, ellipsis: &str) -> String {
        if cells(text) <= max {
            return text.to_owned();
        }
        let ell_w = cells(ellipsis);
        let budget = max.saturating_sub(ell_w);
        let mut out = String::new();
        let mut w = 0;
        for ch in text.chars() {
            let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
            if w + cw > budget {
                break;
            }
            out.push(ch);
            w += cw;
        }
        if cells(&out) + ell_w <= max {
            out.push_str(ellipsis);
        }
        out
    }

    fn pad_cells(text: &str, width: usize) -> String {
        let cut = Self::truncate_cells(text, width, "");
        let pad = width.saturating_sub(cells(&cut));
        format!("{cut}{}", " ".repeat(pad))
    }

    fn build_column(&self, col_width: usize) -> (Vec<String>, usize, usize) {
        let mut lines: Vec<String> = Vec::new();
        let mut focus_start = 0usize;
        let mut focus_end = 0usize;
        for (index, field) in self.form.fields.iter().enumerate() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            if self.active != Some(index) {
                // Folded field (`styles/forms/html-form.ts:237-269`)
                let mark = if self.answered(index) { "✓" } else { "○" };
                let q =
                    Self::truncate_cells(&self.question(index), col_width.saturating_sub(2), "…");
                lines.push(format!("{mark} {q}"));
                match &field.kind {
                    FieldKind::Text(input) => {
                        let shown = if input.input_type == "password" {
                            "•".repeat(self.text[index].chars().count())
                        } else {
                            one_line(&self.text[index])
                        };
                        let shown = if shown.is_empty() {
                            if input.placeholder.is_empty() {
                                "type your answer".to_owned()
                            } else {
                                input.placeholder.clone()
                            }
                        } else {
                            shown
                        };
                        lines.push(format!(
                            "  {}",
                            Self::truncate_cells(&shown, col_width.saturating_sub(2), "…")
                        ));
                    }
                    FieldKind::Choice(choice) => {
                        let mut chips: Vec<String> = Vec::new();
                        for (opt_i, opt) in choice.options.iter().enumerate() {
                            if opt.disabled && !self.checked[index].contains(&opt_i) {
                                continue;
                            }
                            let label = one_line(&opt.label);
                            if self.checked[index].contains(&opt_i) {
                                chips.push(format!(" ✓ {label} "));
                            } else {
                                chips.push(format!(" {label} "));
                            }
                        }
                        if choice.other
                            && self.other_chosen[index]
                            && !self.other[index].trim().is_empty()
                        {
                            chips.push(format!(" ✓ Other: {} ", one_line(&self.other[index])));
                        }
                        lines.push(format!(
                            "  {}",
                            Self::truncate_cells(
                                &chips.join(" "),
                                col_width.saturating_sub(2),
                                "…"
                            )
                        ));
                    }
                }
                continue;
            }
            // Open field (`styles/forms/html-form.ts:420-510`)
            focus_start = lines.len();
            let pointer = if self.focused { "❯ " } else { "  " };
            let mut label_text = one_line(&field.label);
            if field.required {
                label_text.push_str(" *");
            }
            if let FieldKind::Text(input) = &field.kind {
                if input.input_type == "number" && (input.min.is_some() || input.max.is_some()) {
                    let range = match (input.min, input.max) {
                        (Some(lo), Some(hi)) => format!("{lo}–{hi}"),
                        (Some(lo), None) => format!("≥ {lo}"),
                        (None, Some(hi)) => format!("≤ {hi}"),
                        (None, None) => String::new(),
                    };
                    label_text.push_str(&format!("  {range}"));
                }
            }
            match &field.kind {
                FieldKind::Choice(choice) if !choice.is_dropdown() => {
                    if !field.label.is_empty() {
                        lines.push(Self::truncate_cells(
                            &format!("{pointer}{label_text}"),
                            col_width,
                            "…",
                        ));
                    }
                    for row in self.rows_of_field(index) {
                        let selected = self.focused && self.row == row;
                        if selected {
                            focus_start = lines.len();
                        }
                        let cursor = if selected { "❯ " } else { "  " };
                        if row == OMP19_OTHER_ROW {
                            let on =
                                self.other_chosen[index] && !self.other[index].trim().is_empty();
                            let glyph = if choice.multi {
                                if on {
                                    "☑"
                                } else {
                                    "☐"
                                }
                            } else if on {
                                "◉"
                            } else {
                                "○"
                            };
                            let editing = self.row == OMP19_OTHER_ROW;
                            let text_shown = if editing {
                                if self.other[index].is_empty() {
                                    format!(" {OTHER_PLACEHOLDER}")
                                } else {
                                    format!("{} ", self.other[index].replace('\n', " "))
                                }
                            } else if self.other[index].is_empty() {
                                OTHER_PLACEHOLDER.to_owned()
                            } else {
                                self.other[index].replace('\n', " ")
                            };
                            lines.push(Self::truncate_cells(
                                &format!("{cursor}{glyph} Other: {text_shown}"),
                                col_width,
                                "…",
                            ));
                        } else {
                            let opt_i = row as usize;
                            let checked = self.checked[index].contains(&opt_i);
                            let glyph = if choice.multi {
                                if checked {
                                    "☑"
                                } else {
                                    "☐"
                                }
                            } else if checked {
                                "◉"
                            } else {
                                "○"
                            };
                            let flat = choice.options[opt_i].label.replace('\n', " ");
                            lines.push(Self::truncate_cells(
                                &format!("{cursor}{glyph} {flat}"),
                                col_width,
                                "…",
                            ));
                        }
                        if selected {
                            focus_end = lines.len();
                        }
                    }
                }
                FieldKind::Choice(choice) => {
                    lines.push(Self::truncate_cells(
                        &format!("{pointer}{label_text}"),
                        col_width,
                        "…",
                    ));
                    let chosen = self.checked[index].first().copied().unwrap_or(0);
                    let counter = format!("  {}/{}", chosen + 1, choice.options.len());
                    let room = col_width.saturating_sub(8 + counter.len()).max(1);
                    let shown =
                        Self::truncate_cells(&one_line(&choice.options[chosen].label), room, "…");
                    lines.push(Self::truncate_cells(
                        &format!("  │ ‹ {shown} ›{counter}"),
                        col_width,
                        "…",
                    ));
                    focus_end = lines.len();
                }
                FieldKind::Text(input) => {
                    lines.push(Self::truncate_cells(
                        &format!("{pointer}{label_text}"),
                        col_width,
                        "…",
                    ));
                    if input.multiline {
                        let room = col_width.saturating_sub(4).max(1);
                        let wrap_w = col_width.saturating_sub(5).max(1);
                        let rows = Self::textarea_visual_rows(&self.text[index], wrap_w);
                        let caret_r = Self::caret_row_of(&rows, self.text_cursor[index]);
                        let shown = rows.len().max(4);
                        for r in 0..shown {
                            let mut content = rows
                                .get(r)
                                .map(|(_, _, part)| part.clone())
                                .unwrap_or_default();
                            if self.text[index].is_empty() && r == 0 {
                                let ph = &input.placeholder;
                                let ph_w = cells(ph);
                                if !ph.is_empty() && room >= ph_w + 2 {
                                    let gap = room - 1 - ph_w;
                                    content = format!("▏{}{ph}", " ".repeat(gap));
                                } else {
                                    content = "▏".to_owned();
                                }
                            } else if let Some((_, text_end, _)) = rows.get(r) {
                                if r == caret_r
                                    && self.focused
                                    && self.text_cursor[index] >= *text_end
                                {
                                    content.push('▏');
                                }
                            }
                            lines.push(Self::truncate_cells(
                                &format!("  │ {content}"),
                                col_width,
                                "…",
                            ));
                            if r == caret_r {
                                focus_end = lines.len();
                            }
                        }
                    } else {
                        let raw = if input.input_type == "password" {
                            "•".repeat(self.text[index].chars().count())
                        } else {
                            self.text[index].replace('\n', " ")
                        };
                        let shown = if raw.is_empty() {
                            format!(" {}", input.placeholder)
                        } else {
                            format!("{raw} ")
                        };
                        lines.push(Self::truncate_cells(
                            &format!("  │ {shown}"),
                            col_width,
                            "…",
                        ));
                        focus_end = lines.len();
                    }
                }
            }
            focus_end = focus_end.max(focus_start + 1);
        }
        lines.push(String::new());
        let submit_focused = self.active.is_none() && self.focused;
        if self.active.is_none() {
            focus_start = lines.len();
        }
        lines.push(Self::truncate_cells(
            if submit_focused {
                "❯ Submit"
            } else {
                "  Submit"
            },
            col_width,
            "…",
        ));
        if self.active.is_none() {
            focus_end = lines.len();
        }
        (lines, focus_start, focus_end)
    }

    fn render(&mut self) -> String {
        let inner = self.width.saturating_sub(4);
        let limit = ((self.terminal_rows as f64 * 0.7).floor() as usize)
            .saturating_sub(2)
            .max(1);
        let (mut lines, mut focus_start, mut focus_end) = self.build_column(inner);
        let overflow = lines.len() > limit;
        let col_w = if overflow {
            inner.saturating_sub(1)
        } else {
            inner
        };
        if overflow {
            let rebuilt = self.build_column(col_w);
            lines = rebuilt.0;
            focus_start = rebuilt.1;
            focus_end = rebuilt.2;
        }
        self.wrap_width = col_w.saturating_sub(5).max(1);
        let rows = lines.len().min(limit);
        let max_offset = lines.len().saturating_sub(rows);
        let offset = if focus_end <= rows {
            0
        } else if focus_end.saturating_sub(focus_start) <= 1 {
            focus_start.min(max_offset)
        } else {
            focus_end.saturating_sub(rows).min(max_offset)
        };
        let scrolls = lines.len() > rows;
        let thumb = if scrolls {
            ((rows * rows) / lines.len()).max(1)
        } else {
            0
        };
        let thumb_at = if scrolls {
            ((offset as f64 / max_offset.max(1) as f64) * (rows - thumb) as f64).round() as usize
        } else {
            0
        };
        let mut head = String::from("Ask");
        if let Some(progress) = self.progress() {
            head.push_str(&format!(" · {progress}"));
        }
        if let Some(secs) = self.countdown_secs {
            head.push_str(&format!(" ({secs}s)"));
        }
        let label = Self::truncate_cells(&format!(" {head} "), inner, "…");
        let fill = self.width.saturating_sub(3 + cells(&label));
        let mut out = vec![
            "❯ earlier transcript prompt".to_owned(),
            format!("╭─{label}{}╮", "─".repeat(fill)),
        ];
        for i in 0..rows {
            let line = lines.get(offset + i).map_or("", String::as_str);
            let body = if !scrolls {
                Self::pad_cells(line, inner)
            } else {
                let bar = if i >= thumb_at && i < thumb_at + thumb {
                    "█"
                } else {
                    "│"
                };
                format!("{}{bar}", Self::pad_cells(line, inner.saturating_sub(1)))
            };
            out.push(format!("│ {body} │"));
        }
        out.push(format!("╰{}╯", "─".repeat(self.width.saturating_sub(2))));
        out.push(if self.focused {
            "❯ ".to_owned()
        } else {
            "❯ half-written composer draft".to_owned()
        });
        out.join("\n")
    }
}

impl FormPane for Omp19Dialog {
    fn read_screen(&mut self) -> Result<String, ErrorBody> {
        if let Some((screen, remaining)) = self.stale.take() {
            if remaining > 1 {
                self.stale = Some((screen.clone(), remaining - 1));
            }
            return Ok(screen);
        }
        Ok(self.render())
    }

    fn send(&mut self, action: &Action) -> Result<(), ErrorBody> {
        match action {
            Action::Keys(keys) => {
                for key in keys {
                    self.press(key);
                }
            }
            Action::Text(text) => self.paste(text),
        }
        Ok(())
    }

    fn pause(&mut self) {}
}

fn answer_omp19(
    dialog: &mut Omp19Dialog,
    values: BTreeMap<String, AskFormValue>,
) -> Result<Vec<(String, Option<FormValue>)>, ErrorBody> {
    let form = dialog.form.clone();
    let planned = plan(&form, &values)?;
    drive(dialog, &form, &planned)?;
    let submitted = dialog.submitted.clone().expect("drive submitted");
    assert_eq!(submitted, planned.expected);
    Ok(submitted)
}

#[test]
fn omp19_owner_reproduction_status_and_modal_other() {
    let html = r#"<form>
<fieldset><legend>Status</legend>
<label><input type="radio" name="status" value="approved" checked> Approved</label>
<label><input type="radio" name="status" value="later"> Later</label>
</fieldset>
<fieldset><legend>Modal</legend>
<label><input type="radio" name="modal" value="now"> I'll add it now</label>
<label><input type="radio" name="modal" value="later" checked> Later</label>
</fieldset>
</form>"#;
    let mut dialog = Omp19Dialog::new(html);
    let screen = dialog.render();
    assert!(screen.contains("Ask · 2 of 2 answered"), "{screen}");
    assert_eq!(start_state(&screen, &dialog.form), Ok(0));
    let submitted = answer_omp19(
        &mut dialog,
        values(&[
            ("status", options(&["approved"])),
            (
                "modal",
                AskFormValue {
                    other: Some("Use a bottom sheet instead".into()),
                    ..AskFormValue::default()
                },
            ),
        ]),
    )
    .unwrap();
    assert_eq!(value(&submitted, "status"), txt("approved"));
    assert_eq!(
        value(&submitted, "modal"),
        txt("Use a bottom sheet instead")
    );
}

#[test]
fn omp19_field0_opens_on_non_zero_prechecked_option() {
    let html = r#"<form>
<fieldset><legend>Release</legend>
<label><input type="radio" name="release" value="now"> Ship now</label>
<label><input type="radio" name="release" value="canary"> Canary first</label>
<label><input type="radio" name="release" value="later" checked> Later (Recommended)</label>
</fieldset>
<fieldset><legend>Channel</legend>
<label><input type="radio" name="channel" value="stable"> Stable</label>
<label><input type="radio" name="channel" value="beta" checked> Beta</label>
</fieldset>
</form>"#;
    let mut dialog = Omp19Dialog::new(html);
    let screen = dialog.render();
    assert_eq!(start_state(&screen, &dialog.form), Ok(2));

    // A focus moved to another option of the first field (owner report
    // 2026-12-01: a click or a key in the terminal) starts the drive there,
    // and the form is still answered as asked.
    dialog.press("up");
    let moved_screen = dialog.render();
    assert_eq!(start_state(&moved_screen, &dialog.form), Ok(1));
    let submitted = answer_omp19(&mut dialog, values(&[("release", options(&["now"]))])).unwrap();
    assert_eq!(value(&submitted, "release"), txt("now"));
    assert_eq!(value(&submitted, "channel"), txt("beta"));

    // Fresh dialog: answer picking option 0 on field 0 and keeping default on field 1.
    let mut dialog = Omp19Dialog::new(html);
    let submitted = answer_omp19(&mut dialog, values(&[("release", options(&["now"]))])).unwrap();
    assert_eq!(value(&submitted, "release"), txt("now"));
    assert_eq!(value(&submitted, "channel"), txt("beta"));
    // Must not send an opening `up` that would displace focus off stop 2.
    assert_ne!(dialog.keys.first().map(String::as_str), Some("up"));
}

/// A moved focus is a start only when every option of the field is on screen
/// at its default: in a short pane a checkbox ticked below the fold would be
/// unticked by the drive. Refused, nothing sent, the tick kept.
#[test]
fn omp19_a_moved_focus_with_options_off_screen_is_refused() {
    let boxes: String = (0..12)
        .map(|i| {
            let checked = if i == 0 { " checked" } else { "" };
            format!(r#"<label><input type="checkbox" name="pick" value="c{i}"{checked}> Check {i}</label>"#)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let html = format!("<form><fieldset><legend>Checks</legend>\n{boxes}\n</fieldset></form>");
    let mut dialog = Omp19Dialog::new(&html);
    dialog.terminal_rows = 16;
    // Someone ticked Check 11 in the terminal, then went back up to Check 1.
    dialog.checked[0] = vec![0, 11];
    dialog.row = 1;
    let screen = dialog.render();
    assert!(
        !screen.contains("Check 11"),
        "Check 11 is below the fold:\n{screen}"
    );
    assert_eq!(
        start_state(&screen, &dialog.form),
        Err(NotAtStart::FocusNotFirst),
        "{screen}"
    );
    let form = dialog.form.clone();
    let planned = plan(&form, &BTreeMap::new()).unwrap();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(error.code, "ask_form_moved");
    assert!(dialog.keys.is_empty(), "nothing sent: {:?}", dialog.keys);
    assert_eq!(dialog.checked[0], vec![0, 11], "the tick is kept");
}

/// omp 19.2+ shows only the open field's options. When another field has
/// the same options and defaults, a focus on a non-opening option could be
/// in either field, so only the first field's opening stop is a start, and a
/// moved focus is refused with nothing sent.
#[test]
fn omp19_a_moved_focus_in_a_lookalike_field_is_refused() {
    let html = r#"<form>
<fieldset><legend>Deploy API?</legend>
<label><input type="radio" name="api" value="yes"> Yes</label>
<label><input type="radio" name="api" value="no" checked> No</label>
</fieldset>
<fieldset><legend>Deploy Worker?</legend>
<label><input type="radio" name="worker" value="yes"> Yes</label>
<label><input type="radio" name="worker" value="no" checked> No</label>
</fieldset>
</form>"#;
    let mut dialog = Omp19Dialog::new(html);
    assert_eq!(start_state(&dialog.render(), &dialog.form), Ok(1));
    // Focus on Yes in the second field: its rows read like the first field's.
    dialog.press("tab");
    dialog.press("up");
    let screen = dialog.render();
    assert_eq!(
        start_state(&screen, &dialog.form),
        Err(NotAtStart::FocusNotFirst),
        "{screen}"
    );
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("api", options(&["yes"]))])).unwrap();
    let sent_before = dialog.keys.len();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(error.code, "ask_form_moved");
    assert_eq!(
        dialog.keys.len(),
        sent_before,
        "nothing sent: {:?}",
        dialog.keys
    );
    assert_eq!(dialog.submitted, None);

    // Different defaults, but someone already changed the second field so it
    // reads like the first one untouched: Worker opens on Yes, No is selected
    // in the terminal, and the focus stays on Yes. Same labels: refused.
    let html = r#"<form>
<fieldset><legend>Deploy API?</legend>
<label><input type="radio" name="api" value="yes"> Yes</label>
<label><input type="radio" name="api" value="no" checked> No</label>
</fieldset>
<fieldset><legend>Deploy Worker?</legend>
<label><input type="radio" name="worker" value="yes" checked> Yes</label>
<label><input type="radio" name="worker" value="no"> No</label>
</fieldset>
</form>"#;
    let mut dialog = Omp19Dialog::new(html);
    dialog.press("tab");
    dialog.checked[1] = vec![1];
    let screen = dialog.render();
    assert_eq!(
        start_state(&screen, &dialog.form),
        Err(NotAtStart::FocusNotFirst),
        "{screen}"
    );
    let form = dialog.form.clone();
    let planned = plan(&form, &values(&[("api", options(&["yes"]))])).unwrap();
    let sent_before = dialog.keys.len();
    let error = drive(&mut dialog, &form, &planned).unwrap_err().body;
    assert_eq!(error.code, "ask_form_moved");
    assert_eq!(
        dialog.keys.len(),
        sent_before,
        "nothing sent: {:?}",
        dialog.keys
    );
    assert_eq!(
        dialog.checked[1],
        vec![1],
        "the second field keeps its change"
    );
}

#[test]
fn omp19_folded_unanswered_fields_and_identical_yes_no_fields() {
    let html = r#"<form>
<fieldset><legend>Deploy API?</legend>
<label><input type="radio" name="api" value="yes"> Yes</label>
<label><input type="radio" name="api" value="no"> No</label>
</fieldset>
<fieldset><legend>Deploy Worker?</legend>
<label><input type="radio" name="worker" value="yes"> Yes</label>
<label><input type="radio" name="worker" value="no"> No</label>
</fieldset>
<fieldset><legend>Run migrations?</legend>
<label><input type="radio" name="migrate" value="yes"> Yes</label>
<label><input type="radio" name="migrate" value="no"> No</label>
</fieldset>
</form>"#;
    let mut dialog = Omp19Dialog::new(html);
    let screen = dialog.render();
    assert!(screen.contains("│ ○ Deploy Worker?"), "{screen}");
    assert!(screen.contains("│ ○ Run migrations?"), "{screen}");
    assert_eq!(start_state(&screen, &dialog.form), Ok(0));

    let submitted = answer_omp19(
        &mut dialog,
        values(&[
            ("api", options(&["yes"])),
            ("worker", options(&["no"])),
            (
                "migrate",
                AskFormValue {
                    other: Some("Only dry-run".into()),
                    ..AskFormValue::default()
                },
            ),
        ]),
    )
    .unwrap();
    assert_eq!(value(&submitted, "api"), txt("yes"));
    assert_eq!(value(&submitted, "worker"), txt("no"));
    assert_eq!(value(&submitted, "migrate"), txt("Only dry-run"));
}

#[test]
fn omp19_every_control_type_including_disabled_unlabeled_select_and_textarea() {
    let html = r#"<form>
<fieldset><legend>Database</legend>
<label><input type="radio" name="db" value="x" disabled> Oracle</label>
<label><input type="radio" name="db" value="pg"> Postgres</label>
<label><input type="radio" name="db" value="my" checked> MySQL</label>
</fieldset>
<label>Tools <select multiple name="tools">
<option value="ci" selected>CI</option>
<option value="tf">Terraform</option>
<option value="nx" disabled>Nix</option>
<option value="bz">Bazel</option>
</select></label>
<select name="region">
<option value="us" disabled>US</option>
<option value="eu">EU</option>
<option value="ap" selected>AP</option>
</select>
<label>Very long field label that truncates in a narrow pane <input name="note" value="old" placeholder="enter note"></label>
<label>Secret <input type="password" name="pw" value="oldpw" placeholder="token"></label>
<label>Bio <textarea name="bio" rows="2" placeholder="Write bio">Line 1\nLine 2</textarea></label>
<label>Details <textarea name="details" rows="6" placeholder="Add details">Prefill</textarea></label>
</form>"#;
    let mut dialog = Omp19Dialog::new(html);
    dialog.width = 44;
    dialog.terminal_rows = 16; // Forces scrollbar (`█`/`│`) AND narrow-pane truncation!
    dialog.countdown_secs = Some(30);
    let screen = dialog.render();
    assert_eq!(start_state(&screen, &dialog.form), Ok(1));

    let submitted = answer_omp19(
        &mut dialog,
        values(&[
            ("db", options(&["pg"])),
            ("tools", options(&["tf", "bz"])),
            ("region", options(&["eu"])),
            ("note", text("fresh note")),
            ("pw", text("s3cr3t")),
            ("bio", text("Alpha\nBeta")),
            ("details", text("One\nTwo\nThree")),
        ]),
    )
    .unwrap();
    assert_eq!(value(&submitted, "db"), txt("pg"));
    assert_eq!(
        value(&submitted, "tools"),
        Some(FormValue::List(vec!["tf".into(), "bz".into()]))
    );
    assert_eq!(value(&submitted, "region"), txt("eu"));
    assert_eq!(value(&submitted, "note"), txt("fresh note"));
    assert_eq!(value(&submitted, "pw"), txt("s3cr3t"));
    assert_eq!(value(&submitted, "bio"), txt("Alpha\nBeta"));
    assert_eq!(value(&submitted, "details"), txt("One\nTwo\nThree"));
}

#[test]
fn omp19_safety_invariants_refuse_modified_or_unfocused_form() {
    let html = r#"<form>
<fieldset><legend>Status</legend>
<label><input type="radio" name="status" value="approved" checked> Approved</label>
<label><input type="radio" name="status" value="later"> Later</label>
</fieldset>
<fieldset><legend>Modal</legend>
<label><input type="radio" name="modal" value="now"> I'll add it now</label>
<label><input type="radio" name="modal" value="later"> Later</label>
</fieldset>
</form>"#;

    // 1. Composer holds a draft (`focused = false`): refused with NoFocus, zero keys sent.
    let mut unfocused = Omp19Dialog::new(html);
    unfocused.focused = false;
    let screen = unfocused.render();
    assert_eq!(
        start_state(&screen, &unfocused.form),
        Err(NotAtStart::NoFocus)
    );
    let form = unfocused.form.clone();
    let planned = plan(&form, &values(&[("modal", options(&["now"]))])).unwrap();
    let err = drive(&mut unfocused, &form, &planned).unwrap_err();
    assert_eq!(err.moved, Some(Moved::NotAtStart(NotAtStart::NoFocus)));
    assert!(unfocused.keys.is_empty());

    // 2. User already answered folded field 1 and tabbed back to field 0: header shows `2 of 2`.
    let mut answered_other = Omp19Dialog::new(html);
    answered_other.press("tab");
    answered_other.press("space");
    answered_other.press("shift+tab");
    answered_other.keys.clear();
    let screen = answered_other.render();
    assert!(screen.contains("2 of 2 answered"), "{screen}");
    assert_eq!(
        start_state(&screen, &answered_other.form),
        Err(NotAtStart::OptionsChanged)
    );

    // 3. User typed into field 0's Other and moved focus back to option 0.
    let mut typed = Omp19Dialog::new(html);
    typed.press("down");
    typed.press("down");
    typed.paste("custom");
    typed.press("up");
    typed.press("up");
    let screen = typed.render();
    assert_eq!(
        start_state(&screen, &typed.form),
        Err(NotAtStart::OptionsChanged)
    );

    // 4. User tabbed onto field 1.
    let mut on_second = Omp19Dialog::new(html);
    on_second.press("tab");
    let screen = on_second.render();
    assert_eq!(
        start_state(&screen, &on_second.form),
        Err(NotAtStart::OptionsChanged)
    );
}

#[test]
fn omp19_seeded_property_fuzz_250_forms() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn range(&mut self, lo: usize, hi: usize) -> usize {
            lo + (self.next() as usize % (hi - lo + 1))
        }
        fn coin(&mut self) -> bool {
            self.next() & 1 == 1
        }
    }

    let mut rng = Rng(0x0019_0201_FEED_FACE);
    for case in 0..250 {
        let field_count = rng.range(1, 5);
        let mut html = String::from("<form>");
        let mut target_values: BTreeMap<String, AskFormValue> = BTreeMap::new();
        let repeated_labels = rng.coin();

        for f in 0..field_count {
            let name = format!("f{f}");
            // Textareas cannot be edited when they are field 0 (`plan` refuses them).
            let kind = if f == 0 {
                rng.range(0, 4)
            } else {
                rng.range(0, 5)
            };
            match kind {
                // Radio group
                0 => {
                    let n_opts = rng.range(2, 4);
                    let disabled_idx = if n_opts >= 3 && rng.coin() {
                        Some(rng.range(0, n_opts - 1))
                    } else {
                        None
                    };
                    let enabled: Vec<usize> =
                        (0..n_opts).filter(|&i| disabled_idx != Some(i)).collect();
                    let checked_idx = if rng.coin() {
                        Some(enabled[rng.range(0, enabled.len() - 1)])
                    } else {
                        None
                    };
                    html.push_str(&format!("<fieldset><legend>Question {f}</legend>"));
                    for i in 0..n_opts {
                        let label = if repeated_labels {
                            format!("Choice {i}")
                        } else {
                            format!("F{f} Option {i}")
                        };
                        let dis = if disabled_idx == Some(i) {
                            " disabled"
                        } else {
                            ""
                        };
                        let chk = if checked_idx == Some(i) {
                            " checked"
                        } else {
                            ""
                        };
                        html.push_str(&format!(
                            r#"<label><input type="radio" name="{name}" value="v{i}"{chk}{dis}> {label}</label>"#
                        ));
                    }
                    html.push_str("</fieldset>");
                    match rng.range(0, 2) {
                        0 if checked_idx.is_some() => { /* omit: keep default */ }
                        1 => {
                            target_values.insert(
                                name,
                                AskFormValue {
                                    other: Some(format!("custom {case}-{f}")),
                                    ..AskFormValue::default()
                                },
                            );
                        }
                        _ => {
                            let pick = enabled[rng.range(0, enabled.len() - 1)];
                            target_values.insert(name, options(&[&format!("v{pick}")]));
                        }
                    }
                }
                // Checkbox group (or labeled <select multiple>)
                1 => {
                    let as_select = rng.coin();
                    let n_opts = rng.range(2, 4);
                    let disabled_idx = if n_opts >= 3 && rng.coin() {
                        Some(rng.range(0, n_opts - 1))
                    } else {
                        None
                    };
                    let enabled: Vec<usize> =
                        (0..n_opts).filter(|&i| disabled_idx != Some(i)).collect();
                    if as_select {
                        html.push_str(&format!(
                            r#"<label>Multi {f} <select multiple name="{name}">"#
                        ));
                        for i in 0..n_opts {
                            let dis = if disabled_idx == Some(i) {
                                " disabled"
                            } else {
                                ""
                            };
                            let sel = if disabled_idx != Some(i) && rng.coin() {
                                " selected"
                            } else {
                                ""
                            };
                            html.push_str(&format!(
                                r#"<option value="m{i}"{sel}{dis}>Item {i}</option>"#
                            ));
                        }
                        html.push_str("</select></label>");
                    } else {
                        html.push_str(&format!("<fieldset><legend>Checks {f}</legend>"));
                        for i in 0..n_opts {
                            let dis = if disabled_idx == Some(i) {
                                " disabled"
                            } else {
                                ""
                            };
                            let chk = if disabled_idx != Some(i) && rng.coin() {
                                " checked"
                            } else {
                                ""
                            };
                            html.push_str(&format!(
                                r#"<label><input type="checkbox" name="{name}" value="m{i}"{chk}{dis}> Check {i}</label>"#
                            ));
                        }
                        html.push_str("</fieldset>");
                    }
                    let mut chosen: Vec<String> = enabled
                        .iter()
                        .filter(|_| rng.coin())
                        .map(|&i| format!("m{i}"))
                        .collect();
                    let other_val = if !as_select && rng.coin() {
                        Some(format!("extra-{f}"))
                    } else {
                        None
                    };
                    if chosen.is_empty() && other_val.is_none() {
                        chosen.push(format!("m{}", enabled[0]));
                    }
                    target_values.insert(
                        name,
                        AskFormValue {
                            options: Some(chosen),
                            other: other_val,
                            ..AskFormValue::default()
                        },
                    );
                }
                // Single <select> dropdown (labeled or unlabeled)
                2 => {
                    let unlabeled = rng.coin();
                    let n_opts = rng.range(2, 5);
                    let disabled_idx = if n_opts >= 3 && rng.coin() {
                        Some(rng.range(0, n_opts - 1))
                    } else {
                        None
                    };
                    let enabled: Vec<usize> =
                        (0..n_opts).filter(|&i| disabled_idx != Some(i)).collect();
                    let selected_idx = enabled[rng.range(0, enabled.len() - 1)];
                    if !unlabeled {
                        html.push_str(&format!("<label>Select {f} "));
                    }
                    html.push_str(&format!(r#"<select name="{name}">"#));
                    for i in 0..n_opts {
                        let dis = if disabled_idx == Some(i) {
                            " disabled"
                        } else {
                            ""
                        };
                        let sel = if i == selected_idx { " selected" } else { "" };
                        html.push_str(&format!(
                            r#"<option value="s{i}"{sel}{dis}>Opt {i}</option>"#
                        ));
                    }
                    html.push_str("</select>");
                    if !unlabeled {
                        html.push_str("</label>");
                    }
                    let pick = enabled[rng.range(0, enabled.len() - 1)];
                    target_values.insert(name, options(&[&format!("s{pick}")]));
                }
                // Single-line text / password / number
                3 | 4 => {
                    let input_type = match rng.range(0, 2) {
                        0 => "text",
                        1 => "password",
                        _ => "number",
                    };
                    let prefill = if rng.coin() {
                        if input_type == "number" {
                            "12"
                        } else {
                            "old"
                        }
                    } else {
                        ""
                    };
                    let placeholder = if rng.coin() { "type here" } else { "" };
                    let label = if rng.coin() {
                        format!("Field {f} with a longer label for truncation checks")
                    } else {
                        format!("Input {f}")
                    };
                    html.push_str(&format!(
                        r#"<label>{label} <input type="{input_type}" name="{name}" value="{prefill}" placeholder="{placeholder}"></label>"#
                    ));
                    let new_val = if input_type == "number" {
                        format!("{}", rng.range(1, 999))
                    } else if rng.coin() {
                        String::new()
                    } else {
                        format!("val-{case}-{f}")
                    };
                    target_values.insert(name, text(&new_val));
                }
                // Multi-line <textarea> (only when f > 0)
                _ => {
                    let rows_attr = rng.range(2, 6);
                    let prefill = match rng.range(0, 2) {
                        0 => "",
                        1 => "single prefill",
                        _ => "first line\nsecond line",
                    };
                    let placeholder = if rng.coin() { "notes" } else { "" };
                    html.push_str(&format!(
                        r#"<label>Area {f} <textarea name="{name}" rows="{rows_attr}" placeholder="{placeholder}">{prefill}</textarea></label>"#
                    ));
                    if rng.coin() {
                        // Edit textarea
                        let new_text = match rng.range(0, 2) {
                            0 => String::new(),
                            1 => format!("line A {case}"),
                            _ => format!("line 1 {case}\nline 2 {f}"),
                        };
                        target_values.insert(name, text(&new_text));
                    }
                    // else omit: Target::Keep
                }
            }
        }
        html.push_str("</form>");

        let mut dialog = Omp19Dialog::new(&html);
        dialog.width = rng.range(36, 100);
        dialog.terminal_rows = rng.range(18, 40);
        if rng.coin() {
            dialog.countdown_secs = Some(rng.range(5, 60));
        }
        dialog.redraw_lag = rng.range(0, 2);

        let screen = dialog.render();
        let form = dialog.form.clone();
        let all_stops = stops(&form);
        let expected_start = match all_stops[0].field() {
            Some(f0) => {
                let f0_end = all_stops
                    .iter()
                    .take_while(|s| s.field() == Some(f0))
                    .count();
                match form.fields[f0].choice() {
                    Some(choice) if !choice.is_dropdown() => {
                        let checked = choice.initial_checked();
                        (0..f0_end)
                            .find(|&idx| {
                                matches!(all_stops[idx], Stop::Option { option, .. } if checked.contains(&option))
                            })
                            .unwrap_or(0)
                    }
                    _ => 0,
                }
            }
            None => 0,
        };
        assert_eq!(
            start_state(&screen, &form),
            Ok(expected_start),
            "case {case} start_state failed (width={}, rows={}):\n{html}\n{screen}",
            dialog.width,
            dialog.terminal_rows
        );
        let planned = plan(&form, &target_values)
            .unwrap_or_else(|e| panic!("case {case} plan failed: {e:?}\n{html}"));
        drive(&mut dialog, &form, &planned).unwrap_or_else(|e| {
            let rendered = dialog.render();
            panic!(
                "case {case} drive failed: {e:?}\nwidth={} rows={} lag={}\nhtml={html}\nkeys={:?}\nscreen:\n{rendered}",
                dialog.width,
                dialog.terminal_rows,
                dialog.redraw_lag,
                dialog.keys,
            )
        });
        assert_eq!(
            dialog.submitted.as_ref(),
            Some(&planned.expected),
            "case {case} submission mismatch\n{html}"
        );
    }
}
