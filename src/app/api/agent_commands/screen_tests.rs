use super::*;

const GHOST: &str = "\x1b[38;5;246m";
const TYPED: &str = "\x1b[38;5;254m";
const RULE: &str = "────────────────────────────────────────";

fn screen(rows: &[&str], cursor: Option<(u16, u16)>) -> Screen {
    Screen::new(&InputFrame {
        ansi: rows.join("\n"),
        cursor,
    })
}

/// omp in its `claude` shape with `printed` above an empty input line.
fn claude(printed: &[&str]) -> Screen {
    let mut rows = printed.to_vec();
    rows.extend(["", RULE, "❯ ", RULE, " π Small One"]);
    let y = u16::try_from(printed.len() + 2).unwrap();
    screen(&rows, Some((2, y)))
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// Shows each screen from its time on, and looks every 100 ms.
fn watch(
    command: &str,
    before: &Screen,
    frames: &[(u64, Screen)],
    recorded: impl Fn(u64) -> Option<bool>,
) -> Outcome {
    let mut watch = Watch::new(before, command);
    for now in (0..5000).step_by(100) {
        let shown = frames.iter().rev().find(|(from, _)| *from <= now);
        let shown = shown.map_or(before, |(_, screen)| screen);
        if let Some(outcome) = watch.step(shown, ms(now), recorded(now)) {
            return outcome;
        }
    }
    watch.finish()
}

fn done(output: &str) -> Outcome {
    Outcome::Done(Some(output.to_owned()))
}

#[test]
fn a_draft_is_seen_in_every_input_shape_and_a_guess_is_none() {
    // (rows before the input text, text column, rows after it)
    let shapes: [(&[&str], &str, &[&str]); 5] = [
        (&[" π > Small One > ~/work ──"], "╰─ ", &[]),
        (&[RULE], "❯ ", &[RULE, " π Small One"]),
        (&["", ""], "▎ ", &["", " π Small One"]),
        (&["", ""], "▐ ", &["", " π Small One"]),
        (&[RULE], "", &[RULE, " π Small One"]),
    ];
    for (above, mark, below) in shapes {
        let x = u16::try_from(mark.chars().count()).unwrap();
        let y = u16::try_from(above.len()).unwrap();
        let input = |text: &str, x: u16| {
            let line = format!("{mark}{text}");
            let mut rows = above.to_vec();
            rows.push(&line);
            rows.extend(below);
            screen(&rows, Some((x, y))).input()
        };
        assert_eq!(input("", x), Input::Empty, "{mark:?} empty");
        assert_eq!(
            input(&format!("{GHOST}Answer from small-1\x1b[39m"), x),
            Input::Empty,
            "{mark:?} guess"
        );
        assert_eq!(
            input(&format!("{TYPED}hello you\x1b[39m"), x + 9),
            Input::Draft,
            "{mark:?} cursor behind the draft"
        );
        assert_eq!(
            input(&format!("{TYPED}hello you\x1b[39m"), x),
            Input::Draft,
            "{mark:?} cursor before the draft"
        );
    }
}

#[test]
fn a_draft_of_several_lines_is_seen_from_its_empty_line() {
    let boxed = ["╭─ π ───", "│  line one", "╰─ "];
    assert_eq!(screen(&boxed, Some((3, 2))).input(), Input::Draft);
    let ruled = [RULE, "❯ ", "  line two", RULE];
    assert_eq!(screen(&ruled, Some((2, 1))).input(), Input::Draft);
}

#[test]
fn a_window_in_place_of_the_input_line_is_not_free() {
    let rows = [
        "╭─ Switch model ─╮",
        "│ ❯ small-1      │",
        "╰────────────────╯",
    ];
    assert_eq!(screen(&rows, None).input(), Input::Absent);
    assert_eq!(screen(&rows, Some((1, 1))).input(), Input::Absent);
}

#[test]
fn output_is_what_the_command_printed_without_frames() {
    let old = [" Answer from small-1 word"];
    let before = claude(&old);
    let after = claude(&[
        old[0],
        "",
        " /jobs",
        "",
        "╭─ Background Jobs ──────╮",
        "│ Running: 0             │",
        "│ No async jobs yet.     │",
        "│ ⎋ to close             │",
        "╰────────────────────────╯",
    ]);
    assert_eq!(
        watch("/jobs", &before, &[(300, after)], |_| None),
        done("Background Jobs\nRunning: 0\nNo async jobs yet.")
    );
}

#[test]
fn the_sessions_title_beside_the_output_is_left_out() {
    let status = " π > Small One > ~/work ──";
    let before = screen(&[" Answer", "", status, "╰─ "], Some((3, 3)));
    let title = format!("{:97}Bakery websi…", "");
    let after = screen(
        &[
            " Answer",
            "",
            " Session renamed to \"Bakery website\".",
            "",
            &title,
            status,
            "╰─ ",
        ],
        Some((3, 6)),
    );
    assert_eq!(
        watch("/rename Bakery website", &before, &[(200, after)], |_| None),
        done("Session renamed to \"Bakery website\".")
    );
}

#[test]
fn a_model_change_while_omp_writes_does_not_return_the_answer() {
    let working = "  ⎋ Working…";
    let before = claude(&[" Answer from big-1 word", "", working]);
    let frames: Vec<(u64, Screen)> = (1..50)
        .map(|step| {
            let answer = format!(" Answer from big-1 word{}", " word".repeat(step));
            let mut rows = vec![answer.as_str(), ""];
            if step >= 3 {
                rows.extend([" Session-only model: pretend/small-1.", ""]);
            }
            rows.push(working);
            (u64::try_from(step).unwrap() * 100, claude(&rows))
        })
        .collect();
    assert_eq!(
        watch("/model pretend/small-1", &before, &frames, |now| Some(
            now >= 300
        )),
        done("Session-only model: pretend/small-1.")
    );
}

#[test]
fn a_command_that_starts_an_answer_is_sent_not_done() {
    let before = claude(&[" Answer"]);
    let after = claude(&[" Answer", "", " Reading the changes", "", "  ⎋ Working…"]);
    assert_eq!(
        watch("/review", &before, &[(300, after)], |_| None),
        Outcome::Sent
    );
}

#[test]
fn a_window_that_stays_is_a_window_and_a_flicker_is_not() {
    let before = claude(&[" Answer"]);
    let menu = || screen(&["╭─ Context ─╮", "│ 2% used   │", "╰───────────╯"], None);
    assert_eq!(
        watch("/context", &before, &[(200, menu())], |_| None),
        Outcome::Window
    );
    let after = claude(&[" Answer", "", " Thinking set to low."]);
    assert_eq!(
        watch(
            "/effort low",
            &before,
            &[(200, menu()), (500, after)],
            |now| Some(now >= 500)
        ),
        done("Thinking set to low.")
    );
}

#[test]
fn a_recorded_model_change_is_done_without_any_text() {
    let before = claude(&[" Answer"]);
    let recorded = watch("/model a/b", &before, &[], |now| Some(now >= 300));
    assert_eq!(recorded, Outcome::Done(None));
    let silent = watch("/model a/b", &before, &[], |_| Some(false));
    assert_eq!(silent, Outcome::Sent);
}
