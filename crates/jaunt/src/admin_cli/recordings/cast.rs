use std::io::{self, Write};
use std::time::Duration;

use serde_json::Value;

use super::filter::TerminalFilter;

pub const MAX_LINE_BYTES: usize = 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_SECS: f64 = 10_000_000.0;
pub const RESTORE: &str = "\u{1b}[0m\u{1b}[?25h\r\n";
const MIN_PAUSE: Duration = Duration::from_millis(10);
const FLUSH_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paced {
    Elapsed,
    Interrupted,
}

pub trait Pacer {
    fn pause(&mut self, gap: Duration) -> Paced;
    fn interrupted(&mut self) -> bool;
}

#[derive(Debug, Clone, Copy)]
pub struct Pace {
    pub speed: f64,
    pub idle_limit: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Played {
    Finished,
    Interrupted,
}

#[derive(Debug, thiserror::Error)]
pub enum CastError {
    #[error("the recording does not start with an asciicast version 2 header")]
    Header,
    #[error("line {line} of the recording is longer than 1 MiB")]
    LongLine { line: usize },
    #[error("line {line} of the recording is not an event of the form [time, type, text]")]
    Event { line: usize },
    #[error(
        "line {line} of the recording has a time that is not a number from 0 to 10000000 seconds"
    )]
    Time { line: usize },
    #[error("the recording is cut off in the middle of line {line}")]
    Cut { line: usize },
    #[error("cannot write to the terminal: {0}")]
    Write(io::Error),
}

struct Line<'a> {
    number: usize,
    text: &'a [u8],
    terminated: bool,
}

struct Lines<'a> {
    rest: &'a [u8],
    number: usize,
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        self.number += 1;
        let (text, terminated) = match self.rest.iter().position(|byte| *byte == b'\n') {
            Some(at) => {
                let text = &self.rest[..at];
                self.rest = &self.rest[at + 1..];
                (text, true)
            }
            None => {
                let text = self.rest;
                self.rest = &[];
                (text, false)
            }
        };
        Some(Line {
            number: self.number,
            text: text.strip_suffix(b"\r").unwrap_or(text),
            terminated,
        })
    }
}

enum Kind {
    Output(String),
    Input,
    Other,
}

struct Event {
    time: f64,
    kind: Kind,
}

struct Restoring<'a> {
    out: &'a mut dyn Write,
    restored: bool,
}

impl Restoring<'_> {
    fn restore(&mut self) -> io::Result<()> {
        self.restored = true;
        self.out
            .write_all(RESTORE.as_bytes())
            .and_then(|()| self.out.flush())
    }
}

impl Write for Restoring<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.out.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl Drop for Restoring<'_> {
    fn drop(&mut self) {
        if !self.restored {
            drop(self.restore());
        }
    }
}

pub fn play_through(
    cast: &[u8],
    pace: Pace,
    out: &mut dyn Write,
    pacer: &mut dyn Pacer,
    filter: &mut TerminalFilter,
) -> Result<Played, CastError> {
    let mut guarded = Restoring {
        out,
        restored: false,
    };
    let played = replay(cast, pace, &mut guarded, pacer, filter);
    let restored = guarded.restore();
    match (played, restored) {
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(CastError::Write(err)),
        (Ok(played), Ok(())) => Ok(played),
    }
}

fn replay(
    cast: &[u8],
    pace: Pace,
    out: &mut dyn Write,
    pacer: &mut dyn Pacer,
    filter: &mut TerminalFilter,
) -> Result<Played, CastError> {
    let mut lines = Lines {
        rest: cast,
        number: 0,
    }
    .filter(|line| !line.text.is_empty());
    check_header(lines.next())?;
    let mut screen = String::new();
    let mut last = 0.0_f64;
    let mut owed = Duration::ZERO;
    for line in lines {
        let event = match parse_event(&line) {
            Ok(event) => event,
            Err(err) => {
                show(out, &mut screen)?;
                return Err(err);
            }
        };
        if pacer.interrupted() {
            show(out, &mut screen)?;
            return Ok(Played::Interrupted);
        }
        if matches!(event.kind, Kind::Input) {
            continue;
        }
        let at = event.time.max(last);
        owed = owed
            .saturating_add(pause_for(at - last, pace))
            .min(pace.idle_limit);
        last = at;
        if owed >= MIN_PAUSE {
            show(out, &mut screen)?;
            if pacer.pause(owed) == Paced::Interrupted {
                return Ok(Played::Interrupted);
            }
            owed = Duration::ZERO;
        }
        if let Kind::Output(text) = &event.kind {
            filter.push(text, &mut screen);
            if screen.len() >= FLUSH_BYTES {
                show(out, &mut screen)?;
            }
        }
    }
    filter.finish();
    show(out, &mut screen)?;
    Ok(Played::Finished)
}

fn show(out: &mut dyn Write, screen: &mut String) -> Result<(), CastError> {
    if screen.is_empty() {
        return Ok(());
    }
    out.write_all(screen.as_bytes())
        .and_then(|()| out.flush())
        .map_err(CastError::Write)?;
    screen.clear();
    Ok(())
}

fn pause_for(gap: f64, pace: Pace) -> Duration {
    Duration::try_from_secs_f64(gap / pace.speed)
        .unwrap_or(pace.idle_limit)
        .min(pace.idle_limit)
}

fn check_header(line: Option<Line<'_>>) -> Result<(), CastError> {
    let line = line.ok_or(CastError::Header)?;
    if line.text.len() > MAX_HEADER_BYTES {
        return Err(CastError::Header);
    }
    let header: Value = serde_json::from_slice(line.text).map_err(|_| CastError::Header)?;
    let version = header
        .as_object()
        .and_then(|fields| fields.get("version"))
        .and_then(Value::as_f64);
    if version == Some(2.0) {
        Ok(())
    } else {
        Err(CastError::Header)
    }
}

fn parse_event(line: &Line<'_>) -> Result<Event, CastError> {
    let malformed = || {
        if line.terminated {
            CastError::Event { line: line.number }
        } else {
            CastError::Cut { line: line.number }
        }
    };
    if line.text.len() > MAX_LINE_BYTES {
        return Err(CastError::LongLine { line: line.number });
    }
    let value: Value = serde_json::from_slice(line.text).map_err(|_| malformed())?;
    let Some([time, code, text, ..]) = value.as_array().map(Vec::as_slice) else {
        return Err(malformed());
    };
    let time = time.as_f64().ok_or_else(malformed)?;
    if !time.is_finite() || !(0.0..=MAX_EVENT_SECS).contains(&time) {
        return Err(CastError::Time { line: line.number });
    }
    let kind = match (code.as_str(), text.as_str()) {
        (Some("o"), Some(text)) => Kind::Output(text.to_owned()),
        (Some("o") | None, _) => return Err(malformed()),
        (Some("i"), _) => Kind::Input,
        (Some(_), _) => Kind::Other,
    };
    Ok(Event { time, kind })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        CastError, MAX_LINE_BYTES, Pace, Paced, Pacer, Played, RESTORE, TerminalFilter,
        play_through,
    };

    fn play(
        cast: &[u8],
        pace: Pace,
        out: &mut dyn std::io::Write,
        pacer: &mut dyn Pacer,
    ) -> Result<Played, CastError> {
        play_through(cast, pace, out, pacer, &mut TerminalFilter::new())
    }

    const HEADER: &str = "{\"version\":2,\"width\":80,\"height\":24}\n";

    struct Script {
        pauses: Vec<Duration>,
        stop_at: Option<usize>,
        events: usize,
        stop_after_events: Option<usize>,
    }

    impl Pacer for Script {
        fn pause(&mut self, gap: Duration) -> Paced {
            self.pauses.push(gap);
            if self.stop_at == Some(self.pauses.len()) {
                Paced::Interrupted
            } else {
                Paced::Elapsed
            }
        }

        fn interrupted(&mut self) -> bool {
            self.events += 1;
            self.stop_after_events
                .is_some_and(|after| self.events > after)
        }
    }

    fn script(stop_at: Option<usize>) -> Script {
        Script {
            pauses: Vec::new(),
            stop_at,
            events: 0,
            stop_after_events: None,
        }
    }

    fn normal() -> Pace {
        Pace {
            speed: 1.0,
            idle_limit: Duration::from_secs(2),
        }
    }

    fn run(
        cast: &str,
        pace: Pace,
        stop_at: Option<usize>,
    ) -> (Result<Played, CastError>, String, Vec<Duration>) {
        let mut script = script(stop_at);
        let mut out = Vec::new();
        let result = play(cast.as_bytes(), pace, &mut out, &mut script);
        (result, String::from_utf8(out).unwrap(), script.pauses)
    }

    #[test]
    fn output_is_filtered_input_hidden_and_the_terminal_restored_at_the_end() {
        let cast = format!(
            "{HEADER}[0.0, \"o\", \"hi \\u001b]0;owned\\u0007\\u001b[1mbold\"]\n[0.5, \"i\", \"secret\"]\n[0.6, \"r\", \"100x30\"]\n[0.7, \"m\", \"marker\"]\n[0.8, \"o\", \"\\r\\n\\u001b[?1049h\"]\n"
        );
        let (result, out, _) = run(&cast, normal(), None);
        assert_eq!(result.unwrap(), Played::Finished);
        assert_eq!(out, format!("hi \u{1b}[1mbold\r\n{RESTORE}"));
    }

    #[test]
    fn resizes_input_and_unknown_events_never_stop_playback() {
        let cast = format!(
            "{HEADER}[0, \"o\", \"a\"]\n[0.5, \"r\", \"65535x24\"]\n[0, \"r\", \"0x0\"]\n[0, \"r\", \"wide\"]\n[0, \"r\", 7]\n[0, \"x\", 0]\n[0, \"i\", null]\n[0.6, \"o\", \"b\"]\n"
        );
        let (result, out, _) = run(&cast, normal(), None);
        assert_eq!(result.unwrap(), Played::Finished);
        assert_eq!(out, format!("ab{RESTORE}"));
    }

    #[test]
    fn a_sequence_split_between_two_events_is_put_together() {
        let cast = format!(
            "{HEADER}[0, \"o\", \"x\\u001b[3\"]\n[0, \"o\", \"1mred\\u001b]0;ti\"]\n[0, \"o\", \"tle\\u0007z\"]\n"
        );
        let (result, out, _) = run(&cast, normal(), None);
        assert_eq!(result.unwrap(), Played::Finished);
        assert_eq!(out, format!("x\u{1b}[31mredz{RESTORE}"));
    }

    #[test]
    fn output_hidden_by_an_unterminated_string_is_reported_after_playback() {
        let notice_after = |cast: &str| {
            let mut filter = TerminalFilter::new();
            let mut out = Vec::new();
            let mut pacer = script(None);
            let result = play_through(cast.as_bytes(), normal(), &mut out, &mut pacer, &mut filter);
            assert_eq!(result.unwrap(), Played::Finished);
            (String::from_utf8(out).unwrap(), filter.notice())
        };
        let hidden = format!(
            "{HEADER}[0, \"o\", \"A\\u001b]0;t\"]\n[1, \"o\", \"{}\"]\n",
            "secret ".repeat(100 * 1024 / 7)
        );
        let (out, notice) = notice_after(&hidden);
        assert_eq!(out, format!("A{RESTORE}"));
        let notice = notice.unwrap();
        assert!(
            notice.contains("an unterminated control string hid the last"),
            "{notice}"
        );
        assert!(notice.contains("recordings download"), "{notice}");
        assert!(
            !notice.contains("secret") && !notice.contains('\u{1b}'),
            "{notice}"
        );
        let quiet = format!(
            "{HEADER}[0, \"o\", \"\\u001b]0;title\\u0007\\u001b[6n\\u001b[?1049hA\\u001b[1\"]\n"
        );
        let (out, notice) = notice_after(&quiet);
        assert_eq!(out, format!("A{RESTORE}"));
        assert_eq!(notice, None);
    }

    #[test]
    fn a_panic_during_playback_still_restores_the_terminal() {
        struct Exploding;
        impl Pacer for Exploding {
            fn pause(&mut self, _gap: Duration) -> Paced {
                panic!("pacer failed");
            }
            fn interrupted(&mut self) -> bool {
                false
            }
        }
        let cast = format!("{HEADER}[0, \"o\", \"a\"]\n[1, \"o\", \"b\"]\n");
        let mut out = Vec::new();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            play(cast.as_bytes(), normal(), &mut out, &mut Exploding)
        }));
        assert!(outcome.is_err());
        assert_eq!(String::from_utf8(out).unwrap(), format!("a{RESTORE}"));
    }

    #[test]
    fn every_pause_is_scaled_by_the_speed_and_capped_by_the_idle_limit() {
        let cast = format!(
            "{HEADER}[1.0, \"o\", \"a\"]\n[1.0078125, \"o\", \"b\"]\n[1.03125, \"o\", \"c\"]\n[600.0, \"o\", \"d\"]\n[601.0, \"o\", \"e\"]\n"
        );
        let (_, out, pauses) = run(
            &cast,
            Pace {
                speed: 2.0,
                idle_limit: Duration::from_secs(3),
            },
            None,
        );
        assert_eq!(out, format!("abcde{RESTORE}"));
        assert_eq!(
            pauses,
            [
                Duration::from_millis(500),
                Duration::from_micros(15_625),
                Duration::from_secs(3),
                Duration::from_millis(500),
            ]
        );
        let (_, _, none) = run(
            &cast,
            Pace {
                speed: 1.0,
                idle_limit: Duration::ZERO,
            },
            None,
        );
        assert!(none.is_empty());
    }

    #[test]
    fn times_are_checked_and_a_time_going_back_is_clamped() {
        let back =
            format!("{HEADER}[5.0, \"o\", \"a\"]\n[1.0, \"o\", \"b\"]\n[5.5, \"o\", \"c\"]\n");
        let (result, out, pauses) = run(&back, normal(), None);
        assert_eq!(result.unwrap(), Played::Finished);
        assert_eq!(out, format!("abc{RESTORE}"));
        assert_eq!(pauses, [Duration::from_secs(2), Duration::from_millis(500)]);
        for (time, line) in [
            ("NaN", 3),
            ("-1.0", 3),
            ("1e300", 3),
            ("1e400", 3),
            ("\"5\"", 3),
        ] {
            let cast = format!("{HEADER}[0.0, \"o\", \"a\"]\n[{time}, \"o\", \"b\"]\n");
            let (result, out, pauses) = run(&cast, normal(), None);
            let err = result.unwrap_err();
            assert!(
                matches!(err, CastError::Time { line: at } | CastError::Event { line: at } if at == line),
                "{time}: {err}"
            );
            assert_eq!(out, format!("a{RESTORE}"), "{time}");
            assert!(pauses.iter().all(|pause| *pause <= Duration::from_secs(2)));
        }
    }

    #[test]
    fn a_malformed_header_stops_before_anything_is_shown() {
        for cast in [
            "",
            "\n\n",
            "{\"version\":1}\n[0.0, \"o\", \"a\"]\n",
            "[0.0, \"o\", \"a\"]\n",
            "not json\n",
        ] {
            let (result, out, _) = run(cast, normal(), None);
            assert!(matches!(result, Err(CastError::Header)), "{cast:?}");
            assert_eq!(out, RESTORE, "{cast:?}");
        }
    }

    #[test]
    fn a_malformed_event_stops_playback_and_restores_the_terminal() {
        for bad in [
            "{\"o\": 1}",
            "[0.2, \"o\"]",
            "[0.2, 3, \"x\"]",
            "[0.2, \"o\", 7]",
            "[0.2, \"o\", \"\\ud800\"]",
        ] {
            let cast = format!(
                "{HEADER}[0.1, \"o\", \"\\u001b[31mred\"]\n{bad}\n[0.3, \"o\", \"never\"]\n"
            );
            let (result, out, _) = run(&cast, normal(), None);
            let err = result.unwrap_err();
            assert!(matches!(err, CastError::Event { line: 3 }), "{bad}: {err}");
            assert!(err.to_string().contains("line 3"), "{err}");
            assert_eq!(out, format!("\u{1b}[31mred{RESTORE}"), "{bad}");
        }
        let long = format!("{HEADER}[0.1, \"o\", \"{}\"]\n", "x".repeat(MAX_LINE_BYTES));
        assert!(matches!(
            run(&long, normal(), None).0,
            Err(CastError::LongLine { line: 2 })
        ));
    }

    #[test]
    fn a_truncated_file_says_where_it_is_cut() {
        let cast = format!("{HEADER}[0.1, \"o\", \"start\"]\n[0.2, \"o\", \"half");
        let (result, out, _) = run(&cast, normal(), None);
        assert!(matches!(result, Err(CastError::Cut { line: 3 })));
        assert_eq!(out, format!("start{RESTORE}"));
        let whole = format!("{HEADER}[0.1, \"o\", \"start\"]");
        assert_eq!(run(&whole, normal(), None).0.unwrap(), Played::Finished);
    }

    #[test]
    fn an_interruption_stops_at_once_and_restores_the_terminal() {
        let cast = format!(
            "{HEADER}[0.5, \"o\", \"one\\u001b[1m\"]\n[1.0, \"o\", \"two\\u001b[\"]\n[1.5, \"o\", \"31mthree\"]\n"
        );
        let (result, out, pauses) = run(&cast, normal(), Some(3));
        assert_eq!(result.unwrap(), Played::Interrupted);
        assert_eq!(out, format!("one\u{1b}[1mtwo{RESTORE}"));
        assert_eq!(pauses.len(), 3);

        let burst =
            format!("{HEADER}[0.0, \"o\", \"a\"]\n[0.0, \"o\", \"b\"]\n[0.0, \"o\", \"c\"]\n");
        let mut pacer = script(None);
        pacer.stop_after_events = Some(2);
        let mut out = Vec::new();
        let result = play(burst.as_bytes(), normal(), &mut out, &mut pacer);
        assert_eq!(result.unwrap(), Played::Interrupted);
        assert_eq!(String::from_utf8(out).unwrap(), format!("ab{RESTORE}"));
    }

    #[test]
    fn a_failing_terminal_still_gets_the_restore_attempt() {
        struct Broken {
            writes: usize,
        }
        impl std::io::Write for Broken {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                if buffer == RESTORE.as_bytes() {
                    Ok(buffer.len())
                } else {
                    Err(std::io::Error::other("gone"))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let cast = format!("{HEADER}[0.0, \"o\", \"a\"]\n");
        let mut broken = Broken { writes: 0 };
        let mut script = script(None);
        let result = play(cast.as_bytes(), normal(), &mut broken, &mut script);
        assert!(matches!(result, Err(CastError::Write(_))));
        assert_eq!(broken.writes, 2);
    }
}
