use crate::display::is_invisible_format;

pub const MAX_SEQUENCE_BYTES: usize = 64;
pub const LONG_STRING_BYTES: u64 = 4096;

const ESC: char = '\u{1b}';
const BEL: char = '\u{7}';
const BACKSPACE: char = '\u{8}';
const CANCEL: char = '\u{18}';
const SUBSTITUTE: char = '\u{1a}';
const STRING_TERMINATOR: char = '\u{9c}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    Text,
    TextEscape,
}

#[derive(Debug)]
pub struct TerminalFilter {
    state: State,
    params: String,
    length: usize,
    string_bytes: u64,
    dropped: u64,
    long_string_bytes: u64,
    open_string_bytes: u64,
}

impl Default for TerminalFilter {
    fn default() -> TerminalFilter {
        TerminalFilter::new()
    }
}

impl TerminalFilter {
    pub fn new() -> TerminalFilter {
        TerminalFilter {
            state: State::Ground,
            params: String::new(),
            length: 0,
            string_bytes: 0,
            dropped: 0,
            long_string_bytes: 0,
            open_string_bytes: 0,
        }
    }

    pub fn notice(&self) -> Option<String> {
        let mut hidden = Vec::new();
        if self.open_string_bytes > 0 {
            hidden.push(format!(
                "an unterminated control string hid the last {} bytes of the terminal output",
                self.open_string_bytes
            ));
        }
        if self.long_string_bytes > 0 {
            hidden.push(format!(
                "control strings longer than {LONG_STRING_BYTES} bytes hid {} bytes of the terminal output",
                self.long_string_bytes
            ));
        }
        if hidden.is_empty() {
            return None;
        }
        Some(format!(
            "{} control sequences were dropped; {}: use `jaunt admin recordings download` to read the recording raw",
            self.dropped,
            hidden.join("; ")
        ))
    }

    pub fn push(&mut self, text: &str, out: &mut String) {
        for ch in text.chars() {
            self.take(ch, out);
        }
    }

    pub fn finish(&mut self) {
        if matches!(self.state, State::Text | State::TextEscape) {
            self.open_string_bytes = self.open_string_bytes.saturating_add(self.string_bytes);
            self.string_bytes = 0;
        }
        self.reset();
    }

    fn reset(&mut self) {
        if self.state != State::Ground {
            self.dropped = self.dropped.saturating_add(1);
        }
        if self.string_bytes > LONG_STRING_BYTES {
            self.long_string_bytes = self.long_string_bytes.saturating_add(self.string_bytes);
        }
        self.clear();
    }

    fn clear(&mut self) {
        self.state = State::Ground;
        self.params.clear();
        self.length = 0;
        self.string_bytes = 0;
    }

    fn take(&mut self, ch: char, out: &mut String) {
        let capped = matches!(
            self.state,
            State::Escape | State::EscapeIntermediate | State::Csi
        );
        if capped && self.length + ch.len_utf8() > MAX_SEQUENCE_BYTES {
            self.reset();
        }
        match self.state {
            State::Ground => self.ground(ch, out),
            State::Escape => self.escape(ch, out),
            State::EscapeIntermediate => self.escape_intermediate(ch, out),
            State::Csi => self.csi(ch, out),
            State::Text => self.text(ch),
            State::TextEscape => self.text_escape(ch, out),
        }
    }

    fn ground(&mut self, ch: char, out: &mut String) {
        match ch {
            ESC => {
                self.state = State::Escape;
                self.length = 1;
            }
            '\n' | '\r' | '\t' | BACKSPACE => out.push(ch),
            _ if ch.is_control() || is_invisible_format(ch) => {}
            _ => out.push(ch),
        }
    }

    fn escape(&mut self, ch: char, out: &mut String) {
        match ch {
            '[' => {
                self.state = State::Csi;
                self.length += 1;
            }
            ']' | 'P' | 'X' | '^' | '_' => {
                self.state = State::Text;
                self.length += 1;
            }
            '\u{20}'..='\u{2f}' => {
                self.state = State::EscapeIntermediate;
                self.length += 1;
            }
            '\u{30}'..='\u{7e}' => self.reset(),
            _ => {
                self.reset();
                self.ground(ch, out);
            }
        }
    }

    fn escape_intermediate(&mut self, ch: char, out: &mut String) {
        match ch {
            '\u{20}'..='\u{2f}' => self.length += 1,
            '\u{30}'..='\u{7e}' => self.reset(),
            _ => {
                self.reset();
                self.ground(ch, out);
            }
        }
    }

    fn csi(&mut self, ch: char, out: &mut String) {
        match ch {
            '\u{20}'..='\u{3f}' => {
                self.params.push(ch);
                self.length += 1;
            }
            '\u{40}'..='\u{7e}' => {
                if only_draws(&self.params, ch) {
                    out.push(ESC);
                    out.push('[');
                    out.push_str(&self.params);
                    out.push(ch);
                    self.clear();
                } else {
                    self.reset();
                }
            }
            _ => {
                self.reset();
                self.ground(ch, out);
            }
        }
    }

    fn text(&mut self, ch: char) {
        match ch {
            BEL | CANCEL | SUBSTITUTE | STRING_TERMINATOR => self.reset(),
            ESC => self.state = State::TextEscape,
            _ => {
                self.string_bytes = self
                    .string_bytes
                    .saturating_add(u64::try_from(ch.len_utf8()).unwrap_or(u64::MAX));
            }
        }
    }

    fn text_escape(&mut self, ch: char, out: &mut String) {
        self.reset();
        if ch != '\\' {
            self.state = State::Escape;
            self.length = 1;
            self.escape(ch, out);
        }
    }
}

fn only_draws(params: &str, last: char) -> bool {
    let numbers = |extra: &[char]| {
        params
            .chars()
            .all(|ch| ch.is_ascii_digit() || ch == ';' || extra.contains(&ch))
    };
    match last {
        'm' => numbers(&[':']),
        'A' | 'B' | 'C' | 'D' | 'E' | 'F' | 'G' | 'H' | 'f' | 'd' | '@' | 'P' | 'L' | 'M' | 'X' => {
            numbers(&[])
        }
        'J' | 'K' => matches!(params, "" | "0" | "1" | "2"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_SEQUENCE_BYTES, TerminalFilter, only_draws};

    fn filtered(text: &str) -> String {
        let mut filter = TerminalFilter::new();
        let mut out = String::new();
        filter.push(text, &mut out);
        filter.finish();
        out
    }

    fn in_pieces(pieces: &[&str]) -> String {
        let mut filter = TerminalFilter::new();
        let mut out = String::new();
        for piece in pieces {
            filter.push(piece, &mut out);
        }
        filter.finish();
        out
    }

    fn only_drawing_sequences(out: &str) -> bool {
        let mut rest = out;
        while let Some(at) =
            rest.find(|ch: char| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\u{8}'))
        {
            let after = &rest[at..];
            let Some(body) = after.strip_prefix("\u{1b}[") else {
                return false;
            };
            let Some(end) = body.find(|ch: char| ('\u{40}'..='\u{7e}').contains(&ch)) else {
                return false;
            };
            let last = body[end..].chars().next().unwrap_or('\0');
            if !only_draws(&body[..end], last) {
                return false;
            }
            rest = &body[end + last.len_utf8()..];
        }
        true
    }

    const HOSTILE: &[(&str, &str)] = &[
        ("clipboard OSC 52", "\u{1b}]52;c;cHduZWQ=\u{7}"),
        (
            "clipboard OSC 52 ended by ST",
            "\u{1b}]52;c;cHduZWQ=\u{1b}\\",
        ),
        ("title OSC 0", "\u{1b}]0;owned\u{7}"),
        ("title OSC 2", "\u{1b}]2;owned\u{1b}\\"),
        ("hyperlink OSC 8", "\u{1b}]8;;https://evil.example/\u{1b}\\"),
        ("cursor position request", "\u{1b}[6n"),
        ("status request", "\u{1b}[5n"),
        ("device attributes", "\u{1b}[c"),
        ("secondary device attributes", "\u{1b}[>c"),
        ("mode request DECRQM", "\u{1b}[?2004$p"),
        ("alternate screen", "\u{1b}[?1049h"),
        ("mouse reporting", "\u{1b}[?1000h"),
        ("bracketed paste", "\u{1b}[?2004h"),
        ("application cursor keys", "\u{1b}[?1h"),
        ("insert mode", "\u{1b}[4h"),
        ("hide cursor", "\u{1b}[?25l"),
        ("window manipulation", "\u{1b}[8;100;200t"),
        ("scroll region", "\u{1b}[1;5r"),
        ("cursor style", "\u{1b}[2 q"),
        ("erase scrollback", "\u{1b}[3J"),
        ("full reset", "\u{1b}c"),
        ("keypad application mode", "\u{1b}="),
        ("charset designation", "\u{1b}(0"),
        ("screen alignment test", "\u{1b}#8"),
        ("save cursor", "\u{1b}7"),
        ("device control string", "\u{1b}P$q\"p\u{1b}\\"),
        ("application program command", "\u{1b}_payload\u{1b}\\"),
        ("privacy message", "\u{1b}^payload\u{1b}\\"),
        ("start of string", "\u{1b}Xpayload\u{1b}\\"),
        ("bell", "\u{7}"),
        ("shift out", "\u{e}"),
        ("shift in", "\u{f}"),
        ("delete", "\u{7f}"),
        ("vertical tab and form feed", "\u{b}\u{c}"),
        ("8-bit CSI", "\u{9b}6n"),
        ("8-bit OSC", "\u{9d}0;owned\u{9c}"),
        ("8-bit DCS", "\u{90}payload\u{9c}"),
        (
            "bidi embeddings and overrides",
            "\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}",
        ),
        ("bidi isolates", "\u{2066}\u{2067}\u{2068}\u{2069}"),
        (
            "zero width characters",
            "\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\u{2060}",
        ),
        ("byte order mark and soft hyphen", "\u{feff}\u{ad}"),
        ("tag characters", "\u{e0001}\u{e0041}\u{e007f}"),
        ("line and paragraph separators", "\u{2028}\u{2029}"),
        ("arabic letter mark", "\u{61c}"),
        ("mongolian vowel separator", "\u{180e}"),
        (
            "interlinear annotation controls",
            "\u{fff9}\u{fffa}\u{fffb}",
        ),
        (
            "deprecated format controls",
            "\u{206a}\u{206b}\u{206c}\u{206d}\u{206e}\u{206f}",
        ),
        ("repeat character", "\u{1b}[999999999b"),
        ("tab clear", "\u{1b}[3g"),
    ];

    const LEFT_AS_TEXT: &[(&str, &str, &str)] = &[
        ("8-bit CSI", "\u{9b}6n", "6n"),
        ("8-bit OSC", "\u{9d}0;owned\u{9c}", "0;owned"),
        ("8-bit DCS", "\u{90}payload\u{9c}", "payload"),
    ];

    #[test]
    fn every_hostile_sequence_is_dropped_whole() {
        for (name, sequence) in HOSTILE {
            let shown = filtered(&format!("a{sequence}b"));
            let expected = LEFT_AS_TEXT
                .iter()
                .find(|(left, _, _)| left == name)
                .map_or_else(|| "ab".to_owned(), |(_, _, text)| format!("a{text}b"));
            assert_eq!(shown, expected, "{name}");
            assert!(only_drawing_sequences(&shown), "{name}");
        }
    }

    #[test]
    fn a_sequence_still_open_at_the_end_of_the_recording_is_dropped() {
        for open in [
            "\u{1b}",
            "\u{1b}[31",
            "\u{1b}[?10",
            "\u{1b}]0;owned",
            "\u{1b}P",
            "\u{1b}(",
            "\u{1b}]0;t\u{1b}",
        ] {
            assert_eq!(filtered(&format!("a{open}")), "a", "{open:?}");
        }
    }

    #[test]
    fn text_line_controls_and_drawing_sequences_are_kept_byte_for_byte() {
        for kept in [
            "plain text, ünïcödé 文字 🙂",
            "\n\r\t\u{8}",
            "\u{1b}[m\u{1b}[0m\u{1b}[1;31;42m\u{1b}[38;5;208m\u{1b}[38:2::10:20:30m\u{1b}[4:3m",
            "\u{1b}[A\u{1b}[2B\u{1b}[3C\u{1b}[4D\u{1b}[E\u{1b}[F\u{1b}[10G\u{1b}[H\u{1b}[5;7H\u{1b}[1;1f\u{1b}[3d",
            "\u{1b}[J\u{1b}[0J\u{1b}[1J\u{1b}[2J\u{1b}[K\u{1b}[0K\u{1b}[1K\u{1b}[2K",
            "\u{1b}[2@\u{1b}[3P\u{1b}[L\u{1b}[2M\u{1b}[4X",
        ] {
            assert_eq!(filtered(kept), kept, "{kept:?}");
        }
    }

    #[test]
    fn ordinary_text_in_many_scripts_passes_unchanged() {
        for text in [
            "漢字かなカナ한국어",
            "Привет, мир",
            "שלום עולם",
            "مرحبا بالعالم",
            "สวัสดีชาวโลก",
            "e\u{301} a\u{308} n\u{303}",
            "👍🏽 👋🏿",
            "❤\u{fe0f} ☺\u{fe0f}",
        ] {
            assert_eq!(filtered(text), text, "{text:?}");
        }
    }

    #[test]
    fn only_strings_that_hide_output_are_reported() {
        let report = |text: &str| {
            let mut filter = TerminalFilter::new();
            let mut out = String::new();
            filter.push(text, &mut out);
            filter.finish();
            filter.notice()
        };
        assert_eq!(
            report("\u{1b}]0;title\u{7}\u{1b}]8;;https://x/\u{1b}\\link\u{1b}]8;;\u{1b}\\"),
            None
        );
        assert_eq!(report("\u{1b}[6n\u{1b}[?1049h\u{1b}c\u{9b}\u{1b}[31"), None);
        let open = report(&format!("A\u{1b}]0;t{}", "x".repeat(100)));
        assert!(open.as_deref().is_some_and(|text| text.starts_with("1 control sequences were dropped; an unterminated control string hid the last 103 bytes")), "{open:?}");
        let long = report(&format!("\u{1b}P{}\u{1b}\\shown", "y".repeat(5000)));
        assert!(
            long.as_deref()
                .is_some_and(|text| text.contains("hid 5000 bytes")),
            "{long:?}"
        );
        assert_eq!(
            report(&format!("\u{1b}P{}\u{1b}\\", "y".repeat(4096))),
            None
        );
    }

    #[test]
    fn a_sequence_split_at_any_point_is_judged_as_a_whole() {
        let sample = "ab\u{1b}[1;31mred\u{1b}[0m\u{1b}]0;owned\u{7}é\u{1b}[6n\u{1b}[2K文\u{1b}]52;c;eA==\u{1b}\\z\u{1b}[?1049h\u{9b}\u{1b}c";
        let whole = filtered(sample);
        assert_eq!(whole, "ab\u{1b}[1;31mred\u{1b}[0mé\u{1b}[2K文z");
        let bounds: Vec<usize> = sample
            .char_indices()
            .map(|(at, _)| at)
            .chain([sample.len()])
            .collect();
        for &first in &bounds {
            for &second in bounds.iter().filter(|&&second| second >= first) {
                let pieces = [&sample[..first], &sample[first..second], &sample[second..]];
                assert_eq!(in_pieces(&pieces), whole, "{first} {second}");
            }
        }
        let singles: Vec<String> = sample.chars().map(String::from).collect();
        let singles: Vec<&str> = singles.iter().map(String::as_str).collect();
        assert_eq!(in_pieces(&singles), whole);
    }

    #[test]
    fn a_long_control_sequence_is_cut_at_the_cap_and_a_long_string_is_discarded_to_its_end() {
        let fits = format!("\u{1b}[{}m", "1;".repeat((MAX_SEQUENCE_BYTES - 4) / 2));
        assert!(fits.len() <= MAX_SEQUENCE_BYTES);
        assert_eq!(filtered(&fits), fits);
        let long = format!("\u{1b}[{}m", "1;".repeat(MAX_SEQUENCE_BYTES));
        let shown = filtered(&long);
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        assert!(shown.ends_with(";1;m"), "{shown:?}");
        let title = format!("a\u{1b}]0;{}\u{7}after", "T".repeat(80));
        assert_eq!(filtered(&title), "aafter");
        let split = title.find('T').unwrap() + 40;
        assert_eq!(in_pieces(&[&title[..split], &title[split..]]), "aafter");
        for end in ["\u{1b}\\", "\u{18}", "\u{1a}", "\u{9c}"] {
            let string = format!("\u{1b}P{}{end}after", "D".repeat(200));
            assert_eq!(filtered(&string), "after", "{end:?}");
        }
        let fresh = format!("\u{1b}]52;c;{}\u{1b}[1mbold", "Q".repeat(300));
        assert_eq!(filtered(&fresh), "\u{1b}[1mbold");
        let unterminated = format!("\u{1b}]0;{}", "y".repeat(10 * MAX_SEQUENCE_BYTES));
        assert_eq!(filtered(&unterminated), "");
    }

    #[test]
    fn a_sequence_cut_by_a_control_or_another_escape_is_dropped() {
        assert_eq!(filtered("\u{1b}[3\n1mX"), "\n1mX");
        assert_eq!(filtered("\u{1b}[31\u{1b}[32mX"), "\u{1b}[32mX");
        assert_eq!(filtered("\u{1b}]0;t\u{1b}[1mX"), "\u{1b}[1mX");
        assert_eq!(filtered("\u{1b}]0;t\u{18}X"), "X");
        assert_eq!(filtered("\u{1b}\u{1b}[1mX"), "\u{1b}[1mX");
        assert_eq!(filtered("\u{1b}[1é"), "é");
    }

    #[test]
    fn arbitrary_input_never_yields_anything_but_text_and_drawing_sequences() {
        let alphabet: Vec<char> = "\u{1b}[]P_^X\\;:?>$ 0123456789mHJKnchlt\u{7}\u{9b}\u{9d}\u{90}\u{9c}\u{18}\n\u{7f}\u{0}é".chars().collect();
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        for _ in 0..2000 {
            let mut text = String::new();
            for _ in 0..40 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let index = usize::try_from(seed % alphabet.len() as u64).unwrap();
                text.push(alphabet[index]);
            }
            let shown = filtered(&text);
            assert!(only_drawing_sequences(&shown), "{text:?} -> {shown:?}");
        }
    }
}
