mod logger;
mod span;

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use crate::value::{LogError, LogValue, Message};

pub use logger::Logger;
pub use span::SpanGuard;

/// ANSI 16-color palette indices used for logger name coloring.
pub const C16: [u8; 6] = [6, 2, 3, 4, 5, 1];

/// ANSI 256-color palette indices used for logger name coloring.
pub const C256: [u8; 75] = [
    20, 21, 26, 27, 32, 33, 38, 39, 40, 41, 42, 43, 44, 45, 56, 57, 62, 63, 68, 69, 74, 75, 76, 77,
    78, 79, 80, 81, 92, 93, 98, 99, 112, 113, 129, 134, 135, 148, 149, 160, 161, 162, 163, 164,
    165, 166, 167, 168, 169, 170, 171, 172, 173, 178, 179, 184, 185, 196, 197, 198, 199, 200, 201,
    202, 203, 204, 205, 206, 207, 208, 209, 214, 215, 220, 221,
];

/// Default maximum line length before truncation in [`Logger::format`].
pub const DEFAULT_MAX_LENGTH: usize = 10_240;

pub(crate) trait TextSink: fmt::Write {
    fn push_str(&mut self, s: &str);
    fn push_char(&mut self, ch: char);
}

impl TextSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        String::push_str(self, s);
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        String::push(self, ch);
    }
}

pub(crate) fn write_spaces<S: TextSink>(out: &mut S, mut count: usize) {
    const SPACES: &str = "                                ";
    while count >= SPACES.len() {
        out.push_str(SPACES);
        count -= SPACES.len();
    }
    if count > 0 {
        out.push_str(&SPACES[..count]);
    }
}

pub(crate) fn write_color_prefix<S: TextSink>(
    out: &mut S,
    colors: Option<u8>,
    code: u8,
    decoration: &str,
) {
    let Some(depth) = colors else {
        return;
    };
    if depth == 0 {
        return;
    }
    out.push_str("\u{001b}[3");
    if code < 8 {
        let _ = write!(out, "{code}");
    } else {
        let _ = write!(out, "8;5;{code}");
    }
    if depth >= 2 {
        out.push_str(decoration);
    }
    out.push_char('m');
}

pub(crate) fn write_color_suffix<S: TextSink>(out: &mut S, colors: Option<u8>) {
    if matches!(colors, Some(depth) if depth > 0) {
        out.push_str("\u{001b}[0m");
    }
}

pub(crate) fn write_color<S: TextSink>(
    out: &mut S,
    colors: Option<u8>,
    code: u8,
    value: &str,
    decoration: &str,
) {
    write_color_prefix(out, colors, code, decoration);
    out.push_str(value);
    write_color_suffix(out, colors);
}

pub(crate) fn write_bindings_json_into<S: TextSink>(
    out: &mut S,
    map: &BTreeMap<String, LogValue>,
) -> Result<(), &'static str> {
    out.push_char('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push_char(',');
        }
        write_escaped_json_string(out, k);
        out.push_char(':');
        v.write_stringify_into(out)?;
    }
    out.push_char('}');
    Ok(())
}

pub(crate) fn write_bindings_json_or_empty(out: &mut String, map: &BTreeMap<String, LogValue>) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    let saved_len = out.len();
    if write_bindings_json_into(out, map).is_err() {
        out.truncate(saved_len);
        out.push_str("{}");
    }
}

pub(crate) fn write_js_number<S: TextSink>(out: &mut S, n: f64) {
    if n.is_nan() {
        out.push_str("NaN");
    } else if n.is_infinite() {
        if n.is_sign_positive() {
            out.push_str("Infinity");
        } else {
            out.push_str("-Infinity");
        }
    } else if n == 0.0 {
        out.push_char('0');
    } else if n.fract() == 0.0 && n.abs() < 1e20 {
        let _ = write!(out, "{n:.0}");
    } else {
        let _ = write!(out, "{n}");
    }
}

pub(crate) fn write_escaped_json_body<S: TextSink>(out: &mut S, s: &str) {
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        if let Some(esc) = esc {
            out.push_str(esc);
        } else {
            let _ = write!(out, "\\u{:04x}", b);
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
}

pub(crate) fn write_escaped_json_string<S: TextSink>(out: &mut S, s: &str) {
    out.push_char('"');
    write_escaped_json_body(out, s);
    out.push_char('"');
}

pub(crate) fn write_escaped_json_error<S: TextSink>(out: &mut S, err: &LogError) {
    out.push_char('"');
    write_escaped_json_body(out, &err.name);
    if !err.message.is_empty() {
        out.push_str(": ");
        write_escaped_json_body(out, &err.message);
    }
    out.push_char('"');
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CsiParamState {
    Empty,
    SingleZero,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Esc,
    Csi(CsiParamState),
    OscStart,
    Osc8ExpectSemi,
    Osc8Params,
    Osc8Uri { has_uri: bool },
    OscOther,
    OscEsc { is_osc8: bool, has_uri: bool },
}

pub(crate) struct LineTruncatingWriter<'a> {
    out: &'a mut String,
    max_length: usize,
    indent: usize,
    line_chars: usize,
    truncated: bool,
    pending_cr: bool,
    ansi_state: AnsiState,
    sgr_active: bool,
    osc8_active: bool,
}

#[derive(Clone, Copy)]
struct LineWriterCheckpoint {
    out_len: usize,
    line_chars: usize,
    truncated: bool,
    pending_cr: bool,
    ansi_state: AnsiState,
    sgr_active: bool,
    osc8_active: bool,
}

impl<'a> LineTruncatingWriter<'a> {
    fn new(out: &'a mut String, max_length: usize, indent: usize) -> Self {
        Self {
            out,
            max_length,
            indent,
            line_chars: 0,
            truncated: false,
            pending_cr: false,
            ansi_state: AnsiState::Normal,
            sgr_active: false,
            osc8_active: false,
        }
    }

    fn checkpoint(&self) -> LineWriterCheckpoint {
        LineWriterCheckpoint {
            out_len: self.out.len(),
            line_chars: self.line_chars,
            truncated: self.truncated,
            pending_cr: self.pending_cr,
            ansi_state: self.ansi_state,
            sgr_active: self.sgr_active,
            osc8_active: self.osc8_active,
        }
    }

    fn restore(&mut self, cp: LineWriterCheckpoint) {
        self.out.truncate(cp.out_len);
        self.line_chars = cp.line_chars;
        self.truncated = cp.truncated;
        self.pending_cr = cp.pending_cr;
        self.ansi_state = cp.ansi_state;
        self.sgr_active = cp.sgr_active;
        self.osc8_active = cp.osc8_active;
    }

    #[inline]
    fn emit_regular_char(&mut self, ch: char) {
        if !self.truncated {
            if self.line_chars < self.max_length {
                self.out.push(ch);
                self.line_chars += 1;
            } else {
                if self.osc8_active {
                    self.out.push_str("\u{001b}]8;;\u{001b}\\");
                    self.osc8_active = false;
                }
                if self.sgr_active {
                    self.out.push_str("\u{001b}[0m");
                    self.sgr_active = false;
                }
                self.out.push_str("...");
                self.truncated = true;
            }
        }
    }

    #[inline]
    fn emit_newline(&mut self) {
        self.out.push('\n');
        if self.indent > 0 {
            write_spaces(self.out, self.indent);
        }
        self.line_chars = 0;
        self.truncated = false;
        self.ansi_state = AnsiState::Normal;
    }

    fn finish(mut self) {
        if self.pending_cr {
            self.pending_cr = false;
            self.emit_regular_char('\r');
        }
        if self.ansi_state == AnsiState::Esc {
            self.ansi_state = AnsiState::Normal;
            self.emit_regular_char('\u{001b}');
        }
    }
}

impl fmt::Write for LineTruncatingWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        TextSink::push_str(self, s);
        Ok(())
    }

    fn write_char(&mut self, c: char) -> fmt::Result {
        TextSink::push_char(self, c);
        Ok(())
    }
}

impl TextSink for LineTruncatingWriter<'_> {
    fn push_str(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if !self.pending_cr
            && !self.truncated
            && self.ansi_state == AnsiState::Normal
            && s.is_ascii()
            && self.line_chars.saturating_add(s.len()) <= self.max_length
            && !s
                .as_bytes()
                .iter()
                .any(|&b| b == b'\n' || b == b'\r' || b == 0x1b)
        {
            self.out.push_str(s);
            self.line_chars += s.len();
            return;
        }
        for ch in s.chars() {
            self.push_char(ch);
        }
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        if self.pending_cr {
            self.pending_cr = false;
            if ch == '\n' {
                self.emit_newline();
                return;
            }
            self.emit_regular_char('\r');
        }
        if ch == '\r' {
            if self.ansi_state == AnsiState::Esc {
                self.ansi_state = AnsiState::Normal;
                self.emit_regular_char('\u{001b}');
            } else if self.ansi_state != AnsiState::Normal {
                self.ansi_state = AnsiState::Normal;
            }
            self.pending_cr = true;
            return;
        }
        if ch == '\n' {
            if self.ansi_state == AnsiState::Esc {
                self.ansi_state = AnsiState::Normal;
                self.emit_regular_char('\u{001b}');
            }
            self.emit_newline();
            return;
        }
        if self.truncated {
            return;
        }

        match self.ansi_state {
            AnsiState::Normal => {
                if ch == '\u{001b}' {
                    self.ansi_state = AnsiState::Esc;
                } else {
                    self.emit_regular_char(ch);
                }
            }
            AnsiState::Esc => match ch {
                '[' => {
                    self.out.push_str("\u{001b}[");
                    self.ansi_state = AnsiState::Csi(CsiParamState::Empty);
                }
                ']' => {
                    self.out.push_str("\u{001b}]");
                    self.ansi_state = AnsiState::OscStart;
                }
                _ => {
                    self.ansi_state = AnsiState::Normal;
                    self.emit_regular_char('\u{001b}');
                    if !self.truncated {
                        if ch == '\u{001b}' {
                            self.ansi_state = AnsiState::Esc;
                        } else {
                            self.emit_regular_char(ch);
                        }
                    }
                }
            },
            AnsiState::Csi(param) => {
                let code = ch as u32;
                if (0x20..=0x3f).contains(&code) {
                    self.out.push(ch);
                    self.ansi_state = AnsiState::Csi(match (param, ch) {
                        (CsiParamState::Empty | CsiParamState::SingleZero, '0') => {
                            CsiParamState::SingleZero
                        }
                        _ => CsiParamState::Other,
                    });
                } else if (0x40..=0x7e).contains(&code) {
                    self.out.push(ch);
                    if ch == 'm' {
                        self.sgr_active = matches!(param, CsiParamState::Other);
                    }
                    self.ansi_state = AnsiState::Normal;
                } else {
                    self.ansi_state = AnsiState::Normal;
                    if ch == '\u{001b}' {
                        self.ansi_state = AnsiState::Esc;
                    } else {
                        self.emit_regular_char(ch);
                    }
                }
            }
            AnsiState::OscStart => {
                self.out.push(ch);
                self.ansi_state = match ch {
                    '8' => AnsiState::Osc8ExpectSemi,
                    '\u{0007}' => AnsiState::Normal,
                    '\u{001b}' => AnsiState::OscEsc {
                        is_osc8: false,
                        has_uri: false,
                    },
                    _ => AnsiState::OscOther,
                };
            }
            AnsiState::Osc8ExpectSemi => {
                self.out.push(ch);
                self.ansi_state = match ch {
                    ';' => AnsiState::Osc8Params,
                    '\u{0007}' => AnsiState::Normal,
                    '\u{001b}' => AnsiState::OscEsc {
                        is_osc8: false,
                        has_uri: false,
                    },
                    _ => AnsiState::OscOther,
                };
            }
            AnsiState::Osc8Params => {
                self.out.push(ch);
                self.ansi_state = match ch {
                    ';' => AnsiState::Osc8Uri { has_uri: false },
                    '\u{0007}' => AnsiState::Normal,
                    '\u{001b}' => AnsiState::OscEsc {
                        is_osc8: false,
                        has_uri: false,
                    },
                    _ => AnsiState::Osc8Params,
                };
            }
            AnsiState::Osc8Uri { has_uri } => {
                self.out.push(ch);
                match ch {
                    '\u{0007}' => {
                        self.osc8_active = has_uri;
                        self.ansi_state = AnsiState::Normal;
                    }
                    '\u{001b}' => {
                        self.ansi_state = AnsiState::OscEsc {
                            is_osc8: true,
                            has_uri,
                        };
                    }
                    _ => {
                        self.ansi_state = AnsiState::Osc8Uri { has_uri: true };
                    }
                }
            }
            AnsiState::OscOther => {
                self.out.push(ch);
                match ch {
                    '\u{0007}' => self.ansi_state = AnsiState::Normal,
                    '\u{001b}' => {
                        self.ansi_state = AnsiState::OscEsc {
                            is_osc8: false,
                            has_uri: false,
                        };
                    }
                    _ => {}
                }
            }
            AnsiState::OscEsc { is_osc8, has_uri } => {
                self.out.push(ch);
                match ch {
                    '\\' => {
                        if is_osc8 {
                            self.osc8_active = has_uri;
                        }
                        self.ansi_state = AnsiState::Normal;
                    }
                    '\u{0007}' => self.ansi_state = AnsiState::Normal,
                    '\u{001b}' => {}
                    _ => {
                        self.ansi_state = if is_osc8 {
                            AnsiState::Osc8Uri { has_uri: true }
                        } else {
                            AnsiState::OscOther
                        };
                    }
                }
            }
        }
    }
}

pub(crate) fn write_error_display_text<S: TextSink>(out: &mut S, err: &LogError) {
    if let Some(stack) = &err.stack
        && !stack.is_empty()
    {
        out.push_str(stack);
        return;
    }
    out.push_str(&err.name);
    if !err.message.is_empty() {
        out.push_str(": ");
        out.push_str(&err.message);
    }
}

pub(crate) fn is_builtin_specifier(ch: char) -> bool {
    matches!(ch, 's' | 'd' | 'i' | 'f' | 'o' | 'O' | 'c' | 'C')
}

pub(crate) fn write_builtin_into(
    specifier: char,
    value: &LogValue,
    colors: Option<u8>,
    message: &Message,
    out: &mut LineTruncatingWriter<'_>,
) {
    match specifier {
        's' => value.write_display_into(out),
        'd' | 'i' => {
            let n = value.to_number().trunc();
            write_js_number(out, n);
        }
        'f' => write_js_number(out, value.to_number()),
        'o' | 'O' => {
            let cp = out.checkpoint();
            if value.write_stringify_into(out).is_err() {
                out.restore(cp);
                value.write_display_into(out);
            }
        }
        'c' => {}
        'C' => {
            let code = Logger::code(&message.name, colors).unwrap_or(0);
            write_color_prefix(out, colors, code, "");
            value.write_display_into(out);
            write_color_suffix(out, colors);
        }
        _ => {
            out.push_char('%');
            out.push_char(specifier);
        }
    }
}

/// Flattens nested `cause`, `AggregateError`, and `SuppressedError` structures into
/// occurrence order, visiting each identified error at most once.
pub fn expand_error(error: &LogError) -> Vec<LogError> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    expand_error_inner(error, &mut visited, &mut out);
    out
}

fn expand_error_inner(error: &LogError, visited: &mut HashSet<u64>, out: &mut Vec<LogError>) {
    if let Some(id) = error.id
        && !visited.insert(id)
    {
        return;
    }

    if let Some(cause) = &error.cause {
        expand_error_inner(cause, visited, out);
        out.push(error.clone());
        return;
    }

    if error.name == "AggregateError" {
        if let Some(members) = &error.errors {
            for member in members {
                expand_error_inner(member, visited, out);
            }
            return;
        }
    } else if error.name == "SuppressedError"
        && let Some((suppressed, err)) = &error.suppressed
    {
        expand_error_inner(suppressed, visited, out);
        expand_error_inner(err, visited, out);
        return;
    }

    out.push(error.clone());
}

/// Hyphenates a camelCase or underscore identifier (matching `cosmokit`'s `hyphenate`).
pub fn hyphenate(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && chars[idx - 1] != '-' && chars[idx - 1] != '_' && chars[idx - 1] != ':' {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    out
}
