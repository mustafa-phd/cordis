use std::borrow::Cow;

use crate::manifest::ManifestValue;

use super::error::JsonError;
use super::string::unescape_json_str_inner;

/// Maximum nesting depth for JSON arrays and objects to prevent stack overflow.
pub(super) const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy)]
pub(super) enum ParsedNumber {
    Int(i64),
    Uint(u64),
    Float(f64),
}

pub(super) struct Parser<'de> {
    pub(super) input: &'de str,
    pub(super) bytes: &'de [u8],
    pub(super) pos: usize,
    pub(super) depth: usize,
}

impl<'de> Parser<'de> {
    pub(super) fn new(input: &'de str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    #[inline]
    pub(super) fn err(&self, message: impl Into<String>) -> JsonError {
        JsonError::new(message, self.pos)
    }

    #[inline]
    pub(super) fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    #[inline]
    pub(super) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub(super) fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), JsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!(
                "expected `{}`",
                std::str::from_utf8(expected).unwrap_or("?")
            )))
        }
    }

    pub(super) fn enter_container(&mut self) -> Result<(), JsonError> {
        if self.depth >= MAX_DEPTH {
            return Err(self.err("JSON nesting depth limit exceeded"));
        }
        self.depth += 1;
        Ok(())
    }

    pub(super) fn exit_container(&mut self) {
        self.depth -= 1;
    }

    pub(super) fn parse_string_cow(&mut self) -> Result<Cow<'de, str>, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected string"));
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_escape = false;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let raw = &self.input[start..self.pos];
                self.pos += 1;
                if !has_escape {
                    return Ok(Cow::Borrowed(raw));
                }
                return unescape_json_str_inner(raw)
                    .map(Cow::Owned)
                    .ok_or_else(|| JsonError::new("invalid JSON string escape", start));
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(self.err("unterminated escape sequence"));
                }
            }
            self.pos += 1;
        }
        Err(self.err("unterminated string"))
    }

    pub(super) fn parse_number(&mut self) -> Result<ParsedNumber, JsonError> {
        let start = self.pos;
        let mut is_neg = false;
        if self.peek() == Some(b'-') {
            is_neg = true;
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("invalid number fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("invalid number exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = &self.input[start..self.pos];
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(ParsedNumber::Int(i));
            }
            if !is_neg && let Ok(u) = slice.parse::<u64>() {
                return Ok(ParsedNumber::Uint(u));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| JsonError::new("invalid float literal", start))?;
        if !f.is_finite() {
            return Err(JsonError::new("number out of f64 range", start));
        }
        Ok(ParsedNumber::Float(f))
    }

    pub(super) fn parse_manifest_value(&mut self) -> Result<ManifestValue, JsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(ManifestValue::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(ManifestValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(ManifestValue::Bool(false))
            }
            Some(b'"') => Ok(ManifestValue::String(self.parse_string_cow()?.into_owned())),
            Some(b'-' | b'0'..=b'9') => match self.parse_number()? {
                ParsedNumber::Int(i) => Ok(ManifestValue::Int(i)),
                ParsedNumber::Uint(u) => Ok(ManifestValue::Float(u as f64)),
                ParsedNumber::Float(f) => Ok(ManifestValue::Float(f)),
            },
            Some(b'[') => {
                self.enter_container()?;
                self.pos += 1;
                self.skip_ws();
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(ManifestValue::Array(items));
                }
                loop {
                    items.push(self.parse_manifest_value()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b']') => {
                            self.pos += 1;
                            self.exit_container();
                            return Ok(ManifestValue::Array(items));
                        }
                        _ => return Err(self.err("expected `,` or `]` in array")),
                    }
                }
            }
            Some(b'{') => {
                self.enter_container()?;
                self.pos += 1;
                self.skip_ws();
                let mut entries: Vec<(String, ManifestValue)> = Vec::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(ManifestValue::Object(entries));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string_cow()?.into_owned();
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(self.err("expected `:` after object key"));
                    }
                    self.pos += 1;
                    let value = self.parse_manifest_value()?;
                    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == &key) {
                        *existing = value;
                    } else {
                        entries.push((key, value));
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            self.exit_container();
                            return Ok(ManifestValue::Object(entries));
                        }
                        _ => return Err(self.err("expected `,` or `}` in object")),
                    }
                }
            }
            Some(_) => Err(self.err("unexpected token")),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    pub(super) fn ensure_eof(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(self.err("trailing characters after JSON value"))
        }
    }
}

/// Parse an RFC 8259 JSON string directly into a [`ManifestValue`] preserving object key order.
pub(crate) fn parse_manifest_value(text: &str) -> Result<ManifestValue, JsonError> {
    let mut parser = Parser::new(text);
    let value = parser.parse_manifest_value()?;
    parser.ensure_eof()?;
    Ok(value)
}
