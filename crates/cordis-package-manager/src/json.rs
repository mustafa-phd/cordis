//! Zero-dependency RFC 8259 JSON string escaping/unescaping, [`ManifestValue`] parser,
//! and native `serde::Deserializer` with zero-allocation field skipping.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

#[cfg(not(target_arch = "wasm32"))]
use serde::de::{self, Deserialize, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::manifest::ManifestValue;

/// Maximum nesting depth for JSON arrays and objects to prevent stack overflow.
const MAX_DEPTH: usize = 128;

/// Error returned when parsing JSON fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    message: String,
    offset: usize,
}

impl JsonError {
    fn new(message: impl Into<String>, offset: usize) -> Self {
        Self {
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.offset)
    }
}

impl std::error::Error for JsonError {}

#[cfg(not(target_arch = "wasm32"))]
impl de::Error for JsonError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self {
            message: msg.to_string(),
            offset: 0,
        }
    }
}

/// Write `s` as an RFC 8259 JSON double-quoted string into `out`, using chunked byte scanning.
pub(crate) fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            0x08 => "\\b",
            0x0c => "\\f",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0x00..=0x1f => {
                if start < i {
                    out.push_str(&s[start..i]);
                }
                let _ = write!(out, "\\u{b:04x}");
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        out.push_str(esc);
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

#[inline]
fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        _ => None,
    }
}

#[inline]
fn parse_hex4(bytes: &[u8], pos: usize) -> Option<u16> {
    let slice = bytes.get(pos..pos + 4)?;
    let a = hex_val(slice[0])?;
    let b = hex_val(slice[1])?;
    let c = hex_val(slice[2])?;
    let d = hex_val(slice[3])?;
    Some((a << 12) | (b << 8) | (c << 4) | d)
}

/// Unescape the interior of an RFC 8259 JSON string (without the surrounding `"`).
///
/// Rejects unescaped `"`, unescaped control bytes `< 0x20`, invalid escape sequences,
/// truncated `\uXXXX`, and unpaired UTF-16 surrogates by returning `None`.
pub(crate) fn unescape_json_str_inner(inner: &str) -> Option<String> {
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut chunk_start = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b < 0x20 {
            return None;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }

        if chunk_start < i {
            out.push_str(&inner[chunk_start..i]);
        }
        i += 1;
        let esc = *bytes.get(i)?;
        match esc {
            b'"' => {
                out.push('"');
                i += 1;
            }
            b'\\' => {
                out.push('\\');
                i += 1;
            }
            b'/' => {
                out.push('/');
                i += 1;
            }
            b'b' => {
                out.push('\x08');
                i += 1;
            }
            b'f' => {
                out.push('\x0c');
                i += 1;
            }
            b'n' => {
                out.push('\n');
                i += 1;
            }
            b'r' => {
                out.push('\r');
                i += 1;
            }
            b't' => {
                out.push('\t');
                i += 1;
            }
            b'u' => {
                i += 1;
                let u1 = parse_hex4(bytes, i)?;
                i += 4;
                if (0xD800..=0xDBFF).contains(&u1) {
                    if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                        return None;
                    }
                    i += 2;
                    let u2 = parse_hex4(bytes, i)?;
                    i += 4;
                    if !(0xDC00..=0xDFFF).contains(&u2) {
                        return None;
                    }
                    let code = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                    out.push(char::from_u32(code)?);
                } else if (0xDC00..=0xDFFF).contains(&u1) {
                    return None;
                } else {
                    out.push(char::from_u32(u1 as u32)?);
                }
            }
            _ => return None,
        }
        chunk_start = i;
    }

    if chunk_start < bytes.len() {
        out.push_str(&inner[chunk_start..]);
    }
    Some(out)
}

#[derive(Debug, Clone, Copy)]
enum ParsedNumber {
    Int(i64),
    Uint(u64),
    Float(f64),
}

struct Parser<'de> {
    input: &'de str,
    bytes: &'de [u8],
    pos: usize,
    depth: usize,
}

impl<'de> Parser<'de> {
    fn new(input: &'de str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    #[inline]
    fn err(&self, message: impl Into<String>) -> JsonError {
        JsonError::new(message, self.pos)
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), JsonError> {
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

    fn enter_container(&mut self) -> Result<(), JsonError> {
        if self.depth >= MAX_DEPTH {
            return Err(self.err("JSON nesting depth limit exceeded"));
        }
        self.depth += 1;
        Ok(())
    }

    fn exit_container(&mut self) {
        self.depth -= 1;
    }

    fn parse_string_cow(&mut self) -> Result<Cow<'de, str>, JsonError> {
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

    fn parse_number(&mut self) -> Result<ParsedNumber, JsonError> {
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
            if !is_neg {
                if let Ok(u) = slice.parse::<u64>() {
                    return Ok(ParsedNumber::Uint(u));
                }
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

    fn parse_manifest_value(&mut self) -> Result<ManifestValue, JsonError> {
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

    #[cfg(not(target_arch = "wasm32"))]
    fn skip_string(&mut self) -> Result<(), JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected string"));
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(());
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                    b'u' => {
                        self.pos += 1;
                        let u1 = parse_hex4(self.bytes, self.pos)
                            .ok_or_else(|| self.err("invalid unicode escape"))?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if self.bytes.get(self.pos) != Some(&b'\\')
                                || self.bytes.get(self.pos + 1) != Some(&b'u')
                            {
                                return Err(self.err("unpaired high surrogate"));
                            }
                            self.pos += 2;
                            let u2 = parse_hex4(self.bytes, self.pos)
                                .ok_or_else(|| self.err("invalid surrogate escape"))?;
                            self.pos += 4;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return Err(self.err("invalid low surrogate"));
                            }
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err(self.err("unpaired low surrogate"));
                        }
                    }
                    _ => return Err(self.err("invalid escape character")),
                }
            } else {
                self.pos += 1;
            }
        }
        Err(self.err("unterminated string"))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn skip_value(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.expect_bytes(b"null"),
            Some(b't') => self.expect_bytes(b"true"),
            Some(b'f') => self.expect_bytes(b"false"),
            Some(b'"') => self.skip_string(),
            Some(b'-' | b'0'..=b'9') => {
                let _ = self.parse_number()?;
                Ok(())
            }
            Some(b'[') => {
                self.enter_container()?;
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            self.exit_container();
                            return Ok(());
                        }
                        _ => return Err(self.err("expected `,` or `]` in array")),
                    }
                }
            }
            Some(b'{') => {
                self.enter_container()?;
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    self.skip_string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(self.err("expected `:` after object key"));
                    }
                    self.pos += 1;
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            self.exit_container();
                            return Ok(());
                        }
                        _ => return Err(self.err("expected `,` or `}` in object")),
                    }
                }
            }
            Some(_) => Err(self.err("unexpected token")),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn ensure_eof(&mut self) -> Result<(), JsonError> {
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

/// Deserialize an RFC 8259 JSON string into `T` with zero-copy borrowed strings and
/// zero-allocation skipping of ignored fields.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn from_str<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, JsonError> {
    let mut parser = Parser::new(text);
    let value = T::deserialize(&mut parser)?;
    parser.ensure_eof()?;
    Ok(value)
}

#[cfg(not(target_arch = "wasm32"))]
impl<'de> de::Deserializer<'de> for &mut Parser<'de> {
    type Error = JsonError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                visitor.visit_unit()
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                visitor.visit_bool(true)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                visitor.visit_bool(false)
            }
            Some(b'"') => match self.parse_string_cow()? {
                Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
                Cow::Owned(s) => visitor.visit_string(s),
            },
            Some(b'-' | b'0'..=b'9') => match self.parse_number()? {
                ParsedNumber::Int(i) => visitor.visit_i64(i),
                ParsedNumber::Uint(u) => visitor.visit_u64(u),
                ParsedNumber::Float(f) => visitor.visit_f64(f),
            },
            Some(b'[') => self.deserialize_seq(visitor),
            Some(b'{') => self.deserialize_map(visitor),
            Some(_) => Err(self.err("unexpected token")),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        match self.peek() {
            Some(b't') => {
                self.expect_bytes(b"true")?;
                visitor.visit_bool(true)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                visitor.visit_bool(false)
            }
            _ => Err(self.err("expected boolean")),
        }
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        match self.parse_string_cow()? {
            Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        if self.peek() == Some(b'n') {
            self.expect_bytes(b"null")?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        self.expect_bytes(b"null")?;
        visitor.visit_unit()
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        if self.peek() != Some(b'[') {
            return Err(self.err("expected `[`"));
        }
        self.enter_container()?;
        self.pos += 1;
        let value = visitor.visit_seq(JsonSeqAccess {
            parser: self,
            first: true,
        })?;
        self.skip_ws();
        if self.peek() != Some(b']') {
            return Err(self.err("expected `]`"));
        }
        self.pos += 1;
        self.exit_container();
        Ok(value)
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err(self.err("expected `{`"));
        }
        self.enter_container()?;
        self.pos += 1;
        let value = visitor.visit_map(JsonMapAccess {
            parser: self,
            first: true,
        })?;
        self.skip_ws();
        if self.peek() != Some(b'}') {
            return Err(self.err("expected `}`"));
        }
        self.pos += 1;
        self.exit_container();
        Ok(value)
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map(visitor)
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.skip_value()?;
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char bytes byte_buf
        unit_struct newtype_struct tuple tuple_struct enum
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct JsonSeqAccess<'a, 'de> {
    parser: &'a mut Parser<'de>,
    first: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl<'de> SeqAccess<'de> for JsonSeqAccess<'_, 'de> {
    type Error = JsonError;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.parser.skip_ws();
        if self.parser.peek() == Some(b']') {
            return Ok(None);
        }
        if !self.first {
            if self.parser.peek() != Some(b',') {
                return Err(self.parser.err("expected `,` or `]` in array"));
            }
            self.parser.pos += 1;
            self.parser.skip_ws();
        }
        self.first = false;
        seed.deserialize(&mut *self.parser).map(Some)
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct JsonMapAccess<'a, 'de> {
    parser: &'a mut Parser<'de>,
    first: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl<'de> MapAccess<'de> for JsonMapAccess<'_, 'de> {
    type Error = JsonError;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        self.parser.skip_ws();
        if self.parser.peek() == Some(b'}') {
            return Ok(None);
        }
        if !self.first {
            if self.parser.peek() != Some(b',') {
                return Err(self.parser.err("expected `,` or `}` in object"));
            }
            self.parser.pos += 1;
            self.parser.skip_ws();
        }
        self.first = false;
        seed.deserialize(&mut *self.parser).map(Some)
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        self.parser.skip_ws();
        if self.parser.peek() != Some(b':') {
            return Err(self.parser.err("expected `:` after object key"));
        }
        self.parser.pos += 1;
        seed.deserialize(&mut *self.parser)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_all_rfc8259_escapes_and_surrogate_pairs() {
        assert_eq!(
            unescape_json_str_inner("plain text").as_deref(),
            Some("plain text")
        );
        assert_eq!(
            unescape_json_str_inner(r#"\" \\ \/ \b \f \n \r \t"#).as_deref(),
            Some("\" \\ / \x08 \x0c \n \r \t")
        );
        assert_eq!(
            unescape_json_str_inner(r"\u0041\u00e9\u4e2d\u0000").as_deref(),
            Some("Aé中\0")
        );
        // UTF-16 surrogate pair for U+1F600 (😀) and U+1D11E (𝄞)
        assert_eq!(
            unescape_json_str_inner(r"hi \uD83D\uDE00 \ud834\udd1e!").as_deref(),
            Some("hi 😀 𝄞!")
        );
    }

    #[test]
    fn rejects_invalid_json_string_escapes_and_control_bytes() {
        // Unknown escape
        assert_eq!(unescape_json_str_inner(r"bad\x20escape"), None);
        // Trailing backslash
        assert_eq!(unescape_json_str_inner(r"trailing\"), None);
        // Unescaped quote
        assert_eq!(unescape_json_str_inner("un\"escaped"), None);
        // Unescaped control characters < 0x20
        assert_eq!(unescape_json_str_inner("line\nbreak"), None);
        assert_eq!(unescape_json_str_inner("tab\there"), None);
        assert_eq!(unescape_json_str_inner("null\x00byte"), None);
        assert_eq!(unescape_json_str_inner("ctrl\x1fbyte"), None);
        // Truncated or non-hex \u
        assert_eq!(unescape_json_str_inner(r"\u123"), None);
        assert_eq!(unescape_json_str_inner(r"\u123g"), None);
        // Lone high surrogate
        assert_eq!(unescape_json_str_inner(r"\uD83D"), None);
        assert_eq!(unescape_json_str_inner(r"\uD83Dabc"), None);
        assert_eq!(unescape_json_str_inner(r"\uD83D\u0041"), None);
        // Lone low surrogate
        assert_eq!(unescape_json_str_inner(r"\uDE00"), None);
    }

    #[test]
    fn escapes_strings_per_rfc8259() {
        let mut out = String::new();
        write_escaped_string("a\"b\\c\x08\x0c\n\r\t\x00\x1f😀", &mut out);
        assert_eq!(out, r#""a\"b\\c\b\f\n\r\t\u0000\u001f😀""#);
    }

    #[test]
    fn parses_manifest_values_and_rejects_malformed_json() {
        let parsed =
            parse_manifest_value(r#"{"b": 1, "a": [true, false, null, -42, 1.5, "ok\n"], "b": 2}"#)
                .unwrap();
        assert_eq!(
            parsed,
            ManifestValue::Object(vec![
                ("b".into(), ManifestValue::Int(2)),
                (
                    "a".into(),
                    ManifestValue::Array(vec![
                        ManifestValue::Bool(true),
                        ManifestValue::Bool(false),
                        ManifestValue::Null,
                        ManifestValue::Int(-42),
                        ManifestValue::Float(1.5),
                        ManifestValue::String("ok\n".into()),
                    ])
                ),
            ])
        );

        assert!(parse_manifest_value("").is_err());
        assert!(parse_manifest_value("[1,]").is_err());
        assert!(parse_manifest_value(r#"{"a":1,}"#).is_err());
        assert!(parse_manifest_value("01").is_err());
        assert!(parse_manifest_value("1.").is_err());
        assert!(parse_manifest_value("1e").is_err());
        assert!(parse_manifest_value("true false").is_err());
        // Nesting depth limit
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert!(parse_manifest_value(&deep).is_err());
    }
}
