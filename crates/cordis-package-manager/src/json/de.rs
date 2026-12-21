use std::borrow::Cow;

use serde::de::{self, Deserialize, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use super::error::JsonError;
use super::parser::{ParsedNumber, Parser};
use super::string::parse_hex4;

impl Parser<'_> {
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
}

/// Deserialize an RFC 8259 JSON string into `T` with zero-copy borrowed strings and
/// zero-allocation skipping of ignored fields.
pub(crate) fn from_str<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, JsonError> {
    let mut parser = Parser::new(text);
    let value = T::deserialize(&mut parser)?;
    parser.ensure_eof()?;
    Ok(value)
}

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

struct JsonSeqAccess<'a, 'de> {
    parser: &'a mut Parser<'de>,
    first: bool,
}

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

struct JsonMapAccess<'a, 'de> {
    parser: &'a mut Parser<'de>,
    first: bool,
}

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
