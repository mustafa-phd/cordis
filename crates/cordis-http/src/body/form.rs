use std::borrow::Cow;
use std::fmt;

use serde::Serialize;

use crate::error::HttpError;

#[derive(Debug)]
struct FormSerError(String);

impl fmt::Display for FormSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FormSerError {}

impl serde::ser::Error for FormSerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

trait PairSink {
    fn append_pair(&mut self, key: Cow<'_, str>, value: String);
}

impl PairSink for url::form_urlencoded::Serializer<'static, String> {
    fn append_pair(&mut self, key: Cow<'_, str>, value: String) {
        self.append_pair(&key, &value);
    }
}

impl PairSink for Vec<(String, Option<String>)> {
    fn append_pair(&mut self, key: Cow<'_, str>, value: String) {
        self.push((key.into_owned(), Some(value)));
    }
}

/// Encodes a `serde::Serialize` struct, map, or sequence of `(key, value)` pairs into
/// `application/x-www-form-urlencoded` bytes using `url::form_urlencoded`.
pub(super) fn encode_form_urlencoded<T: Serialize + ?Sized>(
    value: &T,
) -> Result<String, HttpError> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    value
        .serialize(FormTopLevelSerializer { ser: &mut ser })
        .map_err(|e| HttpError::config_error(format!("form encode failed: {e}")))?;
    Ok(ser.finish())
}

/// Encodes a `serde::Serialize` struct, map, or sequence of `(key, value)` pairs into
/// unencoded `(key, Some(value))` query parameter entries appended to `out`.
pub(crate) fn encode_query_pairs<T: Serialize + ?Sized>(
    value: &T,
    out: &mut Vec<(String, Option<String>)>,
) -> Result<(), HttpError> {
    let start_len = out.len();
    if let Err(e) = value.serialize(FormTopLevelSerializer { ser: out }) {
        out.truncate(start_len);
        return Err(HttpError::config_error(format!("query encode failed: {e}")));
    }
    Ok(())
}

struct FormTopLevelSerializer<'a, S: PairSink> {
    ser: &'a mut S,
}

impl<'a, S: PairSink> serde::Serializer for FormTopLevelSerializer<'a, S> {
    type Ok = ();
    type Error = FormSerError;
    type SerializeSeq = FormSeqSerializer<'a, S>;
    type SerializeTuple = FormSeqSerializer<'a, S>;
    type SerializeTupleStruct = serde::ser::Impossible<(), FormSerError>;
    type SerializeTupleVariant = serde::ser::Impossible<(), FormSerError>;
    type SerializeMap = FormMapSerializer<'a, S>;
    type SerializeStruct = FormStructSerializer<'a, S>;
    type SerializeStructVariant = serde::ser::Impossible<(), FormSerError>;

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(FormSeqSerializer { ser: self.ser })
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(FormSeqSerializer { ser: self.ser })
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(FormMapSerializer {
            ser: self.ser,
            pending_key: None,
        })
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(FormStructSerializer { ser: self.ser })
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
}

struct FormStructSerializer<'a, S: PairSink> {
    ser: &'a mut S,
}

impl<S: PairSink> serde::ser::SerializeStruct for FormStructSerializer<'_, S> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        if let Some(val) = value.serialize(FormScalarSerializer)? {
            self.ser.append_pair(Cow::Borrowed(key), val);
        }
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FormMapSerializer<'a, S: PairSink> {
    ser: &'a mut S,
    pending_key: Option<String>,
}

impl<S: PairSink> serde::ser::SerializeMap for FormMapSerializer<'_, S> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        self.pending_key = key.serialize(FormScalarSerializer)?;
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let Some(key) = self.pending_key.take() else {
            return Err(FormSerError("missing form map key".into()));
        };
        if let Some(val) = value.serialize(FormScalarSerializer)? {
            self.ser.append_pair(Cow::Owned(key), val);
        }
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FormSeqSerializer<'a, S: PairSink> {
    ser: &'a mut S,
}

impl<S: PairSink> serde::ser::SerializeSeq for FormSeqSerializer<'_, S> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(FormPairSerializer { ser: self.ser })
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl<S: PairSink> serde::ser::SerializeTuple for FormSeqSerializer<'_, S> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(FormPairSerializer { ser: self.ser })
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FormPairSerializer<'a, S: PairSink> {
    ser: &'a mut S,
}

impl<'a, S: PairSink> serde::Serializer for FormPairSerializer<'a, S> {
    type Ok = ();
    type Error = FormSerError;
    type SerializeSeq = serde::ser::Impossible<(), FormSerError>;
    type SerializeTuple = FormTuplePairSerializer<'a, S>;
    type SerializeTupleStruct = serde::ser::Impossible<(), FormSerError>;
    type SerializeTupleVariant = serde::ser::Impossible<(), FormSerError>;
    type SerializeMap = serde::ser::Impossible<(), FormSerError>;
    type SerializeStruct = serde::ser::Impossible<(), FormSerError>;
    type SerializeStructVariant = serde::ser::Impossible<(), FormSerError>;

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        if len != 2 {
            return Err(FormSerError(
                "form sequence elements must be 2-element (key, value) tuples".into(),
            ));
        }
        Ok(FormTuplePairSerializer {
            ser: self.ser,
            key: None,
            value: None,
            index: 0,
        })
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
}

struct FormTuplePairSerializer<'a, S: PairSink> {
    ser: &'a mut S,
    key: Option<String>,
    value: Option<String>,
    index: usize,
}

impl<S: PairSink> serde::ser::SerializeTuple for FormTuplePairSerializer<'_, S> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        match self.index {
            0 => self.key = value.serialize(FormScalarSerializer)?,
            1 => self.value = value.serialize(FormScalarSerializer)?,
            _ => {
                return Err(FormSerError(
                    "form sequence tuple must have exactly 2 elements".into(),
                ));
            }
        }
        self.index += 1;
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        if let (Some(k), Some(v)) = (self.key, self.value) {
            self.ser.append_pair(Cow::Owned(k), v);
        }
        Ok(())
    }
}

struct FormScalarSerializer;

impl serde::Serializer for FormScalarSerializer {
    type Ok = Option<String>;
    type Error = FormSerError;
    type SerializeSeq = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeTuple = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeTupleStruct = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeTupleVariant = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeMap = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeStruct = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeStructVariant = serde::ser::Impossible<Self::Ok, FormSerError>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        Ok(Some(if v { "true" } else { "false" }.to_owned()))
    }
    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_owned()))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        let s = std::str::from_utf8(v)
            .map_err(|_| FormSerError("form field bytes must be valid UTF-8".into()))?;
        Ok(Some(s.to_owned()))
    }
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(Some(variant.to_owned()))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(FormSerError(
            "nested variant values are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(FormSerError(
            "nested sequences are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(FormSerError(
            "nested tuples are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(FormSerError(
            "nested tuple structs are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(FormSerError(
            "nested tuple variants are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(FormSerError(
            "nested maps are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(FormSerError(
            "nested structs are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(FormSerError(
            "nested struct variants are not supported in form-urlencoded".into(),
        ))
    }
}
