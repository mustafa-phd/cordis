//! Zero-dependency byte- and depth-bounded `postcard` deserialization helpers.

use std::cell::Cell;
use std::fmt;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

use crate::html::SsrError;

/// Default maximum container/enum nesting depth permitted when decoding `postcard` payloads.
pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;

/// Default maximum decoded byte length permitted for base64/postcard island props payloads (1 MiB).
pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;

/// Default maximum byte length permitted for WASM fragment request and response envelopes (4 MiB).
pub const DEFAULT_MAX_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum byte length permitted for JSON and `postcard` asset manifests (16 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Decodes a `postcard` payload enforcing `max_bytes`, [`DEFAULT_MAX_POSTCARD_DEPTH`],
/// and rejecting any trailing bytes with [`SsrError::Codec`].
pub(crate) fn from_postcard_bounded<T>(bytes: &[u8], max_bytes: usize) -> Result<T, SsrError>
where
    T: DeserializeOwned,
{
    from_postcard_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH)
}

/// Decodes a `postcard` payload with explicit byte-size and container/enum nesting
/// depth limits, rejecting any trailing bytes with [`SsrError::Codec`].
pub(crate) fn from_postcard_with_limits<T>(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<T, SsrError>
where
    T: DeserializeOwned,
{
    if bytes.len() > max_bytes {
        return Err(SsrError::Codec(format!(
            "postcard payload length ({} bytes) exceeds limit ({max_bytes} bytes)",
            bytes.len()
        )));
    }

    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let state = DepthState {
        depth: Cell::new(0),
        max_depth,
        exceeded: Cell::new(false),
    };
    let value = match T::deserialize(DepthLimitedDeserializer {
        inner: &mut inner,
        state: &state,
    }) {
        Ok(value) => value,
        Err(err) => {
            if state.exceeded.get() {
                return Err(SsrError::Codec(format!(
                    "postcard nesting depth exceeded limit ({max_depth})"
                )));
            }
            return Err(SsrError::from(err));
        }
    };

    let remaining = inner.finalize().map_err(SsrError::from)?;
    if !remaining.is_empty() {
        return Err(SsrError::Codec(format!(
            "unexpected {} trailing byte(s) in postcard payload",
            remaining.len()
        )));
    }
    Ok(value)
}

struct DepthState {
    depth: Cell<usize>,
    max_depth: usize,
    exceeded: Cell<bool>,
}

impl DepthState {
    fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
        let current = self.depth.get();
        if current >= self.max_depth {
            self.exceeded.set(true);
            return Err(de::Error::custom("postcard nesting depth exceeded"));
        }
        self.depth.set(current + 1);
        Ok(DepthGuard(self))
    }
}

struct DepthGuard<'a>(&'a DepthState);

impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
        self.0.depth.set(self.0.depth.get().saturating_sub(1));
    }
}

struct DepthLimitedDeserializer<'a, D> {
    inner: D,
    state: &'a DepthState,
}

impl<'a, 'de, D> Deserializer<'de> for DepthLimitedDeserializer<'a, D>
where
    D: Deserializer<'de>,
{
    type Error = D::Error;

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_any(DepthLimitedVisitor {
            visitor,
            state: self.state,
        })
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_bool(visitor)
    }

    fn deserialize_i8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_i8(visitor)
    }

    fn deserialize_i16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_i16(visitor)
    }

    fn deserialize_i32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_i32(visitor)
    }

    fn deserialize_i64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_i64(visitor)
    }

    fn deserialize_i128<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_i128(visitor)
    }

    fn deserialize_u8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_u8(visitor)
    }

    fn deserialize_u16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_u16(visitor)
    }

    fn deserialize_u32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_u32(visitor)
    }

    fn deserialize_u64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_u64(visitor)
    }

    fn deserialize_u128<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_u128(visitor)
    }

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_f32(visitor)
    }

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_f64(visitor)
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_char(visitor)
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_str(visitor)
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_string(visitor)
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_bytes(visitor)
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_byte_buf(visitor)
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_option(DepthLimitedVisitor {
            visitor,
            state: self.state,
        })
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_unit(visitor)
    }

    fn deserialize_unit_struct<V>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_newtype_struct(
            name,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_seq(DepthLimitedVisitor {
            visitor,
            state: self.state,
        })
    }

    fn deserialize_tuple<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_tuple(
            len,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_tuple_struct<V>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_tuple_struct(
            name,
            len,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_map(DepthLimitedVisitor {
            visitor,
            state: self.state,
        })
    }

    fn deserialize_struct<V>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_struct(
            name,
            fields,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_enum<V>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_enum(
            name,
            variants,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.deserialize_identifier(visitor)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let _guard = self.state.enter::<Self::Error>()?;
        self.inner.deserialize_ignored_any(DepthLimitedVisitor {
            visitor,
            state: self.state,
        })
    }
}

struct DepthLimitedVisitor<'a, V> {
    visitor: V,
    state: &'a DepthState,
}

impl<'a, 'de, V> Visitor<'de> for DepthLimitedVisitor<'a, V>
where
    V: Visitor<'de>,
{
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(formatter)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_bool(v)
    }

    fn visit_i8<E>(self, v: i8) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_i8(v)
    }

    fn visit_i16<E>(self, v: i16) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_i16(v)
    }

    fn visit_i32<E>(self, v: i32) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_i32(v)
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_i64(v)
    }

    fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_i128(v)
    }

    fn visit_u8<E>(self, v: u8) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_u8(v)
    }

    fn visit_u16<E>(self, v: u16) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_u16(v)
    }

    fn visit_u32<E>(self, v: u32) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_u32(v)
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_u64(v)
    }

    fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_u128(v)
    }

    fn visit_f32<E>(self, v: f32) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_f32(v)
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_f64(v)
    }

    fn visit_char<E>(self, v: char) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_char(v)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_str(v)
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_borrowed_str(v)
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_string(v)
    }

    fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_bytes(v)
    }

    fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_borrowed_bytes(v)
    }

    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_byte_buf(v)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_none()
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.visitor.visit_some(DepthLimitedDeserializer {
            inner: deserializer,
            state: self.state,
        })
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visitor.visit_unit()
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.visitor.visit_newtype_struct(DepthLimitedDeserializer {
            inner: deserializer,
            state: self.state,
        })
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.visitor.visit_seq(DepthLimitedSeqAccess {
            inner: seq,
            state: self.state,
        })
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.visitor.visit_map(DepthLimitedMapAccess {
            inner: map,
            state: self.state,
        })
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        self.visitor.visit_enum(DepthLimitedEnumAccess {
            inner: data,
            state: self.state,
        })
    }
}

struct DepthLimitedSeqAccess<'a, A> {
    inner: A,
    state: &'a DepthState,
}

impl<'a, 'de, A> SeqAccess<'de> for DepthLimitedSeqAccess<'a, A>
where
    A: SeqAccess<'de>,
{
    type Error = A::Error;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.inner.next_element_seed(DepthLimitedSeed {
            seed,
            state: self.state,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct DepthLimitedMapAccess<'a, A> {
    inner: A,
    state: &'a DepthState,
}

impl<'a, 'de, A> MapAccess<'de> for DepthLimitedMapAccess<'a, A>
where
    A: MapAccess<'de>,
{
    type Error = A::Error;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        self.inner.next_key_seed(DepthLimitedSeed {
            seed,
            state: self.state,
        })
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        self.inner.next_value_seed(DepthLimitedSeed {
            seed,
            state: self.state,
        })
    }

    fn next_entry_seed<K, V>(
        &mut self,
        kseed: K,
        vseed: V,
    ) -> Result<Option<(K::Value, V::Value)>, Self::Error>
    where
        K: DeserializeSeed<'de>,
        V: DeserializeSeed<'de>,
    {
        self.inner.next_entry_seed(
            DepthLimitedSeed {
                seed: kseed,
                state: self.state,
            },
            DepthLimitedSeed {
                seed: vseed,
                state: self.state,
            },
        )
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct DepthLimitedEnumAccess<'a, A> {
    inner: A,
    state: &'a DepthState,
}

impl<'a, 'de, A> EnumAccess<'de> for DepthLimitedEnumAccess<'a, A>
where
    A: EnumAccess<'de>,
{
    type Error = A::Error;
    type Variant = DepthLimitedVariantAccess<'a, A::Variant>;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let (val, variant) = self.inner.variant_seed(DepthLimitedSeed {
            seed,
            state: self.state,
        })?;
        Ok((
            val,
            DepthLimitedVariantAccess {
                inner: variant,
                state: self.state,
            },
        ))
    }
}

struct DepthLimitedVariantAccess<'a, A> {
    inner: A,
    state: &'a DepthState,
}

impl<'a, 'de, A> VariantAccess<'de> for DepthLimitedVariantAccess<'a, A>
where
    A: VariantAccess<'de>,
{
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.inner.newtype_variant_seed(DepthLimitedSeed {
            seed,
            state: self.state,
        })
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.tuple_variant(
            len,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.inner.struct_variant(
            fields,
            DepthLimitedVisitor {
                visitor,
                state: self.state,
            },
        )
    }
}

struct DepthLimitedSeed<'a, T> {
    seed: T,
    state: &'a DepthState,
}

impl<'a, 'de, T> DeserializeSeed<'de> for DepthLimitedSeed<'a, T>
where
    T: DeserializeSeed<'de>,
{
    type Value = T::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.seed.deserialize(DepthLimitedDeserializer {
            inner: deserializer,
            state: self.state,
        })
    }
}
