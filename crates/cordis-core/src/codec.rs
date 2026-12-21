//! Shared binary `postcard` serialization helpers and [`PostcardCodec`] trait.

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Encodes any `Serialize` value into a compact binary `postcard` byte vector.
#[inline]
pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
}

/// Strictly decodes a `postcard` binary frame into `T`, rejecting any trailing unconsumed bytes.
#[inline]
pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
}

/// Decodes a `postcard` binary frame into `T` using standard `postcard::from_bytes`.
#[inline]
pub fn decode_postcard_lenient<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    postcard::from_bytes(bytes)
}

/// Blanket codec trait providing uniform `to_postcard` and `from_postcard` methods
/// for any `Serialize + DeserializeOwned` type.
pub trait PostcardCodec: Serialize + DeserializeOwned {
    /// Serializes `self` to compact binary `postcard` bytes.
    #[inline]
    fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        encode_postcard(self)
    }

    /// Strictly deserializes `Self` from binary `postcard` bytes, rejecting trailing bytes.
    #[inline]
    fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        decode_postcard(bytes)
    }
}

impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        id: u32,
        name: String,
    }

    #[test]
    fn round_trip_and_rejects_trailing_bytes() {
        let value = Sample {
            id: 7,
            name: "cordis".to_owned(),
        };
        let encoded = encode_postcard(&value).unwrap();
        assert_eq!(decode_postcard::<Sample>(&encoded).unwrap(), value);
        assert_eq!(
            <Sample as PostcardCodec>::from_postcard(&encoded).unwrap(),
            value
        );

        let mut trailing = encoded;
        trailing.push(0xFF);
        assert_eq!(
            decode_postcard::<Sample>(&trailing),
            Err(postcard::Error::DeserializeBadEncoding)
        );
    }
}
