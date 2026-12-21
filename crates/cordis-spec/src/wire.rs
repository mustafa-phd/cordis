//! Binary `postcard` wire serialization helpers for Cordis specification payloads.

/// Encode any serializable spec payload using the workspace binary `postcard` format.
pub fn encode_wire<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
}

/// Decode any deserializable spec payload from binary `postcard` bytes.
pub fn decode_wire<T: for<'de> serde::Deserialize<'de>>(
    bytes: &[u8],
) -> Result<T, postcard::Error> {
    postcard::from_bytes(bytes)
}
