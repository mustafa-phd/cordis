use cordis_core::codec::*;
use serde::Deserialize;
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sample {
  id: u32,
  name: String,
}

#[test]
fn round_trip_and_rejects_trailing_bytes() {
  let value = Sample { id: 7, name: "cordis".to_owned() };
  let encoded = encode_postcard(&value).unwrap();
  assert_eq!(decode_postcard::<Sample>(&encoded).unwrap(), value);
  assert_eq!(<Sample as PostcardCodec>::from_postcard(&encoded).unwrap(), value);

  let mut trailing = encoded;
  trailing.push(0xFF);
  assert_eq!(decode_postcard::<Sample>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
}

#[test]
fn hex_codecs_encode_and_decode_strictly() {
  assert_eq!(encode_hex_lower(&[]), "");
  assert_eq!(encode_hex_lower(&[0x00, 0x0a, 0xde, 0xad, 0xff]), "000adeadff");

  assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
  assert_eq!(decode_hex_bytes("000aDEadFF").unwrap(), vec![0x00, 0x0a, 0xde, 0xad, 0xff]);
  assert_eq!(decode_hex_bytes("abc"), Err(HexDecodeError::OddLength { actual: 3 }));
  assert_eq!(decode_hex_bytes("0aZZ"), Err(HexDecodeError::InvalidByte { offset: 2, byte: b'Z' }));

  let digest_bytes = [0xab; 32];
  let digest_hex = encode_hex_lower(&digest_bytes);
  assert_eq!(digest_hex.len(), 64);
  assert_eq!(decode_hex_array::<32>(&digest_hex).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>(&digest_hex.to_uppercase()).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>("deadbeef"), Err(HexDecodeError::InvalidLength { expected: 64, actual: 8 }));
  let mut bad_hex = digest_hex;
  bad_hex.replace_range(5..6, "g");
  assert_eq!(decode_hex_array::<32>(&bad_hex), Err(HexDecodeError::InvalidByte { offset: 5, byte: b'g' }));
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Nested {
  Leaf(u32),
  Wrap(Box<Nested>),
}

#[test]
fn bounded_postcard_enforces_byte_depth_and_trailing_byte_limits() {
  let shallow = Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(9)))));
  let bytes = encode_postcard(&shallow).unwrap();
  assert_eq!(decode_postcard_bounded::<Nested>(&bytes).unwrap(), shallow);
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, bytes.len(), DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), shallow);

  // Byte length limit
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, bytes.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: bytes.len() - 1 }));

  // Depth limit
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));

  // Deeply nested raw postcard payload (200 levels of Nested::Wrap -> Leaf(0))
  let mut deep = vec![1u8; 200];
  deep.extend_from_slice(&[0, 0]);
  assert_eq!(decode_postcard_bounded::<Nested>(&deep), Err(PostcardDecodeError::DepthExceeded { max: DEFAULT_MAX_POSTCARD_DEPTH }));

  // Trailing bytes
  let mut trailing = bytes;
  trailing.extend_from_slice(&[0xAA, 0xBB]);
  assert_eq!(decode_postcard_bounded::<Nested>(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 2 }));
}
