//! BLAKE3 hashing, post-quantum cryptography (FIPS 204 ML-DSA-65),
//! revocation-aware trust stores, bounded postcard codec, and tamper-evident audit ledgers.
//!
//! # Audit Status
//!
//! The `fips204` (FIPS 204 ML-DSA-65) crate used under the `pqc` feature implements the NIST
//! post-quantum standard in pure Rust, but has not undergone an independent third-party
//! cryptographic audit. Review its audit status before relying on it for high-assurance
//! production deployments.

#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
macro_rules! impl_display_error {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl core::fmt::Display for $ty {
      fn fmt(&self, $f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl core::error::Error for $ty {}
  };
}
#[cfg(any(feature = "ledger", feature = "pqc"))]
macro_rules! impl_seq_seed {
  ($seed:ty => $val:ty, de: |$s:ident, $d:ident| $de:expr) => {
    impl<'de> serde::de::DeserializeSeed<'de> for $seed {
      type Value = $val;
      fn deserialize<D: serde::Deserializer<'de>>(self, $d: D) -> Result<$val, D::Error> {
        let $s = self;
        $de
      }
    }
  };
  ($seed:ty => $val:ty, expecting: $exp:literal, de: |$s:ident, $d:ident| $de:expr, visit_seq: |$vs:ident, $seq:ident| $body:block) => {
    impl<'de> serde::de::Visitor<'de> for $seed {
      type Value = $val;
      fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str($exp)
      }
      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut $seq: A) -> Result<$val, A::Error> {
        let $vs = self;
        $body
      }
    }
    impl_seq_seed!($seed => $val, de: |$s, $d| $de);
  };
}
pub mod ascii;
#[cfg(feature = "attestation")]
pub mod attestation;
pub mod codec;
pub mod config_de;
#[cfg(feature = "hash")]
mod error;
#[cfg(all(feature = "fs-confinement", not(target_arch = "wasm32")))]
pub mod fs_confinement;
pub mod fxhash;
#[cfg(feature = "hash")]
mod hash;
pub mod http;
pub mod inline_map;
#[cfg(feature = "hash")]
pub mod merkle;
#[cfg(feature = "pqc")]
pub mod pqc;
pub mod ssrf;
#[cfg(feature = "hash")]
pub mod symmetric_key;
#[cfg(feature = "ledger")]
#[path = "."]
mod transparency {
  #[cfg(feature = "pqc")]
  pub(in crate::transparency) mod checkpoint;
  pub mod ledger;
  #[cfg(not(target_arch = "wasm32"))]
  pub(in crate::transparency) mod posix;
  pub mod tile;
  #[cfg(feature = "c2sp")]
  pub mod witness;
}
#[cfg(feature = "c2sp")]
pub use transparency::witness;
#[cfg(feature = "ledger")]
pub use transparency::{ledger, tile};
#[cfg(feature = "pqc")]
mod trust_store;
#[cfg(all(unix, feature = "std"))]
pub mod unix_socket;
pub mod wire;
pub use ascii::{find_byte_swar, has_byte_swar, has_byte_swar_mask, has_zero_byte, parse_ascii_u64};
#[cfg(feature = "attestation")]
pub use attestation::*;
pub use codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, DepthGuard, DepthState, DepthWrap, HEX_LOWER, HEX_NIBBLE_LUT, PostcardCodec, PostcardDecodeError, StackOrVecBuf, StackOrVecFlavor,
  VarintError, WireCursor, WireCursorError, WrapState, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_borrowed_with_limits, decode_postcard_bounded,
  decode_postcard_prefix_with_limits, decode_postcard_with_limits, encode_hex_lower, encode_hex_lower_stack, encode_postcard, encode_postcard_bounded, encode_postcard_framed_into_bounded,
  encode_postcard_into_bounded, format_traceparent, hex_nibble, parse_traceparent, postcard_varint_len, read_varint_u64, varint_u64_len, with_encoded_postcard_bounded, write_len_prefixed_bytes,
  write_varint_u64,
};
pub use config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeDeserializer, ConfigNodeKind, deserialize_config_node, normalize_config_key};
#[cfg(feature = "hash")]
pub use error::IntegrityError;
pub use fxhash::{FX_K, FxBuildHasher, FxHasher, fx_hash_ascii_lowercase, fx_hash_bytes, fx_hash_one, fx_hash_str, fx_hash_str_pair, fx_mix, fx_process_seed};
#[cfg(feature = "std")]
pub use fxhash::{FxHashMap, FxHashSet};
#[cfg(feature = "hash")]
pub use hash::{
  BLAKE3_HASH_LEN, Blake3Hash, Blake3HashFlavor, Blake3Hasher, SHA256_HASH_LEN, SHA384_HASH_LEN, SHA512_HASH_LEN, blake3_hash, blake3_xof_rekey_fill, constant_time_eq_32, constant_time_eq_bytes,
  ser_blake3_hex, ser_blake3_hex_slice, ser_opt_blake3_hex, sha256_bytes, sha384_bytes, sha512_bytes,
};
pub use http::{
  HTTP_FIELD_VAL_LUT, decode_percent_strict, decode_percent_strict_cow, decode_percent_strict_into, is_valid_http_field_value, is_valid_http_field_value_bytes, is_valid_http_host,
  is_valid_http_host_bytes, is_valid_http_token, validate_authority_and_host, validate_http_headers,
};
pub use inline_map::{HeapTable, InlineMap};
#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "hash")]
pub use merkle::{MerkleConsistencyProof, MerkleFrontier, MerkleInclusionProof, merkle_empty_root, merkle_leaf_hash, merkle_node_hash, verify_consistency, verify_inclusion};
pub use postcard::Error as PostcardError;
#[cfg(feature = "pqc")]
pub use pqc::*;
pub use ssrf::{
  IpClass, SsrfIpPolicy, classify_ip, classify_ipv4, classify_ipv6, is_blocked_ip, is_blocked_ip_for_policy, is_loopback_domain, is_loopback_ip, is_private_ip, is_private_ipv4, is_private_ipv6,
  normalize_ip,
};
#[cfg(feature = "hash")]
pub use symmetric_key::{SYMMETRIC_KEY_LEN, SymmetricKey, SymmetricKeyRing};
#[cfg(feature = "ledger")]
pub use tile::*;
#[cfg(all(unix, feature = "std"))]
pub use unix_socket::{BoundUnixSocket, UnixSocketCleanup, bind_unix_listener, remove_unix_socket_if_owned};
pub use wire::{DEFAULT_MAX_ENVELOPE_BYTES, DirEntry, EntryType, HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, Stats};
pub const fn civil_from_days(z: i64) -> (i64, u8, u8) {
  let z = z + 719_468;
  let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let (d, m) = ((doy - (153 * mp + 2) / 5 + 1) as u8, (if mp < 10 { mp + 3 } else { mp - 9 }) as u8);
  (yoe as i64 + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

pub const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
  let y = y - if m <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u64;
  let m = m as u64;
  let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as u64 - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe as i64 - 719_468
}

#[cfg(not(feature = "std"))]
use alloc::string::String;

/// Formats a Unix timestamp in seconds as a UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
  let days = (unix_secs / 86_400) as i64;
  let rem = (unix_secs % 86_400) as u32;
  let (year, month, day) = civil_from_days(days);
  let hour = rem / 3_600;
  let minute = (rem % 3_600) / 60;
  let second = rem % 60;
  alloc::format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(feature = "std")]
pub fn sidecar_path_for(path: &std::path::Path, ext: &str) -> std::path::PathBuf {
  let mut os = path.as_os_str().to_os_string();
  os.push(".");
  os.push(ext);
  std::path::PathBuf::from(os)
}
