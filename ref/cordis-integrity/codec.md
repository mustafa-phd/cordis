# `crates/cordis-integrity` — Codec (`src/codec/*`)

Covers `src/codec/mod.rs` (392 lines), `src/codec/depth.rs` (374 lines), and `src/codec/varint.rs` (128 lines). All three files are `no_std` + `alloc` compatible and `#![forbid(unsafe_code)]`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/codec/
├── mod.rs     (392 lines) Bounded Postcard encode/decode, StackOrVecBuf, hex LUT, W3C traceparent, PostcardCodec
├── depth.rs   (374 lines) DepthState/DepthGuard/DepthWrap, canonical_seed::{TrackSlice, CanonicalState}
└── varint.rs  (128 lines) Canonical LEB128 varint u64, WireCursor
```

### Internal & Cross-Module Communication

- `varint.rs` is consumed by:
  - `depth.rs` (`canonical_seed::TrackSlice` checks canonical varints during Serde deserialization).
  - `ledger.rs`, `trust_store/serde_wire.rs`, `checkpoint.rs`, `tile/posix/wal.rs` (direct `WireCursor` / `write_varint_u64` framing).
- `depth.rs` is consumed by:
  - `codec/mod.rs` (`decode_postcard_with_limits`, `decode_postcard_borrowed_with_limits`, `decode_postcard_prefix_with_limits`).
  - `ledger.rs`, `trust_store/serde_wire.rs`, `checkpoint.rs`, `pqc.rs` (via `canonical_seed::decode_postcard_canonical_seed_{prefix,with_limits}`).
- `codec/mod.rs` is consumed crate-wide (`wire.rs`, `hash.rs`, `pqc.rs`, `attestation/*`, `tile/*`) and by nearly every other Cordis crate (`cordis-server`, `cordis-ssr`, `cordis-template`, `cordis-fs`, `cordis-package-sdk`, `cordis-http`, `cordis-logger`).

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/codec/mod.rs` (lines 1–392)

- **Limits & errors** (`17-60`):
  - `DEFAULT_MAX_POSTCARD_BYTES = 4 * 1024 * 1024` (4 MiB), `DEFAULT_MAX_POSTCARD_DEPTH = 128`.
  - `PostcardDecodeError`: `PayloadTooLarge { actual, max }`, `DepthExceeded { max }`, `TrailingBytes { count }`, `Postcard(postcard::Error)`. Uses `impl_display_error!`.
- **Hex LUT & codecs** (`62-123`):
  - `HEX_NIBBLE_LUT: [u8; 256]` (compile-time generated; `0xFF` for invalid bytes) and `pub const fn hex_nibble(b: u8) -> Option<u8>`.
  - `HEX_LOWER: &[u8; 16] = b"0123456789abcdef"`.
  - `encode_hex_lower(&[u8]) -> String`, `decode_hex_array<const N: usize>(&str) -> Result<[u8; N], String>`, `decode_hex_bytes(&str) -> Result<Vec<u8>, String>` (exact offset reporting on invalid hex char).
- **W3C Trace Context Level 1** (`125-171`):
  - `parse_traceparent(&str) -> Option<([u8; 16], [u8; 8], u8)>`: Trims ASCII SP/HTAB, requires lowercase hex, rejects version `ff`, all-zero `trace_id`, all-zero `span_id`, and trailing fields on version `00` while allowing `-<ext>` on future versions `01..=fe`.
  - `format_traceparent(&[u8; 16], &[u8; 8], u8) -> Option<String>`: Formats canonical 55-byte `00-<32hex>-<16hex>-<2hex>` string, rejecting all-zero IDs.
- **Stack-first bounded encoding** (`173-295`):
  - `StackOrVecBuf<const N: usize>`: Stack `[u8; N]` buffer that spills lazily to `Vec<u8>` on overflow; avoids heap allocation for small RPC/IPC messages.
  - `StackOrVecFlavor<'a, const N: usize>`: `postcard::ser_flavors::Flavor` writing into `StackOrVecBuf` while enforcing `max_bytes` and recording `overflow: &mut Option<usize>` on cap breach.
  - `BoundedVecFlavor<'a>`: Writes directly into a caller-supplied `&mut Vec<u8>` up to `max_bytes`.
  - `encode_postcard`, `encode_postcard_bounded`, `encode_postcard_into_bounded`, `encode_postcard_append_bounded`, `encode_postcard_framed_into_bounded` (reserves 4-byte big-endian length prefix, serializes payload directly after it, then backfills length — zero extra copy; clears buffer on error), `with_encoded_postcard_bounded`.
- **Bounded decoding & trait** (`297-392`):
  - `decode_postcard`, `decode_postcard_bounded`, `decode_postcard_prefix_with_limits`, `decode_postcard_borrowed_with_limits`, `decode_postcard_with_limits`.
  - Rejects oversized input _before_ invoking Serde, wraps `postcard::Deserializer` in `DepthWrap`, and rejects trailing bytes (`TrailingBytes { count }`) unless using `*_prefix_*`.
  - `PostcardCodec`: Blanket extension trait (`to_postcard`, `from_postcard`, `from_postcard_bounded`, `from_postcard_with_limits`) implemented for all `Serialize + DeserializeOwned`.

### 2.2 `src/codec/depth.rs` (lines 1–374)

- **Depth tracking** (`14-66`):
  - `DepthState` (`Cell<usize>` remaining + `Cell<bool>` latched `exceeded`) and RAII `DepthGuard<'a>` (restores `remaining` on `Drop`, so sibling branches don't accumulate depth; `DepthGuard::noop()` for non-recursive paths).
- **`DepthWrap<T, S>`** (`68-237`):
  - Generic wrapper implementing `serde::Deserializer`, `SeqAccess`, `MapAccess`, `EnumAccess`, and `VariantAccess`.
  - `WrapState` trait abstracts over `DepthState` (depth only) and `CanonicalState` (depth + canonical varint + string limit pre-check + `Blake3Hash` fast path).
  - Entering `deserialize_seq`, `deserialize_map`, `deserialize_struct`, `deserialize_tuple`, `deserialize_tuple_struct`, `deserialize_option`, `deserialize_enum`, `deserialize_newtype_struct` acquires a `DepthGuard`.
  - `deserialize_newtype_struct` special-cases `"Blake3Hash"` when `CanonicalState` is active to read 32 raw bytes directly from the slice without 32 per-byte Serde calls.
- **`canonical_seed` submodule** (`239-374`):
  - `TrackSlice<'a>`: Custom `postcard::de_flavors::Flavor` wrapping `&'a [u8]` that tracks position and validates canonical LEB128 varints on every integer/length decode.
  - `CanonicalState<'a>`: Combines `DepthState`, optional `ErrorSlot` string-length pre-check (rejecting oversized strings _before_ Postcard allocates), and varint canonicality checking.
  - `decode_postcard_canonical_seed_prefix` / `decode_postcard_canonical_seed_with_limits`: Used by `ledger`, `checkpoint`, `pqc`, and `trust_store` to enforce non-malleable binary wire encodings.

### 2.3 `src/codec/varint.rs` (lines 1–128)

- **`VarintError`** (`7-16`): `Eof`, `Overflow`, `NonCanonical`.
- **LEB128 functions** (`18-62`):
  - `read_varint_u64(input: &[u8]) -> Result<(u64, &[u8]), VarintError>`: Rejects >10 bytes, rejects 10th byte `> 0x01` (`Overflow`), and rejects any multi-byte varint whose final byte is `0x00` (`NonCanonical`, e.g., `[0x80, 0x00]`).
  - `write_varint_u64(&mut Vec<u8>, u64)`, `varint_u64_len(u64) -> usize`, `postcard_varint_len(usize) -> usize`, `write_len_prefixed_bytes(&mut Vec<u8>, &[u8])`.
- **`WireCursor<'a>`** (`64-128`):
  - Zero-copy slice cursor with `peek`, `remaining_len`, `is_empty`, `read_u8`, `read_exact<const N: usize>`, `read_bytes(len)`, `read_varint_u64`, `read_varint_usize` (fails closed with `VarintError::Overflow` on 32-bit targets for values `> u32::MAX`), `read_bounded_bytes(max_len)`, `read_str`.
  - `WireCursorError`: `UnexpectedEnd`, `BadVarint(VarintError)`, `LimitExceeded { actual, max }`, `BadUtf8`.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`with_encoded_postcard_bounded` ignores `StackOrVecBuf` right above it (`src/codec/mod.rs:251-254`)**:
   - Lines `173-249` carefully implement `StackOrVecBuf<N>` and `StackOrVecFlavor` specifically to avoid heap allocations for small bounded Postcard encodes.
   - Immediately below at lines `251-254`, `with_encoded_postcard_bounded` simply calls `let bytes = encode_postcard_bounded(value, max_bytes)?; Ok(f(&bytes))`, which unconditionally allocates a heap `Vec<u8>` via `BoundedVecFlavor`.
   - **Recommendation**: Back `with_encoded_postcard_bounded` with `StackOrVecBuf::<256>::new()` + `StackOrVecFlavor` so small payloads (used heavily by `cordis-template` host calls) stay completely on the stack.
