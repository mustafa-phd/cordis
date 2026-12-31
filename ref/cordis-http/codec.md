# `crates/cordis-http` — Compression & Decompression Codecs (`codec/*`)

Part 2 line-by-line reference for `#[cfg(feature = "compression")]` streaming and buffered codecs (`gzip`, `deflate`, `br`, `zstd`), pooled codec instances, bomb/ratio/frame budgets, and `spawn_blocking` offload.

---

## 1. `crates/cordis-http/src/codec/mod.rs` (251 lines)

Public decompression API, multi-layer streaming state machine (`DecompressWork`), `HttpResponse` wrapper, and `spawn_blocking` offload helpers.

### Imports & Constants (`L1-18`)

- Re-exports `compress::{compress_bytes, compress_bytes_native, compress_bytes_offload, compress_bytes_offload_native, compress_stream, compress_stream_native}` (`L4`).
- Uses `decoders::{Budget, DECOMPRESS_OFFLOAD_THRESHOLD, INLINE_DECOMPRESS_BUDGET_LIMIT, StreamDecoder, decompress_bytes_layers_sync, decompress_bytes_with_budget, task_err, try_decompress_layers_inline}` (`L6-9`).
- `DECOMPRESS_BATCH_CAP: usize = 64 * 1024` (`L16`): Maximum compressed bytes coalesced into a single `ChunkBatch` before flushing through the decoder (amortizes `spawn_blocking` dispatch overhead).
- `DECOMPRESS_SLAB_MIN: usize = 64 * 1024` (`L17`): Minimum output `BytesMut` slab capacity for amortized zero-copy `split().freeze()` slices.

### Public & Internal Functions

| Symbol                                                      | Lines      | Visibility      | Workspace Call Sites                                                   | Purpose & Rationale                                                                                                                                                                                                                                                                                                                                                |
| ----------------------------------------------------------- | ---------- | --------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `decompress_bytes(enc, data, max_body, max_ratio)`          | `L19-22`   | `pub fn`        | `crates/cordis-server/tests/suite/common.rs:308`                       | Synchronous single-layer decompression enforcing `Budget::new(max_body, max_ratio, data.len())`.                                                                                                                                                                                                                                                                   |
| `decompress_bytes_layers(raw, layers, max_body, max_ratio)` | `L24-30`   | `pub async fn`  | `crates/cordis-server/src/request/body.rs:131`, `codec::wrap_response` | Async multi-layer decompression: first tries `try_decompress_layers_inline` when `raw.len() < DECOMPRESS_OFFLOAD_THRESHOLD` (8 KiB), capping inline output at `INLINE_DECOMPRESS_BUDGET_LIMIT` (64 KiB); if the payload expands past 64 KiB or starts ≥8 KiB, offloads to `tokio::task::spawn_blocking` so CPU-bound decompression never stalls the async reactor. |
| `BoxCodecStream<E>`                                         | `L32`      | `pub type`      | `decompress_stream`, `compress_stream*`                                | `Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>`.                                                                                                                                                                                                                                                                                                            |
| `DecompressWork` (`new`, `finish_slab`, `run_batch`)        | `L34-92`   | private         | `decompress_stream`                                                    | Holds `decoders: Vec<StreamDecoder>` (one per stacked encoding), shared `Budget`, reusable `BytesMut` output slab, and `scratch: Vec<u8>`. `run_batch(input, eof)` pipes bytes through all layers sequentially; `finish_slab()` freezes and returns the produced `Bytes` while retaining remaining slab capacity.                                                  |
| `IngestStep` & `ingest_chunk`                               | `L94-118`  | private         | `decompress_stream`                                                    | Buffers incoming chunks into `ChunkBatch<Bytes>` up to `DECOMPRESS_BATCH_CAP`, returning `Ready(batch)` / `Continue` / `Eof` / `Err(e)` so small TCP chunks are coalesced before waking a blocking thread.                                                                                                                                                         |
| `decompress_stream`                                         | `L120-217` | `pub fn`        | `codec::wrap_response`, `crates/cordis-server/src/request/body.rs:121` | Builds a `futures_util::stream::unfold` streaming multi-layer decompressor. Runs small batches inline (`< DECOMPRESS_OFFLOAD_THRESHOLD`) with `INLINE_DECOMPRESS_BUDGET_LIMIT`, automatically switching to `spawn_blocking` (`offload_dec`) when a batch is large or expands past the inline cap. Preserves upstream error types via `map_err`.                    |
| `wrap_response`                                             | `L219-243` | `pub(crate) fn` | `body::maybe_decompress_response`                                      | Removes `Content-Encoding` and `Content-Length` headers (no longer valid after decoding), preserves `TrailersSlot` intact across the replacement `ResponseBody`, and uses the buffered fast path (`ResponseBody::take_buffered`) or `decompress_stream` for streaming responses.                                                                                   |
| `maybe_offload` / `offload_dec`                             | `L245-251` | private         | `compress.rs`, `codec/mod.rs`                                          | Conditional `tokio::task::spawn_blocking` on native; direct inline execution on `wasm32`.                                                                                                                                                                                                                                                                          |

---

## 2. `crates/cordis-http/src/codec/compress.rs` (237 lines)

Pooled `gzip`, `deflate`, `br` (brotli), and `zstd` compression for both buffered payloads and streaming bodies (consumed by `crates/cordis-server`).

### Thread-Local Pools & Constants (`L8-22`)

- `GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]` (`L8`): Static RFC 1952 header (DEFLATE method, OS = unknown, mtime = 0 for deterministic output).
- `StdBrEnc = brotli::CompressorWriter<NativeBytesWriter>` (`L9`): Writes brotli output directly into `ntex::util::BytesMut` without an intermediate `Vec<u8>`.
- `GZIP_ENC_STREAM_POOL`, `DEFLATE_ENC_STREAM_POOL`, `ZSTD_ENC_STREAM_POOL` (`L12-14`): Thread-local `RefCell<Vec<...>>` pools (capped at 8 via `PooledCodec`) reusing heavy `flate2::Compress` and `zstd::stream::raw::Encoder` allocations across requests.
- `new_brotli_enc(lgwin: u32)` (`L17-19`): Quality 4 (fast server-friendly tradeoff) with configurable window (`lgwin` clamped for small inputs to save memory).
- `write_gzip_trailer` (`L20-22`): Appends little-endian CRC32 + ISIZE.

### Streaming & Buffered Compression (`L24-237`)

- `compress_flate_into` (`L24-35`): Loops `comp.compress_vec` with `FlushCompress::None` / `FlushCompress::Finish` until input is consumed or `Status::StreamEnd`.
- `FlateStreamEnc` (`L37-73`): Wraps `PooledCodec<flate2::Compress>`, optional `flate2::Crc` (for gzip), and `wrote_header: bool`. `step(input, eof)` writes `GZIP_HEADER` on first chunk, compresses with `FlushCompress::Sync` on non-EOF chunks (ensuring streaming flush visibility for SSE/incremental clients) or `Finish` + gzip trailer on EOF, and returns `(Option<StreamEncoder>, ntex::util::Bytes)`.
- `step_zstd` (`L75-114`): Drives `zstd::stream::raw::Encoder` with `Operation::run` + `flush` (non-EOF) / `finish` (EOF), returning the pooled encoder on completion.
- `StreamEncoder` (`L116-119`): `Flate(FlateStreamEnc) | Brotli(Box<StdBrEnc>) | Zstd(PooledCodec<zstd::stream::raw::Encoder<'static>>)`.
- **Public API**:
  - `compress_bytes(enc, input) -> io::Result<Vec<u8>>` (`L121-152`): One-shot compression using thread-local reusable encoders (single-shot zstd via `zstd::bulk::Compressor` / pooled raw encoder, flate2, brotli).
  - `compress_bytes_native(enc, input) -> io::Result<ntex::util::Bytes>` (`L153-155`).
  - `compress_bytes_offload_native` (`L156-158`) & `compress_bytes_offload` (`L159-161`): Offload to `spawn_blocking` when `input.len() >= offload_threshold`. Used by `crates/cordis-server/src/server/dispatch/mod.rs:236`.
  - `compress_stream` (`L162-166`) & `compress_stream_native` (`L167-237`): Streaming compression via `ChunkBatch` coalescing + conditional `spawn_blocking` offload. Used by `crates/cordis-server/src/server/dispatch/mod.rs:221`.

---

## 3. `crates/cordis-http/src/codec/decoders.rs` (676 lines)

Core decompression engines, decompression-bomb budget accounting, multi-frame gzip/zstd/deflate handling, and thread-local decoder pools.

### Constants & Security Limits (`L5-13`)

- `DECOMPRESS_OFFLOAD_THRESHOLD: usize = 8 * 1024` (`L5`): Inputs ≥8 KiB offload to `spawn_blocking`.
- `INLINE_DECOMPRESS_BUDGET_LIMIT: usize = 64 * 1024` (`L6`): Inline decompression aborts with `INLINE_OFFLOAD_SENTINEL` (`L7`) if output exceeds 64 KiB, transparently retrying on a blocking thread.
- `MAX_DECOMPRESS_PREALLOC: usize = 256 * 1024` (`L8`): Caps pre-allocation from untrusted gzip ISIZE or zstd frame-content-size headers (defeats forged-header OOM attacks!).
- `ZSTD_WINDOW_LOG_MAX: u32 = 23` (`L9`): 8 MiB zstd window cap (`set_parameter(WindowLogMax(23))` in `new_raw_zstd_decoder`, `L62-67`) preventing 128 MiB+ zstd window-allocation DoS.
- `MAX_DECOMPRESS_FRAMES: usize = 64` (`L10`) & `MAX_EMPTY_DECOMPRESS_FRAMES: usize = 8` (`L11`): `FrameStats::record` (`L69-85`) rejects concatenated-frame floods (e.g., 1000 empty gzip/zstd members).
- `STREAM_POOL_CAP: usize = 8` (`L12`).

### Pooling & Budget (`L87-194`)

- `with_tls_slot!` (`L87-100`): Re-entrancy-safe thread-local scratch/decoder borrow macro (falls back to a fresh temporary if already borrowed).
- `INFLATE_STREAM_POOL` / `ZSTD_STREAM_POOL` (`L103-104`) & `PooledCodec<T>` (`L107-143`): RAII guard returning reset codecs to the thread-local pool on `Drop` (or dropping without pooling if `discard()` was called after an error).
- `Budget` (`L145-194`):
  - Tracks `max_body: Option<usize>`, `max_ratio: Option<usize>`, `comp_in: usize`, `produced: usize`.
  - `effective_limit()`: `min(max_body, comp_in.saturating_mul(max_ratio).max(MIN_RATIO_FLOOR))` (allows small valid payloads like a 2-byte gzip expanding to 20 bytes without false-positive ratio triggers while strictly capping expansion on larger streams).
  - `step_allow(buf_len, out_len, inline_cap)` (`L190-194`): Computes exact remaining byte allowance for the next decode step so a bomb cannot allocate gigabytes before the budget check fires.
  - Emits `ResponseBodyTooLarge` when `max_body` is exceeded, `DecompressionError` when `max_ratio` is exceeded.

### Format Decoders (`L196-676`)

- **`brotli_run_chunk`** (`L32-60`): Drives `brotli::BrotliDecompressStream` in bounded `step_allow` slices, enforcing `Budget` on every step.
- **`zstd_run_chunk`** (`L217-284`): Drives `zstd::stream::raw::Decoder` across concatenated frames, counting frames via `FrameStats` and enforcing `ZSTD_WINDOW_LOG_MAX` + `Budget`.
- **`inflate_into`** (`L286-336`): Drives `flate2::Decompress` with bounded scratch writes into `out`, enforcing `Budget` per chunk.
- **`GzParser`** (`L338-425`): Full incremental RFC 1952 multi-member gzip state machine (`GzState`: `Header`, `ExtraLen`, `Extra`, `FName`, `FComment`, `FHcrc`, `Body`, `Trailer`) verifying magic bytes `0x1f 0x8b`, method 8, optional FEXTRA/FNAME/FCOMMENT/FHCRC fields, CRC32, and ISIZE across arbitrary 1-byte chunk splits and concatenated members.
- **`StreamDecoder`** (`L427-532`): Unified enum (`Gzip`, `DeflateInit`, `Deflate`, `Brotli`, `Zstd`):
  - **Deflate auto-detection (`init_deflate`, `L473-491`)**: RFC 9110 `Content-Encoding: deflate` is notoriously sent as either zlib-wrapped (RFC 1950) or raw DEFLATE (RFC 1951); `DeflateInit` buffers the first byte(s) and tries zlib first, transparently falling back to raw DEFLATE via `try_zlib_or_raw` (`L534-547`).
- **One-shot fast paths (`L549-675`)**:
  - `gzip_isize_hint` (`L549-551`), `with_tls_decompress` (`L553-555`), `with_tls_scratch` (`L557-559`).
  - `decompress_bytes_with_budget` (`L562-589`): Dispatches to `decompress_zstd_tls_single` (`L591-612`, fast single-frame zstd using `get_frame_content_size` clamped by `MAX_DECOMPRESS_PREALLOC`), `decompress_zstd_tls_stream` (`L614-632`), `GzParser`, `try_zlib_or_raw`, or `brotli_run_chunk`.
  - `decompress_bytes_layers_sync` (`L634-643`) & `try_decompress_layers_inline` (`L645-675`): Run stacked `Content-Encoding` layers in order; `try_decompress_layers_inline` returns `Ok(None)` when `INLINE_OFFLOAD_SENTINEL` triggers so the caller offloads cleanly to `spawn_blocking`.
