# `crates/cordis-integrity` — Merkle Tile Storage & Reader (`src/tile/*`)

Covers all 8 files under `src/tile/` (gated under `#[cfg(feature = "ledger")]`):

- `src/tile/mod.rs` (411 lines)
- `src/tile/ledger_store.rs` (532 lines)
- `src/tile/memory.rs` (217 lines)
- `src/tile/reader.rs` (225 lines)
- `src/tile/posix/mod.rs` (225 lines)
- `src/tile/posix/commit.rs` (270 lines)
- `src/tile/posix/recover.rs` (168 lines)
- `src/tile/posix/wal.rs` (326 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/tile/
├── mod.rs            (411 lines) C2SP tlog-tiles constants, path formatting/parsing, data-tile codec, MerkleTileStore trait, stateless proofs
├── ledger_store.rs   (532 lines) LedgerTileStore (HashIndex | Memory | External) with ActiveHashTile/ActiveDataTile caching
├── memory.rs         (217 lines) MemoryTileStore (RwLock, sparse BTreeMap, prefix-digest fast path)
├── reader.rs         (225 lines) TlogTileReader HTTP adapter (200/400/404, immutable vs no-cache headers)
└── posix/
    ├── mod.rs        (225 lines) PosixTileStore, .write.lock generation counter, active partial cache
    ├── commit.rs     (270 lines) Atomic multi-tile batch commit with rollback & prefix-digest verification
    ├── recover.rs    (168 lines) Crash recovery from WAL + legacy .p/* partials, partial pruning
    └── wal.rs        (326 lines) Append-only BLAKE3-checksummed postcard WAL frame codec
```

### Architecture & Data Flow

```text
IntegrityLedger (src/ledger.rs)
  └── LedgerTileStore (ledger_store.rs)
        ├── HashIndex  (default lightweight in-memory hash tiles for O(log N) proofs over retained entries)
        ├── Memory     (full in-memory hash + data tiles via MemoryTileStore)
        └── External   (Arc<dyn MerkleTileStore>, e.g., PosixTileStore)
              ├── append_leaves / append_batch -> TileAppend + DataTileAppend with keyed prefix_digest
              └── PosixTileStore (posix/*)
                    ├── partial tiles (width 1..255) -> linear append-only WAL (wal.rs) + active cache
                    ├── full tiles (width 256)       -> atomic commit (commit.rs) + prune WAL/partials (recover.rs)
                    └── cross-process invalidation   -> 8-byte generation counter in .write.lock
TlogTileReader (reader.rs)
  └── serves HTTP GET /{prefix}/checkpoint, /tile/{L}/{idx}[.p/{W}], /tile/data/{idx}[.p/{W}]
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/tile/mod.rs` (lines 1–411)

- **C2SP `tlog-tiles` constants** (`15-31`):
  - `TILE_HEIGHT = 8`, `TILE_WIDTH = 256`, `TILE_HASH_LEN = 32`, `FULL_TILE_BYTES = 8_192`, `MAX_TILE_LEVEL = 7` (covers $256^8 = 2^{64}$ leaves), `MAX_DATA_TILE_BYTES = 512 KiB`.
- **Keyed prefix digests** (`33-54`):
  - Domain-separated BLAKE3 keys `HASH_PREFIX_KEY` and `DATA_PREFIX_KEY` compute `hash_tile_prefix_digest` and `data_tile_prefix_digest` so incremental appends (`TileAppend` / `DataTileAppend`) can verify prefix immutability in O(1) without re-reading the entire existing partial tile.
- **Path formatting & strict validation** (`56-162`):
  - `format_tile_index(n)` -> base-1000 `xNNN` chunking (e.g., `1_234_567` -> `"x001/x234/567"`, `0` -> `"000"`).
  - `format_tile_path(prefix, level, index, width)` and `format_data_tile_path(prefix, index, width)`: Rejects traversal (`..`, `.`, leading `/`, `//`, `\`, `:`, NUL) in `prefix`, enforces `level <= 7` and `1..=256` width, appends `.p/{width}` for partials.
- **Data tile codec** (`164-205`): `encode_data_tile` / `decode_data_tile` (bounded Postcard `Vec<LedgerEntry>` capped at `MAX_DATA_TILE_BYTES` and exact expected `width`).
- **`MerkleTileStore` trait** (`207-286`):
  - Required: `read_tile`, `write_tile`.
  - Defaulted / batch / incremental: `write_tiles(&[TileWrite])`, `read_data_tile`, `write_data_tile`, `append_tiles(&[TileAppend], &[DataTileAppend])`, `complete_subtree_hash(level, index)` (O(1) lookup for full tiles).
- **Stateless proof builders** (`288-411`): `tile_merkle_root`, `tile_inclusion_proof`, `tile_consistency_proof` — compute RFC 9162 roots and proofs directly from any `MerkleTileStore` in $O(\log_{256} N)$ tile reads.

### 2.2 `src/tile/ledger_store.rs` (lines 1–532)

- **`LedgerTileStore` enum** (`21-38`): `HashIndex`, `Memory`, `External(Arc<dyn MerkleTileStore>)`.
- **Active tile caching** (`40-152`):
  - `ActiveHashTile` (tracks active right-edge partial tile per level `0..=7`, including its running `prefix_digest` and cached hashes) and `ActiveDataTile` (tracks active level-0 data tile + `prefix_digest`).
  - Eliminates redundant disk reads on sequential single-leaf and batch appends while maintaining exact prefix digests for `append_tiles`.
- **Batch & rollover math** (`154-380`):
  - `append_entry` / `append_entries`: Appends leaf hashes at level 0; whenever a tile reaches width `256`, collapses its 256 hashes into a parent hash at level `L + 1` and cascades up as needed. All affected tiles (hash + data) are submitted in a single `append_tiles` call _before_ mutating the ledger's in-memory state, ensuring atomicity on I/O error.
- **Proof & verification helpers** (`382-532`): `inclusion_proof`, `consistency_proof`, `root_at`, `read_entry_at` (used by `IntegrityLedger::get_verified`), and `verify_root_matches` (used by `attach_tile_store`).

### 2.3 `src/tile/memory.rs` (lines 1–217)

- **`MemoryTileStore`** (`19-217`):
  - Thread-safe `RwLock<MemoryTileInner>` storing sparse `BTreeMap<(u8, u64), HashTileSlot>` and `BTreeMap<u64, DataTileSlot>` (handles arbitrary sparse indices up to `u64::MAX / 256`).
  - Enforces append-only immutability: writing a shorter or equal prefix succeeds idempotently if identical and fails with `IntegrityError::Io` if any byte diverges; batch `write_tiles` / `append_tiles` validate all items before mutating so failures leave no partial state.
  - Precomputes and caches the 256-leaf subtree root (`complete_root: Option<Blake3Hash>`) when a tile reaches width 256, accelerating `complete_subtree_hash`.

### 2.4 `src/tile/reader.rs` (lines 1–225)

- **HTTP constants** (`12-16`): `TILE_CHECKPOINT_CONTENT_TYPE = "text/plain; charset=utf-8"`, `TILE_OCTET_STREAM_CONTENT_TYPE = "application/octet-stream"`, `TILE_IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable"`, `TILE_NO_CACHE_CONTROL = "no-cache"`.
- **Canonical path parser** (`18-127`):
  - `parse_tile_index` (rejects leading `x000/`, wrong digit counts, overflow `> u64::MAX`) and `parse_tile_path` -> `TileRequest::{Checkpoint, HashTile { level, index, width }, DataTile { index, width }}`.
  - Rejects query strings, fragments, NUL bytes, backslashes, `..`, `.`, leading zeros in `.p/{W}`, and `width == 0` or `>= 256` on `.p/`.
- **`TlogTileReader<S, C>`** (`129-225`):
  - `CheckpointProvider` trait (blanket-implemented for `Fn() -> Result<Option<String>, IntegrityError>`).
  - `handle_request(path)` / `serve(TileRequest)` -> `TileReadResponse` (`Ok`, `NotFound`, `BadRequest`).
  - Verifies returned tile length matches requested `width` (returns `IntegrityError::InvalidLength` instead of serving corrupt bytes).
  - Sets `TILE_IMMUTABLE_CACHE_CONTROL` on full tiles (`width == 256`) and `TILE_NO_CACHE_CONTROL` on partial tiles and `/checkpoint`.

### 2.5 `src/tile/posix/` (4 files, 989 lines total)

- **`posix/mod.rs` (225 lines)**:
  - `PosixTileStore` wraps `PosixRoot`, validated `prefix`, an in-memory `RwLock<ActiveCache>` (caching active partial hash/data tiles keyed by `(level, index)`), and a `.write.lock` generation counter (`AtomicU64`).
  - **Cross-process cache coherency**: Every write increments an 8-byte little-endian generation number stored inside `.write.lock` under exclusive `flock`. Readers check the file's generation on cache hits and invalidate stale in-memory partials if another OS process wrote to the store (cache misses skip reading `.write.lock`).
  - `tile_path`, `tile_wal_path`, `data_tile_path`, `data_tile_wal_path`.
- **`posix/wal.rs` (326 lines)**:
  - Append-only WAL for partial hash tiles (`tile/<L>/<idx>.p/wal`) and partial data tiles (`tile/data/<idx>.p/wal`), turning 255 sequential appends from $O(W^2)$ rewrite amplification into $O(W)$ linear appends.
  - Frame format: `[u32_le payload_len][postcard frame][32-byte BLAKE3 checksum]` with `encode_wal_frame`, `encode_wal_frame_pre_encoded` (avoids re-encoding already serialized `LedgerEntry` bytes), and streaming `replay_wal` (stops cleanly at truncated or corrupt trailing frames after a crash).
- **`posix/commit.rs` (270 lines)**:
  - Acquires `.write.lock` (both in-process mutex + OS `flock`), checks generation, verifies prefix immutability against existing full tile / WAL / legacy partial (using O(1) prefix digest when cached, falling back to full read), stages all full tiles as temp files (`TempFileGuard`) and WAL appends, syncs newly created ancestor directories, commits all full tiles, bumps `.write.lock` generation, and prunes superseded WALs/partials.
  - On mid-batch error, rolls back all staged temp files and invalidates affected active cache slots so retries succeed cleanly.
- **`posix/recover.rs` (168 lines)**:
  - Recovers partial tile state from WAL + legacy `.p/<W>` files (ignoring non-canonical filenames and leftover `.tmp.*` files), validates exact sizes (`FULL_TILE_BYTES` / `MAX_DATA_TILE_BYTES`), and performs non-fatal best-effort pruning of superseded WALs and legacy partials after full-tile promotion so a stubborn directory entry never wedges future ledger appends.

---

## Part 3 — Exaggerated / Redundant Code Findings

- No significant redundant code was found inside `src/tile/*`. The split across `mod.rs`, `ledger_store.rs`, `memory.rs`, `reader.rs`, and `posix/{mod,commit,recover,wal}.rs` cleanly separates C2SP path/codec math, in-memory vs POSIX backends, HTTP serving, WAL framing, atomic batch commit, and crash recovery.
- Minor observation: `PosixTileStore` caches active partials in an `FxHashMap` behind a `RwLock` while `LedgerTileStore` also maintains `ActiveHashTile`/`ActiveDataTile` on the ledger instance; both serve distinct scopes (multi-reader / multi-process store cache vs single-ledger write-side prefix-digest tracker), so keeping them separate is justified.
