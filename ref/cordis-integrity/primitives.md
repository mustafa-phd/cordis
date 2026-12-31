# `crates/cordis-integrity` — Primitives, Networking & OS Confinement

Covers 11 foundational modules:

- **`no_std` core**: `src/ascii.rs`, `src/fxhash.rs`, `src/inline_map.rs`, `src/wire.rs`, `src/config_de.rs`, `src/http.rs`, `src/ssrf.rs`
- **Feature-gated**: `src/symmetric_key.rs` (`hash`), `src/fs_confinement.rs` & `src/posix.rs` (`fs-confinement`), `src/unix_socket.rs` (`unix && std`)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/
├── ascii.rs           (99 lines)  SWAR byte search + decimal u64/i64/u128 stack formatting
├── fxhash.rs          (132 lines) FxHasher, process-seeded FxBuildHasher, FxHashMap/FxHashSet
├── inline_map.rs      (432 lines) HeapTable<K,V> + stack-first InlineMap<K,V,N>
├── wire.rs            (168 lines) HttpRequestEnvelope, HttpResponseEnvelope, EntryType, Stats, DirEntry
├── config_de.rs       (283 lines) Generic Serde Deserializer for ConfigNode trees
├── http.rs            (129 lines) RFC 9110 header/host validators + strict percent-decoding
├── ssrf.rs            (266 lines) IANA IPv4/IPv6 classification + SsrfIpPolicy
├── symmetric_key.rs   (177 lines) [hash] SymmetricKey + SymmetricKeyRing
├── fs_confinement.rs  (439 lines) [fs-confinement] CapDir, SafeOpenOptions, TempFileGuard
├── posix.rs           (199 lines) [fs-confinement] PosixRoot + 64-stripe locking + atomic writes
└── unix_socket.rs     (195 lines) [unix+std] Safe UDS bind, stale-socket probe, dev/ino cleanup
```

### Internal & Cross-Module Communication

- `ascii::find_byte_swar` -> used by `http::decode_percent_strict_into` and `cordis-server` radix router.
- `ascii::{has_zero_byte, push_u64}` -> used by `cordis-ssr` HTML escaping/streaming and `cordis-template`.
- `fxhash` -> backs `inline_map::HeapTable`, `witness::TlogWitness` origin map, and `tile::posix` active caches.
- `inline_map::InlineMap` -> used by `config_de` for camelCase->snake_case deduplication, `cordis-ssr` head/response headers, and `cordis-server`.
- `http::validate_http_headers` & `is_valid_http_field_value` -> called by `wire::{HttpRequestEnvelope, HttpResponseEnvelope}` on encode/decode.
- `fs_confinement` -> backs `posix::PosixRoot`, which in turn backs `tile::posix::PosixTileStore` and `witness::PosixWitnessStore`, and is re-exported to `cordis-fs` and `cordis-cli`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/ascii.rs` (lines 1–99)

- **SWAR primitives** (`6-27`):
  - `has_zero_byte(w: u64) -> u64`: Classic Mycroft formula `w.wrapping_sub(0x0101..01) & !w & 0x8080..80`.
  - `has_byte_swar_mask(w, needle)` / `has_byte_swar(w, needle)`: XORs `w` with `u64::from_ne_bytes([needle; 8])` then applies `has_zero_byte`.
  - `find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize>`: Scans 8 bytes per iteration via `chunks_exact(8)`, extracts first match index via `trailing_zeros() / 8` (little-endian safe via `from_le_bytes`), then falls back to scalar tail.
- **Parsing** (`29-35`): `parse_ascii_u64(bytes: &[u8]) -> Option<u64>`: Strict non-empty ASCII decimal parser with checked `mul(10)` + `add(digit)`; rejects signs, whitespace, and overflow.
- **Formatting** (`37-99`):
  - `DEC_DIGITS_LUT: [u8; 200]` (`39-44`): Two-digit lookup table (`"00".."99"`) halves division count.
  - `fmt_u64(val, &mut [u8; 20]) -> &[u8]`, `push_u64(&mut String, u64)`, `push_u64_bytes(&mut Vec<u8>, u64)`, `fmt_i64(val, &mut [u8; 21]) -> &[u8]` (uses `val.unsigned_abs()` to handle `i64::MIN` safely), `fmt_u128(val, &mut [u8; 39]) -> &[u8]`.

### 2.2 `src/fxhash.rs` (lines 1–132)

- **Constants & core mix** (`15-21`): `FX_K: u64 = 0x517c_c1b7_2722_0a95`; `fx_mix(hash, word) = (hash.rotate_left(5) ^ word).wrapping_mul(FX_K)`.
- **`FxHasher`** (`23-69`): Word-at-a-time `Hasher` reading 8-byte LE chunks, then 4/2/1-byte tails, mixing the slice length to prevent prefix collisions (e.g., `b""` vs `b"\0"`). `finish_avalanching()` returns `hash ^ (hash >> 32)`.
- **Process seeding** (`71-98`): `fx_process_seed()` uses `LazyLock` + `std::collections::hash_map::RandomState` on `std` (guaranteeing non-zero seed via `| 1`), or mixes the address of a static `ANCHOR` byte on `no_std`. `FxBuildHasher` wraps a `u64` seed (`new()` uses process seed, `with_seed(0)` for deterministic hashing, `randomized()` on `std`).
- **One-shot helpers & aliases** (`100-132`): `fx_hash_one`, `fx_hash_bytes`, `fx_hash_str`, `fx_hash_str_pair` (length-framed to prevent `("ab","c") == ("a","bc")`), `fx_hash_ascii_lowercase` (lowercases bytes inline without allocating), and `#[cfg(feature = "std")]` `FxHashMap` / `FxHashSet`.

### 2.3 `src/inline_map.rs` (lines 1–432)

- **`HeapTable<K, V>`** (`16-243`):
  - Open-addressing hash table backed by `Box<[Option<(u64, K, V)>]>` with power-of-two capacity (`MIN_CAP = 8`) and 50% load factor (`(len + 1) * 2 > cap`).
  - Stores cached 64-bit hash per slot so probes reject non-matching hashes without invoking `Eq`, and rehashes never re-invoke `Hash`.
  - **Backward-shift deletion** (`101-125`): Avoids tombstones entirely by shifting subsequent entries in the probe cluster backward when their home slot allows it.
  - **Zero-allocation lookup/upsert API**: `get_by_hash`, `get_mut_by_hash`, `upsert_by_hash`, `remove_by_hash`, `get_or_insert_with`, `get_or_insert_with_key`, `map_values` (transforms values in-place without re-hashing).
  - Full `IntoIterator` (`ExactSizeIterator`), `FromIterator`, `Extend`, `Clone`, `PartialEq`, `Eq`, `Debug`.
- **`InlineMap<K, V, const N: usize = 8>`** (`245-432`):
  - Enum `{ Inline { entries: [Option<(K, V)>; N], len: usize }, Heap(HeapTable<K, V>) }` (represented cleanly without `unsafe`).
  - Stays on stack for `<= N` entries with linear scan; spills once to `HeapTable` when inserting the `(N + 1)`-th distinct key (`N = 0` supported).
  - `PartialEq` compares across `Inline` and `Heap` representations transparently.

### 2.4 `src/wire.rs` (lines 1–168)

- **Constants**: `POSTCARD_CONTENT_TYPE = "application/x-cordis-postcard"`, `DEFAULT_MAX_ENVELOPE_BYTES = 1024 * 1024` (1 MiB).
- **`HttpRequestEnvelope`** (`16-67`): `method`, `url`, `path`, `query`, `headers`, `params: BTreeMap<String, String>`, `body: Vec<u8>`.
  - Case-insensitive `header`/`header_values`, `query_param`/`query_params`, `param`, `text()`, `postcard::<T>()` (bounded decode).
  - `validate_headers()` delegates to `http::validate_http_headers`. Both `to_postcard_bounded` and `from_postcard_bounded` enforce header validity and `DEFAULT_MAX_ENVELOPE_BYTES`.
- **`HttpResponseEnvelope`** (`69-143`): `status`, `status_text`, `headers`, `body`.
  - Ergonomic constructors (`ok`, `created`, `no_content`, `text`, `html`, `redirect`, `bad_request`, `not_found`, `internal_error`, `ok_postcard`) and header mutators (`header`, `set_header`, `remove_header`).
  - `validate_headers()` checks `is_valid_http_field_value(&self.status_text)` plus all headers; enforced on encode and decode.
- **Filesystem DTOs** (`145-168`): `EntryType` (`File`, `Directory`, `Symlink`, `Other`), `Stats`, `DirEntry` — shared wire contract between `cordis-fs` and WASM/RPC callers.

### 2.5 `src/config_de.rs` (lines 1–283)

- **`ConfigNode<'de>` trait & `ConfigNodeKind<'de>`** (`10-37`): Format-agnostic AST adapter (implemented by TOML/JSON/JS config parsers in `cordis-cli`) supporting `Null`, `Bool`, `Int(i64)`, `Float(f64)`, `String(&'de str)`, `Array(usize)`, `Object(usize)`.
- **`ConfigDecodeOptions`** (`39-63`): `max_depth`, `normalize_keys` (camelCase -> snake_case), `skip_null_fields`, `reject_non_finite_floats`, `check_ignored_depth`, `checked_int_narrowing`.
- **`ConfigNodeDeserializer`** (`85-283`):
  - Enforces recursion depth across arrays, objects, and optionally ignored subtrees (`check_ignored_depth` prevents deeply nested unused keys from blowing the stack).
  - **Key normalization** (`174-201`): Uses `InlineMap<Cow<'de, str>, usize, 16>` to map normalized keys to their winning index (explicit snake_case overrides camelCase, later duplicates win).
  - **Error path attribution** (`235-256`): `prefix_field_error` builds dotted paths like `"render_options.nested.max_items: ..."` while preserving `ConfigDecodeError::DepthExceeded` verbatim.

### 2.6 `src/http.rs` (lines 1–129)

- **RFC 9110 LUTs** (`5-33`):
  - `TCHAR_LUT: [u8; 256]`: Token chars (`!#$%&'*+-.^_`|~` + ASCII alnum).
  - `HTTP_FIELD_VAL_LUT: [u8; 256]`: `HTAB (0x09)` or `0x20..=0x7E` or `0x80..=0xFF` (rejects CTLs including CR/LF/NUL/DEL).
  - `HOST_LUT: [u8; 256]`: Reg-name characters (`a-zA-Z0-9._-`).
- **Validators** (`35-89`):
  - `is_valid_http_field_value_bytes` uses an 8-byte SWAR fast path checking for bytes `< 0x20` or `== 0x7F` before falling back to `HTTP_FIELD_VAL_LUT` (accepting `\t`).
  - `is_valid_http_token`, `is_valid_http_host_bytes` (handles bracketed IPv6 literals via `core::net::Ipv6Addr`, reg-name, and strict `u16` port parsing without leading `+`), `validate_authority_and_host` (rejects duplicate `Host` headers and case-insensitive authority/Host mismatches), `validate_http_headers`.
- **Strict percent-decoding** (`91-129`): `decode_percent_strict_into`, `decode_percent_strict_cow`, `decode_percent_strict` — uses `find_byte_swar(b'%')` to copy clean spans in bulk, validates hex nibbles via `codec::hex_nibble`, and validates UTF-8.

### 2.7 `src/ssrf.rs` (lines 1–266)

- **`IpClass`** (`8-37`): 12 variants (`Public`, `Loopback`, `Private`, `LinkLocal`, `Unspecified`, `Multicast`, `Broadcast`, `Discard`, `Documentation`, `CarrierGradeNat`, `Benchmarking`, `Reserved`) with `is_public()` and `reason() -> &'static str`.
- **`SsrfIpPolicy`** (`39-70`): `DEFAULT` (public only), `ALLOW_LOOPBACK` (public + direct loopback), `ALLOW_ALL` (everything except `Unspecified`).
- **IPv4 classification** (`72-121`): `IPV4_FIRST_OCTET: [u8; 256]` lookup table resolves unambiguous `/8` blocks in O(1) (`0/8`, `10/8`, `127/8`, `224..239`, `240..255` with `255.255.255.255` broadcast check), falling through to exact octet checks for `100.64/10`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`.
- **IPv6 classification** (`123-216`): Handles `::`, `::1`, IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), Discard (`100::/64`), NAT64 (`64:ff9b::/96` unwrapping embedded IPv4 and never classifying NAT64 as `Public`; `64:ff9b:1::/48` -> `Private`), Teredo (`2001::/32` bitwise-inverting low 32 bits), 6to4 (`2002::/16`), Documentation (`2001:db8::/32`, `3fff::/20`), Benchmarking (`2001:2::/48`), IANA special-purpose (`2001:10..3f::/28`, `5f00::/16`, `fe00::/9`), ULA (`fc00::/7`), Link-Local (`fe80::/10`), Site-Local (`fec0::/10`), Multicast (`ff00::/8`).
- **Policy helpers** (`218-266`): `normalize_ip` (unwraps IPv4-mapped IPv6), `is_loopback_ip`, `is_private_ip{,v4,v6}`, `is_blocked_ip`, `is_blocked_ip_for_policy`.

### 2.8 `src/symmetric_key.rs` (lines 1–177, `#[cfg(feature = "hash")]`)

- **`SymmetricKey`** (`21-97`): Wraps `[u8; 32]` with `#[derive(Zeroize, ZeroizeOnDrop)]`, constant-time `PartialEq`/`Eq` via `constant_time_eq_32`, redacted `Debug` (`SymmetricKey("[REDACTED]")`), `from_bytes`, `try_from_slice`, `from_secret` (BLAKE3 hash), `keyed_hash`, `keyed_hasher`.
- **`SymmetricKeyRing`** (`99-177`): Holds `primary: SymmetricKey` and `fallbacks: Vec<SymmetricKey>` for zero-downtime key rotation. `verify_with` tries `primary` (`Some(false)`) then each fallback (`Some(true)` — signaling the caller to re-issue with the primary key) or `None`.

### 2.9 `src/fs_confinement.rs` (lines 1–439, `#[cfg(feature = "fs-confinement")]`)

- **Capability handle**: Re-exports `cap_std::fs::Dir as CapDir`.
- **`SafeOpenOptions`** (`33-116`): Builder translating to `cap_std::fs::OpenOptions` with `O_NOFOLLOW | O_NONBLOCK` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` (plus `FILE_FLAG_BACKUP_SEMANTICS` for `for_set_times`) on Windows.
- **Anchor & component splitting** (`118-174`): `split_anchor_comps` rejects empty paths and `..` (`Component::ParentDir`), canonicalizes `std::env::temp_dir()` and `/tmp` prefixes (macOS `/var -> /private/var` compatibility), and returns `(anchor_base, relative_components)`.
- **Symlink-safe directory traversal** (`176-288`):
  - `open_dir_step`: On Linux uses `rustix::fs::openat` with `O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` (or `O_RDONLY` when readable handle needed) to prevent symlink races and FIFO blocking.
  - `step_or_create_dir_status` / `walk_dirs_nofollow` / `create_dir_all_nofollow`: Component-by-component traversal returning `(CapDir, created: bool)` so callers know whether to `sync_dir` parent.
- **Leaf open, bounded read, sync & atomic temp guard** (`290-439`):
  - `open_leaf_nofollow_in_dir`: Opens with `O_NOFOLLOW | O_NONBLOCK`, rejects non-regular files (FIFOs, devices, sockets), and clears `O_NONBLOCK` after verification.
  - `open_path_nofollow`: Returns `PathTarget::File` or `PathTarget::Dir` with trailing-slash enforcement (`NotADirectory` on regular files with trailing `/`).
  - `read_bounded_file_into`: Reads up to `max_bytes + 1` via `Read::take`, returning `BoundedReadError::TooLarge` without unbounded allocation.
  - `sync_dir`: Platform-appropriate directory fsync.
  - `TempFileGuard` & `create_temp_file`: Retries `AlreadyExists` up to `max_retries` without touching colliding files, cleans up on `Drop` if uncommitted, and supports same-dir `commit` (exclusive `hard_link` + unlink or atomic `rename`) and cross-dir `commit_to`.

### 2.10 `src/posix.rs` (lines 1–199, `#[cfg(feature = "fs-confinement")]`)

- **`PosixRoot`** (`22-199`): Wraps `root: PathBuf`, `root_dir: CapDir`, and `write_locks: [Mutex<()>; 64]` (`WRITE_LOCK_STRIPES = 64`) for in-process striped concurrency without global serialization.
- **Operations**:
  - `open_or_create`, `step_or_create_dir`, `open_subdir_nofollow`, `open_file_nofollow`, `read_file_bounded`, `remove_file_if_exists`, `remove_empty_dir_if_exists`.
  - `stage_temp` / `publish_temp` / `write_atomic_synced`: Atomic write-fsync-rename-dirsync using `fs_confinement::create_temp_file` and `TempFileGuard`.
  - `lock_exclusive`: Acquires both an in-process stripe `Mutex` and an OS-level advisory `flock` (`File::lock_exclusive` via `std::fs::File` / `rustix`), preventing multi-process races.
  - `open_wal_file`: Opens or creates append-only WAL files with `O_NOFOLLOW | O_APPEND`.

### 2.11 `src/unix_socket.rs` (lines 1–195, `#[cfg(all(unix, feature = "std"))]`)

- **`remove_unix_socket_if_owned(path, dev, ino) -> bool`** (`24-39`): Calls `symlink_metadata`, verifies `is_socket()` and `(meta.dev(), meta.ino()) == (dev, ino)` before unlinking — prevents a dying process from unlinking a replacement server's socket.
- **`UnixSocketCleanup` & `BoundUnixSocket`** (`41-106`): Struct field order places `listener: UnixListener` before `cleanup: UnixSocketCleanup` so Rust's deterministic drop order closes the listener fd before unlinking the socket path. Supports `disarm()` and `take()`.
- **`bind_unix_listener(path, mode) -> io::Result<BoundUnixSocket>`** (`108-195`):
  1. Rejects existing non-socket paths (regular files, dirs, symlinks via `symlink_metadata`) with `AlreadyExists`.
  2. Probes an existing socket via `UnixStream::connect`: if active (`Ok` or `WouldBlock`/`Interrupted`), returns `AddrInUse`; if `ConnectionRefused`, treats as stale.
  3. Creates a `0o700` staging directory in the parent, binds inside it, applies `chmod(mode)` before exposure, and atomically `rename`s onto `path` (eliminating the `bind` -> `chmod` permission race window), then removes the staging dir.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Pure 1-line alias in `src/http.rs:72-74`**:
   - `pub fn is_valid_http_header_value(value: &str) -> bool { is_valid_http_field_value(value) }` is an exact pass-through wrapper over `is_valid_http_field_value`.
   - **Recommendation**: Keep `is_valid_http_field_value` (matching RFC 9110 terminology and `HTTP_FIELD_VAL_LUT`) and deprecate/remove `is_valid_http_header_value` once callers are updated.

2. **Unconditional `.clone()` in `src/config_de.rs:248`**:
   - `.map_err(|err| key.map_or(err.clone(), |k| prefix_field_error(&k, err)))` eagerly evaluates `err.clone()` before calling `map_or`, cloning the `ConfigDecodeError` (which owns a `String`) even in the common `Some(k)` case.
   - **Recommendation**: Replace with `match key { Some(k) => prefix_field_error(&k, err), None => err }` — zero clones, clearer control flow.

3. **Unconditional `CapOpenOptions` construction in `src/fs_confinement.rs:410` (and repeated construction in `open_leaf_nofollow_in_dir`)**:
   - Line `410`: `let cap_o = opts.to_cap_options(false);` is built even when `nofollow` is `true` and `cap_o` is never used.
   - Inside `open_leaf_nofollow_in_dir`, `opts.to_cap_options(true)` is constructed inside the retry loop on every attempt.
   - **Recommendation**: Build `cap_o` only inside the `else` branch at line `410`, and hoist `to_cap_options(true)` above any retry loop.
