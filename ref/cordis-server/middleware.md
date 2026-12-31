# `cordis-server` — Built-in Middleware (`src/middleware/`)

All middleware configuration structs are portable (`wasm32`-compatible); their native runtime registration functions (`register*`) are gated behind `#[cfg(not(target_arch = "wasm32"))]`.

---

## 1. `src/middleware/mod.rs` (20 lines)

- **Lines 3-8**: Defines crate-internal `on_request!($ctx, $f)` macro expanding to `$ctx.on_cascade_async::<crate::ServerRequestEvent, _>($f, Default::default())`. Used by `acl`, `cors`, and `rate_limit` to intercept requests via Cordis's `ServerRequestEvent` cascade before routes execute.
- **Lines 9-19**: Declares feature-gated submodules `acl`, `cors`, `forwarded`, `rate_limit`, `static_files`, and always-available `tracing`.

---

## 2. `src/middleware/acl.rs` (81 lines)

Feature-gated behind `feature = "acl"`. Enforces `Host` header allow/deny lists.

### Imports & Config (Lines 1-18)

- Imports `cordis_http::HostPatternSet`, `serde::{Deserialize, Serialize}`, `std::collections::HashSet`.
- `AllowedHosts` (`lines 5-12`): `Any` | `List(Vec<String>)` with `snake_case` + PascalCase serde aliases.
- `AclConfig` (`lines 13-18`): `allowed_hosts: Option<AllowedHosts>`, `deny_hosts: Vec<String>`.

### Fast-Path DNS Validation & `AclMatcher` (Lines 19-72)

- `SIMPLE_DNS_LUT: [u8; 256]` (`lines 19-27`) & `is_simple_lower_dns_host` (`lines 28-31`): Uses `scan_lut_or` to identify strictly lowercase ASCII DNS hostnames without leading/trailing dots.
- `AclMatcher` (`lines 32-64`):
  - Wraps `allow: HostPatternSet`, `deny: HostPatternSet`, `has_deny: bool`, `allow_any: bool`, plus a fast-path exact-deny index (`deny_exact_mask: u64`, `deny_exact: HashSet<Box<str>>`).
  - When `allow_any` is true and every `deny_hosts` entry is a simple lowercase DNS host (`lines 49-55`), `AclMatcher::new` populates `deny_exact_mask` (a 64-bit length bloom filter) and `deny_exact`.
  - `allows_host(&self, raw: &str) -> bool` (`lines 59-63`): In the common fast path, rejects non-matching lengths in O(1) bit-test without touching `HostPatternSet` or hashing; otherwise delegates to `HostPatternSet::allows_host`.
- `AclConfig::compile` / `allows_host` (`lines 65-72`).

### Native `register` (Lines 73-80)

- Registers an `on_request!` listener that checks `Host` via `get_ntex_joined(&HOST)` (`Cow::Borrowed` ensures a single `Host` header; duplicate `Host` headers produce `Cow::Owned` and are rejected).
- Unmatched/missing/duplicate `Host` returns `404 Not Found` (`line 78`) rather than `403` to avoid leaking virtual-host existence.

---

## 3. `src/middleware/cors.rs` (264 lines)

Feature-gated behind `feature = "cors"`. Implements W3C Fetch / CORS preflight and response headers.

### Portable Config (Lines 1-40)

- `OriginPolicy` (`lines 3-14`): `Any`, `Reflect`, `Exact(String)`, `List(Vec<String>)`.
- `CorsConfig` (`lines 15-40`): Defaults to `origin: Any`, `methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"]`, `allowed_headers: None` (reflects requested headers), `exposed_headers: []`, `credentials: false`, `max_age: None`, `preflight_continue: false`, `options_success_status: 204`.

### Native Implementation (`mod native`, Lines 41-263)

- `OriginPredicate` (`line 45`): `Box<dyn Fn(&str, &Request) -> bool + Send + Sync>`.
- `CompiledOrigin` (`lines 46-53`): `Never`, `Any`, `Reflect`, `Exact(Box<str>, HeaderValue)`, `MapList(HashMap<Box<str>, HeaderValue, FastBuildHasher>)`, `Predicate(OriginPredicate)`. Single-element `List` collapses to `Exact`; empty/invalid collapses to `Never` (`lines 151-161`).
- **Fast-path Origin Validation (`lines 54-125`)**:
  - `is_forbidden_origin_byte` (`lines 55-57`): Rejects controls, spaces, non-ASCII, `/`, `,`, `\`, `@`, `?`, `#` (prevents path/userinfo/multi-origin spoofing).
  - `check_origin_authority` (`lines 59-116`): Zero-allocation ASCII validator checking DNS labels (1..=63 bytes, no leading/trailing `-`, no `xn--` punycode, last label contains alpha, total <= 253) and optional port `0..=65535`. Returns `None` on forbidden bytes, `Some(true)` for valid simple host[:port], `Some(false)` to fall back to `url::Url::parse`.
  - `validate_origin_hv` (`lines 118-125`): Requires `http://` or `https://` scheme; on `Some(false)` (e.g., IPv4/IPv6/IDN), verifies via `url::Url::parse` that there is no userinfo, path beyond `"/"`, query, or fragment, then wraps in `HeaderValue`.
- `CompiledCors` (`lines 126-191`):
  - Precompiles `methods_val`, `allowed_headers_val`, `exposed_headers_val`, and `max_age_val` into `HeaderValue`s once at startup via `sanitized_header_value`.
  - Sets `varies = predicate.is_some() || !matches!(cfg.origin, OriginPolicy::Any)` so `Vary: Origin` is emitted whenever response headers depend on the request's `Origin`.
  - _(Note: `has_allowed_headers: bool` largely duplicates `allowed_headers_val.is_some()` — see Part 3 Finding #7.)_
- `register_compiled` (`lines 192-251`):
  - Reads `Origin`, matches via `cfg.match_origin_hv`.
  - Detects preflight: `method == "OPTIONS"` + matched origin + `Access-Control-Request-Method` present (`line 198`).
  - When `allowed_headers` is `None`, validates `Access-Control-Request-Headers` contains only printable ASCII (`0x20..=0x7e`), returning `400` on invalid bytes (`lines 199-203`) and appending `Vary: Access-Control-Request-Headers` before reflecting (`lines 228-233`).
  - If `is_preflight && !cfg.preflight_continue`, short-circuits via `p.res.finish_with(...)` with `options_success_status` and `FinalizedBody::Empty` (`lines 236-248`).
- `register` (`lines 252-255`): Rejects `credentials: true` combined with `OriginPolicy::Any` per Fetch spec (`Access-Control-Allow-Origin: *` is forbidden with credentials).
- `register_with_origin` (`lines 256-260`): Registers CORS with a dynamic per-request predicate.

---

## 4. `src/middleware/forwarded.rs` (89 lines)

Feature-gated behind `feature = "forwarded"` (also implied by `rate-limit`).

- Re-exports `cordis_http::{IpRange, parse_ip}` (`line 2`).
- `TrustProxyConfig` (`lines 5-17`): `None` (default), `All(bool)`, `Hops(usize)`, `Ranges(Vec<String>)`.
- `CompiledTrustProxy` (`lines 18-23`) & `TrustProxyMatcher` (`lines 24-80`):
  - Recognizes named CIDR shorthands in `Ranges`:
    - `"loopback"` -> `127.0.0.0/8`, `::1/128` (`line 36`)
    - `"linklocal"` -> `169.254.0.0/16`, `fe80::/10` (`line 37`)
    - `"uniquelocal"` -> `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` (`lines 38-41`)
    - Any other entry parsed via `IpRange::parse` (`line 42`).
  - `needs_xff(&self) -> bool` (`lines 51-54`): Lets `rate_limit::ClientIpKeyExtractor` skip reading `X-Forwarded-For` when proxy trust is `None`.
  - `resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr` (`lines 56-79`):
    - Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`) via `cordis_http::normalize_ip`.
    - For `Hops(n)`: walks `xff.rsplit(',')` right-to-left up to `n` valid IPs, stopping on first unparseable token (prevents client-forged left-side spoofing).
    - For `Ranges(cidrs)`: only trusts `xff` if `peer_ip` itself matches `cidrs`, then walks right-to-left stopping at the first IP outside `cidrs`.

---

## 5. `src/middleware/rate_limit.rs` (314 lines)

Feature-gated behind `feature = "rate-limit"`. High-throughput, bounded-memory, 16-shard fixed-window rate limiter.

### Constants & Intrusive Arena Layout (Lines 9-28)

- `SHARDS = 16`, `MAX_EXPIRED_POPS_PER_CHECK = 4`, `NONE = u32::MAX`.
- Three intrusive doubly-linked lists embedded directly inside `Entry<K>::links: [(u32, u32); 2]`:
  - `LINK_STATE` (`0`) threads each entry into either `LIST_ACTIVE` (`0`, under limit) or `LIST_THROTTLED` (`1`, already at limit).
  - `LINK_EXP` (`1`) threads all entries in monotonic expiration order (`LIST_EXP = 2`) since every window has the same fixed `Duration`.
- `Slot<K>`: `Occupied(Entry<K>)` | `Free { next: u32 }` (free-list index arena avoids heap churn).

### Lookup & Extractor Traits (Lines 29-72)

- `RateLimitLookup<K>` (`lines 29-62`): Zero-allocation borrowed-key lookup trait (`&str`/`&String` -> `Arc<str>`, `IpAddr`/`&IpAddr`, `Option<K>`), allocating an owned key only on cache miss.
- `KeyExtractor` (`lines 63-72`): Extracts `Option<Self::Key>` from `&Request`; blanket impl for closures `Fn(&Request) -> Option<K>`.

### `Shard<K>` Mechanics (Lines 73-195)

- `unlink_both`, `push_list`, `unlink_list` (`lines 85-129`): O(1) intrusive list operations maintaining `head_exp: Option<Instant>` (cached expiration of the oldest entry).
- `pop_expired(&mut self, now, limit)` (`lines 130-144`): Bounded lazy cleanup (at most `MAX_EXPIRED_POPS_PER_CHECK = 4` per check) so a single request never stalls sweeping thousands of expired entries.
- `check` (`lines 145-194`):
  - Reaps up to 4 expired entries if `now >= head_exp`.
  - **Hit & unexpired (`lines 155-165`)**: Increments `count` if `< max`; when `count == max`, moves the entry from `LIST_ACTIVE` to `LIST_THROTTLED`.
  - **Hit & expired (`lines 166-171`)**: Resets window in-place and moves to tail of `LIST_EXP`.
  - **Miss (`lines 172-193`)**: When shard is at `cap` and no expired entry can be popped, evicts from `LIST_ACTIVE` first and `LIST_THROTTLED` second (`line 175`) — **security design**: prevents an attacker flooding random IPs from evicting throttled abusers' windows!
  - _(Note: `max > 0` checks at lines 97 and 151 are dead code because `RateLimitStore::check_at` returns early at line 242 when `self.max == 0` — see Part 3 Finding #6.)_

### `RateLimitConfig`, `RateLimitResult`, `RateLimitStore` (Lines 196-255)

- Defaults: `max: 100`, `window_ms: 60_000`, `max_keys: 10_000`, `add_headers: true`, `error_message: "Too Many Requests"`, `trust_proxy: None`.
- `RateLimitStore::check_at` (`lines 238-247`): Hashes `key.as_lookup()` with `FastBuildHasher` + Murmur3 finalizer avalanche (`0xff51_afd7_ed55_8ccd`) to distribute evenly across the 16 shards, acquiring only one shard mutex via `cordis_core::lock::lock`.

### Native Middleware (`mod native`, Lines 256-313)

- `ClientIpKeyExtractor` (`lines 262-276`): Resolves `req.remote_ip()` + optional `X-Forwarded-For` via `TrustProxyMatcher`.
- `u64_header_value` (`lines 277-280`): Formats header integers on a 20-byte stack buffer via `cordis_integrity::ascii::fmt_u64`.
- `register` / `register_with` (`lines 281-310`): Precomputes `x-ratelimit-limit` `HeaderValue` once. On allowed requests sets `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-reset`. On rejected requests returns `HttpError(429)` with `code = "RATE_LIMITED"` plus `x-ratelimit-limit`, `x-ratelimit-remaining: 0`, and `retry-after`.

---

## 6. `src/middleware/static_files.rs` (336 lines)

Feature-gated behind `feature = "static-files"`. Serves static directories through `cordis-fs` and the shared file responder in `src/response/file.rs`.

### Portable Config & Range Parser (Lines 1-74)

- Re-exports `cordis_http::mime_type_for_path` (`line 1`).
- `DotfilesPolicy` (`lines 5-15`): `Ignore` (default, 404), `Deny` (403), `Allow`.
- `StaticConfig` (`lines 16-62`): `root`, `index: ["index.html"]`, `extensions`, `dotfiles`, `etag: true`, `last_modified: true`, `max_age: 0`, `immutable: false`, `cache_control: true`, `redirect: true`, `precompressed: false`, `fallthrough: true`, `accept_ranges: true`, `spa_fallback: Option<String>`, `exclude: Vec<String>`, `headers: BTreeMap<String, String>`.
- `parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str>` (`lines 63-74`):
  - Ignores non-`bytes=` units and multi-range headers containing `,` (`Ok(None)`, falling back to full 200).
  - Parses suffix ranges (`-N`), open-ended (`N-`), and closed (`N-M`, clamped to `total - 1`), returning `Err("range")` (416) if unsatisfiable.

### Native Implementation (`mod native`, Lines 75-335)

- `register(ctx, cfg)` (`lines 118-154`):
  - Fetches `std:server` and `std:fs` from `ctx`, applies `fs.with_intercept(...)`, resolves `root` URL via `resolve_root_url`, precompiles `Cache-Control`, custom `HeaderName`/`HeaderValue` pairs, `GlobMatcher` for `exclude`, `index_segs`, `extensions`, and `spa_fallback`.
  - Mounts a wildcard `srv.all(ctx, "/*path", ...)` route (`lines 145-153`).
- `serve` (`lines 159-207`):
  - Passes non-`GET`/`HEAD` requests to `next.run()`.
  - Strips route prefix (`lines 164-171`), decodes & validates relative path (`validate_rel_path`, rejecting traversal/null bytes with 400 or fallthrough), splits into `SegBuf`, checks `dotfiles` and `exclude` globs (`check_segments_access`, `lines 208-221`).
  - Resolves confined root with `RootCache` (`resolve_confined_root`, `line 178`), extracts `RequestFileParams` (including precompressed `.zst`/`.br`/`.gz` preference list from `Accept-Encoding`), and runs `ResolveCtx::resolve` + `prepare_file_outcome` inside `retry_fs_transient` (retrying on `VersionMismatch`/`Busy`).
  - On `ResolveOutcome::RedirectDir` (`lines 191-202`), emits `301 Moved Permanently` adding trailing `/` while preserving query string.
  - Otherwise calls `apply_file_outcome` (`line 205`).
- `ResolveCtx` (`lines 222-332`):
  - `check_url_access` (`lines 229-247`): Re-validates **both** logical and canonical (post-symlink) URLs against `dotfiles` and `exclude` globs so symlinks cannot expose hidden or excluded files.
  - `resolve` (`lines 274-284`): Runs primary resolution; if `NotFound` and `spa_fallback` is configured, re-runs against `spa_fallback` segments.
  - `resolve_phase` (`lines 285-331`): Batches `resolve_and_open_batch` for precompressed variants + direct target in one filesystem round-trip; on directory either redirects or probes `index_segs`; on `NotFound` probes `extensions`.

---

## 7. `src/middleware/tracing.rs` (293 lines)

Always enabled (no feature flag). Structured logfmt HTTP access logging.

### Portable Types & Logfmt Serializer (Lines 1-175)

- `TraceLevel` (`lines 5-39`): `Info` (<400), `Warn` (400..500), `Error` (>=500), with `Ord` for `min_level` filtering.
- `TracingConfig` (`lines 40-72`): `enabled: true`, `skip_paths: Vec<String>`, `min_level: Info`, plus fluent `with_*` builders.
- `TraceRecord` (`lines 73-88`, `162-175`): Owned log record (`level`, `method`, `path`, `matched_route`, `status`, `latency`, `request_id`) implementing `Display` via `TraceFields::write_to`.
- `LOGFMT_SAFE: [bool; 256]` (`lines 98-106`) & `write_logfmt_value` (`lines 108-142`): Emits bare values when all bytes are printable ASCII excluding space/`=`/`"`/`\`; otherwise double-quotes and escapes `"`, `\`, `\n`, `\r`, `\t`, and control chars (`\uXXXX`) to prevent log injection.
- `TraceFields::write_to` (`lines 144-161`): Zero-copy formatting (`level=... method=... path=... [route=...] status=... latency_ms=0.123 [request_id=...]`).

### Native Background Writer & Hook Registration (`mod native`, Lines 176-292)

- `DEFAULT_WRITER_CAPACITY = 4096`, `WRITER_BUF_CAPACITY = 16 * 1024` (`lines 186-187`).
- `BackgroundWriter` (`lines 189-232`):
  - Spawns a dedicated `"cordis-tracing"` OS thread wrapping `writer` in a 16 KiB `BufWriter`.
  - Batches writes by draining `rx.try_recv()` before each `flush()` (`lines 202-208`).
  - `send` (`lines 215-221`) uses non-blocking `try_send`, incrementing `dropped: Arc<AtomicU64>` under backpressure so slow stderr/disk I/O never blocks HTTP workers.
  - `Drop` (`lines 223-232`) closes the channel and joins the writer thread (guarding against self-join; see Part 3 Finding #8 regarding raw `.lock()`).
- `register` (`lines 238-240`): Logs to `std::io::stderr()` with capacity 4096.
- `register_with_writer` (`lines 242-262`): Registers an `on_response_sync` hook (no async future allocation per request!), formats directly into a pre-sized `String` via `TraceFields`, and pushes to `BackgroundWriter`. Returns `(Arc<ServerHookHandle>, Arc<AtomicU64>)` for drop monitoring.
- `register_with_sink` (`lines 264-289`): Registers an `on_response_sync` hook invoking a custom `Fn(TraceRecord, &Request, &ResponseInfo)` callback (used in tests and custom telemetry sinks).
