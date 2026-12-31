# `crates/cordis-http` — Client, Retry & Proxy (`client`, `retry`, `proxy`)

Part 2 line-by-line reference for the `Http` service (`std:http`), fluent `RequestBuilder`, `HttpFetchEvent` cascade, redirect state machine, retry/backoff/budget engine, and proxy/CIDR/hostname matcher.

---

## 1. `crates/cordis-http/src/client.rs` (586 lines)

Top-level `Http` service registered on `cordis_core::Context`, orchestrating config merging, header assembly, retry loop, redirect loop, `http/fetch` event hooks, and response finalization.

### Imports & Constants (`L1-25`)

- Uses `body`, `retry`, `settings`, `url`, `error`, `headers`, `proxy`, `security`, `transport`, `cordis_core::{AbortSignal, AsyncCascadeMode, Context, CoreError, EffectOutput, EventKey}`, `serde::Serialize`, `url::Url`.
- `DEFAULT_MAX_REDIRECTS: usize = 20` (`L16`).
- `STATIC_CONTENT_TYPES` (`L17`): 4 static content-type strings (`application/json`, `text/plain; charset=utf-8`, `application/x-www-form-urlencoded`, `application/octet-stream`) used by `CompiledConfig::headers_with_default_ct` to cache pre-built `HttpHeaders` variants.
- `normalize_method(s: String) -> Cow<'static, str>` (`L18-25`): Fast-paths standard uppercase verbs (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`) to `Cow::Borrowed` without allocating.

### Event Cascade & Service Integration (`L27-108`)

- **`HttpFetchPayload`** (`L27-38`): `{ url: Url, init: Mutex<Option<FetchInit>> }` with `init()` (clone) and `take_init()`.
- **`HttpFetchEvent`** (`L40-45`): `cordis_core::EventKey` with `NAME = "http/fetch"`, `Mode = AsyncCascadeMode`, `Payload = HttpFetchPayload`, `Output = Result<HttpResponse, HttpError>`. Allows plugins/middleware to intercept, mock, or mutate outbound `FetchInit` before hitting the transport.
- **`CompiledConfig`** (`L47-82`): Immutable pre-validated snapshot of `HttpConfig` holding `base_url: Option<Url>`, `compiled_proxy: Option<Arc<CompiledProxy>>`, pre-materialized `base_headers: HttpHeaders`, and a 4-slot `OnceLock<HttpHeaders>` cache (`headers_with_default_ct`) for common content types.
- **`HttpShared`** (`L84-88`): `{ transport: Arc<dyn HttpTransport>, sets_response_url: bool, retry_budgets: RetryBudgetMap }`.
- **`Http`** (`L90-108`): Implements `cordis_core::Service` with `NAME = "std:http"`, `Metadata = HttpConfig`, and `merge_intercept = HttpConfig::merge_all`. Holds `ctx: Context`, `compiled: Arc<CompiledConfig>`, `shared: Arc<HttpShared>`.

### `HopCtx<'a>` (`L109-197`)

Per-request effective-config view merging `(compiled, intercept, req_cfg)` without cloning `HttpConfig` on the common path:

- `eff(f)` (`L117-119`): Resolves a `Copy` field in precedence order `req_cfg → intercept → compiled.config`.
- `max_body_spec()` (`L121-128`): Returns `(Option<usize>, bool /* is_default */)` so `DEFAULT_MAX_BODY_BYTES` is distinguishable from explicit user limits (needed for SSE exemption).
- `build_init(...)` (`L133-147`): Populates `FetchInit` with all effective timeouts, TLS, keep-alive, HTTP version policy, UDS, TCP socket options, `resolve_overrides`, `dns_resolver`, `capture_trailers`, and `pinned_addrs`.
- `apply_hop_routing(cur_url, init, custom_proxy)` (`L149-158`): Resolves per-hop `ProxyConfig` (either custom per-request/intercept `ResolvedProxy` or `CompiledProxy::resolve_for(cur_url)`).
- `check_scheme(cur_url, block_private_ips)` (`L160-167`): Enforces `http`/`https` only, rejects `http://` when `https_only` is enabled (`PolicyDenied`), and blocks `unix_socket` when `block_private_ips && !allow_loopback` (`PolicyDenied`).
- `finalize(self, resp, method, url, max_body, max_body_is_default, auto_decompress, deadline, timeout_ms)` (`L169-189`):
  - Populates `resp.url` (sanitized) if transport did not set it, attaches `request_meta`, sets `max_body_bytes` (exempting `DEFAULT_MAX_BODY_BYTES` when `is_event_stream_content_type(&resp.headers)` is true), wraps overall deadline (`ResponseBody::wrap_deadline`), and runs `maybe_decompress_response` if `auto_decompress`.
- `is_event_stream_content_type` (`L191-197`): Case-insensitive check for media type `text/event-stream` (ignoring `; charset=...` parameters).

### `Http` Public Methods & Execution Loops (`L199-524`)

- **Lifecycle**: `register(ctx, config)` (`L203-208`, attaches `default_transport()` and registers fiber disposal hook calling `transport.close_async()`), `register_with_transport` (`L226-228`), `config()`, `for_context()`, `extend(overrides)` (merges and re-compiles config while sharing `HttpShared` transport & retry budgets), `resolve_config()`.
- **HTTP verb shortcuts**: `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `request_builder`, `request(url, req_cfg)`.
- **`request_inner` (`L251-417`)**:
  1. Reconciles dual-state fields on `RequestConfig` (`L254-257`) and collects `cordis-core` `std:http` intercepts (`L258-262`).
  2. Validates per-request/intercept overrides (`validate_http_config_full`, `validate_unix_socket_path`, `validate_tcp_keepalive`, `HeaderPatch::validate_for_overlay`) (`L263-273`).
  3. Resolves URL against effective `base_url` + `params` (`L274-281`).
  4. Assembles initial `HttpHeaders` (using `CompiledConfig::headers_with_default_ct` fast path when no patch/override is present) and builds lazy `HeaderReplay` (`L282-345`).
  5. Resolves `RetryPolicy` and starts overall deadline timer (`timeout_ms`) (`L346-360`).
  6. **Outer Retry Loop (`for attempt in 0..=max_retries`, `L361-409`)**:
     - Checks `AbortSignal` and overall deadline before each attempt.
     - Records initial request in `RetryBudgetMap` (crediting tokens) on `attempt == 0` when budget is configured.
     - Calls `run_fetch_hops(...)`.
     - If retryable (`policy.should_retry(&res)` + method allowed + body replayable + `attempt < max_retries`):
       - Withdraws from `RetryBudgetMap` (aborts retry if budget exhausted).
       - Computes delay: honors `Retry-After` header (clamped to `max_delay_ms`), else `compute_backoff_delay`.
       - Clamps sleep against remaining overall `timeout_ms` (if sleep would exceed deadline, returns current response/error immediately instead of sleeping into a guaranteed timeout).
       - Races sleep against `AbortSignal` via `select_either`.
       - Clones replayable body and rebuilds headers for the next attempt.
- **`run_fetch_hops` (`L419-470`) & `resolve_redirect_hop` (`L480-524`)**:
  - Executes up to `max_redirects` hops.
  - On each hop: checks abort, checks scheme/UDS policy, applies proxy routing, dispatches through `HttpFetchEvent` cascade (or directly to `NtexHttpTransport::fetch_with_replay` when no event listeners exist — zero cascade overhead fast path).
  - On `301`/`302`/`303`/`307`/`308` with `Location` header:
    - `RedirectMode::Manual` → returns 3xx response as-is.
    - `RedirectMode::Error` → returns `HttpError::redirect_error`.
    - `RedirectMode::Follow`:
      - Enforces `max_redirects` hop limit.
      - Resolves relative/absolute `Location` against `cur_url`.
      - **Security**: Rejects cross-origin redirects out of a `unix_socket` (`RedirectError`, prevents UDS-to-TCP escape); rejects `https://` → `http://` downgrade when `https_only` is set (`PolicyDenied`).
      - Invokes optional `RedirectHook` (can stop redirect or supply `pinned_addrs` for the next hop).
      - Rewrites method/body per RFC 9110: `303` always converts non-GET/HEAD to `GET` with empty body; `301`/`302` convert `POST` to `GET` with empty body; `307`/`308` preserve method and replayable body (non-replayable streaming body returns `RedirectError`).
      - Strips `Host` header on all redirects (so ntex derives the new `Host`), and strips `Authorization`, `Proxy-Authorization`, `Cookie` on cross-origin redirects (scheme/host/port mismatch).
      - Re-evaluates proxy rules for the new target URL (clearing previous hop's proxy if `no_proxy` matches).

### `RequestBuilder<'a>` (`L526-586`)

- Fluent builder borrowing `&'a Http`, accumulating `RequestConfig` + optional deferred `err: Option<HttpError>` (from invalid `json`/`form`/`query`/`basic_auth`/`multipart`), flushed at `.send().await`. Supports `try_clone()`.

---

## 2. `crates/cordis-http/src/retry.rs` (321 lines)

Retry configuration, fast bitmask method/status matching, custom classifiers, sharded token-bucket retry budgets, `Retry-After` parsing, and jittered exponential backoff.

### Constants & Sharded Retry Budget (`L4-103`)

- `BUDGET_SCALE: u64 = 1000` (`L4`): Fixed-point multiplier avoiding floating-point drift in token accounting.
- `RetryBudgetConfig` (`L6-20`): `{ ttl_ms: u64 (default 10_000), min_retries_per_sec: u32 (default 10), retry_percent: f64 (default 20.0) }`.
- `BudgetKey` / `BudgetKeyRef` (`L22-30`): Case-insensitive `(host, port)` key using `define_key_lookup!` + `AsciiStr` for zero-alloc lookups.
- `RETRY_BUDGET_SHARDS: usize = 16`, `RETRY_BUDGET_CAPACITY: usize = 256` (`L31-32`).
- `RetryBudgetMap` (`L35-58`): 16-shard `Mutex<LruCache<BudgetKey, RetryBudget>>` (4,096 host:port buckets total). Sharding eliminates cross-host lock contention; LRU bounds memory against host-cardinality attacks.
- `RetryBudget` (`L60-103`): Sliding-window token bucket using 10 sub-buckets across `ttl_ms`. `advance()` zeroes expired buckets on monotonic clock advance; normal requests deposit `retry_percent * BUDGET_SCALE / 100` tokens; `withdraw()` deducts `BUDGET_SCALE` if `tokens + min_retries_per_sec_allowance >= BUDGET_SCALE`.

### Classifier, Config & Policy (`L104-250`)

- `RetryDecision` (`L104-107`): `Retry`, `DoNotRetry`, `Default`.
- `RetryClassifier` (`L111-129`): `Arc<dyn Fn(&Result<HttpResponse, HttpError>) -> RetryDecision + Send + Sync>` (`PartialEq` by `Arc::ptr_eq`).
- `RetryConfig` (`L131-162`): `{ max_retries, base_delay_ms, max_delay_ms, jitter, methods, status_codes, respect_retry_after, budget, classifier }`, with fluent builders and field-wise `merge(&self, ov)`.
- `ResolvedRetryPolicy` (`L163-250`):
  - Default retryable methods: `GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE` (`DEFAULT_METHOD_MASK: u8 = 0b0001_1111` at `L180`).
  - Default retryable statuses: `408, 429, 500, 502, 503, 504` (`DEFAULT_STATUS_BITS: [u64; 10]` at `L181` — 640-bit bitset covering HTTP statuses `0..640` in O(1) without hashing!).
  - `allows_method`: O(1) bitmask check for standard verbs, falling back to `HashSet<String>` only for custom verbs.
  - `allows_status`: O(1) bitset test `(bits[s / 64] >> (s % 64)) & 1 != 0`.
  - `should_retry`: Invokes custom `RetryClassifier` first (`Retry` / `DoNotRetry`), falling back on `Default` to `err.is_retryable()` or `allows_status(resp.status)`.

### `Retry-After`, Backoff & Validation (`L251-321`)

- `parse_retry_after_at` / `parse_retry_after` (`L251-262`): Parses either non-negative integer delta-seconds or IMF-fixdate/RFC 850/asctime HTTP-date via `httpdate::parse_http_date`, returning `Duration::ZERO` for dates in the past.
- `compute_backoff_delay_with_random` / `compute_backoff_delay` (`L264-295`): Exponential `base_delay_ms * 2^attempt` capped at `max_delay_ms`; with `jitter = true`, applies full jitter `[0, cap]` using a fast thread-local SplitMix64 PRNG seeded from `RandomState` + atomic counter (no syscall per retry).
- `validate_retry_config` (`L297-321`): Validates `max_retries <= 20`, `base_delay_ms <= max_delay_ms`, `budget.ttl_ms > 0`, `budget.retry_percent` finite and in `0.0..=100.0`, and non-empty valid HTTP method tokens.

---

## 3. `crates/cordis-http/src/proxy.rs` (680 lines)

HTTP/HTTPS/SOCKS proxy URL parsing with credential zeroization, CIDR range matching, `HostPatternSet` (shared with `cordis-server` ACL/Forwarded middleware), and `no_proxy` evaluation.

### Auth & Scheme Helpers (`L11-90`)

- `encode_basic_auth_bytes` / `encode_basic_auth` (`L11-21`): Produces `"Basic <base64(user:pass)>"` using `base64::STANDARD`.
- `decode_proxy_auth` (`L23-35`) & `decode_socks_auth` (`L84-89`): Percent-decodes proxy URL userinfo into `Zeroizing<String>` buffers, validating UTF-8 and rejecting control characters/CR/LF.
- `ProxyScheme` (`L37-82`): `Http` (80), `Https` (443), `Socks4` (1080), `Socks4a` (1080), `Socks5` (1080), `Socks5h` (1080). Helpers: `default_port`, `is_https`, `is_socks`, `is_remote_dns` (`Socks4a | Socks5h`), `as_str`, `parse`.

### `ResolvedProxy` (`L91-239`)

- **Fields**: `pub scheme: ProxyScheme`, `pub host: String`, `pub port: u16`, `pub auth_header: Option<Zeroizing<String>>`, `pub(crate) socks_username: Option<Zeroizing<String>>`, `pub(crate) socks_password: Option<Zeroizing<String>>`.
- **Security**: Redacts all credentials in `Debug` (`L126-137`), zeroizes secrets on drop (`L99-125`), and computes `auth_digest(&self) -> Option<[u8; 32]>` (`L229-239`) via `cordis_integrity::blake3_hash` so connection pool keys isolate different proxy credentials without storing raw passwords in pool maps.
- **URL Parsing**: `from_url` (`L139-143`) tries `from_url_fast` (`L144-212`) for simple ASCII proxy URLs before falling back to `from_url_slow` (`L213-228`, `url::Url::parse`). Rejects non-proxy schemes, missing hosts, invalid ports, and paths/queries/fragments on proxy URLs.

### `IpRange` & Merged CIDR Intervals (`L241-334`)

- `v4_cidr_bounds` / `v6_cidr_bounds` (`L241-252`): `const fn` computing inclusive `(start, end)` integer bounds for any CIDR prefix (`0..=32` / `0..=128`), handling `/0` safely without shift overflow.
- `IpRange` (`L258-311`): Wraps `CidrNet::V4(u32, u32, u8) | V6(u128, u128, u8)`. `parse("cidr")` parses `ip/prefix` (also normalizing IPv4-mapped IPv6 addresses via `normalize_ip`). Re-exported by `crates/cordis-server/src/middleware/forwarded.rs:2`.
- `merge_cidr_ranges` (`L313-324`): Sorts and coalesces overlapping/adjacent `[start, end]` intervals so `search_cidr_ranges` (`L325-333`) performs O(log N) binary search.

### `HostPatternSet` (`L335-589`)

High-performance host/IP/CIDR/port matcher used for both `no_proxy` rules and `crates/cordis-server` ACL & `Forwarded` middleware (`crates/cordis-server/src/middleware/{acl,forwarded}.rs`):

- `PortMatcher` (`L335-357`): `Any` vs `Only(Vec<u16>)` (small sorted vec).
- `PortTable<K>` (`L359-405`): Adaptive map — linear `Vec<(K, PortMatcher)>` for ≤8 entries, switching to `HashMap` above 8 entries for fast cache-friendly lookups on typical small `no_proxy` lists.
- `DomainTable` (`L406-425`): Stores domain suffixes + a `u64` length bitmask (`len_mask`) so `matches_domain` (`L503-516`) skips hashing suffixes whose length cannot match any inserted rule.
- **Public API**: `from_ip_ranges`, `from_acl_patterns`, `is_empty`, `matches_cidr_ip`, `matches_normalized_cidr_ip`, `matches_ip_addr`, `allows_host(allow, deny, raw)`, `matches_host`, `matches_url`.
- **Caching**: `NO_PROXY_GLOBAL_CACHE` (`L574`, 128-entry `LruCache`) fronted by a thread-local `TlsSlotCache<Arc<HostPatternSet>, 4>` (`with_no_proxy_cached`, `L576-589`) so repeated `no_proxy` checks are lock-free.

### `CompiledProxy` & `ProxyConfig` (`L591-680`)

- `ProxyConfig` (`L614-679`): `{ http: Option<String>, https: Option<String>, all: Option<String>, no_proxy: Option<String> }` with `Zeroize`/`ZeroizeOnDrop`/`Drop`, redacted `Debug` (masks credentials via `sanitize_url`), fluent builders (`http`, `https`, `all`, `no_proxy`), `from_env()` / `from_env_with()` (checks `HTTP_PROXY`/`http_proxy`, `HTTPS_PROXY`/`https_proxy`, `ALL_PROXY`/`all_proxy`, `NO_PROXY`/`no_proxy`), and `resolve_for(&Url)`.
- `CompiledProxy` (`L591-612`): Pre-parses `http`/`https`/`all` into `ResolvedProxy` and compiles `no_proxy` into `Arc<HostPatternSet>` once at config compilation time. Precedence: `no_proxy` bypass → scheme-specific (`http`/`https`) → `all`.
