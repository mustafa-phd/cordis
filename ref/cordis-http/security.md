# `crates/cordis-http` — Security: SSRF, DNS & TLS (`security/*`)

Part 2 line-by-line reference for SSRF hostname/IP policy enforcement, singleflight DNS resolution with rebinding protection, and post-quantum-ready `rustls` TLS/mTLS configuration and caching.

---

## 1. `crates/cordis-http/src/security/mod.rs` (20 lines)

Declares `mod dns; mod ssrf; mod tls;` (`L3-5`) and re-exports the public security API (`L8-20`), gating native DNS cache symbols on `not(target_arch = "wasm32")` and `rustls` builder/cache functions on `all(not(target_arch = "wasm32"), feature = "tls")`.

---

## 2. `crates/cordis-http/src/security/ssrf.rs` (87 lines)

SSRF error types and hostname/IP policy checks wrapping `cordis_integrity::ssrf`.

### Imports & Re-exports (`L1-7`)

- Re-exports from `cordis_integrity::ssrf`: `is_blocked_ip`, `is_blocked_ip_for_policy`, `is_loopback_ip`, `is_private_ip`, `normalize_ip`, `validate_ip_ssrf` (`L4-7`).
- Cross-crate consumers: `crates/cordis-package-wasm/src/runtime/{http_policy.rs,store/policy.rs}` and `crates/cordis-server/src/middleware/forwarded.rs`.

### Types & Functions

| Symbol                                                                                              | Lines    | Visibility                     | Purpose & Rationale                                                                                                                                                                                                                                                                                                                                        |
| --------------------------------------------------------------------------------------------------- | -------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SSRF_BLOCKED_PREFIX`                                                                               | `L8`     | `pub const`                    | `"SSRF blocked:"` — canonical prefix checked by `native/errors.rs` and `connect.rs` to classify connector failures as `HttpErrorCode::PolicyDenied`.                                                                                                                                                                                                       |
| `SsrfError`                                                                                         | `L10-35` | `pub enum`                     | `BlockedHostname(String)` / `BlockedIp { host: String, ip: IpAddr }`. `sanitized_reason(&self)` (`L28-35`) returns a safe message prefixed with `SSRF_BLOCKED_PREFIX` without exposing internal DNS answers when appropriate.                                                                                                                              |
| `normalize_hostname(host: &str) -> String`                                                          | `L37-39` | `pub fn`                       | Trims whitespace, strips trailing `.` (FQDN root label), lowercases ASCII.                                                                                                                                                                                                                                                                                 |
| `is_blocked_hostname(domain: &str) -> bool`                                                         | `L40-42` | `pub fn`                       | Convenience wrapper calling `is_blocked_hostname_for_policy(domain, false, true)`.                                                                                                                                                                                                                                                                         |
| `is_blocked_hostname_norm` / `is_blocked_hostname_for_policy` / `is_blocked_hostname_ascii_trimmed` | `L43-80` | `pub(super)` / `pub` / private | Blocks cloud metadata & local-network hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`, `metadata.google.internal`, `metadata.goog`, `instance-data`, etc.) depending on `(allow_loopback, block_private_ips)`. When `allow_loopback == true`, `localhost` / `*.localhost` are permitted while `*.internal` / metadata hosts remain blocked. |
| `normalize_hostname_cow(host: &str) -> Cow<'_, str>`                                                | `L81-87` | `pub(crate) fn`                | Zero-alloc fast path returning `Cow::Borrowed` when `host` is already trimmed, lowercase, and has no trailing dot.                                                                                                                                                                                                                                         |

---

## 3. `crates/cordis-http/src/security/dns.rs` (317 lines)

Pluggable async `DnsResolver` trait (available on all targets including `wasm32`) and native sharded singleflight `SsrfDnsCache`.

### Target-Independent Resolver Trait (`L1-56`)

- `DnsResolveFuture` (`L4`): `Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, HttpError>> + Send>>`.
- `DnsResolver` (`L6-9`): `Send + Sync + 'static` trait with `fn resolve(&self, host: &str, port: u16) -> DnsResolveFuture`.
- `SharedDnsResolver` (`L11-56`): `Arc<dyn DnsResolver>` wrapper implementing `Clone`, `Deref`, `From`, `PartialEq`/`Eq` (by `Arc::ptr_eq`), `Debug`, and `ptr_id(&self) -> usize` (used by `transport/native/pool.rs` as the L1/L2 custom DNS cache key alongside an ABA-safe generation counter).

### Native `SsrfDnsCache` (`mod native`, `L58-317`)

- **Constants (`L68-72`)**: `DEFAULT_DNS_CACHE_CAPACITY = 512`, `DEFAULT_DNS_CACHE_TTL_MS = 30_000`, `DEFAULT_DNS_LOOKUP_TIMEOUT_MS = 5_000`, `DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS = 32`, `DNS_SHARDS = 16`.
- **`DnsCacheConfig`** (`L75-84`): `{ capacity, ttl, lookup_timeout, max_concurrent_lookups }`.
- **`DnsKey` / `DnsKeyRef`** (`L90-100`): Zero-alloc `(Arc<str>, u16)` lookup key using `define_key_lookup!` with seeded `RandomState` hashing (mitigates HashDoS on attacker-controlled hostnames).
- **`DnsBackend`** (`L101-106`): `System` (`std::net::ToSocketAddrs` on `spawn_blocking`), `SyncFn(DnsResolverFn)` (for unit tests/custom sync resolvers), or `Async(SharedDnsResolver)`.
- **`CleanupGuard`** (`L111-123`): RAII guard removing the key from `inflight` if the leader task is cancelled/aborted mid-lookup, preventing permanent singleflight deadlock for waiters.
- **`apply_default_port`** (`L124-128`): Replaces port `0` in resolver results with the requested target port.
- **`run_blocking_dns`** (`L133-144`): Executes blocking DNS under an `OwnedSemaphorePermit` (`max_concurrent_lookups`) raced against `lookup_timeout`.
- **`SsrfDnsCache`** (`L146-315`):
  - **Sharded state (`16` shards)**: Each shard holds `Mutex<DnsState { cache: LruCache<DnsKey, CacheEntry>, inflight: HashMap<DnsKey, watch::Receiver<Option<DnsResult>>> }>`.
  - **Singleflight coalescing**: Concurrent lookups for the same `(host, port)` join the leader's `watch::Receiver` instead of issuing duplicate DNS queries; if the leader is cancelled before finishing, `CleanupGuard` clears `inflight` and wakes waiters to retry.
  - **SSRF & DNS-rebinding defense**:
    1. Rejects blocked hostnames (`is_blocked_hostname_norm`) _before_ querying DNS.
    2. Parses IP literals directly without DNS and validates against `is_blocked_ip(ip, allow_loopback)`.
    3. Validates **every** returned IP against `is_blocked_ip` when `block_private_ips == true` (rejecting the lookup if any address is private/loopback/link-local/metadata, preventing partial-poisoning bypasses).
    4. Returns the validated `Arc<[SocketAddr]>` so `transport/native/fetch.rs` dials the exact validated IP (eliminating TOCTOU DNS rebinding between check and connect).

---

## 4. `crates/cordis-http/src/security/tls.rs` (508 lines)

Zeroized TLS secrets, protocol version bounds, mTLS `ClientIdentity`, `HttpTlsConfig`, post-quantum `rustls` `CryptoProvider`, and a multi-tier validated `rustls::ClientConfig` cache.

### Target-Independent Config Types (`L1-236`)

- `DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256` (`L4`).
- **`SecretBytes`** (`L6-65`): `Arc<Zeroizing<Vec<u8>>>` — O(1) cloneable, zeroized on last drop, redacted in `Debug` (`"[REDACTED; N bytes]"`), constant-time-safe-compatible `PartialEq`/`Hash` over slice contents, `Serialize`/`Deserialize`. Used for mTLS private keys so cloning `HttpConfig` never duplicates secret key material in heap memory.
- **`TlsVersion`** (`L67-84`): `Tls12` | `Tls13`. `validate_bounds(min, max, require_pq_kex)` (`L72-84`) rejects `min > max` and rejects `max == Some(Tls12)` when `require_pq_kex == true` (post-quantum `X25519MLKEM768` requires TLS 1.3). Re-exported by `crates/cordis-server/src/protocol.rs:4`.
- **`ClientIdentity`** (`L86-110`): `Pem { cert_pem, key_pem: SecretBytes }`, `PemBundle { pem: SecretBytes }`, `Der { cert_chain, key_der: SecretBytes }`. Custom `Debug` redacts all private keys.
- **`DigestCache`** (`L112-126`): `OnceLock<[u8; 32]>` excluded from `PartialEq`/`Hash` (caches the BLAKE3 digest of `HttpTlsConfig`).
- **`HttpTlsConfig`** (`L128-236`):
  - Fields: `custom_ca_pems`, `custom_ca_ders`, `use_native_roots`, `use_webpki_roots`, `min_tls_version`, `max_tls_version`, `require_pq_kex`, `session_cache_capacity`, `client_identity`, `digest_cache`.
  - `digest(&self) -> [u8; 32]` (`L191-236`): Computes a domain-separated BLAKE3 digest over all TLS fields (root stores, CA certs, version bounds, PQ flag, session cache size, and mTLS identity bytes) — used as the cache key and connection-pool isolation key so different mTLS identities or CAs never share pooled TLS sessions.

### Native `rustls` Builder & Multi-Tier Cache (`mod native`, `L240-508`)

- **Constants & Cache Internals (`L254-325`)**:
  - `DEFAULT_VALIDATED_TLS_CACHE_CAPACITY = 64`, `HIT_STRIPES = 16`, `PaddedAtomicU64` (cache-line aligned), `DigestHasher` (extracts 64-bit hash directly from the first 8 bytes of the 32-byte BLAKE3 digest), `SNAP_EPOCH`, `TlTlsCache` (thread-local snapshot), `CACHE: LazyLock<Mutex<TlsCacheState>>`, and `CachedNativeRoots` (`cached_native_roots`, `L316-325`, loads OS root certificates once via `rustls_native_certs::load_native_certs`, preserving load errors to fail closed if no roots are available).
  - Diagnostic counters: `validated_tls_cache_builds()`, `validated_tls_cache_hits()`, `validated_tls_cache_len()` (`L326-334`).
- **Cryptographic Helpers (`L338-356`)**:
  - `parse_pem_private_key(pem)` (`L338-340`): Parses PKCS#8, PKCS#1, or SEC1 private keys via `rustls_pemfile::private_key`.
  - `parse_pem_certs(pem)` (`L341-344`): Parses X.509 certificate chains via `rustls_pemfile::certs` (also used by `crates/cordis-server/src/tls.rs:33`).
  - `pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider>` (`L345-356`): Builds an `aws_lc_rs` `CryptoProvider` with `X25519MLKEM768` preferred first; when `require_pq_kex == true`, restricts `kx_groups` strictly to `[X25519MLKEM768]` (also used by `crates/cordis-server/src/tls.rs:14`).
- **Lookup & Build (`L357-508`)**:
  - `cached_http_rustls_client_config` (`L335`), `cached_http_rustls_client_config_with_digest` (`L448`), `cached_http_rustls_client_config_for_version` (`L400-447`): Checks thread-local `TlTlsCache` snapshot first (lock-free, bumped via `SNAP_EPOCH`), then global `CACHE` mutex, building via `build_rustls_client_config` on miss and evicting LRU entry at capacity 64.
  - `build_rustls_client_config(tls, alpn)` (`L451-507`): Validates version bounds, constructs `RootCertStore` (webpki + native + custom PEM/DER CAs, failing closed if empty), configures TLS 1.2/1.3 protocol versions, attaches optional `ClientIdentity` (mTLS), sets `ClientSessionMemoryCache` (`session_cache_capacity`), and sets `alpn_protocols`.
