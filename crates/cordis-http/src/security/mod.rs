//! SSRF IP/hostname filtering, DNS pinning cache, and rustls TLS configuration.

mod dns;
mod ssrf;
mod tls;

#[cfg(not(target_arch = "wasm32"))]
pub use dns::{DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL_MS, DEFAULT_DNS_LOOKUP_TIMEOUT_MS, DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS, DnsCacheConfig, DnsResolverFn, SsrfDnsCache};
pub use dns::{DnsResolveFuture, DnsResolver, SharedDnsResolver};
pub(crate) use ssrf::normalize_hostname_cow;
pub use ssrf::{
  IpClass, SSRF_BLOCKED_PREFIX, SsrfError, SsrfIpPolicy, classify_ip, classify_ipv4, classify_ipv6, is_blocked_hostname, is_blocked_hostname_for_policy, is_blocked_ip, is_blocked_ip_for_policy,
  is_loopback_ip, is_private_ip, is_private_ipv4, is_private_ipv6, normalize_hostname, normalize_ip,
};
pub use tls::{ClientIdentity, DEFAULT_TLS_SESSION_CACHE_CAPACITY, HttpTlsConfig, SecretBytes, TlsInfo, TlsPinScope, TlsVersion, format_sha256_pin, parse_sha256_pin};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub use tls::{
  DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, build_rustls_client_config, cached_http_rustls_client_config, cached_http_rustls_client_config_for_version, cached_http_rustls_client_config_with_digest,
  cert_sha256, cert_spki_sha256, extract_cert_spki_der, parse_pem_certs, parse_pem_private_key, pq_crypto_provider, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len,
};
