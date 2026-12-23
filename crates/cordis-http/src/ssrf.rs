//! SSRF IP/hostname filtering, DNS pinning cache, and rustls TLS configuration.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};

pub const SSRF_BLOCKED_PREFIX: &str = "SSRF blocked:";
pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
    InvalidUrl,
    BlockedHostname { host: String },
    BlockedIp { host: String, ip: IpAddr },
    DnsResolutionFailed { host: String, reason: String },
}
impl fmt::Display for SsrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => write!(f, "{SSRF_BLOCKED_PREFIX} invalid URL"),
            Self::BlockedHostname { host } => write!(f, "{SSRF_BLOCKED_PREFIX} hostname '{host}'"),
            Self::BlockedIp { host, ip } => {
                write!(f, "{SSRF_BLOCKED_PREFIX} host '{host}' resolved to {ip}")
            }
            Self::DnsResolutionFailed { host, reason } => {
                write!(f, "DNS resolution failed for '{host}': {reason}")
            }
        }
    }
}
impl std::error::Error for SsrfError {}
impl SsrfError {
    pub fn sanitized_reason(&self) -> String {
        match self {
            Self::InvalidUrl => "invalid target URL".into(),
            Self::BlockedHostname { .. } => "target hostname is not allowed".into(),
            Self::BlockedIp { .. } => "target IP address is not allowed".into(),
            Self::DnsResolutionFailed { reason, .. } => format!("DNS resolution failed: {reason}"),
        }
    }
}
pub const fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}
pub const fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}
pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    !(allow_loopback && is_loopback_ip(ip)) && is_private_ip(ip)
}
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 168, _)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let s = ip.segments();
    if let [0, 0, 0, 0, 0, 0, hi, lo] = s {
        return (hi == 0 && (lo == 0 || lo == 1))
            || is_private_ipv4(Ipv4Addr::new(
                (hi >> 8) as u8,
                hi as u8,
                (lo >> 8) as u8,
                lo as u8,
            ));
    }
    matches!(
        s,
        [0, 0, 0, 0, 0xffff, 0, _, _]
            | [0x0064, 0xff9b, 0, 0, 0, 0, _, _]
            | [0x0064, 0xff9b, 1, _, _, _, _, _]
            | [0x0100, 0, 0, 0, _, _, _, _]
            | [0x2001, 0, _, _, _, _, _, _]
            | [0x2001, 0x0db8, _, _, _, _, _, _]
            | [0x2002, _, _, _, _, _, _, _]
    ) || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00
}
pub fn normalize_hostname(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}
pub fn is_blocked_hostname(domain: &str) -> bool {
    let h = normalize_hostname(domain);
    if h.is_empty() {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_private_ip(ip);
    }
    matches!(h.as_str(), "localhost" | "metadata.google.internal")
        || [".localhost", ".internal", ".local"]
            .iter()
            .any(|s| h.strip_suffix(s).is_some_and(|p| !p.is_empty()))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientIdentity {
    Pem {
        cert_chain_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
    },
    PemBundle(Vec<u8>),
    Der {
        cert_chain_der: Vec<Vec<u8>>,
        private_key_der: Vec<u8>,
    },
}
impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem {
                cert_chain_pem: c, ..
            } => write!(f, "ClientIdentity::Pem({}B, [REDACTED])", c.len()),
            Self::PemBundle(b) => write!(f, "ClientIdentity::PemBundle({}B, [REDACTED])", b.len()),
            Self::Der {
                cert_chain_der: c, ..
            } => write!(f, "ClientIdentity::Der({} certs, [REDACTED])", c.len()),
        }
    }
}
impl ClientIdentity {
    pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
        Self::Pem {
            cert_chain_pem: c.into(),
            private_key_pem: k.into(),
        }
    }
    pub fn from_pem_bundle(p: impl Into<Vec<u8>>) -> Self {
        Self::PemBundle(p.into())
    }
    pub fn from_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
        Self::Der {
            cert_chain_der: c,
            private_key_der: k.into(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HttpTlsConfig {
    require_pq_kex: bool,
    custom_ca_certs_pem: Vec<Vec<u8>>,
    custom_ca_certs_der: Vec<Vec<u8>>,
    use_webpki_roots: bool,
    session_cache_capacity: usize,
    client_identity: Option<ClientIdentity>,
    #[serde(skip)]
    digest_cache: Arc<OnceLock<[u8; 32]>>,
}
impl PartialEq for HttpTlsConfig {
    fn eq(&self, other: &Self) -> bool {
        self.require_pq_kex == other.require_pq_kex
            && self.custom_ca_certs_pem == other.custom_ca_certs_pem
            && self.custom_ca_certs_der == other.custom_ca_certs_der
            && self.use_webpki_roots == other.use_webpki_roots
            && self.session_cache_capacity == other.session_cache_capacity
            && self.client_identity == other.client_identity
    }
}
impl Eq for HttpTlsConfig {}
impl fmt::Debug for HttpTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTlsConfig")
            .field("require_pq_kex", &self.require_pq_kex)
            .field("custom_ca_certs_pem", &self.custom_ca_certs_pem)
            .field("custom_ca_certs_der", &self.custom_ca_certs_der)
            .field("use_webpki_roots", &self.use_webpki_roots)
            .field("session_cache_capacity", &self.session_cache_capacity)
            .field("client_identity", &self.client_identity)
            .finish()
    }
}
impl Default for HttpTlsConfig {
    fn default() -> Self {
        Self {
            require_pq_kex: false,
            custom_ca_certs_pem: Vec::new(),
            custom_ca_certs_der: Vec::new(),
            use_webpki_roots: true,
            session_cache_capacity: DEFAULT_TLS_SESSION_CACHE_CAPACITY,
            client_identity: None,
            digest_cache: Arc::new(OnceLock::new()),
        }
    }
}
macro_rules! tls_fns {
    (set: [$($f:ident : $fld:ident : $t:ty),*]; push: [$($pf:ident : $pfld:ident),*]; id: [$($ifn:ident ($($ia:ident : $it:ty),*) => $ib:expr),*]) => {
        $(pub fn $f(mut self, v: $t) -> Self { self.$fld = v; self.digest_cache = Arc::new(OnceLock::new()); self })*
        $(pub fn $pf(mut self, v: impl Into<Vec<u8>>) -> Self { self.$pfld.push(v.into()); self.digest_cache = Arc::new(OnceLock::new()); self })*
        $(pub fn $ifn(mut self, $($ia: $it),*) -> Self { self.client_identity = Some($ib); self.digest_cache = Arc::new(OnceLock::new()); self })*
    };
}
impl HttpTlsConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn require_pq_kex(&self) -> bool {
        self.require_pq_kex
    }
    pub fn custom_ca_certs_pem(&self) -> &[Vec<u8>] {
        &self.custom_ca_certs_pem
    }
    pub fn custom_ca_certs_der(&self) -> &[Vec<u8>] {
        &self.custom_ca_certs_der
    }
    pub fn use_webpki_roots(&self) -> bool {
        self.use_webpki_roots
    }
    pub fn session_cache_capacity(&self) -> usize {
        self.session_cache_capacity
    }
    pub fn client_identity(&self) -> Option<&ClientIdentity> {
        self.client_identity.as_ref()
    }
    pub fn digest(&self) -> [u8; 32] {
        *self.digest_cache.get_or_init(|| {
            *cordis_core::integrity::blake3_hash_postcard(self)
                .unwrap_or_else(|_| cordis_core::integrity::blake3_hash(&[]))
                .as_bytes()
        })
    }
    tls_fns!(
        set: [with_require_pq_kex: require_pq_kex: bool, with_webpki_roots: use_webpki_roots: bool, with_session_cache_capacity: session_cache_capacity: usize];
        push: [with_custom_ca_pem: custom_ca_certs_pem, with_custom_ca_der: custom_ca_certs_der];
        id: [
            with_client_identity(id: ClientIdentity) => id,
            with_client_identity_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) => ClientIdentity::from_pem(c, k),
            with_client_identity_pem_bundle(p: impl Into<Vec<u8>>) => ClientIdentity::from_pem_bundle(p),
            with_client_identity_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) => ClientIdentity::from_der(c, k)
        ]
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    #[cfg(feature = "tls")]
    use std::sync::OnceLock;
    #[cfg(feature = "tls")]
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[cfg(feature = "tls")]
    use rustls::client::{ClientConfig as RustlsClientConfig, ClientSessionMemoryCache};
    #[cfg(feature = "tls")]
    use rustls::crypto::CryptoProvider;
    #[cfg(feature = "tls")]
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    #[cfg(feature = "tls")]
    use rustls::{ClientConfig, RootCertStore};

    #[cfg(feature = "tls")]
    use super::{ClientIdentity, HttpTlsConfig};
    use super::{SsrfError, is_blocked_hostname, is_blocked_ip, normalize_hostname};
    use crate::LruCache;
    #[cfg(feature = "tls")]
    use crate::types::HttpError;

    pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 512;
    pub const DEFAULT_DNS_CACHE_TTL_MS: u64 = 30_000;

    #[derive(Debug, Clone, Copy)]
    pub struct DnsCacheConfig {
        pub capacity: usize,
        pub ttl: Duration,
    }
    impl Default for DnsCacheConfig {
        fn default() -> Self {
            Self {
                capacity: DEFAULT_DNS_CACHE_CAPACITY,
                ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS),
            }
        }
    }

    type DnsCacheMap = LruCache<String, (Vec<IpAddr>, Instant)>;
    pub type DnsResolverFn = Arc<dyn Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync>;
    #[derive(Clone)]
    pub struct SsrfDnsCache {
        inner: Arc<Mutex<DnsCacheMap>>,
        ttl: Duration,
        resolver: Option<DnsResolverFn>,
    }
    impl Default for SsrfDnsCache {
        fn default() -> Self {
            Self::new()
        }
    }
    impl SsrfDnsCache {
        pub fn new() -> Self {
            Self::with_config(DnsCacheConfig::default())
        }
        pub fn with_config(cfg: DnsCacheConfig) -> Self {
            Self {
                inner: Arc::new(Mutex::new(LruCache::with_capacity(cfg.capacity))),
                ttl: cfg.ttl,
                resolver: None,
            }
        }
        pub fn with_config_and_resolver<F>(cfg: DnsCacheConfig, resolver: F) -> Self
        where
            F: Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
        {
            Self {
                inner: Arc::new(Mutex::new(LruCache::with_capacity(cfg.capacity))),
                ttl: cfg.ttl,
                resolver: Some(Arc::new(resolver)),
            }
        }
        pub fn len(&self) -> usize {
            self.inner.lock().map_or(0, |g| g.len())
        }
        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }
        pub fn clear(&self) {
            if let Ok(mut g) = self.inner.lock() {
                g.clear();
            }
        }
        pub async fn resolve_url(&self, url: &url::Url) -> Result<Vec<SocketAddr>, SsrfError> {
            self.resolve_url_with_loopback(url, false).await
        }
        pub async fn resolve_url_with_loopback(
            &self,
            url: &url::Url,
            lb: bool,
        ) -> Result<Vec<SocketAddr>, SsrfError> {
            self.resolve_and_validate(
                url.host_str().ok_or(SsrfError::InvalidUrl)?,
                url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?,
                lb,
            )
            .await
        }
        pub async fn resolve_host_port_with_loopback(
            &self,
            host: &str,
            port: u16,
            lb: bool,
        ) -> Result<Vec<SocketAddr>, SsrfError> {
            self.resolve_and_validate(host, port, lb).await
        }
        pub async fn resolve_and_validate(
            &self,
            host: &str,
            port: u16,
            lb: bool,
        ) -> Result<Vec<SocketAddr>, SsrfError> {
            let norm = normalize_hostname(host);
            let check = |ips: &[IpAddr]| {
                if let Some(&ip) = ips.iter().find(|&&ip| is_blocked_ip(ip, lb)) {
                    return Err(SsrfError::BlockedIp {
                        host: norm.clone(),
                        ip,
                    });
                }
                Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
            };
            if let Ok(ip) = norm.parse::<IpAddr>() {
                return check(&[ip]);
            }
            if !lb && is_blocked_hostname(&norm) {
                return Err(SsrfError::BlockedHostname { host: norm });
            }
            if let Ok(mut g) = self.inner.lock()
                && let Some((addrs, exp)) = g.get(&norm)
                && *exp > Instant::now()
            {
                return check(&addrs.clone());
            }
            let (h, dns_err, custom) = (
                norm.clone(),
                |reason: String| SsrfError::DnsResolutionFailed {
                    host: norm.clone(),
                    reason,
                },
                self.resolver.clone(),
            );
            let resolved = ntex::rt::spawn_blocking(move || match custom {
                Some(res) => res(h.as_str(), port),
                None => (h.as_str(), port)
                    .to_socket_addrs()
                    .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>())
                    .map_err(|e| e.to_string()),
            })
            .await
            .map_err(|e| dns_err(e.to_string()))?
            .map_err(&dns_err)?;
            if resolved.is_empty() {
                return Err(dns_err("no addresses returned".into()));
            }
            let out = check(&resolved)?;
            if let Ok(mut g) = self.inner.lock() {
                g.insert(norm, (resolved, Instant::now() + self.ttl));
            }
            Ok(out)
        }
    }

    #[cfg(feature = "tls")]
    pub const DEFAULT_VALIDATED_TLS_CACHE_CAPACITY: usize = 64;

    #[cfg(feature = "tls")]
    static VALIDATED_TLS_CACHE_BUILDS: AtomicU64 = AtomicU64::new(0);

    #[cfg(feature = "tls")]
    fn validated_tls_cache() -> &'static Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>> {
        static CACHE: OnceLock<Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>>> =
            OnceLock::new();
        CACHE.get_or_init(|| {
            Mutex::new(LruCache::with_capacity(
                DEFAULT_VALIDATED_TLS_CACHE_CAPACITY,
            ))
        })
    }

    #[cfg(feature = "tls")]
    pub fn validated_tls_cache_builds() -> u64 {
        VALIDATED_TLS_CACHE_BUILDS.load(Ordering::Relaxed)
    }

    #[cfg(feature = "tls")]
    fn webpki_root_store() -> &'static Arc<RootCertStore> {
        static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
        ROOTS.get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
    }

    #[cfg(feature = "tls")]
    pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
        static DEFAULT_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
        static PQ_ONLY_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
        if require_pq_kex {
            Arc::clone(PQ_ONLY_PROVIDER.get_or_init(|| {
                let mut p = rustls::crypto::aws_lc_rs::default_provider();
                p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
                Arc::new(p)
            }))
        } else {
            Arc::clone(
                DEFAULT_PROVIDER
                    .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())),
            )
        }
    }

    #[cfg(feature = "tls")]
    pub fn cached_http_rustls_client_config(
        tls: &HttpTlsConfig,
    ) -> Result<Arc<RustlsClientConfig>, HttpError> {
        let digest = tls.digest();
        if let Ok(mut guard) = validated_tls_cache().lock()
            && let Some(hit) = guard.get(&digest)
        {
            return Ok(Arc::clone(hit));
        }
        let built = build_rustls_client_config(tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        VALIDATED_TLS_CACHE_BUILDS.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = validated_tls_cache().lock() {
            if let Some(existing) = guard.get(&digest) {
                return Ok(Arc::clone(existing));
            }
            guard.insert(digest, Arc::clone(&built));
        }
        Ok(built)
    }

    #[cfg(feature = "tls")]
    pub fn build_rustls_client_config(
        tls: &HttpTlsConfig,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Arc<RustlsClientConfig>, HttpError> {
        let ce = |m: &str, e: &dyn std::fmt::Display| HttpError::config_error(format!("{m}: {e}"));
        let has_custom_ca =
            !tls.custom_ca_certs_pem.is_empty() || !tls.custom_ca_certs_der.is_empty();
        let roots: Arc<RootCertStore> = if tls.use_webpki_roots && !has_custom_ca {
            Arc::clone(webpki_root_store())
        } else {
            let mut roots = if tls.use_webpki_roots {
                (**webpki_root_store()).clone()
            } else {
                RootCertStore::empty()
            };
            for pem in &tls.custom_ca_certs_pem {
                for c in parse_pem_certs(pem)? {
                    roots.add(c).map_err(|e| ce("invalid CA cert", &e))?;
                }
            }
            for der in &tls.custom_ca_certs_der {
                roots
                    .add(CertificateDer::from(der.clone()))
                    .map_err(|e| ce("invalid CA DER", &e))?;
            }
            Arc::new(roots)
        };
        let b = ClientConfig::builder_with_provider(pq_crypto_provider(tls.require_pq_kex))
            .with_safe_default_protocol_versions()
            .map_err(|e| ce("TLS protocol error", &e))?
            .with_root_certificates(roots);
        let mut cfg = match &tls.client_identity {
            Some(id) => {
                let (c, k) = parse_client_identity(id)?;
                b.with_client_auth_cert(c, k)
                    .map_err(|e| ce("invalid client identity", &e))?
            }
            None => b.with_no_client_auth(),
        };
        cfg.alpn_protocols = alpn;
        cfg.resumption = rustls::client::Resumption::store(Arc::new(
            ClientSessionMemoryCache::new(tls.session_cache_capacity),
        ));
        Ok(Arc::new(cfg))
    }
    #[cfg(feature = "tls")]
    fn parse_client_identity(
        id: &ClientIdentity,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HttpError> {
        let pem_k = |b: &[u8]| {
            PrivateKeyDer::from_pem_slice(b)
                .map_err(|e| HttpError::config_error(format!("invalid client key PEM: {e}")))
        };
        match id {
            ClientIdentity::Pem {
                cert_chain_pem: c,
                private_key_pem: k,
            } => Ok((parse_pem_certs(c)?, pem_k(k)?)),
            ClientIdentity::PemBundle(p) => Ok((parse_pem_certs(p)?, pem_k(p)?)),
            ClientIdentity::Der {
                cert_chain_der: cs,
                private_key_der: k,
            } => {
                let certs: Vec<_> = cs.iter().cloned().map(CertificateDer::from).collect();
                if certs.is_empty() {
                    return Err(HttpError::config_error(
                        "client identity DER cert chain is empty",
                    ));
                }
                Ok((
                    certs,
                    PrivateKeyDer::try_from(k.clone()).map_err(|e| {
                        HttpError::config_error(format!("invalid client key DER: {e}"))
                    })?,
                ))
            }
        }
    }
    #[cfg(feature = "tls")]
    fn parse_pem_certs(mut pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, HttpError> {
        let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut pem)
            .collect::<Result<_, _>>()
            .map_err(|e| HttpError::config_error(format!("invalid cert PEM: {e}")))?;
        (!certs.is_empty())
            .then_some(certs)
            .ok_or_else(|| HttpError::config_error("PEM contained no certificates"))
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, DnsResolverFn,
    SsrfDnsCache,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub use native::{
    DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, build_rustls_client_config,
    cached_http_rustls_client_config, pq_crypto_provider, validated_tls_cache_builds,
};
