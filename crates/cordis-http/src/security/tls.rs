use serde::{Deserialize, Serialize};
use std::{fmt, ops::Deref, sync::Arc};
use zeroize::Zeroizing;
pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;
#[derive(Clone, Eq)]
pub struct SecretBytes(Arc<Zeroizing<Vec<u8>>>);
impl PartialEq for SecretBytes {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    cordis_integrity::constant_time_eq_bytes(self.as_slice(), other.as_slice())
  }
}
impl std::hash::Hash for SecretBytes {
  fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
    self.as_slice().hash(state);
  }
}
impl SecretBytes {
  pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
    Self(Arc::new(Zeroizing::new(bytes.into())))
  }
  pub fn as_slice(&self) -> &[u8] {
    self.0.as_slice()
  }
  pub fn len(&self) -> usize {
    self.0.len()
  }
  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  pub fn ptr_eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}
impl From<Vec<u8>> for SecretBytes {
  fn from(bytes: Vec<u8>) -> Self {
    Self::new(bytes)
  }
}
impl AsRef<[u8]> for SecretBytes {
  fn as_ref(&self) -> &[u8] {
    self.as_slice()
  }
}
impl Deref for SecretBytes {
  type Target = [u8];
  fn deref(&self) -> &Self::Target {
    self.as_slice()
  }
}
impl fmt::Debug for SecretBytes {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("[REDACTED]")
  }
}
impl Serialize for SecretBytes {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    self.0.as_slice().serialize(serializer)
  }
}
impl<'de> Deserialize<'de> for SecretBytes {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    Vec::<u8>::deserialize(deserializer).map(Self::new)
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TlsVersion {
  Tls12,
  Tls13,
}
impl TlsVersion {
  pub const fn validate_bounds(min: Option<Self>, max: Option<Self>, require_pq_kex: bool) -> Result<(), &'static str> {
    if matches!((min, max), (Some(Self::Tls13), Some(Self::Tls12))) {
      return Err("min_tls_version must not exceed max_tls_version");
    }
    if require_pq_kex && matches!(max, Some(Self::Tls12)) {
      return Err("require_pq_kex requires TLS 1.3 and cannot be combined with max_tls_version Tls12");
    }
    if require_pq_kex && matches!(min, Some(Self::Tls12)) {
      return Err("require_pq_kex requires TLS 1.3 and cannot be combined with min_tls_version Tls12");
    }
    Ok(())
  }
}
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClientIdentity {
  Pem { cert_chain_pem: Vec<u8>, private_key_pem: SecretBytes },
  PemBundle(SecretBytes),
  Der { cert_chain_der: Vec<Vec<u8>>, private_key_der: SecretBytes },
}
impl fmt::Debug for ClientIdentity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Pem { cert_chain_pem: c, .. } => write!(f, "ClientIdentity::Pem({}B, [REDACTED])", c.len()),
      Self::PemBundle(b) => write!(f, "ClientIdentity::PemBundle({}B, [REDACTED])", b.len()),
      Self::Der { cert_chain_der: c, .. } => write!(f, "ClientIdentity::Der({} certs, [REDACTED])", c.len()),
    }
  }
}
impl ClientIdentity {
  pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self::Pem { cert_chain_pem: c.into(), private_key_pem: SecretBytes::new(k) }
  }
  pub fn from_pem_bundle(p: impl Into<Vec<u8>>) -> Self {
    Self::PemBundle(SecretBytes::new(p))
  }
  pub fn from_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self::Der { cert_chain_der: c, private_key_der: SecretBytes::new(k) }
  }
  pub(crate) fn validate_non_empty(&self) -> Result<(), &'static str> {
    let empty = match self {
      Self::Pem { cert_chain_pem: c, private_key_pem: k } => c.is_empty() || k.is_empty(),
      Self::PemBundle(b) => b.is_empty(),
      Self::Der { cert_chain_der: c, private_key_der: k } => c.is_empty() || c.iter().any(Vec::is_empty) || k.is_empty(),
    };
    ensure!(!empty, "client identity buffers must not be empty");
    Ok(())
  }
}
#[derive(Debug, Default)]
struct DigestCache(std::sync::OnceLock<[u8; 32]>);
impl Clone for DigestCache {
  fn clone(&self) -> Self {
    Self(self.0.get().map_or_else(std::sync::OnceLock::new, |&d| std::sync::OnceLock::from(d)))
  }
}
impl PartialEq for DigestCache {
  fn eq(&self, _: &Self) -> bool {
    true
  }
}
impl Eq for DigestCache {}
impl std::hash::Hash for DigestCache {
  fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TlsInfo {
  #[serde(default)]
  peer_certificate_chain: Vec<Vec<u8>>,
  #[serde(default)]
  version: Option<TlsVersion>,
  #[serde(default)]
  cipher_suite: Option<String>,
  #[serde(default)]
  key_exchange_group: Option<String>,
  #[serde(default)]
  alpn_protocol: Option<Vec<u8>>,
}
impl TlsInfo {
  default_new!();
  pub fn peer_certificate(&self) -> Option<&[u8]> {
    self.peer_certificate_chain.first().map(Vec::as_slice)
  }
  pub fn peer_certificate_chain(&self) -> &[Vec<u8>] {
    &self.peer_certificate_chain
  }
  pub fn version(&self) -> Option<TlsVersion> {
    self.version
  }
  pub fn cipher_suite(&self) -> Option<&str> {
    self.cipher_suite.as_deref()
  }
  pub fn key_exchange_group(&self) -> Option<&str> {
    self.key_exchange_group.as_deref()
  }
  pub fn alpn_protocol(&self) -> Option<&[u8]> {
    self.alpn_protocol.as_deref()
  }
  pub fn with_peer_certificate_chain(mut self, chain: Vec<Vec<u8>>) -> Self {
    self.peer_certificate_chain = chain;
    self
  }
  pub fn with_version(mut self, version: impl Into<Option<TlsVersion>>) -> Self {
    self.version = version.into();
    self
  }
  pub fn with_cipher_suite(mut self, cipher_suite: impl Into<String>) -> Self {
    self.cipher_suite = Some(cipher_suite.into());
    self
  }
  pub fn with_key_exchange_group(mut self, group: impl Into<String>) -> Self {
    self.key_exchange_group = Some(group.into());
    self
  }
  pub fn with_alpn_protocol(mut self, alpn: impl Into<Vec<u8>>) -> Self {
    self.alpn_protocol = Some(alpn.into());
    self
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  pub(crate) fn from_rustls_client(conn: &rustls::ClientConnection) -> Self {
    let peer_certificate_chain = conn.peer_certificates().map_or_else(Vec::new, |cs| cs.iter().map(|c| c.as_ref().to_vec()).collect());
    let version = match conn.protocol_version() {
      Some(rustls::ProtocolVersion::TLSv1_2) => Some(TlsVersion::Tls12),
      Some(rustls::ProtocolVersion::TLSv1_3) => Some(TlsVersion::Tls13),
      _ => None,
    };
    let cipher_suite = conn.negotiated_cipher_suite().map(|cs| {
      let s = cs.suite();
      s.as_str().map_or_else(|| format!("{s:?}"), str::to_owned)
    });
    let key_exchange_group = conn.negotiated_key_exchange_group().map(|g| {
      let n = g.name();
      n.as_str().map_or_else(|| format!("{n:?}"), str::to_owned)
    });
    let alpn_protocol = conn.alpn_protocol().map(<[u8]>::to_vec);
    Self { peer_certificate_chain, version, cipher_suite, key_exchange_group, alpn_protocol }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpTlsConfig {
  require_pq_kex: bool,
  custom_ca_certs_pem: Vec<Vec<u8>>,
  custom_ca_certs_der: Vec<Vec<u8>>,
  use_webpki_roots: bool,
  #[serde(default)]
  use_native_roots: bool,
  session_cache_capacity: usize,
  client_identity: Option<ClientIdentity>,
  #[serde(default)]
  min_tls_version: Option<TlsVersion>,
  #[serde(default)]
  max_tls_version: Option<TlsVersion>,
  #[serde(default)]
  tls_info: bool,
  #[serde(skip)]
  cached_digest: DigestCache,
}
impl Default for HttpTlsConfig {
  fn default() -> Self {
    let (custom_ca_certs_pem, custom_ca_certs_der, session_cache_capacity) = (Vec::new(), Vec::new(), DEFAULT_TLS_SESSION_CACHE_CAPACITY);
    let (client_identity, min_tls_version, max_tls_version, cached_digest) = (None, None, None, DigestCache::default());
    Self {
      require_pq_kex: false,
      custom_ca_certs_pem,
      custom_ca_certs_der,
      use_webpki_roots: true,
      use_native_roots: false,
      session_cache_capacity,
      client_identity,
      min_tls_version,
      max_tls_version,
      tls_info: false,
      cached_digest,
    }
  }
}
macro_rules! tls_accessors {
  (copy: [$($cf:ident: $ct:ty => $cw:ident),*]; opt: [$($of:ident: $ot:ty => $ow:ident),*]; slice: [$($sf:ident => $sw:ident),*]; id: [$($iw:ident($($ia:ident: $it:ty),*) => $ic:ident),*]) => {
    $(pub fn $cf(&self) -> $ct { self.$cf } pub fn $cw(mut self, v: $ct) -> Self { self.$cf = v; self.cached_digest = DigestCache::default(); self })*
    $(pub fn $of(&self) -> Option<$ot> { self.$of } pub fn $ow(mut self, v: impl Into<Option<$ot>>) -> Self { self.$of = v.into(); self.cached_digest = DigestCache::default(); self })*
    $(pub fn $sf(&self) -> &[Vec<u8>] { &self.$sf } pub fn $sw(mut self, v: impl Into<Vec<u8>>) -> Self { self.$sf.push(v.into()); self.cached_digest = DigestCache::default(); self })*
    $(pub fn $iw(self, $($ia: $it),*) -> Self { self.with_client_identity(ClientIdentity::$ic($($ia),*)) })*
  };
}
impl HttpTlsConfig {
  default_new!();
  tls_accessors!(
    copy: [require_pq_kex: bool => with_require_pq_kex, use_webpki_roots: bool => with_webpki_roots, use_native_roots: bool => with_native_roots, session_cache_capacity: usize => with_session_cache_capacity, tls_info: bool => with_tls_info];
    opt: [min_tls_version: TlsVersion => with_min_tls_version, max_tls_version: TlsVersion => with_max_tls_version];
    slice: [custom_ca_certs_pem => with_custom_ca_pem, custom_ca_certs_der => with_custom_ca_der];
    id: [
      with_client_identity_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) => from_pem,
      with_client_identity_pem_bundle(p: impl Into<Vec<u8>>) => from_pem_bundle,
      with_client_identity_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) => from_der
    ]
  );
  pub fn client_identity(&self) -> Option<&ClientIdentity> {
    self.client_identity.as_ref()
  }
  pub fn with_client_identity(mut self, id: ClientIdentity) -> Self {
    ((self.client_identity, self.cached_digest) = (Some(id), DigestCache::default()), self).1
  }
  pub(crate) fn validate_version_bounds(&self) -> Result<(), &'static str> {
    TlsVersion::validate_bounds(self.min_tls_version, self.max_tls_version, self.require_pq_kex)
  }
  pub fn digest(&self) -> [u8; 32] {
    *self.cached_digest.0.get_or_init(|| {
      let mut h = cordis_integrity::Blake3Hasher::new();
      h.update(b"cordis-http:tls-config:v1");
      h.update(&[u8::from(self.require_pq_kex), u8::from(self.use_webpki_roots), u8::from(self.use_native_roots), u8::from(self.tls_info)]);
      h.update(&(self.session_cache_capacity as u64).to_le_bytes());
      let enc_ver = |v: Option<TlsVersion>| match v {
        None => 0u8,
        Some(TlsVersion::Tls12) => 1u8,
        Some(TlsVersion::Tls13) => 2u8,
      };
      h.update(&[enc_ver(self.min_tls_version), enc_ver(self.max_tls_version)]);
      h.update(&(self.custom_ca_certs_pem.len() as u64).to_le_bytes());
      for cert in &self.custom_ca_certs_pem {
        h.update_len_prefixed(cert);
      }
      h.update(&(self.custom_ca_certs_der.len() as u64).to_le_bytes());
      for cert in &self.custom_ca_certs_der {
        h.update_len_prefixed(cert);
      }
      match &self.client_identity {
        None => {
          h.update(&[0u8]);
        }
        Some(ClientIdentity::Pem { cert_chain_pem, private_key_pem }) => {
          h.update(&[1u8]);
          h.update_len_prefixed(cert_chain_pem);
          h.update_len_prefixed(private_key_pem.as_slice());
        }
        Some(ClientIdentity::PemBundle(bundle)) => {
          h.update(&[2u8]);
          h.update_len_prefixed(bundle.as_slice());
        }
        Some(ClientIdentity::Der { cert_chain_der, private_key_der }) => {
          h.update(&[3u8]);
          h.update(&(cert_chain_der.len() as u64).to_le_bytes());
          for cert in cert_chain_der {
            h.update_len_prefixed(cert);
          }
          h.update_len_prefixed(private_key_der.as_slice());
        }
      }
      *h.finalize().as_bytes()
    })
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub use native::*;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod native {
  use super::{ClientIdentity, HttpTlsConfig, TlsVersion};
  use crate::{error::HttpError, settings::HttpVersionPolicy};
  use rustls::{
    ClientConfig, NamedGroup, RootCertStore, client::ClientConfig as RustlsClientConfig, client::ClientSessionMemoryCache, crypto::CryptoProvider, pki_types::CertificateDer, pki_types::PrivateKeyDer,
    pki_types::pem::PemObject,
  };
  use std::sync::{
    Arc, LazyLock, Mutex, OnceLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  };
  pub const DEFAULT_VALIDATED_TLS_CACHE_CAPACITY: usize = 64;
  static BUILDS: AtomicU64 = AtomicU64::new(0);
  static HITS: AtomicU64 = AtomicU64::new(0);
  static CACHE_LEN: AtomicUsize = AtomicUsize::new(0);
  type TlsCacheKey = ([u8; 32], HttpVersionPolicy);
  static CACHE: LazyLock<Mutex<cordis_core::LruCache<TlsCacheKey, Arc<RustlsClientConfig>>>> = LazyLock::new(|| Mutex::new(cordis_core::LruCache::with_capacity(DEFAULT_VALIDATED_TLS_CACHE_CAPACITY)));
  struct CachedNativeRoots {
    store: Arc<RootCertStore>,
    first_error: Option<String>,
  }
  fn cached_native_roots() -> &'static CachedNativeRoots {
    static NATIVE: OnceLock<CachedNativeRoots> = OnceLock::new();
    NATIVE.get_or_init(|| {
      let native = rustls_native_certs::load_native_certs();
      let mut store = RootCertStore::empty();
      let (added, _) = store.add_parsable_certificates(native.certs);
      let first_error = (added == 0).then(|| native.errors.first().map(ToString::to_string)).flatten();
      CachedNativeRoots { store: Arc::new(store), first_error }
    })
  }
  pub fn validated_tls_cache_builds() -> u64 {
    BUILDS.load(Ordering::Relaxed)
  }
  pub fn validated_tls_cache_hits() -> u64 {
    HITS.load(Ordering::Relaxed)
  }
  pub fn validated_tls_cache_len() -> usize {
    CACHE_LEN.load(Ordering::Acquire)
  }
  pub fn cached_http_rustls_client_config(tls: &HttpTlsConfig) -> Result<Arc<RustlsClientConfig>, HttpError> {
    cached_http_rustls_client_config_with_digest(tls).map(|(c, _)| c)
  }
  pub fn parse_pem_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, HttpError> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| HttpError::config_error(format!("invalid key PEM: {e}")))
  }
  pub fn parse_pem_certs(mut pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, HttpError> {
    let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut pem).collect::<Result<_, _>>().map_err(|e| HttpError::config_error(format!("invalid cert PEM: {e}")))?;
    (!certs.is_empty()).then_some(certs).ok_or_else(|| HttpError::config_error("PEM contained no certificates"))
  }
  pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
    static DEF: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
      let mut p = rustls::crypto::aws_lc_rs::default_provider();
      (p.kx_groups.sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768), Arc::new(p)).1
    });
    static PQ: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
      let mut p = rustls::crypto::aws_lc_rs::default_provider();
      (p.cipher_suites.retain(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_))), p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768], Arc::new(p)).2
    });
    Arc::clone(if require_pq_kex { &PQ } else { &DEF })
  }
  pub fn cached_http_rustls_client_config_for_version(tls: &HttpTlsConfig, version: HttpVersionPolicy) -> Result<(Arc<RustlsClientConfig>, [u8; 32]), HttpError> {
    let dig = tls.digest();
    let key = (dig, version);
    if let Some(hit) = CACHE.lock().ok().and_then(|mut g| g.get(&key).cloned()) {
      HITS.fetch_add(1, Ordering::Relaxed);
      return Ok((hit, dig));
    }
    let alpn = match version {
      HttpVersionPolicy::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
      HttpVersionPolicy::Http1Only => vec![b"http/1.1".to_vec()],
      HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http2PriorKnowledge => vec![b"h2".to_vec()],
    };
    let built = build_rustls_client_config(tls, alpn)?;
    BUILDS.fetch_add(1, Ordering::Relaxed);
    let out = if let Ok(mut g) = CACHE.lock() {
      if let Some(existing) = g.get(&key) {
        Arc::clone(existing)
      } else {
        g.insert(key, Arc::clone(&built));
        CACHE_LEN.store(g.len(), Ordering::Release);
        built
      }
    } else {
      built
    };
    Ok((out, dig))
  }
  pub fn cached_http_rustls_client_config_with_digest(tls: &HttpTlsConfig) -> Result<(Arc<RustlsClientConfig>, [u8; 32]), HttpError> {
    cached_http_rustls_client_config_for_version(tls, HttpVersionPolicy::Auto)
  }
  pub fn build_rustls_client_config(tls: &HttpTlsConfig, alpn: Vec<Vec<u8>>) -> Result<Arc<RustlsClientConfig>, HttpError> {
    static ALL: [&rustls::SupportedProtocolVersion; 2] = [&rustls::version::TLS13, &rustls::version::TLS12];
    tls.validate_version_bounds().map_err(HttpError::config_error)?;
    let versions: &[&rustls::SupportedProtocolVersion] = match (tls.require_pq_kex, tls.min_tls_version, tls.max_tls_version) {
      (true, _, _) | (_, Some(TlsVersion::Tls13), _) => &ALL[..1],
      (_, _, Some(TlsVersion::Tls12)) => &ALL[1..],
      _ => &ALL,
    };
    static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| Arc::new(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }));
    static COMBINED_ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let ce = |m: &str, e: &dyn std::fmt::Display| HttpError::config_error(format!("{m}: {e}"));
    let no_custom = tls.custom_ca_certs_pem.is_empty() && tls.custom_ca_certs_der.is_empty();
    let native_roots = if tls.use_native_roots {
      let native = cached_native_roots();
      if let Some(err) = &native.first_error {
        return Err(HttpError::config_error(format!("failed to load native root certificates: {err}")));
      }
      Some(&native.store)
    } else {
      None
    };
    let roots = match (tls.use_webpki_roots, native_roots, no_custom) {
      (true, None, true) => Arc::clone(&ROOTS),
      (false, Some(native), true) => Arc::clone(native),
      (true, Some(native), true) => Arc::clone(COMBINED_ROOTS.get_or_init(|| {
        let mut r = (**ROOTS).clone();
        r.roots.extend(native.roots.iter().cloned());
        Arc::new(r)
      })),
      (use_webpki, native, _) => {
        let mut r = if use_webpki { (**ROOTS).clone() } else { RootCertStore::empty() };
        if let Some(native) = native {
          r.roots.extend(native.roots.iter().cloned());
        }
        tls.custom_ca_certs_pem.iter().try_for_each(|p| parse_pem_certs(p)?.into_iter().try_for_each(|c| r.add(c).map_err(|e| ce("invalid CA cert", &e))))?;
        tls.custom_ca_certs_der.iter().try_for_each(|d| r.add(CertificateDer::from(d.clone())).map_err(|e| ce("invalid CA DER", &e)))?;
        Arc::new(r)
      }
    };
    let b = ClientConfig::builder_with_provider(pq_crypto_provider(tls.require_pq_kex)).with_protocol_versions(versions).map_err(|e| ce("TLS protocol error", &e))?.with_root_certificates(roots);
    let mut cfg = match &tls.client_identity {
      Some(id) => {
        id.validate_non_empty().map_err(HttpError::config_error)?;
        let (c, k) = match id {
          ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => (parse_pem_certs(c)?, parse_pem_private_key(k.as_slice())?),
          ClientIdentity::PemBundle(p) => (parse_pem_certs(p.as_slice())?, parse_pem_private_key(p.as_slice())?),
          ClientIdentity::Der { cert_chain_der: cs, private_key_der: k } => {
            let key = PrivateKeyDer::try_from(k.as_slice()).map_err(|e| HttpError::config_error(format!("invalid client key DER: {e}")))?.clone_key();
            (cs.iter().cloned().map(CertificateDer::from).collect(), key)
          }
        };
        b.with_client_auth_cert(c, k).map_err(|e| ce("invalid client identity", &e))?
      }
      None => b.with_no_client_auth(),
    };
    (cfg.alpn_protocols = alpn, cfg.resumption = rustls::client::Resumption::store(Arc::new(ClientSessionMemoryCache::new(tls.session_cache_capacity))), Ok(Arc::new(cfg))).2
  }
}
