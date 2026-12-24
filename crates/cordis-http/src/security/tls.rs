use std::fmt;

use serde::{Deserialize, Serialize};

pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClientIdentity {
  Pem { cert_chain_pem: Vec<u8>, private_key_pem: Vec<u8> },
  PemBundle(Vec<u8>),
  Der { cert_chain_der: Vec<Vec<u8>>, private_key_der: Vec<u8> },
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
    Self::Pem { cert_chain_pem: c.into(), private_key_pem: k.into() }
  }
  pub fn from_pem_bundle(p: impl Into<Vec<u8>>) -> Self {
    Self::PemBundle(p.into())
  }
  pub fn from_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self::Der { cert_chain_der: c, private_key_der: k.into() }
  }
}

#[derive(Debug, Default)]
struct DigestCache(std::sync::OnceLock<[u8; 32]>);
impl Clone for DigestCache {
  fn clone(&self) -> Self {
    let out = std::sync::OnceLock::new();
    if let Some(&d) = self.0.get() {
      let _ = out.set(d);
    }
    Self(out)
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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpTlsConfig {
  require_pq_kex: bool,
  custom_ca_certs_pem: Vec<Vec<u8>>,
  custom_ca_certs_der: Vec<Vec<u8>>,
  use_webpki_roots: bool,
  session_cache_capacity: usize,
  client_identity: Option<ClientIdentity>,
  #[serde(skip)]
  cached_digest: DigestCache,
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
      cached_digest: DigestCache::default(),
    }
  }
}
macro_rules! tls_accessors {
  (copy: [$($cf:ident: $ct:ty => $cw:ident),*]; slice: [$($sf:ident => $sw:ident),*]) => {
    $(pub fn $cf(&self) -> $ct { self.$cf } pub fn $cw(mut self, v: $ct) -> Self { self.$cf = v; self.cached_digest = DigestCache::default(); self })*
    $(pub fn $sf(&self) -> &[Vec<u8>] { &self.$sf } pub fn $sw(mut self, v: impl Into<Vec<u8>>) -> Self { self.$sf.push(v.into()); self.cached_digest = DigestCache::default(); self })*
  };
}
impl HttpTlsConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn digest(&self) -> [u8; 32] {
    *self
      .cached_digest
      .0
      .get_or_init(|| cordis_integrity::codec::encode_postcard(self).map(|b| *cordis_integrity::blake3_hash(&b).as_bytes()).unwrap_or_else(|_| *cordis_integrity::blake3_hash(&[]).as_bytes()))
  }
  tls_accessors!(
    copy: [require_pq_kex: bool => with_require_pq_kex, use_webpki_roots: bool => with_webpki_roots, session_cache_capacity: usize => with_session_cache_capacity];
    slice: [custom_ca_certs_pem => with_custom_ca_pem, custom_ca_certs_der => with_custom_ca_der]
  );
  pub fn client_identity(&self) -> Option<&ClientIdentity> {
    self.client_identity.as_ref()
  }
  pub fn with_client_identity(mut self, id: ClientIdentity) -> Self {
    self.client_identity = Some(id);
    self.cached_digest = DigestCache::default();
    self
  }
  pub fn with_client_identity_pem(self, c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    self.with_client_identity(ClientIdentity::from_pem(c, k))
  }
  pub fn with_client_identity_pem_bundle(self, p: impl Into<Vec<u8>>) -> Self {
    self.with_client_identity(ClientIdentity::from_pem_bundle(p))
  }
  pub fn with_client_identity_der(self, c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    self.with_client_identity(ClientIdentity::from_der(c, k))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod native {
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, LazyLock, Mutex};

  use cordis_core::LruCache;
  use rustls::client::{ClientConfig as RustlsClientConfig, ClientSessionMemoryCache};
  use rustls::crypto::CryptoProvider;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
  use rustls::{ClientConfig, NamedGroup, RootCertStore};

  use super::{ClientIdentity, HttpTlsConfig};
  use crate::error::HttpError;

  pub const DEFAULT_VALIDATED_TLS_CACHE_CAPACITY: usize = 64;
  static BUILDS: AtomicU64 = AtomicU64::new(0);
  static HITS: AtomicU64 = AtomicU64::new(0);

  fn cache() -> &'static Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>> {
    static C: LazyLock<Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>>> = LazyLock::new(|| Mutex::new(LruCache::with_capacity(DEFAULT_VALIDATED_TLS_CACHE_CAPACITY)));
    &C
  }
  pub fn validated_tls_cache_builds() -> u64 {
    BUILDS.load(Ordering::Relaxed)
  }
  pub fn validated_tls_cache_hits() -> u64 {
    HITS.load(Ordering::Relaxed)
  }
  pub fn validated_tls_cache_len() -> usize {
    cache().lock().map_or(0, |g| g.len())
  }
  fn webpki_roots() -> &'static Arc<RootCertStore> {
    static R: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
      let mut r = RootCertStore::empty();
      r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
      Arc::new(r)
    });
    &R
  }
  pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
    static DEF: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
      let mut p = rustls::crypto::aws_lc_rs::default_provider();
      p.kx_groups.sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768);
      Arc::new(p)
    });
    static PQ: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
      let mut p = rustls::crypto::aws_lc_rs::default_provider();
      p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
      Arc::new(p)
    });
    Arc::clone(if require_pq_kex { &PQ } else { &DEF })
  }
  pub fn cached_http_rustls_client_config_with_digest(tls: &HttpTlsConfig) -> Result<(Arc<RustlsClientConfig>, [u8; 32]), HttpError> {
    let dig = tls.digest();
    if let Ok(mut g) = cache().lock()
      && let Some(hit) = g.get(&dig)
    {
      HITS.fetch_add(1, Ordering::Relaxed);
      return Ok((Arc::clone(hit), dig));
    }
    let built = build_rustls_client_config(tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    BUILDS.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut g) = cache().lock() {
      if let Some(existing) = g.get(&dig) {
        return Ok((Arc::clone(existing), dig));
      }
      g.insert(dig, Arc::clone(&built));
    }
    Ok((built, dig))
  }
  pub fn cached_http_rustls_client_config(tls: &HttpTlsConfig) -> Result<Arc<RustlsClientConfig>, HttpError> {
    cached_http_rustls_client_config_with_digest(tls).map(|(cfg, _)| cfg)
  }
  pub fn build_rustls_client_config(tls: &HttpTlsConfig, alpn: Vec<Vec<u8>>) -> Result<Arc<RustlsClientConfig>, HttpError> {
    let ce = |m: &str, e: &dyn std::fmt::Display| HttpError::config_error(format!("{m}: {e}"));
    let has_ca = !tls.custom_ca_certs_pem.is_empty() || !tls.custom_ca_certs_der.is_empty();
    let roots = if tls.use_webpki_roots && !has_ca {
      Arc::clone(webpki_roots())
    } else {
      let mut r = if tls.use_webpki_roots { (**webpki_roots()).clone() } else { RootCertStore::empty() };
      for pem in &tls.custom_ca_certs_pem {
        for c in parse_pem_certs(pem)? {
          r.add(c).map_err(|e| ce("invalid CA cert", &e))?;
        }
      }
      for der in &tls.custom_ca_certs_der {
        r.add(CertificateDer::from(der.clone())).map_err(|e| ce("invalid CA DER", &e))?;
      }
      Arc::new(r)
    };
    let b = ClientConfig::builder_with_provider(pq_crypto_provider(tls.require_pq_kex)).with_safe_default_protocol_versions().map_err(|e| ce("TLS protocol error", &e))?.with_root_certificates(roots);
    let mut cfg = match &tls.client_identity {
      Some(id) => {
        let (c, k) = parse_id(id)?;
        b.with_client_auth_cert(c, k).map_err(|e| ce("invalid client identity", &e))?
      }
      None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn;
    cfg.resumption = rustls::client::Resumption::store(Arc::new(ClientSessionMemoryCache::new(tls.session_cache_capacity)));
    Ok(Arc::new(cfg))
  }
  fn parse_id(id: &ClientIdentity) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HttpError> {
    match id {
      ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => Ok((parse_pem_certs(c)?, parse_pem_private_key(k)?)),
      ClientIdentity::PemBundle(p) => Ok((parse_pem_certs(p)?, parse_pem_private_key(p)?)),
      ClientIdentity::Der { cert_chain_der: cs, private_key_der: k } => {
        let certs: Vec<_> = cs.iter().cloned().map(CertificateDer::from).collect();
        if certs.is_empty() {
          return Err(HttpError::config_error("client identity DER cert chain is empty"));
        }
        Ok((certs, PrivateKeyDer::try_from(k.clone()).map_err(|e| HttpError::config_error(format!("invalid client key DER: {e}")))?))
      }
    }
  }
  pub fn parse_pem_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, HttpError> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| HttpError::config_error(format!("invalid key PEM: {e}")))
  }
  pub fn parse_pem_certs(mut pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, HttpError> {
    let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut pem).collect::<Result<_, _>>().map_err(|e| HttpError::config_error(format!("invalid cert PEM: {e}")))?;
    (!certs.is_empty()).then_some(certs).ok_or_else(|| HttpError::config_error("PEM contained no certificates"))
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub use native::{
  DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, build_rustls_client_config, cached_http_rustls_client_config, cached_http_rustls_client_config_with_digest, parse_pem_certs, parse_pem_private_key,
  pq_crypto_provider, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len,
};
