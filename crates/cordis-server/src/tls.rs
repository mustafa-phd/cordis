use crate::{ServerError, ServerTlsConfig, SniCertConfig, TlsVersion};
use cordis_core::lock::{read, write};
use ntex::tls::server::{ClientAuth, TlsServerConfig};
use ntex::tls::x509::{Certificate, Identity};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const TLS12_CIPHER_SUITES: [&str; 6] = [
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

fn normalize_sni_pattern(raw: &str) -> Result<(bool, String), ServerError> {
  let trimmed = raw.trim().trim_end_matches('.');
  ensure!(!trimmed.is_empty(), ServerError::internal("SNI server_name must not be empty"));
  let (is_wildcard, host) = match trimmed.strip_prefix("*.") {
    Some(rest) => (true, rest),
    None => (false, trimmed),
  };
  ensure!(
    !host.is_empty() && !host.contains('*') && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) && !host.starts_with('.') && !host.ends_with('.'),
    ServerError::internal("invalid SNI server_name")
  );
  Ok((is_wildcard, host.to_ascii_lowercase()))
}

fn build_certified_key(
  cert_chain_pem: Option<&[u8]>, private_key_pem: Option<&[u8]>, cert_chain_der: &[Vec<u8>], private_key_der: Option<&[u8]>, provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, ServerError> {
  let err = |e: &dyn std::fmt::Display| ServerError::internal(e.to_string());
  let (certs, key) = match (cert_chain_pem, private_key_pem, private_key_der) {
    (Some(c), Some(k), _) => {
      let certs = cordis_http::parse_pem_certs(c).map_err(|e| err(&e))?;
      ensure!(!certs.is_empty(), ServerError::internal("TLS certificate chain is empty"));
      let key = cordis_http::parse_pem_private_key(k).map_err(|e| err(&e))?;
      (certs, key)
    }
    (None, None, Some(k)) if !cert_chain_der.is_empty() => {
      let certs: Vec<CertificateDer<'static>> = cert_chain_der.iter().map(|d| CertificateDer::from(d.clone())).collect();
      let key = PrivateKeyDer::try_from(k).map_err(|e| ServerError::internal(format!("invalid TLS key DER: {e}")))?.clone_key();
      (certs, key)
    }
    _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
  };
  let ck = CertifiedKey::from_der(certs, key, provider).map_err(|e| ServerError::internal(format!("invalid TLS certificate/key pair: {e}")))?;
  Ok(Arc::new(ck))
}

#[derive(Debug)]
struct TlsCertTable {
  default_cert: Arc<CertifiedKey>,
  exact: HashMap<String, Arc<CertifiedKey>>,
  wildcards: HashMap<String, Arc<CertifiedKey>>,
}

impl TlsCertTable {
  fn from_config(cfg: &ServerTlsConfig, provider: &CryptoProvider) -> Result<Self, ServerError> {
    let default_cert = build_certified_key(cfg.cert_chain_pem.as_deref(), cfg.private_key_pem.as_deref(), &cfg.cert_chain_der, cfg.private_key_der.as_deref(), provider)?;
    let mut exact = HashMap::with_capacity(cfg.sni_certs.len());
    let mut wildcards = HashMap::new();
    for entry in &cfg.sni_certs {
      let (is_wildcard, host) = normalize_sni_pattern(&entry.server_name)?;
      let ck = build_certified_key(entry.cert_chain_pem.as_deref(), entry.private_key_pem.as_deref(), &entry.cert_chain_der, entry.private_key_der.as_deref(), provider)?;
      if is_wildcard {
        wildcards.insert(host, ck);
      } else {
        exact.insert(host, ck);
      }
    }
    Ok(Self { default_cert, exact, wildcards })
  }

  fn resolve(&self, server_name: Option<&str>) -> Arc<CertifiedKey> {
    if let Some(sni) = server_name {
      let norm = sni.trim().trim_end_matches('.').to_ascii_lowercase();
      if let Some(ck) = self.exact.get(&norm) {
        return Arc::clone(ck);
      }
      if let Some((label, parent)) = norm.split_once('.')
        && !label.is_empty()
        && let Some(ck) = self.wildcards.get(parent)
      {
        return Arc::clone(ck);
      }
    }
    Arc::clone(&self.default_cert)
  }
}

#[derive(Debug)]
struct TlsCertResolver {
  state: Arc<RwLock<TlsCertTable>>,
}

impl ResolvesServerCert for TlsCertResolver {
  fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
    Some(read(&self.state).resolve(client_hello.server_name()))
  }
}

/// Handle for zero-downtime hot-reloading of TLS certificates and SNI mappings on a running server.
///
/// New certificates are parsed and cryptographically validated before swapping; invalid updates
/// return an error and leave the currently active certificates untouched.
#[derive(Clone, Debug)]
pub struct TlsReloadHandle {
  state: Arc<RwLock<TlsCertTable>>,
  provider: Arc<CryptoProvider>,
}

impl TlsReloadHandle {
  /// Atomically replaces the default certificate and all SNI certificates from `cfg`.
  pub fn reload_config(&self, cfg: &ServerTlsConfig) -> Result<(), ServerError> {
    let new_table = TlsCertTable::from_config(cfg, &self.provider)?;
    *write(&self.state) = new_table;
    Ok(())
  }

  /// Atomically replaces the default PEM certificate chain and private key without altering SNI mappings.
  pub fn reload_default_pem(&self, cert_chain_pem: &[u8], private_key_pem: &[u8]) -> Result<(), ServerError> {
    let ck = build_certified_key(Some(cert_chain_pem), Some(private_key_pem), &[], None, &self.provider)?;
    write(&self.state).default_cert = ck;
    Ok(())
  }

  /// Atomically replaces the default DER certificate chain and private key without altering SNI mappings.
  pub fn reload_default_der(&self, cert_chain_der: &[Vec<u8>], private_key_der: &[u8]) -> Result<(), ServerError> {
    let ck = build_certified_key(None, None, cert_chain_der, Some(private_key_der), &self.provider)?;
    write(&self.state).default_cert = ck;
    Ok(())
  }

  /// Inserts or replaces an exact or single-label wildcard SNI certificate.
  pub fn upsert_sni_cert(&self, cert: &SniCertConfig) -> Result<(), ServerError> {
    let (is_wildcard, host) = normalize_sni_pattern(&cert.server_name)?;
    let ck = build_certified_key(cert.cert_chain_pem.as_deref(), cert.private_key_pem.as_deref(), &cert.cert_chain_der, cert.private_key_der.as_deref(), &self.provider)?;
    let mut table = write(&self.state);
    if is_wildcard {
      table.wildcards.insert(host, ck);
    } else {
      table.exact.insert(host, ck);
    }
    Ok(())
  }

  /// Removes a previously registered SNI certificate pattern. Returns `true` if one was removed.
  pub fn remove_sni_cert(&self, server_name: &str) -> bool {
    let Ok((is_wildcard, host)) = normalize_sni_pattern(server_name) else { return false };
    let mut table = write(&self.state);
    if is_wildcard { table.wildcards.remove(&host).is_some() } else { table.exact.remove(&host).is_some() }
  }
}

/// Builds an ntex [`TlsServerConfig`] along with a [`TlsReloadHandle`] supporting zero-downtime
/// certificate hot-reloading and per-hostname SNI certificate selection.
pub fn build_ntex_tls_server_config_with_reload(cfg: &ServerTlsConfig) -> Result<(TlsServerConfig, TlsReloadHandle), ServerError> {
  cfg.validate_version_bounds()?;
  let err = |e: &dyn std::fmt::Display| ServerError::internal(e.to_string());
  let prov = cordis_http::pq_crypto_provider(cfg.require_pq_kex);
  let table = TlsCertTable::from_config(cfg, &prov)?;
  let state = Arc::new(RwLock::new(table));
  let resolver = Arc::new(TlsCertResolver { state: Arc::clone(&state) });
  let handle = TlsReloadHandle { state, provider: Arc::clone(&prov) };

  let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem, &cfg.private_key_der) {
    (Some(c), Some(k), _) => Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(|e| err(&e))?,
    (None, None, Some(k)) if !cfg.cert_chain_der.is_empty() => {
      let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
      Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(|e| err(&e))?
    }
    _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
  };
  let alpn = if cfg.alpn_protocols.is_empty() { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { cfg.alpn_protocols.clone() };
  let tc = TlsServerConfig::new(id).rustls_provider(prov).alpn(alpn).rustls_hook(move |sc| {
    sc.cert_resolver = Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>;
    Ok(())
  });
  let tc = match (cfg.require_pq_kex, cfg.min_tls_version) {
    (true, _) | (_, Some(TlsVersion::Tls13)) => tc.min_version(ntex::tls::TlsVersion::Tls13),
    (false, Some(TlsVersion::Tls12)) => tc.min_version(ntex::tls::TlsVersion::Tls12),
    (false, None) => tc,
  };
  let tc = if cfg.max_tls_version == Some(TlsVersion::Tls12) { tc.cipher_suites(TLS12_CIPHER_SUITES) } else { tc };
  let mut cas = Vec::new();
  for pem in &cfg.client_ca_pem {
    for cert in cordis_http::parse_pem_certs(pem).map_err(|e| err(&e))? {
      cas.push(Certificate::from_der(cert.to_vec()).map_err(|e| err(&e))?);
    }
  }
  for der in &cfg.client_ca_der {
    cas.push(Certificate::from_der(der.clone()).map_err(|e| err(&e))?);
  }
  let tc = match (!cas.is_empty(), cfg.require_client_cert) {
    (true, true) => tc.client_auth(ClientAuth::Required(cas)),
    (true, false) => tc.client_auth(ClientAuth::Optional(cas)),
    (false, true) => return Err(ServerError::internal("client CA required")),
    (false, false) => tc,
  };
  Ok((tc, handle))
}

pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError> {
  build_ntex_tls_server_config_with_reload(cfg).map(|(tc, _)| tc)
}
