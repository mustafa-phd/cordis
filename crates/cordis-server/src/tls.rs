use crate::{ServerError, ServerTlsConfig, TlsVersion};
use ntex::tls::server::{ClientAuth, TlsServerConfig};
use ntex::tls::x509::{Certificate, Identity};
use std::sync::Arc;

const TLS12_CIPHER_SUITES: [&str; 6] = [
  "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
  "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError> {
  cfg.validate_version_bounds()?;
  let err = |e: &dyn std::fmt::Display| ServerError::internal(e.to_string());
  let prov = cordis_http::pq_crypto_provider(cfg.require_pq_kex);
  let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem, &cfg.private_key_der) {
    (Some(c), Some(k), _) => Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(|e| err(&e))?,
    (None, None, Some(k)) if !cfg.cert_chain_der.is_empty() => {
      let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
      Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(|e| err(&e))?
    }
    _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
  };
  let alpn = if cfg.alpn_protocols.is_empty() { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { cfg.alpn_protocols.clone() };
  let tc = TlsServerConfig::new(id).rustls_provider(prov).alpn(alpn);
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
  match (!cas.is_empty(), cfg.require_client_cert) {
    (true, true) => Ok(tc.client_auth(ClientAuth::Required(cas))),
    (true, false) => Ok(tc.client_auth(ClientAuth::Optional(cas))),
    (false, true) => Err(ServerError::internal("client CA required")),
    (false, false) => Ok(tc),
  }
}
