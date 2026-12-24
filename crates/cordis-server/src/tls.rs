use crate::{ServerError, ServerTlsConfig};
use ntex::tls::{
  TlsVersion,
  server::{ClientAuth, TlsServerConfig},
  x509::{Certificate, Identity},
};
use std::sync::Arc;
pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError> {
  let tls_err = |e: &dyn std::fmt::Display| ServerError::internal(e.to_string());
  let prov = cordis_http::pq_crypto_provider(cfg.require_pq_kex);
  let id = match (&cfg.cert_chain_pem, &cfg.private_key_pem, &cfg.private_key_der) {
    (Some(c), Some(k), _) => Identity::from_pem_with_provider(c, k, Arc::clone(&prov)).map_err(|e| tls_err(&e))?,
    (None, None, Some(k)) if !cfg.cert_chain_der.is_empty() => {
      let s: Vec<_> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
      Identity::from_der_with_provider(&s, k, Arc::clone(&prov)).map_err(|e| tls_err(&e))?
    }
    _ => return Err(ServerError::internal("TLS requires PEM or DER cert/key")),
  };
  let alpn = if cfg.alpn_protocols.is_empty() { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { cfg.alpn_protocols.clone() };
  let mut tc = TlsServerConfig::new(id).rustls_provider(prov).alpn(alpn);
  if cfg.require_pq_kex {
    tc = tc.min_version(TlsVersion::Tls13);
  }
  let mut cas = Vec::new();
  for pem in &cfg.client_ca_pem {
    for cert in cordis_http::parse_pem_certs(pem).map_err(|e| tls_err(&e))? {
      cas.push(Certificate::from_der(cert.to_vec()).map_err(|e| tls_err(&e))?);
    }
  }
  for der in &cfg.client_ca_der {
    cas.push(Certificate::from_der(der.clone()).map_err(|e| tls_err(&e))?);
  }
  match (!cas.is_empty(), cfg.require_client_cert) {
    (true, true) => tc = tc.client_auth(ClientAuth::Required(cas)),
    (true, false) => tc = tc.client_auth(ClientAuth::Optional(cas)),
    (false, true) => return Err(ServerError::internal("client CA required")),
    (false, false) => {}
  }
  Ok(tc)
}
