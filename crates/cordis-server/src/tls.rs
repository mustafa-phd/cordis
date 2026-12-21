//! Native inbound TLS configuration for `cordis-server` backed by `rustls` + `aws-lc-rs`.
//!
//! Defaults to post-quantum hybrid key exchange (`X25519MLKEM768`) with classical fallback
//! (`X25519`, `secp256r1`, `secp384r1`), and supports strict post-quantum mode (`require_pq_kex`)
//! restricting handshakes to TLS 1.3 + `X25519MLKEM768`.

use std::sync::Arc;

use ntex::tls::TlsVersion;
use ntex::tls::server::{ClientAuth, TlsServerConfig};
use ntex::tls::x509::{Certificate, Identity};
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;

use crate::error::ServerError;
use crate::protocol::ServerTlsConfig;

/// Default ALPN protocols advertised by TLS listeners (`h2` and `http/1.1`).
pub const DEFAULT_SERVER_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Builds a `rustls` [`CryptoProvider`] backed by `aws-lc-rs` with `X25519MLKEM768` preferred first.
///
/// When `require_pq_kex` is `true`, only `X25519MLKEM768` is retained so classical-only peers are rejected.
pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    if require_pq_kex {
        provider
            .kx_groups
            .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
    } else if let Some(pos) = provider
        .kx_groups
        .iter()
        .position(|group| group.name() == NamedGroup::X25519MLKEM768)
        && pos > 0
    {
        let pq = provider.kx_groups.remove(pos);
        provider.kx_groups.insert(0, pq);
    }
    Arc::new(provider)
}

fn load_client_ca_certs(cfg: &ServerTlsConfig) -> Result<Vec<Certificate>, ServerError> {
    let mut certs = Vec::new();
    for pem in &cfg.client_ca_pem {
        let parsed = Certificate::from_pem_multi(pem).map_err(|err| {
            ServerError::internal(format!("invalid TLS client CA PEM certificate: {err}"))
        })?;
        certs.extend(parsed);
    }
    for der in &cfg.client_ca_der {
        let parsed = Certificate::from_der(der.clone()).map_err(|err| {
            ServerError::internal(format!("invalid TLS client CA DER certificate: {err}"))
        })?;
        certs.push(parsed);
    }
    Ok(certs)
}

fn resolved_alpn(cfg: &ServerTlsConfig) -> Vec<Vec<u8>> {
    if cfg.alpn_protocols.is_empty() {
        DEFAULT_SERVER_ALPN.iter().map(|p| p.to_vec()).collect()
    } else {
        cfg.alpn_protocols.clone()
    }
}

/// Builds an [`ntex::tls::server::TlsServerConfig`] backed by our post-quantum `rustls` provider,
/// ready for `ntex::web::HttpServer::listen_tls(..., ntex::tls::Rustls, ...)`.
pub fn build_ntex_tls_server_config(cfg: &ServerTlsConfig) -> Result<TlsServerConfig, ServerError> {
    let provider = pq_crypto_provider(cfg.require_pq_kex);
    let identity = match (&cfg.cert_chain_pem, &cfg.private_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            Identity::from_pem_with_provider(cert_pem, key_pem, Arc::clone(&provider))
                .map_err(|err| ServerError::internal(format!("invalid TLS PEM identity: {err}")))?
        }
        (None, None) if !cfg.cert_chain_der.is_empty() && cfg.private_key_der.is_some() => {
            let slices: Vec<&[u8]> = cfg.cert_chain_der.iter().map(Vec::as_slice).collect();
            let key_der = cfg.private_key_der.as_deref().unwrap_or_default();
            Identity::from_der_with_provider(&slices, key_der, Arc::clone(&provider))
                .map_err(|err| ServerError::internal(format!("invalid TLS DER identity: {err}")))?
        }
        _ => {
            return Err(ServerError::internal(
                "TLS configuration requires matching PEM (cert_chain_pem + private_key_pem) or DER (cert_chain_der + private_key_der) credentials",
            ));
        }
    };

    let mut tls_cfg = TlsServerConfig::new(identity)
        .rustls_provider(provider)
        .alpn(resolved_alpn(cfg));

    if cfg.require_pq_kex {
        tls_cfg = tls_cfg.min_version(TlsVersion::Tls13);
    }

    let client_cas = load_client_ca_certs(cfg)?;
    if !client_cas.is_empty() {
        let auth = if cfg.require_client_cert {
            ClientAuth::Required(client_cas)
        } else {
            ClientAuth::Optional(client_cas)
        };
        tls_cfg = tls_cfg.client_auth(auth);
    } else if cfg.require_client_cert {
        return Err(ServerError::internal(
            "require_client_cert requires at least one client CA certificate",
        ));
    }

    Ok(tls_cfg)
}
