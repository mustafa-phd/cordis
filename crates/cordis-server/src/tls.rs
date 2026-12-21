//! Native inbound TLS configuration for `cordis-server` backed by `rustls` + `aws-lc-rs`.
//!
//! Defaults to post-quantum hybrid key exchange (`X25519MLKEM768`) with classical fallback
//! (`X25519`, `secp256r1`, `secp384r1`), and supports strict post-quantum mode (`require_pq_kex`)
//! restricting handshakes to TLS 1.3 + `X25519MLKEM768`.

use std::io::Cursor;
use std::sync::Arc;

use ntex::tls::TlsVersion;
use ntex::tls::server::{ClientAuth, TlsServerConfig};
use ntex::tls::x509::{Certificate, Identity};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{NamedGroup, RootCertStore, ServerConfig as RustlsServerConfig};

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

fn load_cert_chain(cfg: &ServerTlsConfig) -> Result<Vec<CertificateDer<'static>>, ServerError> {
    if let Some(ref pem) = cfg.cert_chain_pem {
        let mut cursor = Cursor::new(pem.as_slice());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| ServerError::internal(format!("invalid TLS certificate PEM: {err}")))?;
        if certs.is_empty() {
            return Err(ServerError::internal(
                "TLS certificate PEM contains no certificates",
            ));
        }
        return Ok(certs);
    }
    if !cfg.cert_chain_der.is_empty() {
        return Ok(cfg
            .cert_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect());
    }
    Err(ServerError::internal(
        "TLS configuration requires either cert_chain_pem or cert_chain_der",
    ))
}

fn load_private_key(cfg: &ServerTlsConfig) -> Result<PrivateKeyDer<'static>, ServerError> {
    if let Some(ref pem) = cfg.private_key_pem {
        let mut cursor = Cursor::new(pem.as_slice());
        return rustls_pemfile::private_key(&mut cursor)
            .map_err(|err| ServerError::internal(format!("invalid TLS private key PEM: {err}")))?
            .ok_or_else(|| {
                ServerError::internal("TLS private key PEM contains no private key block")
            });
    }
    if let Some(ref der) = cfg.private_key_der {
        return PrivateKeyDer::try_from(der.clone())
            .map_err(|err| ServerError::internal(format!("invalid TLS private key DER: {err}")));
    }
    Err(ServerError::internal(
        "TLS configuration requires either private_key_pem or private_key_der",
    ))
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

/// Builds a shared `Arc<rustls::ServerConfig>` from [`ServerTlsConfig`] with post-quantum hybrid
/// key exchange (`X25519MLKEM768`) preferred by default.
pub fn build_rustls_server_config(
    cfg: &ServerTlsConfig,
) -> Result<Arc<RustlsServerConfig>, ServerError> {
    let provider = pq_crypto_provider(cfg.require_pq_kex);
    let cert_chain = load_cert_chain(cfg)?;
    let private_key = load_private_key(cfg)?;

    let versions: &[&'static rustls::SupportedProtocolVersion] = if cfg.require_pq_kex {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let builder = RustlsServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|err| ServerError::internal(format!("invalid TLS protocol versions: {err}")))?;

    let has_client_cas = !cfg.client_ca_pem.is_empty() || !cfg.client_ca_der.is_empty();
    let builder = if has_client_cas {
        let mut root_store = RootCertStore::empty();
        for pem in &cfg.client_ca_pem {
            let mut cursor = Cursor::new(pem.as_slice());
            let parsed: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    ServerError::internal(format!("invalid TLS client CA PEM: {err}"))
                })?;
            for cert in parsed {
                root_store.add(cert).map_err(|err| {
                    ServerError::internal(format!("invalid TLS client CA certificate: {err}"))
                })?;
            }
        }
        for der in &cfg.client_ca_der {
            root_store
                .add(CertificateDer::from(der.clone()))
                .map_err(|err| {
                    ServerError::internal(format!("invalid TLS client CA DER certificate: {err}"))
                })?;
        }
        let mut verifier_builder = WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        );
        if !cfg.require_client_cert {
            verifier_builder = verifier_builder.allow_unauthenticated();
        }
        let verifier = verifier_builder.build().map_err(|err| {
            ServerError::internal(format!("failed to build TLS client cert verifier: {err}"))
        })?;
        builder.with_client_cert_verifier(verifier)
    } else if cfg.require_client_cert {
        return Err(ServerError::internal(
            "require_client_cert requires at least one client CA certificate",
        ));
    } else {
        builder.with_no_client_auth()
    };

    let mut server_config = builder
        .with_single_cert(cert_chain, private_key)
        .map_err(|err| ServerError::internal(format!("invalid TLS server identity: {err}")))?;
    server_config.alpn_protocols = resolved_alpn(cfg);
    Ok(Arc::new(server_config))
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
