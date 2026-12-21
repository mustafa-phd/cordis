//! Post-Quantum hybrid TLS (`X25519MLKEM768`) client configuration and shared
//! `Arc<rustls::ClientConfig>` construction for `cordis-http`.

use serde::{Deserialize, Serialize};

/// Default bounded TLS session resumption cache capacity per transport.
pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

/// Portable, `postcard`-serializable TLS configuration for outbound `https://` and `wss://`
/// connections in `cordis-http`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpTlsConfig {
    /// When `true`, only hybrid post-quantum key exchange (`X25519MLKEM768`) over TLS 1.3
    /// is offered, rejecting classical-only peers.
    /// When `false` (default), `X25519MLKEM768` is preferred first with classical fallback.
    pub require_pq_kex: bool,
    /// Additional custom root CA certificates in PEM format (one or more `CERTIFICATE` blocks).
    pub custom_ca_certs_pem: Vec<Vec<u8>>,
    /// Additional custom root CA certificates in DER format.
    pub custom_ca_certs_der: Vec<Vec<u8>>,
    /// Whether to load standard WebPKI root certificates (`webpki-roots`). Defaults to `true`.
    pub use_webpki_roots: bool,
    /// Bounded in-memory TLS session resumption cache capacity. Defaults to `256`.
    pub session_cache_capacity: usize,
}

impl Default for HttpTlsConfig {
    fn default() -> Self {
        Self {
            require_pq_kex: false,
            custom_ca_certs_pem: Vec::new(),
            custom_ca_certs_der: Vec::new(),
            use_webpki_roots: true,
            session_cache_capacity: DEFAULT_TLS_SESSION_CACHE_CAPACITY,
        }
    }
}

impl HttpTlsConfig {
    /// Creates a new [`HttpTlsConfig`] preferring `X25519MLKEM768` with classical fallback
    /// and standard WebPKI roots.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables or disables strict post-quantum key exchange (`X25519MLKEM768` over TLS 1.3 only).
    pub fn with_require_pq_kex(mut self, require: bool) -> Self {
        self.require_pq_kex = require;
        self
    }

    /// Appends one or more PEM-encoded root CA certificates.
    pub fn with_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_certs_pem.push(pem.into());
        self
    }

    /// Appends a single DER-encoded root CA certificate.
    pub fn with_custom_ca_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_certs_der.push(der.into());
        self
    }

    /// Controls whether standard WebPKI root CAs are included alongside any custom roots.
    pub fn with_webpki_roots(mut self, enabled: bool) -> Self {
        self.use_webpki_roots = enabled;
        self
    }

    /// Sets the bounded in-memory TLS session resumption cache capacity.
    pub fn with_session_cache_capacity(mut self, capacity: usize) -> Self {
        self.session_cache_capacity = capacity;
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::Cursor;
    use std::sync::Arc;

    use rustls::client::Resumption;
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls::pki_types::CertificateDer;
    use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion, version};

    use super::HttpTlsConfig;
    use crate::error::HttpError;

    /// Builds an `aws-lc-rs` [`CryptoProvider`] that prioritizes hybrid post-quantum key exchange
    /// `X25519MLKEM768`. When `require_pq_kex` is `true`, only `X25519MLKEM768` is enabled.
    pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = if require_pq_kex {
            vec![kx_group::X25519MLKEM768]
        } else {
            vec![
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ]
        };
        Arc::new(provider)
    }

    /// Constructs a shared `Arc<rustls::ClientConfig>` once from [`HttpTlsConfig`] and the
    /// desired ALPN protocol list.
    pub fn build_rustls_client_config(
        cfg: &HttpTlsConfig,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ClientConfig>, HttpError> {
        let mut roots = RootCertStore::empty();
        if cfg.use_webpki_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }

        for pem in &cfg.custom_ca_certs_pem {
            let mut reader = Cursor::new(pem.as_slice());
            let mut parsed_any = false;
            for item in rustls_pemfile::certs(&mut reader) {
                let cert = item.map_err(|e| {
                    HttpError::config_error(format!("invalid custom CA PEM certificate: {e}"))
                })?;
                roots.add(cert).map_err(|e| {
                    HttpError::config_error(format!("failed to add custom CA PEM root: {e}"))
                })?;
                parsed_any = true;
            }
            if !parsed_any {
                return Err(HttpError::config_error(
                    "custom CA PEM entry did not contain any CERTIFICATE blocks",
                ));
            }
        }

        for der in &cfg.custom_ca_certs_der {
            roots.add(CertificateDer::from(der.clone())).map_err(|e| {
                HttpError::config_error(format!("failed to add custom CA DER root: {e}"))
            })?;
        }

        let versions: &[&'static SupportedProtocolVersion] = if cfg.require_pq_kex {
            &[&version::TLS13]
        } else {
            &[&version::TLS13, &version::TLS12]
        };

        let provider = pq_crypto_provider(cfg.require_pq_kex);
        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| HttpError::config_error(format!("invalid rustls TLS config: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        client_cfg.alpn_protocols = alpn_protocols;
        client_cfg.resumption = if cfg.session_cache_capacity == 0 {
            Resumption::disabled()
        } else {
            Resumption::in_memory_sessions(cfg.session_cache_capacity)
        };

        Ok(Arc::new(client_cfg))
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{build_rustls_client_config, pq_crypto_provider};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn pq_provider_orders_x25519mlkem768_first_and_strict_mode_is_exclusive() {
        let hybrid = pq_crypto_provider(false);
        assert_eq!(hybrid.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(hybrid.kx_groups.len() > 1);

        let strict = pq_crypto_provider(true);
        assert_eq!(strict.kx_groups.len(), 1);
        assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn default_client_config_builds_with_webpki_roots_and_postcard_roundtrips() {
        let cfg = HttpTlsConfig::default();
        let bytes = crate::to_postcard_bytes(&cfg).unwrap();
        let decoded: HttpTlsConfig = crate::from_postcard_bytes(&bytes).unwrap();
        assert_eq!(decoded, cfg);

        let rustls_cfg = build_rustls_client_config(&cfg, vec![b"http/1.1".to_vec()]).unwrap();
        assert_eq!(rustls_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
