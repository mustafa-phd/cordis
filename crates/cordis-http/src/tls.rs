//! Post-Quantum hybrid TLS (`X25519MLKEM768`) client configuration and shared
//! `Arc<rustls::ClientConfig>` construction for `cordis-http`.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Default bounded TLS session resumption cache capacity per transport.
pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Portable, `postcard`-serializable client certificate and private key identity for outbound
/// mutual TLS (mTLS) authentication in `cordis-http`.
///
/// Custom [`fmt::Debug`] redacts all private key material as `[REDACTED]` so secrets are never
/// leaked into logs or debug output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientIdentity {
    /// Separate PEM-encoded client certificate chain (leaf first) and private key
    /// (PKCS#8, PKCS#1 RSA, or SEC1 EC).
    Pem {
        cert_chain_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
    },
    /// Combined PEM bundle containing both the client certificate chain (leaf first)
    /// and private key in a single buffer.
    PemBundle { pem: Vec<u8> },
    /// DER-encoded client certificate chain (leaf first) and DER-encoded private key
    /// (PKCS#8, PKCS#1 RSA, or SEC1 EC).
    Der {
        cert_chain_der: Vec<Vec<u8>>,
        private_key_der: Vec<u8>,
    },
}

impl ClientIdentity {
    /// Creates a [`ClientIdentity`] from separate PEM-encoded certificate chain and private key bytes.
    pub fn from_pem(
        cert_chain_pem: impl Into<Vec<u8>>,
        private_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Pem {
            cert_chain_pem: cert_chain_pem.into(),
            private_key_pem: private_key_pem.into(),
        }
    }

    /// Creates a [`ClientIdentity`] from a single PEM buffer containing both the certificate chain
    /// and private key.
    pub fn from_pem_bundle(pem: impl Into<Vec<u8>>) -> Self {
        Self::PemBundle { pem: pem.into() }
    }

    /// Creates a [`ClientIdentity`] from DER-encoded certificate chain entries (leaf first) and
    /// a DER-encoded private key.
    pub fn from_der(cert_chain_der: Vec<Vec<u8>>, private_key_der: impl Into<Vec<u8>>) -> Self {
        Self::Der {
            cert_chain_der,
            private_key_der: private_key_der.into(),
        }
    }
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem {
                cert_chain_pem,
                private_key_pem: _,
            } => f
                .debug_struct("ClientIdentity::Pem")
                .field("cert_chain_pem_len", &cert_chain_pem.len())
                .field("private_key_pem", &Redacted)
                .finish(),
            Self::PemBundle { pem: _ } => f
                .debug_struct("ClientIdentity::PemBundle")
                .field("pem", &Redacted)
                .finish(),
            Self::Der {
                cert_chain_der,
                private_key_der: _,
            } => f
                .debug_struct("ClientIdentity::Der")
                .field("cert_chain_der_count", &cert_chain_der.len())
                .field("private_key_der", &Redacted)
                .finish(),
        }
    }
}

/// Portable, `postcard`-serializable TLS configuration for outbound `https://` and `wss://`
/// connections in `cordis-http`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Optional client certificate and private key identity for outbound mutual TLS (mTLS).
    pub client_identity: Option<ClientIdentity>,
}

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

    /// Configures a client certificate and private key identity for outbound mutual TLS (mTLS).
    pub fn with_client_identity(mut self, identity: ClientIdentity) -> Self {
        self.client_identity = Some(identity);
        self
    }

    /// Configures outbound mTLS client authentication from separate PEM-encoded certificate chain
    /// and private key bytes.
    pub fn with_client_identity_pem(
        mut self,
        cert_chain_pem: impl Into<Vec<u8>>,
        private_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        self.client_identity = Some(ClientIdentity::from_pem(cert_chain_pem, private_key_pem));
        self
    }

    /// Configures outbound mTLS client authentication from a combined PEM bundle containing both
    /// the certificate chain and private key.
    pub fn with_client_identity_pem_bundle(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_identity = Some(ClientIdentity::from_pem_bundle(pem));
        self
    }

    /// Configures outbound mTLS client authentication from DER-encoded certificate chain entries
    /// (leaf first) and a DER-encoded private key.
    pub fn with_client_identity_der(
        mut self,
        cert_chain_der: Vec<Vec<u8>>,
        private_key_der: impl Into<Vec<u8>>,
    ) -> Self {
        self.client_identity = Some(ClientIdentity::from_der(cert_chain_der, private_key_der));
        self
    }

    /// Computes a canonical 32-byte BLAKE3 digest over all TLS policy fields and client identity
    /// material. Safe to use as a fixed-size cache key without retaining raw private key bytes.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cordis-http:tls-config:v1");
        hasher.update(&[
            u8::from(self.require_pq_kex),
            u8::from(self.use_webpki_roots),
        ]);
        hasher.update(&(self.session_cache_capacity as u64).to_le_bytes());

        hasher.update(&(self.custom_ca_certs_pem.len() as u64).to_le_bytes());
        for pem in &self.custom_ca_certs_pem {
            hasher.update(&(pem.len() as u64).to_le_bytes());
            hasher.update(pem);
        }

        hasher.update(&(self.custom_ca_certs_der.len() as u64).to_le_bytes());
        for der in &self.custom_ca_certs_der {
            hasher.update(&(der.len() as u64).to_le_bytes());
            hasher.update(der);
        }

        match &self.client_identity {
            None => {
                hasher.update(&[0u8]);
            }
            Some(ClientIdentity::Pem {
                cert_chain_pem,
                private_key_pem,
            }) => {
                hasher.update(&[1u8]);
                hasher.update(&(cert_chain_pem.len() as u64).to_le_bytes());
                hasher.update(cert_chain_pem);
                hasher.update(&(private_key_pem.len() as u64).to_le_bytes());
                hasher.update(private_key_pem);
            }
            Some(ClientIdentity::PemBundle { pem }) => {
                hasher.update(&[2u8]);
                hasher.update(&(pem.len() as u64).to_le_bytes());
                hasher.update(pem);
            }
            Some(ClientIdentity::Der {
                cert_chain_der,
                private_key_der,
            }) => {
                hasher.update(&[3u8]);
                hasher.update(&(cert_chain_der.len() as u64).to_le_bytes());
                for cert in cert_chain_der {
                    hasher.update(&(cert.len() as u64).to_le_bytes());
                    hasher.update(cert);
                }
                hasher.update(&(private_key_der.len() as u64).to_le_bytes());
                hasher.update(private_key_der);
            }
        }

        *hasher.finalize().as_bytes()
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::Cursor;
    use std::sync::Arc;

    use rustls::client::Resumption;
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion, version};

    use super::{ClientIdentity, HttpTlsConfig};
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

    fn parse_client_identity(
        identity: &ClientIdentity,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HttpError> {
        match identity {
            ClientIdentity::Pem {
                cert_chain_pem,
                private_key_pem,
            } => {
                if cert_chain_pem.is_empty() {
                    return Err(HttpError::config_error(
                        "client PEM certificate chain must not be empty",
                    ));
                }
                if private_key_pem.is_empty() {
                    return Err(HttpError::config_error(
                        "client PEM private key must not be empty",
                    ));
                }
                let mut cert_reader = Cursor::new(cert_chain_pem.as_slice());
                let mut certs = Vec::new();
                for item in CertificateDer::pem_reader_iter(&mut cert_reader) {
                    let cert = item.map_err(|e| {
                        HttpError::config_error(format!("invalid client PEM certificate: {e}"))
                    })?;
                    certs.push(cert);
                }
                if certs.is_empty() {
                    return Err(HttpError::config_error(
                        "client PEM certificate chain did not contain any CERTIFICATE blocks",
                    ));
                }
                let mut key_reader = Cursor::new(private_key_pem.as_slice());
                let key = PrivateKeyDer::from_pem_reader(&mut key_reader).map_err(|e| {
                    HttpError::config_error(format!("invalid client PEM private key: {e}"))
                })?;
                Ok((certs, key))
            }
            ClientIdentity::PemBundle { pem } => {
                if pem.is_empty() {
                    return Err(HttpError::config_error(
                        "client PEM bundle must not be empty",
                    ));
                }
                let mut cert_reader = Cursor::new(pem.as_slice());
                let mut certs = Vec::new();
                for item in CertificateDer::pem_reader_iter(&mut cert_reader) {
                    let cert = item.map_err(|e| {
                        HttpError::config_error(format!(
                            "invalid certificate in client PEM bundle: {e}"
                        ))
                    })?;
                    certs.push(cert);
                }
                if certs.is_empty() {
                    return Err(HttpError::config_error(
                        "client PEM bundle did not contain any CERTIFICATE blocks",
                    ));
                }
                let mut key_reader = Cursor::new(pem.as_slice());
                let key = PrivateKeyDer::from_pem_reader(&mut key_reader).map_err(|e| {
                    HttpError::config_error(format!(
                        "invalid or missing private key in client PEM bundle: {e}"
                    ))
                })?;
                Ok((certs, key))
            }
            ClientIdentity::Der {
                cert_chain_der,
                private_key_der,
            } => {
                if cert_chain_der.is_empty() {
                    return Err(HttpError::config_error(
                        "client DER certificate chain must not be empty",
                    ));
                }
                if cert_chain_der.iter().any(Vec::is_empty) {
                    return Err(HttpError::config_error(
                        "client DER certificate entry must not be empty",
                    ));
                }
                if private_key_der.is_empty() {
                    return Err(HttpError::config_error(
                        "client DER private key must not be empty",
                    ));
                }
                let certs = cert_chain_der
                    .iter()
                    .map(|der| CertificateDer::from(der.clone()))
                    .collect();
                let key = PrivateKeyDer::try_from(private_key_der.clone()).map_err(|e| {
                    HttpError::config_error(format!("invalid client DER private key: {e}"))
                })?;
                Ok((certs, key))
            }
        }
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
            for item in CertificateDer::pem_reader_iter(&mut reader) {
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
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| HttpError::config_error(format!("invalid rustls TLS config: {e}")))?
            .with_root_certificates(roots);

        let mut client_cfg = match &cfg.client_identity {
            Some(identity) => {
                let (certs, key) = parse_client_identity(identity)?;
                builder.with_client_auth_cert(certs, key).map_err(|e| {
                    HttpError::config_error(format!("invalid client TLS identity: {e}"))
                })?
            }
            None => builder.with_no_client_auth(),
        };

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
