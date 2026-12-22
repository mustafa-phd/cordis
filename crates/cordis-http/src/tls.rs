//! Post-Quantum hybrid TLS (`X25519MLKEM768`) client configuration and `rustls` builder.

use std::fmt;

use serde::{Deserialize, Serialize};

pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

struct Redacted;
impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientIdentity {
    Pem {
        cert_chain_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
    },
    PemBundle {
        pem: Vec<u8>,
    },
    Der {
        cert_chain_der: Vec<Vec<u8>>,
        private_key_der: Vec<u8>,
    },
}

impl ClientIdentity {
    pub fn from_pem(
        cert_chain_pem: impl Into<Vec<u8>>,
        private_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Pem {
            cert_chain_pem: cert_chain_pem.into(),
            private_key_pem: private_key_pem.into(),
        }
    }
    pub fn from_pem_bundle(pem: impl Into<Vec<u8>>) -> Self {
        Self::PemBundle { pem: pem.into() }
    }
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
            Self::Pem { cert_chain_pem, .. } => f
                .debug_struct("ClientIdentity::Pem")
                .field("cert_chain_pem_len", &cert_chain_pem.len())
                .field("private_key_pem", &Redacted)
                .finish(),
            Self::PemBundle { .. } => f
                .debug_struct("ClientIdentity::PemBundle")
                .field("pem", &Redacted)
                .finish(),
            Self::Der { cert_chain_der, .. } => f
                .debug_struct("ClientIdentity::Der")
                .field("cert_chain_der_count", &cert_chain_der.len())
                .field("private_key_der", &Redacted)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpTlsConfig {
    pub require_pq_kex: bool,
    pub custom_ca_certs_pem: Vec<Vec<u8>>,
    pub custom_ca_certs_der: Vec<Vec<u8>>,
    pub use_webpki_roots: bool,
    pub session_cache_capacity: usize,
    pub client_identity: Option<ClientIdentity>,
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
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_require_pq_kex(mut self, require: bool) -> Self {
        self.require_pq_kex = require;
        self
    }
    pub fn with_custom_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_certs_pem.push(pem.into());
        self
    }
    pub fn with_custom_ca_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.custom_ca_certs_der.push(der.into());
        self
    }
    pub fn with_webpki_roots(mut self, enabled: bool) -> Self {
        self.use_webpki_roots = enabled;
        self
    }
    pub fn with_session_cache_capacity(mut self, capacity: usize) -> Self {
        self.session_cache_capacity = capacity;
        self
    }
    pub fn with_client_identity(mut self, identity: ClientIdentity) -> Self {
        self.client_identity = Some(identity);
        self
    }
    pub fn with_client_identity_pem(
        self,
        cert_chain_pem: impl Into<Vec<u8>>,
        private_key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        self.with_client_identity(ClientIdentity::from_pem(cert_chain_pem, private_key_pem))
    }
    pub fn with_client_identity_pem_bundle(self, pem: impl Into<Vec<u8>>) -> Self {
        self.with_client_identity(ClientIdentity::from_pem_bundle(pem))
    }
    pub fn with_client_identity_der(
        self,
        cert_chain_der: Vec<Vec<u8>>,
        private_key_der: impl Into<Vec<u8>>,
    ) -> Self {
        self.with_client_identity(ClientIdentity::from_der(cert_chain_der, private_key_der))
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        let hash_slice = |h: &mut blake3::Hasher, b: &[u8]| {
            h.update(&(b.len() as u64).to_le_bytes());
            h.update(b);
        };
        let hash_list = |h: &mut blake3::Hasher, list: &[Vec<u8>]| {
            h.update(&(list.len() as u64).to_le_bytes());
            for item in list {
                hash_slice(h, item);
            }
        };
        h.update(b"cordis-http:tls-config:v1");
        h.update(&[
            u8::from(self.require_pq_kex),
            u8::from(self.use_webpki_roots),
        ]);
        h.update(&(self.session_cache_capacity as u64).to_le_bytes());
        hash_list(&mut h, &self.custom_ca_certs_pem);
        hash_list(&mut h, &self.custom_ca_certs_der);
        match &self.client_identity {
            None => {
                h.update(&[0]);
            }
            Some(ClientIdentity::Pem {
                cert_chain_pem,
                private_key_pem,
            }) => {
                h.update(&[1]);
                hash_slice(&mut h, cert_chain_pem);
                hash_slice(&mut h, private_key_pem);
            }
            Some(ClientIdentity::PemBundle { pem }) => {
                h.update(&[2]);
                hash_slice(&mut h, pem);
            }
            Some(ClientIdentity::Der {
                cert_chain_der,
                private_key_der,
            }) => {
                h.update(&[3]);
                hash_list(&mut h, cert_chain_der);
                hash_slice(&mut h, private_key_der);
            }
        }
        *h.finalize().as_bytes()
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

    fn parse_pem_identity(
        cert_pem: &[u8],
        key_pem: &[u8],
        label: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HttpError> {
        let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut Cursor::new(cert_pem))
            .collect::<Result<_, _>>()
            .map_err(|e| HttpError::config_error(format!("invalid {label} certificate: {e}")))?;
        if certs.is_empty() {
            return Err(HttpError::config_error(format!(
                "{label} did not contain any CERTIFICATE blocks"
            )));
        }
        let key = PrivateKeyDer::from_pem_reader(&mut Cursor::new(key_pem))
            .map_err(|e| HttpError::config_error(format!("invalid {label} private key: {e}")))?;
        Ok((certs, key))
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
                parse_pem_identity(cert_chain_pem, private_key_pem, "client PEM")
            }
            ClientIdentity::PemBundle { pem } => {
                if pem.is_empty() {
                    return Err(HttpError::config_error(
                        "client PEM bundle must not be empty",
                    ));
                }
                parse_pem_identity(pem, pem, "client PEM bundle")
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
                    .cloned()
                    .map(CertificateDer::from)
                    .collect();
                let key = PrivateKeyDer::try_from(private_key_der.clone()).map_err(|e| {
                    HttpError::config_error(format!("invalid client DER private key: {e}"))
                })?;
                Ok((certs, key))
            }
        }
    }

    pub fn build_rustls_client_config(
        cfg: &HttpTlsConfig,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ClientConfig>, HttpError> {
        let mut roots = RootCertStore::empty();
        if cfg.use_webpki_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for pem in &cfg.custom_ca_certs_pem {
            let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut Cursor::new(pem.as_slice()))
                .collect::<Result<_, _>>()
                .map_err(|e| {
                    HttpError::config_error(format!("invalid custom CA PEM certificate: {e}"))
                })?;
            if certs.is_empty() {
                return Err(HttpError::config_error(
                    "custom CA PEM entry did not contain any CERTIFICATE blocks",
                ));
            }
            for cert in certs {
                roots.add(cert).map_err(|e| {
                    HttpError::config_error(format!("failed to add custom CA PEM root: {e}"))
                })?;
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
        let builder = ClientConfig::builder_with_provider(pq_crypto_provider(cfg.require_pq_kex))
            .with_protocol_versions(versions)
            .map_err(|e| HttpError::config_error(format!("invalid rustls TLS config: {e}")))?
            .with_root_certificates(roots);
        let mut client_cfg = match &cfg.client_identity {
            Some(id) => {
                let (certs, key) = parse_client_identity(id)?;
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
