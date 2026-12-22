use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use rustls::ClientConfig as RustlsClientConfig;

use crate::error::HttpError;
use crate::tls::{HttpTlsConfig, build_rustls_client_config};

use super::client_cache::LruClientCache;

/// Default maximum number of cached custom `(http_tls, ws_tls)` pairs per transport.
pub(super) const DEFAULT_TLS_CONFIG_CACHE_CAPACITY: usize = 64;

/// Resolved HTTP + WebSocket `rustls::ClientConfig` pair with optional custom TLS digest key.
///
/// When `digest` is `None`, the pair matches the root transport TLS configuration and callers
/// may reuse the prebuilt root clients and pools directly.
pub(super) struct ResolvedTls {
    pub(super) http_tls: Arc<RustlsClientConfig>,
    pub(super) ws_tls: Arc<RustlsClientConfig>,
    pub(super) digest: Option<[u8; 32]>,
}

type TlsConfigPair = (Arc<RustlsClientConfig>, Arc<RustlsClientConfig>);

/// Bounded O(1) LRU cache of `(Arc<rustls::ClientConfig>, Arc<rustls::ClientConfig>)` pairs
/// shared across all workers of a single [`super::NtexHttpTransport`].
///
/// Cache keys are 32-byte canonical BLAKE3 digests of [`HttpTlsConfig`], so raw private key
/// bytes are never stored in cache keys or logs.
pub(super) struct TlsConfigCache {
    root_http_tls: Arc<RustlsClientConfig>,
    root_ws_tls: Arc<RustlsClientConfig>,
    root_digest: [u8; 32],
    entries: Mutex<LruClientCache<[u8; 32], TlsConfigPair>>,
    builds: AtomicUsize,
    hits: AtomicUsize,
}

impl TlsConfigCache {
    pub(super) fn new(
        root_http_tls: Arc<RustlsClientConfig>,
        root_ws_tls: Arc<RustlsClientConfig>,
        root_digest: [u8; 32],
        capacity: usize,
    ) -> Self {
        Self {
            root_http_tls,
            root_ws_tls,
            root_digest,
            entries: Mutex::new(LruClientCache::with_capacity(capacity)),
            builds: AtomicUsize::new(0),
            hits: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(super) fn root_http_tls(&self) -> &Arc<RustlsClientConfig> {
        &self.root_http_tls
    }

    /// Resolves `(http_tls, ws_tls, optional_digest)` for an optional per-request/extended
    /// [`HttpTlsConfig`].
    ///
    /// Bypasses the cache lock entirely when `override_tls` is `None` or its digest matches the
    /// root transport digest. Fails closed with `HttpError::config_error` immediately if
    /// `build_rustls_client_config` rejects an invalid override.
    pub(super) fn resolve(
        &self,
        override_tls: Option<&HttpTlsConfig>,
    ) -> Result<ResolvedTls, HttpError> {
        let Some(cfg) = override_tls else {
            return Ok(ResolvedTls {
                http_tls: Arc::clone(&self.root_http_tls),
                ws_tls: Arc::clone(&self.root_ws_tls),
                digest: None,
            });
        };

        let digest = cfg.digest();
        if digest == self.root_digest {
            return Ok(ResolvedTls {
                http_tls: Arc::clone(&self.root_http_tls),
                ws_tls: Arc::clone(&self.root_ws_tls),
                digest: None,
            });
        }

        if let Some((http_tls, ws_tls)) = lock(&self.entries).get(&digest) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(ResolvedTls {
                http_tls,
                ws_tls,
                digest: Some(digest),
            });
        }

        // Build outside the mutex so concurrent cache hits are never blocked by PEM/DER parsing.
        let http_tls = build_rustls_client_config(cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        let ws_tls = build_rustls_client_config(cfg, vec![b"http/1.1".to_vec()])?;

        let mut cache = lock(&self.entries);
        if let Some((existing_http, existing_ws)) = cache.get(&digest) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(ResolvedTls {
                http_tls: existing_http,
                ws_tls: existing_ws,
                digest: Some(digest),
            });
        }
        let (http_tls, ws_tls) = cache.get_or_insert_with(
            digest,
            |_| Ok::<TlsConfigPair, HttpError>((Arc::clone(&http_tls), Arc::clone(&ws_tls))),
            drop,
        )?;
        self.builds.fetch_add(1, Ordering::Relaxed);

        Ok(ResolvedTls {
            http_tls,
            ws_tls,
            digest: Some(digest),
        })
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        lock(&self.entries).len()
    }

    #[inline]
    pub(super) fn builds(&self) -> usize {
        self.builds.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}
