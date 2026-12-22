//! Static file server middleware (`server:static`) over `std:fs` and `std:server`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use crate::http::{decode_percent_lenient, format_http_date, is_fresh};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DotfilesPolicy {
    #[default]
    Ignore,
    Deny,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticConfig {
    pub root: String,
    pub index: Vec<String>,
    pub extensions: Vec<String>,
    pub dotfiles: DotfilesPolicy,
    pub etag: bool,
    pub last_modified: bool,
    pub max_age: u64,
    pub immutable: bool,
    pub cache_control: bool,
    pub redirect: bool,
    pub precompressed: bool,
    pub fallthrough: bool,
    pub accept_ranges: bool,
    pub spa_fallback: Option<String>,
    pub exclude: Vec<String>,
    pub headers: BTreeMap<String, String>,
}
impl Default for StaticConfig {
    fn default() -> Self {
        Self {
            root: String::new(),
            index: vec!["index.html".into()],
            extensions: Vec::new(),
            dotfiles: DotfilesPolicy::Ignore,
            etag: true,
            last_modified: true,
            max_age: 0,
            immutable: false,
            cache_control: true,
            redirect: true,
            precompressed: false,
            fallthrough: true,
            accept_ranges: true,
            spa_fallback: None,
            exclude: Vec::new(),
            headers: BTreeMap::new(),
        }
    }
}

impl StaticConfig {
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            ..Self::default()
        }
    }
}

pub fn mime_type_for_path(path: &str) -> &'static str {
    match path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

pub fn parse_single_byte_range(
    header: &str,
    total: u64,
) -> Result<Option<(u64, u64)>, &'static str> {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    let (s, e) = spec
        .split_once('-')
        .filter(|_| !spec.contains(',') && total > 0)
        .ok_or("range")?;
    let (s, e) = (s.trim(), e.trim());
    let (start, end) = if s.is_empty() {
        let suf: u64 = e.parse().map_err(|_| "range")?;
        if suf == 0 {
            return Err("range");
        }
        (total.saturating_sub(suf), total - 1)
    } else {
        let st: u64 = s.parse().map_err(|_| "range")?;
        let en = if e.is_empty() {
            total - 1
        } else {
            e.parse::<u64>().map_err(|_| "range")?.min(total - 1)
        };
        (st, en)
    };
    (start < total && end >= start)
        .then_some(Some((start, end)))
        .ok_or("range")
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime {
    use bytes::Bytes;
    use cordis_core::Context;
    use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, StatOptions, Stats, glob::GlobMatcher};
    use futures_util::StreamExt;
    use std::sync::Arc;
    use url::Url;

    use super::*;
    use crate::body::{HttpResponseData, Request, Response};
    use crate::protocol::{RouteOptions, ServerError};
    use crate::server::{HttpMiddleware, HttpRoute, RouteNext, Server};

    pub type StaticError = ServerError;
    pub type StaticHandle = Arc<HttpRoute>;

    struct StaticState {
        fs: cordis_core::Scoped<Fs>,
        root_url: Url,
        cfg: StaticConfig,
        excludes: GlobMatcher,
    }

    pub fn register(ctx: &Context, config: StaticConfig) -> Result<StaticHandle, StaticError> {
        let server = ctx
            .get_named::<Server>("std:server")
            .ok_or_else(|| ServerError::internal("std:server not registered"))?;
        let fs = ctx
            .get_named::<Fs>("std:fs")
            .ok_or_else(|| ServerError::internal("std:fs not registered"))?;
        let root_url = if config.root.contains("://") {
            Url::parse(&config.root).map_err(|e| ServerError::internal(e.to_string()))?
        } else {
            let p = std::path::PathBuf::from(&config.root);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().unwrap_or_default().join(p)
            };
            Url::from_directory_path(&abs)
                .map_err(|_| ServerError::internal(format!("invalid root: {}", config.root)))?
        };
        let root_url = Url::parse(&format!("{}/", root_url.as_str().trim_end_matches('/')))
            .map_err(|e| ServerError::internal(e.to_string()))?;
        let st = Arc::new(StaticState {
            fs,
            root_url,
            excludes: GlobMatcher::new(&config.exclude),
            cfg: config,
        });
        let handler: HttpMiddleware = Arc::new(move |req, res, next| {
            let st = Arc::clone(&st);
            Box::pin(async move { serve_static(&st, req, res, next).await })
        });
        server.all(ctx, "/*path", handler, RouteOptions::new())
    }

    async fn serve_static(
        st: &StaticState,
        req: Request,
        res: Response,
        next: RouteNext,
    ) -> Result<Option<HttpResponseData>, ServerError> {
        if !matches!(req.method(), "GET" | "HEAD") {
            return next().await;
        }
        let empty = |s| Ok(Some(HttpResponseData::new(s, Bytes::new())));
        let reject = |s, next: RouteNext| async move {
            if st.cfg.fallthrough {
                next().await
            } else {
                empty(s)
            }
        };
        let decoded = decode_percent_lenient(req.path());
        let rel = decoded.trim_start_matches('/');
        if rel
            .split('/')
            .any(|s| s == ".." || s.contains('\\') || s.contains('\0'))
        {
            return reject(400, next).await;
        }
        if rel.split('/').any(|s| s.starts_with('.') && s != ".") {
            match st.cfg.dotfiles {
                DotfilesPolicy::Deny => return empty(403),
                DotfilesPolicy::Ignore => return reject(404, next).await,
                DotfilesPolicy::Allow => {}
            }
        }
        if st.excludes.is_match(rel) {
            return reject(404, next).await;
        }
        let Ok(canon_root) = st.fs.realpath(st.root_url.clone()).await else {
            return empty(500);
        };
        let mut target = resolve_target(&st.fs, &st.root_url, rel, &st.cfg).await;
        if target.is_err()
            && let Some(ref spa) = st.cfg.spa_fallback
        {
            target =
                resolve_target(&st.fs, &st.root_url, spa.trim_start_matches('/'), &st.cfg).await;
        }
        let (file_url, stats) = match target {
            Ok(pair) => pair,
            Err(err) => match err.code {
                FsErrorCode::NotFound => return reject(404, next).await,
                FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied => return empty(403),
                FsErrorCode::InvalidPath => return empty(400),
                _ => return empty(500),
            },
        };
        if let Ok(canon) = st.fs.realpath(file_url.clone()).await
            && !canon
                .as_str()
                .starts_with(&format!("{}/", canon_root.as_str().trim_end_matches('/')))
        {
            return empty(403);
        }

        let (mut serve_url, mut serve_stats, mut pre_enc) =
            (file_url.clone(), stats, None::<&'static str>);
        if st.cfg.precompressed
            && let Some(ae) = req.header("accept-encoding")
        {
            let low = ae.to_ascii_lowercase();
            for (enc, ext) in [("br", ".br"), ("gzip", ".gz")] {
                if low.contains(enc)
                    && let Ok(u) = Url::parse(&format!("{}{ext}", file_url.as_str()))
                    && let Some(s) = stat_file(&st.fs, &u).await
                {
                    (serve_url, serve_stats, pre_enc) = (u, s, Some(enc));
                    break;
                }
            }
        }

        let etag = st.cfg.etag.then(|| {
            format!(
                "W/\"{:x}-{:x}\"",
                serve_stats.size,
                serve_stats.mtime_ms.max(0) as u64
            )
        });
        if let Some(ref e) = etag {
            res.set_header("etag", e.clone());
        }
        if st.cfg.last_modified
            && serve_stats.mtime_ms >= 0
            && let Some(d) = format_http_date((serve_stats.mtime_ms / 1000) as u64)
        {
            res.set_header("last-modified", d);
        }
        if st.cfg.cache_control {
            let imm = if st.cfg.immutable { ", immutable" } else { "" };
            res.set_header(
                "cache-control",
                format!("public, max-age={}{imm}", st.cfg.max_age),
            );
        }
        res.set_header("content-type", mime_type_for_path(file_url.path()));
        if let Some(enc) = pre_enc {
            res.set_header("content-encoding", enc)
                .append_header("vary", "Accept-Encoding");
        }
        if st.cfg.accept_ranges {
            res.set_header("accept-ranges", "bytes");
        }
        for (k, v) in &st.cfg.headers {
            res.set_header(k, v.clone());
        }

        if is_fresh(&req.headers(), etag.as_deref(), Some(serve_stats.mtime_ms)) {
            res.status(304).bytes(Vec::new());
            return Ok(None);
        }
        let total = serve_stats.size;
        let range = match (st.cfg.accept_ranges, req.header("range")) {
            (true, Some(rh)) => match parse_single_byte_range(&rh, total) {
                Ok(r) => r,
                Err(_) => {
                    res.status(416)
                        .set_header("content-range", format!("bytes */{total}"))
                        .bytes(Vec::new());
                    return Ok(None);
                }
            },
            _ => None,
        };
        let mut file = st
            .fs
            .file(serve_url)
            .map_err(|e| ServerError::internal(e.to_string()))?;
        if let Some((s, e)) = range {
            res.status(206)
                .set_header("content-range", format!("bytes {s}-{e}/{total}"))
                .set_header("content-length", (e - s + 1).to_string());
            file = file.slice(Some(s as i64), Some((e + 1) as i64));
        } else {
            res.set_header("content-length", total.to_string());
        }
        if req.method() != "HEAD" {
            let stream = file
                .stream(None)
                .map_err(|e| ServerError::internal(e.to_string()))?;
            res.stream(Box::pin(stream.map(|r| {
                r.map(Bytes::from)
                    .map_err(|e| ServerError::internal(e.to_string()))
            })));
        }
        Ok(None)
    }

    async fn stat_file(fs: &Fs, url: &Url) -> Option<Stats> {
        fs.stat(url.clone(), StatOptions::default())
            .await
            .ok()
            .filter(|s| s.entry_type == EntryType::File)
    }

    async fn resolve_target(
        fs: &Fs,
        root: &Url,
        rel: &str,
        cfg: &StaticConfig,
    ) -> Result<(Url, Stats), FsError> {
        let invalid =
            |e: url::ParseError| FsError::new(FsErrorCode::InvalidPath, None, e.to_string());
        let target = root.join(rel).map_err(invalid)?;
        match fs.stat(target.clone(), StatOptions::default()).await {
            Ok(st) if st.entry_type == EntryType::File => Ok((target, st)),
            Ok(st) if st.entry_type == EntryType::Directory => {
                let dir = Url::parse(&format!("{}/", target.as_str().trim_end_matches('/')))
                    .map_err(invalid)?;
                for idx in &cfg.index {
                    if let Ok(u) = dir.join(idx)
                        && let Some(s) = stat_file(fs, &u).await
                    {
                        return Ok((u, s));
                    }
                }
                Err(FsError::new(FsErrorCode::NotFound, None, "index not found"))
            }
            Err(e) => {
                for ext in &cfg.extensions {
                    let cand = format!("{rel}.{}", ext.trim_start_matches('.'));
                    if let Ok(u) = root.join(&cand)
                        && let Some(s) = stat_file(fs, &u).await
                    {
                        return Ok((u, s));
                    }
                }
                Err(e)
            }
            Ok(_) => Err(FsError::new(FsErrorCode::NotFound, None, "not a file")),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{StaticError, StaticHandle, register};
