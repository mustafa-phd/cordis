use cordis_core::lock::write;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::RwLock;

use cordis_core::Context;
use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, StatOptions, Stats};
use futures_util::future::BoxFuture;
use futures_util::stream::{self, StreamExt};
use url::Url;

use crate::{
    BoxByteStream, HttpMiddleware, HttpResponseData, Request, Response, RouteOptions, Server,
    ServerError,
};

use super::super::config::{Disposition, StaticConfig};
use super::super::glob::GlobMatcher;
use super::super::http::{
    ParsedRange, build_cache_control, build_redirect_location, collapse_slashes,
    compute_etag_with_options, decode_uri_component, encode_uri_component, format_http_date,
    fs_error_status, if_range_matches, is_fresh, is_spa_route, parse_range,
};
use super::super::mime::{MAX_PROBE_BYTES, content_type, create_replay_stream, probe_stream_mime};
use super::types::{
    CanonicalRootCache, MAX_PROBE_CONCURRENCY, ProbeOutcome, ReadOptions, SidecarCache,
    StaticError, StaticHandle, StaticState, run_bounded,
};

impl StaticState {
    pub(super) async fn serve_file(
        self: &Arc<Self>,
        url: &Url,
        stats: &Stats,
        req: &Request,
        res: &Response,
        options: ReadOptions,
        override_status: Option<(u16, &'static str)>,
    ) -> Result<(), FsError> {
        const MAX_VERSION_MISMATCH_RETRIES: usize = 1;

        match self
            .serve_file_once(url, stats, req, res, options, override_status)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) if err.code == FsErrorCode::VersionMismatch => {
                let mut last_err = err;
                for _ in 0..MAX_VERSION_MISMATCH_RETRIES {
                    write(&self.sidecar_cache).invalidate(url.as_str());
                    let fresh_stats = match self.fs.stat(url.clone(), StatOptions::default()).await
                    {
                        Ok(s) => s,
                        Err(stat_err) => return Err(self.handle_fs_error(stat_err, None)),
                    };
                    if fresh_stats.entry_type != EntryType::File {
                        let code = if fresh_stats.entry_type == EntryType::Directory {
                            FsErrorCode::IsADirectory
                        } else {
                            FsErrorCode::InvalidPath
                        };
                        return Err(FsError::new(
                            code,
                            Some(url.clone()),
                            format!("not a regular file: {}", url.as_str()),
                        ));
                    }
                    match self
                        .serve_file_once(url, &fresh_stats, req, res, options, override_status)
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(retry_err) if retry_err.code == FsErrorCode::VersionMismatch => {
                            last_err = retry_err;
                        }
                        Err(retry_err) => return Err(self.handle_fs_error(retry_err, None)),
                    }
                }
                Err(self.handle_fs_error(last_err, None))
            }
            Err(err) => Err(self.handle_fs_error(err, None)),
        }
    }

    async fn serve_file_once(
        self: &Arc<Self>,
        url: &Url,
        stats: &Stats,
        req: &Request,
        res: &Response,
        options: ReadOptions,
        override_status: Option<(u16, &'static str)>,
    ) -> Result<(), FsError> {
        let mut headers: Vec<(&'static str, Cow<'static, str>)> = Vec::with_capacity(10);

        let raw_name = url.path().rsplit('/').next().unwrap_or("");
        let filename = decode_uri_component(raw_name);
        let known_mime = content_type(&filename);

        let is_already_compressed = {
            let lower = filename.to_ascii_lowercase();
            lower.ends_with(".br") || lower.ends_with(".gz")
        };
        let negotiable = self.config.precompressed
            && !is_already_compressed
            && !req.with_headers(|h| h.has("range"));
        let precompressed = if negotiable {
            headers.push(("vary", Cow::Borrowed("Accept-Encoding")));
            self.probe_precompressed(url, stats, req).await
        } else {
            None
        };
        let (serve_url, serve_stats, content_encoding): (&Url, &Stats, Option<&'static str>) =
            match &precompressed {
                Some((comp_url, comp_stats, enc)) => {
                    let token = enc.content_encoding();
                    headers.push(("content-encoding", Cow::Borrowed(token)));
                    (comp_url, comp_stats, Some(token))
                }
                None => (url, stats, None),
            };

        let mut etag: Option<String> = None;
        let mut mtime_opt: Option<i64> = None;
        if options.cache {
            etag = if self.config.etag {
                Some(compute_etag_with_options(
                    serve_stats,
                    content_encoding,
                    self.config.strong_etag,
                ))
            } else {
                None
            };
            if self.config.last_modified
                && let Some(lm) = format_http_date(serve_stats.mtime_ms)
            {
                headers.push(("last-modified", Cow::Owned(lm)));
            }
            if let Some(cc) = &self.cache_control_header {
                headers.push(("cache-control", Cow::Owned(cc.clone())));
            }
            mtime_opt = if self.config.last_modified {
                Some(serve_stats.mtime_ms)
            } else {
                None
            };
            let fresh = req.with_headers(|h| is_fresh(h, etag.as_deref(), mtime_opt));
            if fresh {
                if let Some(e) = etag {
                    headers.push(("etag", Cow::Owned(e)));
                }
                apply_headers(res, headers);
                res.set_status(304);
                res.set_status_text("Not Modified");
                res.set_body_stream(Box::pin(stream::empty()));
                return Ok(());
            }
        }

        let mut byte_range: Option<(u64, u64)> = None;
        if options.range && self.config.accept_ranges {
            headers.push(("accept-ranges", Cow::Borrowed("bytes")));
            let parsed_range = req.with_headers(|h| {
                if !if_range_matches(h, etag.as_deref(), mtime_opt) {
                    return None;
                }
                h.get_cow("range")
                    .map(|range_header| parse_range(&range_header, serve_stats.size))
            });
            if let Some(e) = etag.take() {
                headers.push(("etag", Cow::Owned(e)));
            }
            if let Some(parsed) = parsed_range {
                match parsed {
                    ParsedRange::Unsatisfiable => {
                        headers.push((
                            "content-range",
                            Cow::Owned(format!("bytes */{}", serve_stats.size)),
                        ));
                        apply_headers(res, headers);
                        res.set_status(416);
                        res.set_status_text("Range Not Satisfiable");
                        res.set_body_stream(Box::pin(stream::empty()));
                        return Ok(());
                    }
                    ParsedRange::Range { start, end } => {
                        byte_range = Some((start, end));
                    }
                    ParsedRange::Ignore => {}
                }
            }
        } else if let Some(e) = etag {
            headers.push(("etag", Cow::Owned(e)));
        }

        let content_length = match byte_range {
            Some((start, end)) => end - start + 1,
            None => serve_stats.size,
        };
        headers.push(("content-length", Cow::Owned(content_length.to_string())));
        if let Some((start, end)) = byte_range {
            headers.push((
                "content-range",
                Cow::Owned(format!("bytes {start}-{end}/{}", serve_stats.size)),
            ));
        }
        match options.disposition {
            Some(Disposition::Attachment) => {
                headers.push((
                    "content-disposition",
                    Cow::Owned(format!(
                        "attachment; filename*=UTF-8''{}",
                        encode_uri_component(&filename)
                    )),
                ));
            }
            Some(Disposition::Inline) => {
                headers.push(("content-disposition", Cow::Borrowed("inline")));
            }
            None => {}
        }

        let (status, status_text) = override_status.unwrap_or_else(|| {
            if byte_range.is_some() {
                (206, "Partial Content")
            } else {
                (200, "OK")
            }
        });

        let base_file = self.fs.file(serve_url.clone())?;
        let file_ref = match byte_range {
            Some((start, end)) => base_file.slice(Some(start as i64), Some((end + 1) as i64)),
            None => base_file,
        };
        let if_match = serve_stats.version.clone();

        let resolved_mime =
            known_mime.or_else(|| content_encoding.map(|_| "application/octet-stream"));

        if let Some(mime) = resolved_mime {
            headers.push(("content-type", Cow::Borrowed(mime)));
            if options.head {
                apply_headers(res, headers);
                res.set_status(status);
                res.set_status_text(status_text);
                res.set_body_stream(Box::pin(stream::empty()));
                return Ok(());
            }
            let mut fs_stream = file_ref.stream(if_match)?;
            let first_chunk = match fs_stream.next().await {
                Some(Ok(chunk)) => Some(chunk),
                Some(Err(err)) => return Err(err),
                None => None,
            };
            apply_headers(res, headers);
            res.set_status(status);
            res.set_status_text(status_text);
            match first_chunk {
                Some(chunk) if !chunk.is_empty() && chunk.len() as u64 == content_length => {
                    drop(fs_stream);
                    res.bytes(chunk);
                }
                Some(chunk) => {
                    let head_stream = stream::once(async move { Ok(crate::Bytes::from(chunk)) });
                    let tail_stream = fs_stream.map(|item| {
                        item.map(crate::Bytes::from)
                            .map_err(|e| ServerError::internal(e.to_string()))
                    });
                    res.set_body_stream(Box::pin(head_stream.chain(tail_stream)));
                }
                None => {
                    res.set_body_stream(Box::pin(stream::empty()));
                }
            }
            return Ok(());
        }

        if options.head && content_length == 0 {
            headers.push(("content-type", Cow::Borrowed("application/octet-stream")));
            apply_headers(res, headers);
            res.set_status(status);
            res.set_status_text(status_text);
            res.set_body_stream(Box::pin(stream::empty()));
            return Ok(());
        }

        let mut fs_stream = file_ref.stream(if_match)?;
        let first_chunk = match fs_stream.next().await {
            Some(Ok(chunk)) => Some(chunk),
            Some(Err(err)) => return Err(err),
            None => None,
        };

        let mut probe = match first_chunk {
            Some(chunk) => Some(probe_stream_mime(&mut fs_stream, chunk, MAX_PROBE_BYTES).await),
            None => None,
        };

        if !options.head
            && let Some(err) = probe.as_mut().and_then(|p| p.error.take())
        {
            drop(fs_stream);
            return Err(err);
        }

        let mime = probe
            .as_ref()
            .and_then(|p| p.mime)
            .unwrap_or("application/octet-stream");
        headers.push(("content-type", Cow::Borrowed(mime)));
        apply_headers(res, headers);
        res.set_status(status);
        res.set_status_text(status_text);

        if options.head {
            // Dropping `fs_stream` cancels the underlying provider stream immediately.
            drop(fs_stream);
            res.set_body_stream(Box::pin(stream::empty()));
            return Ok(());
        }

        match probe {
            Some(probe_res) => {
                let replay = create_replay_stream(fs_stream, probe_res);
                res.set_body_stream(replay);
            }
            None => {
                let empty: BoxByteStream = Box::pin(stream::empty());
                res.set_body_stream(empty);
            }
        }
        Ok(())
    }

    async fn handle(
        self: Arc<Self>,
        req: Request,
        res: Response,
        next: crate::RouteNext,
    ) -> Result<Option<HttpResponseData>, ServerError> {
        let is_head = req.method() == "HEAD";
        let raw_param = req.params().get("path").unwrap_or("");
        let stripped_param = raw_param.trim_start_matches('/');
        let url = self.locate(stripped_param, None);

        let mut status: u16;
        let mut status_text: &'static str;
        let mut excluded = false;
        let mut spa_fallback_outcome: Option<ProbeOutcome> = None;
        let can_spa_route =
            self.spa_fallback_eligible && url.as_ref().is_some_and(|u| is_spa_route(&req, u));

        match url {
            None => {
                status = 403;
                status_text = "Forbidden";
            }
            Some(url) if url.path().ends_with('/') => {
                (status, status_text) = fs_error_status(None);
                let rel = self.relative_path(&url, None);
                if let Some(dotfile_outcome) = self.check_dotfiles(&rel) {
                    excluded = true;
                    if matches!(dotfile_outcome, ProbeOutcome::Denied) {
                        status = 403;
                        status_text = "Forbidden";
                    }
                } else if !rel.is_empty() && self.exclude.is_match(&rel) {
                    excluded = true;
                } else {
                    struct IndexGroup {
                        valid: bool,
                        start: usize,
                        end: usize,
                    }
                    let mut groups = Vec::with_capacity(self.config.index.len());
                    let mut probe_urls = Vec::new();
                    for index in &self.config.index {
                        match self.locate(index, Some(&url)) {
                            None => groups.push(IndexGroup {
                                valid: false,
                                start: 0,
                                end: 0,
                            }),
                            Some(loc) => {
                                let start = probe_urls.len();
                                probe_urls.extend(self.build_extension_candidates(&loc));
                                groups.push(IndexGroup {
                                    valid: true,
                                    start,
                                    end: probe_urls.len(),
                                });
                            }
                        }
                    }

                    let has_spa_probe = can_spa_route
                        && self.spa_fallback_location.as_ref().is_some_and(|spa| {
                            !probe_urls.iter().any(|c| c.as_str() == spa.as_str())
                        });
                    let spa_probe_index = probe_urls.len();
                    if has_spa_probe {
                        probe_urls.push(self.spa_fallback_location.clone().unwrap());
                    }

                    let group_ranges: Vec<(bool, usize, usize)> =
                        groups.iter().map(|g| (g.valid, g.start, g.end)).collect();
                    let tasks: Vec<_> = probe_urls
                        .iter()
                        .cloned()
                        .map(|candidate| {
                            let state = Arc::clone(&self);
                            move || {
                                Box::pin(
                                    async move { state.probe_candidate(candidate, true).await },
                                )
                                    as BoxFuture<'static, ProbeOutcome>
                            }
                        })
                        .collect();

                    let outcomes = run_bounded(tasks, MAX_PROBE_CONCURRENCY, move |results| {
                        for &(valid, start, end) in &group_ranges {
                            if !valid {
                                continue;
                            }
                            let Some(base) = results.get(start).and_then(|o| o.as_ref()) else {
                                return false;
                            };
                            if matches!(base, ProbeOutcome::File { .. }) {
                                return true;
                            }
                            if matches!(base, ProbeOutcome::Error(err) if err.code == FsErrorCode::IsADirectory)
                            {
                                continue;
                            }
                            for item in results.iter().take(end).skip(start + 1) {
                                let Some(ext_outcome) = item.as_ref() else {
                                    return false;
                                };
                                if matches!(ext_outcome, ProbeOutcome::File { .. }) {
                                    return true;
                                }
                            }
                        }
                        false
                    })
                    .await;

                    let mut all_excluded = !self.config.index.is_empty();
                    let mut any_denied = false;
                    for group in &groups {
                        if !group.valid {
                            all_excluded = false;
                            continue;
                        }
                        let base_outcome = match outcomes.get(group.start).cloned().flatten() {
                            Some(o) => o,
                            None => {
                                self.probe_candidate(probe_urls[group.start].clone(), true)
                                    .await
                            }
                        };
                        let mut group_excluded = false;
                        match base_outcome {
                            ProbeOutcome::File { canonical, stats } => {
                                if self
                                    .serve_file(
                                        &canonical,
                                        &stats,
                                        &req,
                                        &res,
                                        ReadOptions {
                                            disposition: self.config.disposition,
                                            head: is_head,
                                            cache: true,
                                            range: true,
                                        },
                                        None,
                                    )
                                    .await
                                    .is_ok()
                                {
                                    return Ok(None);
                                }
                            }
                            ProbeOutcome::Error(ref err)
                                if err.code == FsErrorCode::IsADirectory =>
                            {
                                all_excluded = false;
                                continue;
                            }
                            ProbeOutcome::Excluded => {
                                group_excluded = true;
                            }
                            ProbeOutcome::Denied => {
                                group_excluded = true;
                                any_denied = true;
                            }
                            ProbeOutcome::Error(_) => {}
                        }

                        for (i, probe_url) in probe_urls
                            .iter()
                            .enumerate()
                            .take(group.end)
                            .skip(group.start + 1)
                        {
                            let ext_outcome = match outcomes.get(i).cloned().flatten() {
                                Some(o) => o,
                                None => self.probe_candidate(probe_url.clone(), true).await,
                            };
                            if let ProbeOutcome::File { canonical, stats } = ext_outcome
                                && self
                                    .serve_file(
                                        &canonical,
                                        &stats,
                                        &req,
                                        &res,
                                        ReadOptions {
                                            disposition: self.config.disposition,
                                            head: is_head,
                                            cache: true,
                                            range: true,
                                        },
                                        None,
                                    )
                                    .await
                                    .is_ok()
                            {
                                return Ok(None);
                            }
                        }
                        if !group_excluded {
                            all_excluded = false;
                        }
                    }
                    if any_denied {
                        excluded = true;
                        status = 403;
                        status_text = "Forbidden";
                    } else if all_excluded {
                        excluded = true;
                    }
                    if has_spa_probe {
                        spa_fallback_outcome = outcomes.get(spa_probe_index).cloned().flatten();
                    }
                }
            }
            Some(url) => {
                let include_spa =
                    can_spa_route && !self.is_blocked_path(&self.relative_path(&url, None));
                let attempt = self
                    .try_file(url.clone(), &req, &res, is_head, include_spa)
                    .await;
                if attempt.response.is_some() {
                    return Ok(None);
                }
                excluded = attempt.excluded;
                spa_fallback_outcome = attempt.spa_fallback_outcome;
                if attempt.denied {
                    status = 403;
                    status_text = "Forbidden";
                } else {
                    (status, status_text) = fs_error_status(attempt.error.as_ref());
                    if attempt
                        .error
                        .as_ref()
                        .is_some_and(|e| e.code == FsErrorCode::IsADirectory)
                        && self.config.redirect
                        && !req.path().ends_with('/')
                    {
                        let rel_encoded = url.path().get(self.root.path().len()..).unwrap_or("");
                        let location = build_redirect_location(&self.route_prefix, rel_encoded);
                        return Ok(Some(
                            HttpResponseData::empty(301)
                                .with_status_text("Moved Permanently")
                                .with_header("location", location),
                        ));
                    }
                }
            }
        }

        if status == 404
            && !excluded
            && can_spa_route
            && let Some(spa_loc) = &self.spa_fallback_location
        {
            let fallback_outcome = match spa_fallback_outcome {
                Some(o) => o,
                None => self.probe_candidate(spa_loc.clone(), true).await,
            };
            if let ProbeOutcome::File { canonical, stats } = fallback_outcome
                && self
                    .serve_file(
                        &canonical,
                        &stats,
                        &req,
                        &res,
                        ReadOptions {
                            disposition: None,
                            head: is_head,
                            cache: true,
                            range: true,
                        },
                        None,
                    )
                    .await
                    .is_ok()
            {
                return Ok(None);
            }
        }

        if status == 404 && self.config.fallthrough {
            return next().await;
        }

        if let Some(error_page_path) = self.config.error_pages.get(&status)
            && let Some(error_page_loc) = self.locate(error_page_path, None)
            && let ProbeOutcome::File { canonical, stats } =
                self.probe_candidate(error_page_loc, false).await
            && self
                .serve_file(
                    &canonical,
                    &stats,
                    &req,
                    &res,
                    ReadOptions {
                        disposition: None,
                        head: is_head,
                        cache: false,
                        range: false,
                    },
                    Some((status, status_text)),
                )
                .await
                .is_ok()
        {
            return Ok(None);
        }

        Ok(Some(
            HttpResponseData::empty(status).with_status_text(status_text),
        ))
    }
}

fn apply_headers(res: &Response, headers: Vec<(&'static str, Cow<'static, str>)>) {
    res.with_headers_mut(|dst| {
        for (k, v) in headers {
            dst.set(k, v.into_owned());
        }
    });
}

/// Registers the static file middleware (`GET {/*path}` and `HEAD {/*path}`) on `ctx`'s
/// `std:server` service, reading files from `ctx`'s `std:fs` service.
pub fn register(ctx: &Context, config: StaticConfig) -> Result<StaticHandle, StaticError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| {
        StaticError::MissingService("std:server service is not registered".to_owned())
    })?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| {
        StaticError::MissingService("std:fs service is not registered".to_owned())
    })?;

    let mut root = cordis_fs::resolve_path(config.root.as_str(), fs.base_url())?;
    let mut collapsed = collapse_slashes(root.path());
    if !collapsed.ends_with('/') {
        collapsed.push('/');
    }
    root.set_path(&collapsed);

    let exclude = GlobMatcher::new(&config.exclude);
    let cache_control_header = if config.cache_control {
        Some(build_cache_control(config.max_age, config.immutable))
    } else {
        None
    };
    let encoded_extensions = config
        .extensions
        .iter()
        .map(|ext| encode_uri_component(ext))
        .collect();
    let route_prefix = server.resolve_intercept().path.unwrap_or_default();

    let mut state = StaticState {
        ctx: ctx.clone(),
        fs: (*fs).clone(),
        root,
        config,
        exclude,
        cache_control_header,
        encoded_extensions,
        spa_fallback_location: None,
        spa_fallback_eligible: false,
        route_prefix,
        canonical_root_cache: RwLock::new(CanonicalRootCache {
            next_gen: 0,
            entry: None,
        }),
        sidecar_cache: RwLock::new(SidecarCache::default()),
    };

    if let Some(spa) = state.config.spa_fallback.clone()
        && let Some(loc) = state.locate(&spa, None)
    {
        let rel = state.relative_path(&loc, None);
        state.spa_fallback_eligible = !state.is_blocked_path(&rel);
        state.spa_fallback_location = Some(loc);
    }

    let shared_state = Arc::new(state);
    let get_state = Arc::clone(&shared_state);
    let get_handler: HttpMiddleware = Arc::new(move |req, res, next| {
        let state = Arc::clone(&get_state);
        Box::pin(async move { state.handle(req, res, next).await })
    });
    let head_state = Arc::clone(&shared_state);
    let head_handler: HttpMiddleware = Arc::new(move |req, res, next| {
        let state = Arc::clone(&head_state);
        Box::pin(async move { state.handle(req, res, next).await })
    });

    let get_route = server.get(ctx, "{/*path}", get_handler, RouteOptions::new())?;
    let head_route = server.head(ctx, "{/*path}", head_handler, RouteOptions::new())?;

    Ok(StaticHandle {
        get_route,
        head_route,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_headers_batches_owned_and_borrowed_entries_preserving_unrelated_headers() {
        let res = Response::new();
        res.set_header("x-request-id", "req-123");
        res.set_header("content-type", "text/plain");

        let headers = vec![
            (
                "content-type",
                Cow::Borrowed("text/javascript; charset=utf-8"),
            ),
            ("etag", Cow::Owned("\"abc\"".to_owned())),
            ("cache-control", Cow::Owned("public, max-age=60".to_owned())),
            ("accept-ranges", Cow::Borrowed("bytes")),
            ("content-length", Cow::Owned("4096".to_owned())),
        ];
        apply_headers(&res, headers);

        res.with_headers(|h| {
            assert_eq!(h.get("x-request-id").as_deref(), Some("req-123"));
            assert_eq!(
                h.get("content-type").as_deref(),
                Some("text/javascript; charset=utf-8")
            );
            assert_eq!(h.get("etag").as_deref(), Some("\"abc\""));
            assert_eq!(
                h.get("cache-control").as_deref(),
                Some("public, max-age=60")
            );
            assert_eq!(h.get("accept-ranges").as_deref(), Some("bytes"));
            assert_eq!(h.get("content-length").as_deref(), Some("4096"));
        });
    }
}
