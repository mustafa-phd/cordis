use cordis_core::lock::{read, write};
use std::sync::Arc;
use std::time::Instant;

use cordis_fs::{EntryType, FsError, FsErrorCode, StatOptions, Stats};
use futures_util::future::{BoxFuture, FutureExt};
use url::Url;

use crate::{Request, Response, ServerLogger};

use super::super::config::DotfilesPolicy;
use super::super::http::{
    PrecompressedEncoding, collapse_slashes, decode_uri_component, encode_path, fs_error_status,
    has_dotfile_segment, parse_accept_encoding,
};
use super::types::{
    CanonicalRootEntry, CanonicalRootLookup, MAX_PROBE_CONCURRENCY, ProbeOutcome, ReadOptions,
    ResolveOutcome, SharedRootFuture, SidecarSlot, StaticState, TryFileResult, run_bounded,
};

impl StaticState {
    pub(super) fn locate(&self, path: &str, base: Option<&Url>) -> Option<Url> {
        let base = base.unwrap_or(&self.root);
        let encoded = encode_path(path);
        let mut url = base.join(&encoded).ok()?;
        let collapsed = collapse_slashes(url.path());
        url.set_path(&collapsed);
        if url.as_str().starts_with(self.root.as_str()) {
            Some(url)
        } else {
            None
        }
    }

    pub(super) fn relative_path(&self, url: &Url, base: Option<&Url>) -> String {
        let base = base.unwrap_or(&self.root);
        if base.as_str().strip_suffix('/') == Some(url.as_str()) {
            return String::new();
        }
        let base_path = base.path();
        let url_path = url.path();
        let slice = url_path.get(base_path.len()..).unwrap_or("");
        let decoded = decode_uri_component(slice);
        collapse_slashes(decoded.trim_start_matches('/'))
    }

    pub(super) fn is_within_root(candidate: &Url, base: &Url) -> bool {
        candidate.as_str().starts_with(base.as_str())
            || base.as_str().strip_suffix('/') == Some(candidate.as_str())
    }

    pub(super) fn invalidate_canonical_root(&self, expected_gen: Option<u64>) {
        let mut cache = write(&self.canonical_root_cache);
        match expected_gen {
            None => cache.entry = None,
            Some(gen_id) => {
                if cache.entry.as_ref().is_some_and(|(g, _)| *g == gen_id) {
                    cache.entry = None;
                }
            }
        }
    }

    pub(super) fn get_canonical_root(self: &Arc<Self>) -> (u64, CanonicalRootLookup) {
        {
            let cache = read(&self.canonical_root_cache);
            if let Some((gen_id, ref entry)) = cache.entry {
                return match entry {
                    CanonicalRootEntry::Ready(url) => {
                        (gen_id, CanonicalRootLookup::Ready(Arc::clone(url)))
                    }
                    CanonicalRootEntry::Pending(fut) => {
                        (gen_id, CanonicalRootLookup::Pending(fut.clone()))
                    }
                };
            }
        }
        let mut cache = write(&self.canonical_root_cache);
        if let Some((gen_id, ref entry)) = cache.entry {
            return match entry {
                CanonicalRootEntry::Ready(url) => {
                    (gen_id, CanonicalRootLookup::Ready(Arc::clone(url)))
                }
                CanonicalRootEntry::Pending(fut) => {
                    (gen_id, CanonicalRootLookup::Pending(fut.clone()))
                }
            };
        }
        cache.next_gen += 1;
        let gen_id = cache.next_gen;
        let state = Arc::clone(self);
        let fut: SharedRootFuture = Box::pin(async move {
            let resolved = state.fs.realpath(state.root.clone()).await;
            match resolved {
                Ok(mut canonical) => {
                    let mut p = collapse_slashes(canonical.path());
                    if !p.ends_with('/') {
                        p.push('/');
                    }
                    canonical.set_path(&p);
                    let arc_url = Arc::new(canonical);
                    let mut guard = write(&state.canonical_root_cache);
                    if guard.entry.as_ref().is_some_and(|(g, _)| *g == gen_id) {
                        guard.entry =
                            Some((gen_id, CanonicalRootEntry::Ready(Arc::clone(&arc_url))));
                    }
                    Ok(arc_url)
                }
                Err(err) => {
                    state.invalidate_canonical_root(Some(gen_id));
                    Err(err)
                }
            }
        })
        .boxed()
        .shared();
        cache.entry = Some((gen_id, CanonicalRootEntry::Pending(fut.clone())));
        (gen_id, CanonicalRootLookup::Pending(fut))
    }

    pub(super) fn handle_fs_error(&self, error: FsError, expected_gen: Option<u64>) -> FsError {
        if fs_error_status(Some(&error)).0 == 500 {
            self.invalidate_canonical_root(expected_gen);
            if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
                logger.error(&error.to_string());
            }
        }
        error
    }

    pub(super) fn check_dotfiles(&self, rel: &str) -> Option<ProbeOutcome> {
        if rel.is_empty() || !has_dotfile_segment(rel) {
            return None;
        }
        match self.config.dotfiles {
            DotfilesPolicy::Allow => None,
            DotfilesPolicy::Ignore => Some(ProbeOutcome::Excluded),
            DotfilesPolicy::Deny => Some(ProbeOutcome::Denied),
        }
    }

    pub(super) fn is_blocked_path(&self, rel: &str) -> bool {
        self.check_dotfiles(rel).is_some() || self.exclude.is_match(rel)
    }

    async fn verify_canonical_path(
        self: &Arc<Self>,
        url: &Url,
        canonical: &Url,
        canonical_root: &mut Arc<Url>,
        gen_id: u64,
        check_exclude: bool,
    ) -> Result<Option<ResolveOutcome>, FsError> {
        if !Self::is_within_root(canonical, canonical_root) {
            // Re-verify canonical root once in case root itself is a symlink whose target changed.
            self.invalidate_canonical_root(Some(gen_id));
            let (next_gen, next_root_lookup) = self.get_canonical_root();
            let next_res = match next_root_lookup {
                CanonicalRootLookup::Ready(r) => Ok(r),
                CanonicalRootLookup::Pending(fut) => fut.await,
            };
            *canonical_root = match next_res {
                Ok(r) => r,
                Err(err) => return Err(self.handle_fs_error(err, Some(next_gen))),
            };
            if !Self::is_within_root(canonical, canonical_root) {
                return Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url.clone()),
                    format!(
                        "canonical path {} escapes root {}",
                        canonical.as_str(),
                        canonical_root.as_str()
                    ),
                ));
            }
        }

        if check_exclude {
            let canonical_rel = self.relative_path(canonical, Some(canonical_root));
            match self.check_dotfiles(&canonical_rel) {
                Some(ProbeOutcome::Denied) => return Ok(Some(ResolveOutcome::Denied)),
                Some(ProbeOutcome::Excluded) => return Ok(Some(ResolveOutcome::Excluded)),
                _ => {}
            }
            if self.exclude.is_match(&canonical_rel) {
                return Ok(Some(ResolveOutcome::Excluded));
            }
        }

        Ok(None)
    }

    pub(super) async fn resolve_and_stat_target(
        self: &Arc<Self>,
        url: &Url,
        check_exclude: bool,
    ) -> Result<ResolveOutcome, FsError> {
        let (gen_id, root_lookup) = self.get_canonical_root();
        let (root_res, target_res) = match root_lookup {
            CanonicalRootLookup::Ready(r) => (
                Ok(r),
                self.fs
                    .resolve_and_stat(url.clone(), StatOptions::default())
                    .await,
            ),
            CanonicalRootLookup::Pending(root_fut) => {
                let target_fut = self
                    .fs
                    .resolve_and_stat(url.clone(), StatOptions::default());
                futures_util::future::join(root_fut, target_fut).await
            }
        };

        let mut canonical_root = match root_res {
            Ok(r) => r,
            Err(err) => {
                let fs_err = self.handle_fs_error(err, Some(gen_id));
                if url.as_str() == self.root.as_str() {
                    self.invalidate_canonical_root(Some(gen_id));
                }
                return Err(fs_err);
            }
        };

        let resolved = match target_res {
            Ok(r) => r,
            Err(err) => {
                if err.code == FsErrorCode::NotFound
                    && let Some(ref err_url) = err.url
                {
                    let mut canonical = err_url.clone();
                    let collapsed = collapse_slashes(canonical.path());
                    canonical.set_path(&collapsed);
                    if let Some(blocked) = self
                        .verify_canonical_path(
                            url,
                            &canonical,
                            &mut canonical_root,
                            gen_id,
                            check_exclude,
                        )
                        .await?
                    {
                        return Ok(blocked);
                    }
                }
                let fs_err = self.handle_fs_error(err, Some(gen_id));
                if url.as_str() == self.root.as_str() {
                    self.invalidate_canonical_root(Some(gen_id));
                }
                return Err(fs_err);
            }
        };

        let mut canonical = resolved.url;
        let collapsed = collapse_slashes(canonical.path());
        canonical.set_path(&collapsed);

        if let Some(blocked) = self
            .verify_canonical_path(url, &canonical, &mut canonical_root, gen_id, check_exclude)
            .await?
        {
            return Ok(blocked);
        }

        Ok(ResolveOutcome::Target {
            canonical,
            stats: resolved.stats,
        })
    }

    pub(super) async fn probe_candidate(
        self: &Arc<Self>,
        url: Url,
        check_exclude: bool,
    ) -> ProbeOutcome {
        if check_exclude {
            let rel = self.relative_path(&url, None);
            if let Some(outcome) = self.check_dotfiles(&rel) {
                return outcome;
            }
            if self.exclude.is_match(&rel) {
                return ProbeOutcome::Excluded;
            }
        }
        let (target, stats) = match self.resolve_and_stat_target(&url, check_exclude).await {
            Ok(ResolveOutcome::Target { canonical, stats }) => (canonical, stats),
            Ok(ResolveOutcome::Excluded) => return ProbeOutcome::Excluded,
            Ok(ResolveOutcome::Denied) => return ProbeOutcome::Denied,
            Err(err) => return ProbeOutcome::Error(err),
        };
        if stats.entry_type == EntryType::Directory {
            return ProbeOutcome::Error(FsError::new(
                FsErrorCode::IsADirectory,
                Some(target.clone()),
                format!("is a directory: {}", target.as_str()),
            ));
        }
        if stats.entry_type != EntryType::File {
            return ProbeOutcome::Error(FsError::new(
                FsErrorCode::InvalidPath,
                Some(target.clone()),
                format!("not a regular file: {}", target.as_str()),
            ));
        }
        ProbeOutcome::File {
            canonical: target,
            stats,
        }
    }

    pub(super) async fn probe_sidecar(
        self: &Arc<Self>,
        url: &Url,
        encoding: PrecompressedEncoding,
    ) -> SidecarSlot {
        let Ok(sibling_url) = Url::parse(&format!("{}{}", url.as_str(), encoding.extension()))
        else {
            return SidecarSlot::Missing;
        };
        let rel = self.relative_path(&sibling_url, None);
        if self.check_dotfiles(&rel).is_some() || self.exclude.is_match(&rel) {
            return SidecarSlot::Missing;
        }
        match self.resolve_and_stat_target(&sibling_url, true).await {
            Ok(ResolveOutcome::Target { canonical, stats })
                if stats.entry_type == EntryType::File =>
            {
                SidecarSlot::Present { canonical, stats }
            }
            _ => SidecarSlot::Missing,
        }
    }

    pub(super) async fn probe_precompressed(
        self: &Arc<Self>,
        url: &Url,
        base_stats: &Stats,
        req: &Request,
    ) -> Option<(Url, Stats, PrecompressedEncoding)> {
        let candidates = req.with_headers(|h| {
            h.get_cow("accept-encoding")
                .map(|header| parse_accept_encoding(&header))
        })?;
        if candidates.is_empty() {
            return None;
        }

        let now = Instant::now();
        let cached_entry = read(&self.sidecar_cache).get_valid(url.as_str(), base_stats, now);

        let mut to_probe: [Option<PrecompressedEncoding>; 2] = [None, None];
        let mut probe_len = 0usize;
        if let Some(ref entry) = cached_entry {
            for &enc in &candidates {
                if matches!(entry.slot(enc), SidecarSlot::Unknown) && probe_len < 2 {
                    to_probe[probe_len] = Some(enc);
                    probe_len += 1;
                }
            }
            if probe_len == 0 {
                for &enc in &candidates {
                    if let SidecarSlot::Present { canonical, stats } = entry.slot(enc) {
                        return Some((canonical.clone(), stats.clone(), enc));
                    }
                }
                return None;
            }
        } else {
            for &enc in candidates.iter().take(2) {
                to_probe[probe_len] = Some(enc);
                probe_len += 1;
            }
        }

        let mut probed: Vec<(PrecompressedEncoding, SidecarSlot)> = Vec::with_capacity(probe_len);
        match (to_probe[0], to_probe[1]) {
            (Some(e0), Some(e1)) => {
                let (s0, s1) = futures_util::future::join(
                    self.probe_sidecar(url, e0),
                    self.probe_sidecar(url, e1),
                )
                .await;
                probed.push((e0, s0));
                probed.push((e1, s1));
            }
            (Some(e0), None) => {
                let s0 = self.probe_sidecar(url, e0).await;
                probed.push((e0, s0));
            }
            _ => {}
        }

        let store_now = Instant::now();
        write(&self.sidecar_cache).upsert(url.as_str().to_owned(), base_stats, store_now, &probed);

        for &enc in &candidates {
            if let Some((_, SidecarSlot::Present { canonical, stats })) =
                probed.iter().find(|(e, _)| *e == enc)
            {
                return Some((canonical.clone(), stats.clone(), enc));
            }
            if let Some(ref entry) = cached_entry
                && let SidecarSlot::Present { canonical, stats } = entry.slot(enc)
            {
                return Some((canonical.clone(), stats.clone(), enc));
            }
        }
        None
    }

    pub(super) fn build_extension_candidates(&self, url: &Url) -> Vec<Url> {
        let mut candidates = Vec::with_capacity(1 + self.encoded_extensions.len());
        candidates.push(url.clone());
        for ext in &self.encoded_extensions {
            if let Ok(candidate) = Url::parse(&format!("{}{}", url.as_str(), ext)) {
                candidates.push(candidate);
            }
        }
        candidates
    }

    pub(super) async fn try_file(
        self: &Arc<Self>,
        url: Url,
        req: &Request,
        res: &Response,
        is_head: bool,
        include_spa_fallback: bool,
    ) -> TryFileResult {
        let mut candidates = self.build_extension_candidates(&url);
        let ext_count = candidates.len();
        let has_spa_probe = include_spa_fallback
            && self.spa_fallback_eligible
            && self
                .spa_fallback_location
                .as_ref()
                .is_some_and(|spa| !candidates.iter().any(|c| c.as_str() == spa.as_str()));
        if has_spa_probe {
            candidates.push(self.spa_fallback_location.clone().unwrap());
        }

        let tasks: Vec<_> = candidates
            .iter()
            .cloned()
            .map(|candidate| {
                let state = Arc::clone(self);
                move || {
                    Box::pin(async move { state.probe_candidate(candidate, true).await })
                        as BoxFuture<'static, ProbeOutcome>
                }
            })
            .collect();

        let outcomes = run_bounded(tasks, MAX_PROBE_CONCURRENCY, move |results| {
            let Some(base) = results.first().and_then(|o| o.as_ref()) else {
                return false;
            };
            if matches!(base, ProbeOutcome::File { .. } | ProbeOutcome::Denied) {
                return true;
            }
            if matches!(base, ProbeOutcome::Error(err) if err.code == FsErrorCode::IsADirectory) {
                return true;
            }
            for item in results.iter().take(ext_count).skip(1) {
                let Some(ext_outcome) = item.as_ref() else {
                    return false;
                };
                if matches!(ext_outcome, ProbeOutcome::File { .. }) {
                    return true;
                }
            }
            false
        })
        .await;

        let base_outcome = outcomes[0].clone().unwrap();
        let mut err_result: Option<FsError> = None;
        let mut excluded = false;

        match base_outcome {
            ProbeOutcome::Denied => {
                return TryFileResult {
                    response: None,
                    error: None,
                    excluded: true,
                    denied: true,
                    spa_fallback_outcome: None,
                };
            }
            ProbeOutcome::Excluded => excluded = true,
            ProbeOutcome::File { canonical, stats } => {
                match self
                    .serve_file(
                        &canonical,
                        &stats,
                        req,
                        res,
                        ReadOptions {
                            disposition: self.config.disposition,
                            head: is_head,
                            cache: true,
                            range: true,
                        },
                        None,
                    )
                    .await
                {
                    Ok(()) => {
                        return TryFileResult {
                            response: Some(()),
                            error: None,
                            excluded: false,
                            denied: false,
                            spa_fallback_outcome: None,
                        };
                    }
                    Err(err) => err_result = Some(err),
                }
            }
            ProbeOutcome::Error(err) => {
                if err.code == FsErrorCode::IsADirectory {
                    return TryFileResult {
                        response: None,
                        error: Some(err),
                        excluded: false,
                        denied: false,
                        spa_fallback_outcome: if has_spa_probe {
                            outcomes.get(ext_count).cloned().flatten()
                        } else {
                            None
                        },
                    };
                }
                err_result = Some(err);
            }
        }

        for (i, candidate) in candidates.iter().enumerate().take(ext_count).skip(1) {
            let ext_outcome = match outcomes.get(i).cloned().flatten() {
                Some(o) => o,
                None => self.probe_candidate(candidate.clone(), true).await,
            };
            if let ProbeOutcome::File { canonical, stats } = ext_outcome
                && self
                    .serve_file(
                        &canonical,
                        &stats,
                        req,
                        res,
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
                return TryFileResult {
                    response: Some(()),
                    error: None,
                    excluded: false,
                    denied: false,
                    spa_fallback_outcome: None,
                };
            }
        }

        TryFileResult {
            response: None,
            error: err_result,
            excluded,
            denied: false,
            spa_fallback_outcome: if has_spa_probe {
                outcomes.get(ext_count).cloned().flatten()
            } else {
                None
            },
        }
    }
}
