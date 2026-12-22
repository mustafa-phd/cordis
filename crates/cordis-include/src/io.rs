use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_core::integrity::{Blake3Hash, blake3_hash};
use cordis_core::lock::lock;
use cordis_fs::{AccessMode, FsErrorCode, PathInput, VersionedText, WriteOptions};
use cordis_spec::{ConfigValue, PathSegment, SpecHostBoundary as _, dump_json_array};
use futures_util::future::{join, join_all};

use crate::engine::LoadReconcileError;
use crate::error::IncludeError;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::host::{ValidatedWasmBatch, prevalidate_wasm_actions_async_with_profile};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::interpolate::interpolate_env_items;
use crate::interpolate::interpolate_env_map;
use crate::journal::{
    ChangeValue, Journal, apply_journal, apply_journal_with_ledger, merge_journal,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::journal::{flatten_ref, reconcile_ref};
use crate::overlay::{overlay_layers_to_patches, parse_overlay_yaml};
use crate::patch::{PatchOptions, apply_patches};
use crate::state::{ConfigFormat, Include, IncludeInner, IncludeState, compute_composite_digest};
use crate::tree::IncrementalOutcome;
use crate::yaml::{dump_yaml_array, parse_yaml_with_offsets};

pub(crate) fn interpolate_changes(
    changes: &[(String, ChangeValue)],
    env: &HashMap<String, String>,
) -> Result<Vec<(String, ChangeValue)>, LoadReconcileError> {
    let mut out = Vec::with_capacity(changes.len());
    let mut issues = Vec::new();
    for (key, value) in changes {
        match value {
            ChangeValue::Delete => out.push((key.clone(), ChangeValue::Delete)),
            ChangeValue::Set(val) => {
                let res = interpolate_env_map(val, env, &[PathSegment::Key(key.clone())]);
                issues.extend(res.issues);
                out.push((key.clone(), ChangeValue::Set(res.value)));
            }
        }
    }
    if !issues.is_empty() {
        return Err(LoadReconcileError::EnvInterpolation(issues));
    }
    Ok(out)
}

pub(crate) fn combine_patches(a: &[PatchOptions], b: &[PatchOptions]) -> Vec<PatchOptions> {
    let mut combined = Vec::with_capacity(a.len() + b.len());
    combined.extend_from_slice(a);
    combined.extend_from_slice(b);
    combined
}

fn is_cache_fresh(
    inner: &IncludeInner,
    composite: Blake3Hash,
    base: Blake3Hash,
    content: &str,
) -> bool {
    !inner.env_dirty
        && inner.cached_digest == Some(composite)
        && inner.cached_base_digest == Some(base)
        && inner.cached_content.as_deref() == Some(content)
}

fn validate_post_route_tree(
    inner: &mut IncludeInner,
    routed_data: &[ConfigValue],
    patches: &[PatchOptions],
) -> Result<(), IncludeError> {
    let mut candidate = apply_patches(routed_data, patches).data;
    if !inner.engine.journal().is_empty() {
        let _ = apply_journal(&mut candidate, inner.engine.journal(), |_, _| true);
    }
    inner.engine.interpolate_tree(&candidate)?;
    Ok(())
}

struct PatchSnapshot {
    overlay_patches: Vec<PatchOptions>,
    programmatic_patches: Vec<PatchOptions>,
    engine_patches: Vec<PatchOptions>,
}

struct PendingJournalGuard<'a> {
    state: &'a IncludeState,
    batch: Option<Journal>,
    patch_snapshot: Option<PatchSnapshot>,
}

impl<'a> PendingJournalGuard<'a> {
    fn new(state: &'a IncludeState, batch: Journal) -> Self {
        Self {
            state,
            batch: Some(batch),
            patch_snapshot: None,
        }
    }

    fn record_patch_snapshot(&mut self, inner: &IncludeInner) {
        self.patch_snapshot = Some(PatchSnapshot {
            overlay_patches: inner.overlay_patches.clone(),
            programmatic_patches: inner.programmatic_patches.clone(),
            engine_patches: inner.engine.patches().to_vec(),
        });
    }

    fn commit(&mut self) {
        self.batch = None;
        self.patch_snapshot = None;
    }
}

impl Drop for PendingJournalGuard<'_> {
    fn drop(&mut self) {
        let Some(mut batch) = self.batch.take() else {
            return;
        };
        let mut inner = lock(&self.state.inner);
        if let Some(s) = self.patch_snapshot.take() {
            inner.overlay_patches = s.overlay_patches;
            inner.programmatic_patches = s.programmatic_patches;
            inner.engine.set_patches(s.engine_patches);
        }
        for (id, record) in std::mem::take(inner.engine.journal_mut()).into_entries() {
            merge_journal(&mut batch, &id, record);
        }
        *inner.engine.journal_mut() = batch;
    }
}

impl Include {
    pub(crate) async fn read_initial(
        &self,
        initial: Option<Vec<ConfigValue>>,
    ) -> Result<(), IncludeError> {
        match self.read_and_reconcile().await {
            Ok(()) => Ok(()),
            Err(IncludeError::Fs(err)) if err.code == FsErrorCode::NotFound => {
                let Some(decls) = initial else {
                    return Err(IncludeError::NotFound(self.state.url.as_str().to_owned()));
                };
                let text = self.dump_declarations(&decls)?;
                self.write_atomic(&text, None, None, None).await?;
                self.read_and_reconcile().await
            }
            Err(err) => Err(err),
        }
    }

    #[doc(hidden)]
    pub async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
        let base_file = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?;
        let overlay_futs = self
            .state
            .overlay_urls
            .iter()
            .enumerate()
            .map(|(idx, u)| async move {
                let Some(url) = u else {
                    return Ok((idx, None));
                };
                match self
                    .state
                    .fs
                    .file(PathInput::from(url.clone()))?
                    .text(None)
                    .await
                {
                    Ok(text) => {
                        let digest = blake3_hash(text.as_bytes());
                        Ok((idx, Some((url.as_str().to_owned(), text, digest))))
                    }
                    Err(err) if err.code == FsErrorCode::NotFound => Ok((idx, None)),
                    Err(err) => Err(IncludeError::Fs(err)),
                }
            });
        let (base_res, overlay_results) =
            join(base_file.text_with_version(None), join_all(overlay_futs)).await;
        let VersionedText {
            text: content,
            version,
        } = base_res?;

        let base_digest = blake3_hash(content.as_bytes());
        let mut overlay_texts: [Option<(String, String)>; 3] = [None, None, None];
        let mut overlay_digests: [Option<Blake3Hash>; 3] = [None, None, None];
        for res in overlay_results {
            if let (idx, Some((name, text, digest))) = res? {
                overlay_digests[idx] = Some(digest);
                overlay_texts[idx] = Some((name, text));
            }
        }
        let composite_digest = compute_composite_digest(base_digest, &overlay_digests);

        {
            let mut inner = lock(&self.state.inner);
            inner.engine.journal().verify_head()?;
            if is_cache_fresh(&inner, composite_digest, base_digest, &content) {
                inner.cached_version = version;
                return Ok(());
            }
        }

        let (base_doc, base_offsets) = parse_yaml_with_offsets(&content);
        let base_valid =
            base_doc.errors.is_empty() && matches!(base_doc.value, ConfigValue::Array(_));
        let next_overlay_patches = if overlay_texts.iter().all(Option::is_none) {
            Vec::new()
        } else if base_valid && let ConfigValue::Array(base_items) = &base_doc.value {
            let mut parsed_layers = Vec::with_capacity(3);
            for (name, text) in overlay_texts.iter().flatten() {
                parsed_layers
                    .push(parse_overlay_yaml(name, text).map_err(LoadReconcileError::Yaml)?);
            }
            let slices: Vec<&[ConfigValue]> = parsed_layers.iter().map(Vec::as_slice).collect();
            overlay_layers_to_patches(base_items, &slices)
        } else {
            Vec::new()
        };

        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let prevalidated_wasm: Option<ValidatedWasmBatch> =
            if base_valid && let ConfigValue::Array(base_items) = &base_doc.value {
                let (
                    prev_eff,
                    prog_patches,
                    maybe_journal,
                    prev_base,
                    base_dir,
                    loader,
                    profile,
                    comps,
                    env,
                ) = {
                    let mut inner = lock(&self.state.inner);
                    inner.engine.journal().verify_head()?;
                    if is_cache_fresh(&inner, composite_digest, base_digest, &content) {
                        inner.cached_version = version;
                        return Ok(());
                    }
                    let has_j = !inner.engine.journal().is_empty();
                    (
                        inner.engine.effective_tree().to_vec(),
                        inner.programmatic_patches.clone(),
                        has_j.then(|| inner.engine.journal().clone()),
                        (inner.cached_content.is_some() && has_j)
                            .then(|| inner.engine.base_data().to_vec()),
                        inner.host.base_dir().map(std::path::Path::to_path_buf),
                        inner.host.wasm_loader().cloned(),
                        inner.host.wasm_profile(),
                        inner.host.components().clone(),
                        inner.engine.env_snapshot(),
                    )
                };
                let owned_candidate = if next_overlay_patches.is_empty()
                    && prog_patches.is_empty()
                    && maybe_journal.is_none()
                {
                    None
                } else {
                    let combined = combine_patches(&next_overlay_patches, &prog_patches);
                    let patch_res = apply_patches(base_items, &combined);
                    let mut tree = patch_res.data;
                    if let Some(mut next_j) = maybe_journal {
                        if let Some(prev_b) = prev_base {
                            let _ = reconcile_ref(
                                &mut next_j,
                                &flatten_ref(&prev_b),
                                &flatten_ref(base_items),
                                |id, key| patch_res.index.file_owned(id, key),
                            );
                        }
                        let _ = apply_journal(&mut tree, &next_j, |_, _| true);
                    }
                    Some(tree)
                };
                let slice = owned_candidate.as_deref().unwrap_or(base_items.as_slice());
                let (interp, issues) = interpolate_env_items(slice, env.as_ref(), &[]);
                if !issues.is_empty() {
                    return Err(LoadReconcileError::EnvInterpolation(issues).into());
                }
                let actions = cordis_spec::diff_group(&prev_eff, &interp);
                Some(
                    prevalidate_wasm_actions_async_with_profile(
                        &actions,
                        base_dir.as_deref(),
                        loader.as_ref(),
                        profile,
                        &comps,
                    )
                    .await
                    .map_err(LoadReconcileError::Host)?,
                )
            } else {
                None
            };

        let should_write_after = {
            let mut inner = lock(&self.state.inner);
            inner.engine.journal().verify_head()?;
            if is_cache_fresh(&inner, composite_digest, base_digest, &content) {
                inner.cached_version = version;
                return Ok(());
            }
            let prev_engine_patches = base_valid.then(|| {
                let prev = inner.engine.patches().to_vec();
                let combined = combine_patches(&next_overlay_patches, &inner.programmatic_patches);
                inner.engine.set_patches(combined);
                prev
            });

            let IncludeInner {
                engine,
                host,
                active_tree,
                cached_content,
                cached_base_digest,
                cached_overlay_digests,
                cached_digest,
                cached_version,
                env_dirty,
                ledger,
                overlay_patches,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            if let Some(batch) = prevalidated_wasm {
                host.set_prevalidated_wasm_batch(batch);
            }
            let res = engine.load_parsed_and_reconcile(&content, base_doc, base_offsets, host);
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            host.clear_prevalidated_wasm_batch();
            let res = match res {
                Ok(res) => res,
                Err(err) => {
                    if let Some(prev) = prev_engine_patches {
                        engine.set_patches(prev);
                    }
                    return Err(err.into());
                }
            };
            active_tree.rebuild(res.effective_tree);
            *cached_content = Some(content);
            *cached_base_digest = Some(base_digest);
            *cached_overlay_digests = overlay_digests;
            *cached_digest = Some(composite_digest);
            *cached_version = version;
            *env_dirty = false;
            *overlay_patches = next_overlay_patches;

            let mut layer_digests: Vec<(&str, Option<Blake3Hash>)> = Vec::with_capacity(4);
            layer_digests.push((self.state.url.as_str(), Some(base_digest)));
            for (idx, maybe_url) in self.state.overlay_urls.iter().enumerate() {
                if let Some(u) = maybe_url {
                    layer_digests.push((u.as_str(), overlay_digests[idx]));
                }
            }
            let _ = ledger.append_postcard(
                "include.reconcile",
                &(self.state.url.as_str(), composite_digest, layer_digests),
            );
            conflicts.extend(res.conflicts);
            warnings.extend(res.warnings);
            warnings.extend(host.take_warnings());
            !engine.journal().is_empty()
        };

        if should_write_after {
            self.state.dirty_write.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    pub(crate) fn finish_incremental_locked(
        inner: &mut IncludeInner,
        outcome: IncrementalOutcome,
    ) -> Result<(), IncludeError> {
        match outcome {
            IncrementalOutcome::Applied { actions, warnings } => {
                inner.warnings.extend(warnings);
                if !actions.is_empty()
                    && let Err(err) = inner.host.apply_group_actions(&actions)
                {
                    inner
                        .active_tree
                        .rebuild(Arc::new(inner.host.group().config()));
                    return Err(err.into());
                }
                Ok(())
            }
            IncrementalOutcome::Fallback => Self::rebuild_in_memory_locked(inner),
        }
    }

    pub(crate) fn rebuild_in_memory_locked(inner: &mut IncludeInner) -> Result<(), IncludeError> {
        let patch_res = apply_patches(inner.engine.base_data(), inner.engine.patches());
        inner.warnings.extend(patch_res.warnings);
        let mut next_tree = patch_res.data;
        inner.warnings.extend(apply_journal_with_ledger(
            &mut next_tree,
            inner.engine.journal_mut(),
            |_, _| true,
        )?);
        let next_tree = inner.engine.interpolate_tree(&next_tree)?;
        let actions = cordis_spec::diff_group(&inner.host.group().config(), &next_tree);
        if !actions.is_empty()
            && let Err(err) = inner.host.apply_group_actions(&actions)
        {
            inner
                .active_tree
                .rebuild(Arc::new(inner.host.group().config()));
            return Err(err.into());
        }
        inner.active_tree.rebuild(Arc::new(next_tree));
        Ok(())
    }

    pub(crate) async fn write_pending_journal(&self) -> Result<(), IncludeError> {
        let (expected, expected_base_digest, expected_version) = {
            let inner = lock(&self.state.inner);
            if inner.engine.journal().is_empty() {
                return Ok(());
            }
            inner.engine.journal().verify_head()?;
            (
                inner.cached_content.clone(),
                inner.cached_base_digest,
                inner.cached_version.clone(),
            )
        };
        let Some(expected) = expected else {
            return Ok(());
        };

        let (batch, routed_data, routed_patches, patched, unchanged) = {
            let mut inner = lock(&self.state.inner);
            let route = inner.engine.route_pending_journal();
            let unchanged = route.data.as_slice() == inner.engine.base_data();
            inner.warnings.extend(route.warnings);
            let batch = std::mem::take(inner.engine.journal_mut());
            (batch, route.data, route.patches, route.patched, unchanged)
        };
        let mut journal_guard = PendingJournalGuard::new(&self.state, batch);

        if unchanged {
            if patched {
                let mut inner = lock(&self.state.inner);
                validate_post_route_tree(&mut inner, &routed_data, &routed_patches)?;
                journal_guard.record_patch_snapshot(&inner);
                let split_at = inner.overlay_patches.len().min(routed_patches.len());
                inner.overlay_patches = routed_patches[..split_at].to_vec();
                inner.programmatic_patches = routed_patches[split_at..].to_vec();
                inner.engine.set_patches(routed_patches);
                if inner.cached_content.is_some() {
                    let IncludeInner {
                        engine,
                        host,
                        active_tree,
                        conflicts,
                        warnings,
                        ..
                    } = &mut *inner;
                    let res = engine.reapply_patches_and_reconcile(host)?;
                    active_tree.rebuild(res.effective_tree);
                    conflicts.extend(res.conflicts);
                    warnings.extend(res.warnings);
                }
            }
            journal_guard.commit();
            return Ok(());
        }

        {
            let mut inner = lock(&self.state.inner);
            let eff_patches = if patched {
                routed_patches.clone()
            } else {
                inner.engine.patches().to_vec()
            };
            validate_post_route_tree(&mut inner, &routed_data, &eff_patches)?;
        }

        let text = self.dump_declarations(&routed_data)?;
        if let Err(err) = self
            .state
            .fs
            .access(PathInput::from(self.state.url.clone()), AccessMode::Write)
            .await
        {
            return if err.code == FsErrorCode::NotFound {
                Ok(())
            } else {
                Err(IncludeError::Fs(err))
            };
        }

        match self
            .write_atomic(
                &text,
                Some(&expected),
                expected_base_digest,
                expected_version.as_deref(),
            )
            .await
        {
            Ok(written_version) => {
                journal_guard.commit();
                let written_base_digest = blake3_hash(text.as_bytes());
                let mut inner = lock(&self.state.inner);
                let written_composite_digest =
                    compute_composite_digest(written_base_digest, &inner.cached_overlay_digests);
                let IncludeInner {
                    engine,
                    host,
                    active_tree,
                    cached_content,
                    cached_base_digest,
                    cached_digest,
                    cached_version,
                    ledger,
                    overlay_patches,
                    programmatic_patches,
                    warnings,
                    ..
                } = &mut *inner;
                let res = match engine.commit_direct(
                    routed_data,
                    patched.then_some(routed_patches),
                    text.clone(),
                    host,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        active_tree.rebuild(Arc::new(host.group().config()));
                        drop(inner);
                        self.state.dirty_read.store(true, Ordering::SeqCst);
                        return Err(err.into());
                    }
                };
                if patched {
                    let next_patches = engine.patches();
                    let split_at = overlay_patches.len().min(next_patches.len());
                    *overlay_patches = next_patches[..split_at].to_vec();
                    *programmatic_patches = next_patches[split_at..].to_vec();
                }
                active_tree.rebuild(res.effective_tree);
                *cached_content = Some(text);
                *cached_base_digest = Some(written_base_digest);
                *cached_digest = Some(written_composite_digest);
                *cached_version = written_version;
                let _ = ledger.append_postcard(
                    "include.write",
                    &(
                        self.state.url.as_str(),
                        written_base_digest,
                        written_composite_digest,
                    ),
                );
                warnings.extend(res.warnings);
                warnings.extend(host.take_warnings());
                Ok(())
            }
            Err(IncludeError::Fs(err)) if err.code == FsErrorCode::NotFound => Ok(()),
            Err(IncludeError::StaleWrite) => {
                self.state.stale_retries.fetch_add(1, Ordering::SeqCst);
                self.state.dirty_read.store(true, Ordering::SeqCst);
                self.state.dirty_write.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn write_atomic(
        &self,
        text: &str,
        expected_content: Option<&str>,
        expected_digest: Option<Blake3Hash>,
        expected_version: Option<&str>,
    ) -> Result<Option<String>, IncludeError> {
        let file = self
            .state
            .fs
            .file(PathInput::from(self.state.url.clone()))?;
        if let Some(version) = expected_version {
            match file
                .write(
                    text,
                    WriteOptions {
                        atomic: true,
                        if_match: Some(version.to_owned()),
                        ..WriteOptions::default()
                    },
                )
                .await
            {
                Ok(res) => return Ok(res.version),
                Err(err) if err.code == FsErrorCode::VersionMismatch => {
                    return Err(IncludeError::StaleWrite);
                }
                Err(err) if err.code == FsErrorCode::NotSupported => {}
                Err(err) => return Err(IncludeError::Fs(err)),
            }
        }
        if expected_digest.is_some() || expected_content.is_some() {
            let current = file.text(None).await?;
            let changed = match (expected_digest, expected_content) {
                (Some(d), _) => blake3_hash(current.as_bytes()) != d,
                (None, Some(e)) => current != e,
                (None, None) => false,
            };
            if changed {
                return Err(IncludeError::StaleWrite);
            }
        }
        file.write(
            text,
            WriteOptions {
                atomic: true,
                ..WriteOptions::default()
            },
        )
        .await
        .map(|res| res.version)
        .map_err(|err| {
            if err.code == FsErrorCode::VersionMismatch {
                IncludeError::StaleWrite
            } else {
                IncludeError::Fs(err)
            }
        })
    }

    fn dump_declarations(&self, data: &[ConfigValue]) -> Result<String, IncludeError> {
        match self.state.format {
            ConfigFormat::Yaml => Ok(dump_yaml_array(data)),
            ConfigFormat::Json => {
                let mut s = dump_json_array(data);
                s.push('\n');
                Ok(s)
            }
        }
    }
}
