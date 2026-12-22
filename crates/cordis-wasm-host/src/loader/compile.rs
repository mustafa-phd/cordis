use super::cache::{
    CompiledWasmPlugin, InFlightCompileGuard, InFlightCompileReceiver, InFlightCompileSender,
};
use super::helpers::{
    default_plugin_name_from_path, extract_manifest_signer_key_id, hash_bytes_async,
    map_sidecar_read_error, read_file_bounded, read_file_bounded_async, record_wasm_ledger_event,
    resolve_manifest_plugin_name, sha256_bytes, validate_wasm_component_header,
    validate_wasm_file_path, verify_manifest_integrity_with_digest,
};
use super::runtime::WasmPluginLoader;
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{PluginPre, VersionedPluginPre, WasmStoreState, v2};
use crate::manifest::{WasmPluginManifest, format_sha256_hex, parse_blake3_hex, parse_sha256_hex};
use crate::signature::{
    VerifiedWasmArtifact, WasmSignatureEnvelope, WasmTrustPolicy,
    verify_manifest_ml_dsa_65_signature_with_digest,
};
use cordis_core::integrity::constant_time_eq_32;
use cordis_core::{Blake3Hash, blake3_hash};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::watch;
use wasmtime::component::{Component as WasmComponent, Linker};

fn has_wasm_sig_suffix(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(".wasm.sig"))
}

fn instantiate_versioned_plugin_pre(
    linker_v1: &Linker<WasmStoreState>,
    linker_v2: &Linker<WasmStoreState>,
    component: &WasmComponent,
) -> Result<VersionedPluginPre, wasmtime::Error> {
    if component
        .get_export_index(None, "cordis:plugin/lifecycle@0.2.0")
        .is_some()
    {
        let instance_pre = linker_v2.instantiate_pre(component).map_err(|err| {
            wasmtime::Error::msg(format!(
                "ABI mismatch: cordis:plugin@0.2.0 component failed to link against 0.2.0-only host imports (ensure no 0.1.0 cordis:plugin/* imports are used): {err}"
            ))
        })?;
        Ok(VersionedPluginPre::V0_2_0(v2::PluginPre::new(
            instance_pre,
        )?))
    } else {
        let instance_pre = linker_v1.instantiate_pre(component).map_err(|err| {
            wasmtime::Error::msg(format!(
                "ABI mismatch: cordis:plugin@0.1.0 component failed to link against 0.1.0-only host imports: {err}"
            ))
        })?;
        Ok(VersionedPluginPre::V0_1_0(PluginPre::new(instance_pre)?))
    }
}

impl WasmPluginLoader {
    /// Compiles and pre-links a `.wasm` binary (or `.wat` component text in tests) into a
    /// [`CompiledWasmPlugin`], reusing any previously compiled `PluginPre` matching the same
    /// BLAKE3 content hash in O(1).
    ///
    /// Rejects unsigned bytes under [`WasmTrustPolicy::Strict`] (use
    /// [`WasmPluginLoader::compile_signed_bytes`] or opt into [`WasmTrustPolicy::AllowUnsigned`]).
    pub fn compile_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let digest = blake3_hash(bytes);
        if self.trust_policy == WasmTrustPolicy::Strict {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        self.compile_verified_bytes_inner(name, bytes, digest, None)
    }

    /// Verifies a detached [`WasmSignatureEnvelope`] against this loader's O(1) [`WasmTrustStore`]
    /// and compiles `bytes` into a [`CompiledWasmPlugin`].
    pub fn compile_signed_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
        envelope: &WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let digest = blake3_hash(bytes);
        self.compile_signed_bytes_with_digest(name, bytes, digest, envelope)
    }

    fn compile_signed_bytes_with_digest(
        &self,
        name: String,
        bytes: &[u8],
        digest: Blake3Hash,
        envelope: &WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let verified =
            match self
                .trust_store
                .verify_envelope_with_digest(digest, envelope, Some(&name))
            {
                Ok(v) => v,
                Err(err) => {
                    self.record_ledger_event("wasm.rejected", &name, digest, Some(envelope.key_id));
                    return Err(err);
                }
            };
        self.compile_verified_bytes_inner(name, bytes, verified.digest, verified.signer_key_id)
    }

    /// Async version of [`WasmPluginLoader::compile_signed_bytes`] that offloads both
    /// BLAKE3 hashing / ML-DSA-65 verification and Cranelift JIT compilation onto Tokio's
    /// blocking pool so async executor threads never stall.
    pub async fn compile_signed_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
        envelope: WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let trust_store = Arc::clone(&self.trust_store);
        let key_id = envelope.key_id;
        let expected_name = name.clone();
        let (bytes, digest, verified_res) = tokio::task::spawn_blocking(move || {
            let digest = blake3_hash(&bytes);
            let res =
                trust_store.verify_envelope_with_digest(digest, &envelope, Some(&expected_name));
            (bytes, digest, res)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let verified = match verified_res {
            Ok(v) => v,
            Err(err) => {
                self.record_ledger_event("wasm.rejected", &name, digest, Some(key_id));
                return Err(err);
            }
        };
        self.compile_verified_bytes_async_inner(
            name,
            bytes,
            verified.digest,
            verified.signer_key_id,
        )
        .await
    }

    fn compile_verified_bytes_inner(
        &self,
        name: String,
        bytes: &[u8],
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        if let Some(cached) = self.lock_cache().get(&digest) {
            return Ok(CompiledWasmPlugin {
                name,
                digest,
                signer_key_id,
                plugin_pre: cached.plugin_pre,
                guest_schema: cached.guest_schema,
            });
        }
        validate_wasm_component_header(None, bytes).map_err(|err| {
            err.with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let component = WasmComponent::new(&self.engine, bytes).map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let plugin_pre =
            instantiate_versioned_plugin_pre(&self.linker_v1, &self.linker_v2, &component)
                .map_err(|err| {
                    WasmHostError::from(err)
                        .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
                })?;
        let cached = self.lock_cache().insert(digest, Arc::new(plugin_pre));
        Ok(CompiledWasmPlugin {
            name,
            digest,
            signer_key_id,
            plugin_pre: cached.plugin_pre,
            guest_schema: cached.guest_schema,
        })
    }

    /// Async version of [`WasmPluginLoader::compile_bytes`] that offloads BLAKE3 hashing,
    /// checks the content-addressed component cache, deduplicates concurrent cold compiles,
    /// and offloads Cranelift JIT compilation and WIT pre-linking onto Tokio's blocking pool.
    ///
    /// Rejects unsigned bytes under [`WasmTrustPolicy::Strict`].
    pub async fn compile_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        if self.trust_policy == WasmTrustPolicy::Strict {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }

    async fn verify_envelope_with_digest_async(
        &self,
        name: &str,
        digest: Blake3Hash,
        envelope: WasmSignatureEnvelope,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        let trust_store = Arc::clone(&self.trust_store);
        let key_id = envelope.key_id;
        let expected_name = name.to_owned();
        let verified_res = tokio::task::spawn_blocking(move || {
            trust_store.verify_envelope_with_digest(digest, &envelope, Some(&expected_name))
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        match verified_res {
            Ok(v) => Ok(v),
            Err(err) => {
                self.record_ledger_event("wasm.rejected", name, digest, Some(key_id));
                Err(err)
            }
        }
    }

    async fn compile_verified_bytes_async_inner(
        &self,
        name: String,
        bytes: Vec<u8>,
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        if let Some(cached) = self.lock_cache().get(&digest) {
            return Ok(CompiledWasmPlugin {
                name,
                digest,
                signer_key_id,
                plugin_pre: cached.plugin_pre,
                guest_schema: cached.guest_schema,
            });
        }
        validate_wasm_component_header(None, &bytes).map_err(|err| {
            err.with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;

        loop {
            let mut waiter_rx: Option<InFlightCompileReceiver> = None;
            let mut leader_tx: Option<InFlightCompileSender> = None;

            {
                let mut in_flight = self.lock_in_flight();
                if let Some(existing_tx) = in_flight.get(&digest) {
                    waiter_rx = Some(existing_tx.subscribe());
                } else if let Some(cached) = self.lock_cache().get(&digest) {
                    return Ok(CompiledWasmPlugin {
                        name,
                        digest,
                        signer_key_id,
                        plugin_pre: cached.plugin_pre,
                        guest_schema: cached.guest_schema,
                    });
                } else {
                    let (tx, _rx) = watch::channel(None);
                    in_flight.insert(digest, tx.clone());
                    leader_tx = Some(tx);
                }
            }

            if let Some(mut rx) = waiter_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => match guard.as_ref().expect("watch value present") {
                        Ok(cached) => {
                            return Ok(CompiledWasmPlugin {
                                name,
                                digest,
                                signer_key_id,
                                plugin_pre: Arc::clone(&cached.plugin_pre),
                                guest_schema: Arc::clone(&cached.guest_schema),
                            });
                        }
                        Err(message) => {
                            return Err(WasmHostError::InvalidArtifact {
                                message: message.clone(),
                            }
                            .with_context(WasmErrorContext::new(
                                &name,
                                WasmLifecycleStage::Compile,
                            )));
                        }
                    },
                    // Leading caller was cancelled before completing; retry cleanly.
                    Err(_) => continue,
                }
            }

            let tx = leader_tx.expect("either waiter or leader");
            let mut guard = InFlightCompileGuard {
                map: Arc::clone(&self.in_flight),
                digest,
                tx: tx.clone(),
                active: true,
            };

            self.compile_count.fetch_add(1, Ordering::Release);

            let engine = self.engine.clone();
            let linker_v1 = Arc::clone(&self.linker_v1);
            let linker_v2 = Arc::clone(&self.linker_v2);
            let compile_result = tokio::task::spawn_blocking(move || {
                let component = WasmComponent::new(&engine, &bytes)?;
                instantiate_versioned_plugin_pre(&linker_v1, &linker_v2, &component)
            })
            .await
            .map_err(|err| {
                WasmHostError::from(err)
                    .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
            })
            .and_then(|res| {
                res.map_err(|err| {
                    WasmHostError::from(err)
                        .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
                })
            });

            match compile_result {
                Ok(plugin_pre) => {
                    let cached = self.lock_cache().insert(digest, Arc::new(plugin_pre));
                    {
                        let mut in_flight = self.lock_in_flight();
                        if in_flight
                            .get(&digest)
                            .is_some_and(|existing| existing.same_channel(&tx))
                        {
                            in_flight.remove(&digest);
                        }
                    }
                    guard.disarm();
                    let _ = tx.send(Some(Ok(cached.clone())));
                    return Ok(CompiledWasmPlugin {
                        name,
                        digest,
                        signer_key_id,
                        plugin_pre: cached.plugin_pre,
                        guest_schema: cached.guest_schema,
                    });
                }
                Err(err) => {
                    let err_msg = err.to_string();
                    {
                        let mut in_flight = self.lock_in_flight();
                        if in_flight
                            .get(&digest)
                            .is_some_and(|existing| existing.same_channel(&tx))
                        {
                            in_flight.remove(&digest);
                        }
                    }
                    guard.disarm();
                    let _ = tx.send(Some(Err(err_msg)));
                    return Err(err);
                }
            }
        }
    }

    fn load_sidecar_envelope(
        &self,
        path: &Path,
        name: &str,
        bytes: &[u8],
        digest: Option<Blake3Hash>,
    ) -> Result<WasmSignatureEnvelope, WasmHostError> {
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
        let confined_sig_path =
            self.resolve_confined_sidecar_path(&sig_path)
                .inspect_err(|_| {
                    let digest = digest.unwrap_or_else(|| blake3_hash(bytes));
                    self.record_ledger_event("wasm.rejected", name, digest, None);
                })?;
        let sig_bytes = read_file_bounded(&confined_sig_path, self.limits.max_signature_bytes)
            .map_err(|err| {
                let digest = digest.unwrap_or_else(|| blake3_hash(bytes));
                self.record_ledger_event("wasm.rejected", name, digest, None);
                match err {
                    WasmHostError::Io { path, source } => map_sidecar_read_error(path, source),
                    other => other,
                }
            })?;
        WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| {
            let digest = digest.unwrap_or_else(|| blake3_hash(bytes));
            self.record_ledger_event("wasm.rejected", name, digest, None);
        })
    }

    async fn load_sidecar_envelope_async(
        &self,
        path: &Path,
        name: &str,
        bytes: Vec<u8>,
        digest: Option<Blake3Hash>,
    ) -> Result<(Vec<u8>, WasmSignatureEnvelope), WasmHostError> {
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
        let confined_sig_path = match self.resolve_confined_sidecar_path_async(&sig_path).await {
            Ok(confined_sig_path) => confined_sig_path,
            Err(err) => {
                let digest = match digest {
                    Some(digest) => digest,
                    None => hash_bytes_async(name, bytes).await?.1,
                };
                self.record_ledger_event("wasm.rejected", name, digest, None);
                return Err(err);
            }
        };
        let sig_bytes = match read_file_bounded_async(
            &confined_sig_path,
            self.limits.max_signature_bytes,
        )
        .await
        {
            Ok(sig_bytes) => sig_bytes,
            Err(err) => {
                let digest = match digest {
                    Some(digest) => digest,
                    None => hash_bytes_async(name, bytes).await?.1,
                };
                self.record_ledger_event("wasm.rejected", name, digest, None);
                return Err(match err {
                    WasmHostError::Io { path, source } => map_sidecar_read_error(path, source),
                    other => other,
                });
            }
        };
        match WasmSignatureEnvelope::from_postcard(&sig_bytes) {
            Ok(envelope) => Ok((bytes, envelope)),
            Err(err) => {
                let digest = match digest {
                    Some(digest) => digest,
                    None => hash_bytes_async(name, bytes).await?.1,
                };
                self.record_ledger_event("wasm.rejected", name, digest, None);
                Err(err)
            }
        }
    }

    fn verify_manifest_integrity_sync(
        &self,
        manifest: &WasmPluginManifest,
        bytes: &[u8],
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        verify_manifest_integrity_with_digest(
            manifest,
            bytes,
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.ledger.as_ref(),
        )
    }

    async fn verify_manifest_integrity_async(
        &self,
        name: &str,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
    ) -> Result<(Vec<u8>, VerifiedWasmArtifact), WasmHostError> {
        let manifest_owned = manifest.clone();
        let signature_verifier = self.signature_verifier.clone();
        let trust_store = Arc::clone(&self.trust_store);
        let ledger = Arc::clone(&self.ledger);
        let (bytes, verify_res) = tokio::task::spawn_blocking(move || {
            let res = verify_manifest_integrity_with_digest(
                &manifest_owned,
                &bytes,
                signature_verifier.as_ref(),
                trust_store.as_ref(),
                ledger.as_ref(),
            );
            (bytes, res)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        let verified = verify_res?;
        Ok((bytes, verified))
    }

    fn prepare_manifest_bytes(
        &self,
        manifest: &WasmPluginManifest,
        name: &str,
        verified: VerifiedWasmArtifact,
    ) -> Result<Option<Blake3Hash>, WasmHostError> {
        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            self.record_ledger_event("wasm.rejected", name, verified.digest, None);
            return Err(WasmHostError::UnsignedPluginRejected {
                plugin_name: name.to_owned(),
            });
        }
        Ok(verified.signer_key_id)
    }

    fn canonical_module_root_sync(&self, root: &Path) -> Result<PathBuf, WasmHostError> {
        if let Some(cached) = self.canonical_module_root.get() {
            return Ok(cached.clone());
        }
        let canonical = std::fs::canonicalize(root).map_err(|err| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module root {}: {err}",
                root.display()
            ))
        })?;
        Ok(self.canonical_module_root.get_or_init(|| canonical).clone())
    }

    async fn canonical_module_root_async(&self, root: &Path) -> Result<PathBuf, WasmHostError> {
        if let Some(cached) = self.canonical_module_root.get() {
            return Ok(cached.clone());
        }
        let canonical = tokio::fs::canonicalize(root).await.map_err(|err| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module root {}: {err}",
                root.display()
            ))
        })?;
        Ok(self.canonical_module_root.get_or_init(|| canonical).clone())
    }

    fn resolve_confined_file_path(&self, path: &Path) -> Result<PathBuf, WasmHostError> {
        validate_wasm_file_path(path)?;
        let Some(ref root) = self.module_root else {
            return Ok(path.to_path_buf());
        };
        let canonical_root = self.canonical_module_root_sync(root)?;
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            canonical_root.join(path)
        };
        let canonical_target = std::fs::canonicalize(&candidate).map_err(|err| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module path {} within module root {}: {err}",
                path.display(),
                canonical_root.display()
            ))
        })?;
        if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm module path {} resolves to {} which escapes configured module root {}",
                path.display(),
                canonical_target.display(),
                canonical_root.display()
            )));
        }
        validate_wasm_file_path(&canonical_target)?;
        Ok(canonical_target)
    }

    async fn resolve_confined_file_path_async(
        &self,
        path: &Path,
    ) -> Result<PathBuf, WasmHostError> {
        validate_wasm_file_path(path)?;
        let Some(ref root) = self.module_root else {
            return Ok(path.to_path_buf());
        };
        let canonical_root = self.canonical_module_root_async(root).await?;
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            canonical_root.join(path)
        };
        let canonical_target = tokio::fs::canonicalize(&candidate).await.map_err(|err| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module path {} within module root {}: {err}",
                path.display(),
                canonical_root.display()
            ))
        })?;
        if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm module path {} resolves to {} which escapes configured module root {}",
                path.display(),
                canonical_target.display(),
                canonical_root.display()
            )));
        }
        validate_wasm_file_path(&canonical_target)?;
        Ok(canonical_target)
    }

    fn resolve_confined_sidecar_path(&self, sig_path: &Path) -> Result<PathBuf, WasmHostError> {
        if !has_wasm_sig_suffix(sig_path) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} lacks required .wasm.sig suffix",
                sig_path.display()
            )));
        }
        let Some(ref root) = self.module_root else {
            return Ok(sig_path.to_path_buf());
        };
        let canonical_root = self.canonical_module_root_sync(root)?;
        let candidate = if sig_path.is_absolute() {
            sig_path.to_path_buf()
        } else {
            canonical_root.join(sig_path)
        };
        let canonical_target = match std::fs::canonicalize(&candidate) {
            Ok(target) => target,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(&candidate)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm signature path {} within module root {}: {err}",
                        sig_path.display(),
                        canonical_root.display()
                    )));
                }
                return Err(WasmHostError::MissingSignature {
                    path: sig_path.to_path_buf(),
                });
            }
            Err(err) => {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm signature path {} within module root {}: {err}",
                    sig_path.display(),
                    canonical_root.display()
                )));
            }
        };
        if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which escapes configured module root {}",
                sig_path.display(),
                canonical_target.display(),
                canonical_root.display()
            )));
        }
        if !has_wasm_sig_suffix(&canonical_target) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which lacks required .wasm.sig suffix",
                sig_path.display(),
                canonical_target.display()
            )));
        }
        Ok(canonical_target)
    }

    async fn resolve_confined_sidecar_path_async(
        &self,
        sig_path: &Path,
    ) -> Result<PathBuf, WasmHostError> {
        if !has_wasm_sig_suffix(sig_path) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} lacks required .wasm.sig suffix",
                sig_path.display()
            )));
        }
        let Some(ref root) = self.module_root else {
            return Ok(sig_path.to_path_buf());
        };
        let canonical_root = self.canonical_module_root_async(root).await?;
        let candidate = if sig_path.is_absolute() {
            sig_path.to_path_buf()
        } else {
            canonical_root.join(sig_path)
        };
        let canonical_target = match tokio::fs::canonicalize(&candidate).await {
            Ok(target) => target,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if tokio::fs::symlink_metadata(&candidate)
                    .await
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm signature path {} within module root {}: {err}",
                        sig_path.display(),
                        canonical_root.display()
                    )));
                }
                return Err(WasmHostError::MissingSignature {
                    path: sig_path.to_path_buf(),
                });
            }
            Err(err) => {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm signature path {} within module root {}: {err}",
                    sig_path.display(),
                    canonical_root.display()
                )));
            }
        };
        if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which escapes configured module root {}",
                sig_path.display(),
                canonical_target.display(),
                canonical_root.display()
            )));
        }
        if !has_wasm_sig_suffix(&canonical_target) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which lacks required .wasm.sig suffix",
                sig_path.display(),
                canonical_target.display()
            )));
        }
        Ok(canonical_target)
    }

    /// Reads, verifies (under [`WasmTrustPolicy::Strict`]), and compiles a `.wasm` plugin
    /// artifact from disk.
    ///
    /// Rejects native addons (`.node`, `.so`, `.dylib`, `.dll`), non-`.wasm` files, paths
    /// escaping any configured [`WasmPluginLoader::module_root`], and missing/invalid/untrusted
    /// `.wasm.sig` detached ML-DSA-65 signatures before Wasmtime touches the bytes.
    pub fn compile_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_file_path(path.as_ref())?;

        let bytes = read_file_bounded(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;

        let name = default_plugin_name_from_path(&path);

        if self.trust_policy == WasmTrustPolicy::Strict {
            let envelope = self.load_sidecar_envelope(&path, &name, &bytes, None)?;
            return self.compile_signed_bytes(name, &bytes, &envelope);
        }

        let digest = blake3_hash(&bytes);
        self.compile_verified_bytes_inner(name, &bytes, digest, None)
    }

    /// Async version of [`WasmPluginLoader::compile_file`] using `tokio::fs` and offloading
    /// ML-DSA-65 signature verification onto Tokio's blocking pool.
    pub async fn compile_file_async(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_file_path_async(path.as_ref()).await?;

        let bytes = read_file_bounded_async(&path, self.limits.max_wasm_module_bytes).await?;
        validate_wasm_component_header(Some(&path), &bytes)?;

        let name = default_plugin_name_from_path(&path);

        if self.trust_policy == WasmTrustPolicy::Strict {
            let (bytes, envelope) = self
                .load_sidecar_envelope_async(&path, &name, bytes, None)
                .await?;
            return self.compile_signed_bytes_async(name, bytes, envelope).await;
        }

        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }

    /// Verifies `manifest` integrity pins (BLAKE3, SHA-256, and optional post-quantum signature)
    /// and enforces [`WasmTrustPolicy`] before compiling raw `.wasm` bytes into a
    /// [`CompiledWasmPlugin`].
    pub fn compile_bytes_with_manifest(
        &self,
        manifest: &WasmPluginManifest,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let verified = self.verify_manifest_integrity_sync(manifest, bytes)?;
        let name = resolve_manifest_plugin_name(manifest, None);
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
        self.compile_verified_bytes_inner(name, bytes, verified.digest, signer_key_id)
    }

    /// Async version of [`WasmPluginLoader::compile_bytes_with_manifest`] that offloads
    /// single-pass BLAKE3 hashing, optional SHA-256 / signature verification, and Cranelift
    /// compilation onto Tokio's blocking pool.
    pub async fn compile_bytes_with_manifest_async(
        &self,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = resolve_manifest_plugin_name(manifest, None);
        let (bytes, verified) = self
            .verify_manifest_integrity_async(&name, manifest, bytes)
            .await?;
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
        self.compile_verified_bytes_async_inner(name, bytes, verified.digest, signer_key_id)
            .await
    }

    /// Reads a `.wasm` file from disk, verifies `manifest` integrity pins and detached
    /// `.wasm.sig` (under [`WasmTrustPolicy::Strict`]) BEFORE compiling, and compiles it into a
    /// [`CompiledWasmPlugin`].
    pub fn compile_file_with_manifest(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_file_path(path.as_ref())?;

        let bytes = read_file_bounded(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;

        let verified = self.verify_manifest_integrity_sync(manifest, &bytes)?;
        let name = resolve_manifest_plugin_name(manifest, Some(&path));

        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            let envelope =
                self.load_sidecar_envelope(&path, &name, &bytes, Some(verified.digest))?;
            return self.compile_signed_bytes_with_digest(name, &bytes, verified.digest, &envelope);
        }

        self.compile_verified_bytes_inner(name, &bytes, verified.digest, verified.signer_key_id)
    }

    /// Reads a `.wasm` file from disk, validates its WebAssembly magic header, and computes its
    /// BLAKE3 digest once on Tokio's blocking pool.
    async fn read_and_hash_wasm_file_async(
        &self,
        path: &Path,
        manifest: &WasmPluginManifest,
    ) -> Result<(PathBuf, String, Vec<u8>, Blake3Hash), WasmHostError> {
        let path = self.resolve_confined_file_path_async(path).await?;
        let bytes = read_file_bounded_async(&path, self.limits.max_wasm_module_bytes).await?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = resolve_manifest_plugin_name(manifest, Some(&path));
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        Ok((path, name, bytes, digest))
    }

    /// Verifies `manifest` integrity pins reusing a precomputed BLAKE3 `digest` so the `.wasm`
    /// bytes are never hashed twice.
    async fn verify_manifest_integrity_with_digest_async(
        &self,
        name: &str,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
        digest: Blake3Hash,
    ) -> Result<(Vec<u8>, VerifiedWasmArtifact), WasmHostError> {
        manifest.validate()?;
        if let Some(ref expected_hex) = manifest.expected_blake3 {
            let expected = parse_blake3_hex(expected_hex)?;
            if digest != expected {
                self.record_ledger_event("wasm.rejected", &manifest.name, digest, None);
                return Err(WasmHostError::DigestMismatch {
                    expected,
                    actual: digest,
                });
            }
        }
        if manifest.expected_sha256.is_none() && manifest.signature.is_none() {
            return Ok((
                bytes,
                VerifiedWasmArtifact {
                    digest,
                    signer_key_id: None,
                },
            ));
        }

        let manifest_owned = manifest.clone();
        let signature_verifier = self.signature_verifier.clone();
        let trust_store = Arc::clone(&self.trust_store);
        let ledger = Arc::clone(&self.ledger);
        let (bytes, verify_res) = tokio::task::spawn_blocking(move || {
            let res = (|| -> Result<VerifiedWasmArtifact, WasmHostError> {
                if let Some(ref expected_hex) = manifest_owned.expected_sha256 {
                    let expected = parse_sha256_hex(expected_hex)?;
                    let actual = sha256_bytes(&bytes);
                    if !constant_time_eq_32(&actual, &expected) {
                        record_wasm_ledger_event(
                            ledger.as_ref(),
                            "wasm.rejected",
                            &manifest_owned.name,
                            digest,
                            None,
                        );
                        return Err(WasmHostError::IntegrityMismatch {
                            plugin_name: manifest_owned.name.clone(),
                            reason: format!(
                                "sha256 mismatch: expected {}, got {}",
                                format_sha256_hex(&expected),
                                format_sha256_hex(&actual)
                            ),
                        });
                    }
                }
                let mut signer_key_id = None;
                if let Some(ref sig) = manifest_owned.signature {
                    if let Some(ref verifier) = signature_verifier {
                        verifier(&bytes, &manifest_owned, sig).map_err(|reason| {
                            record_wasm_ledger_event(
                                ledger.as_ref(),
                                "wasm.rejected",
                                &manifest_owned.name,
                                digest,
                                None,
                            );
                            WasmHostError::IntegrityMismatch {
                                plugin_name: manifest_owned.name.clone(),
                                reason,
                            }
                        })?;
                        signer_key_id = extract_manifest_signer_key_id(&manifest_owned);
                    } else if sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
                        let key_id = verify_manifest_ml_dsa_65_signature_with_digest(
                            digest,
                            &manifest_owned,
                            sig,
                            Some(trust_store.as_ref()),
                        )
                        .map_err(|reason| {
                            record_wasm_ledger_event(
                                ledger.as_ref(),
                                "wasm.rejected",
                                &manifest_owned.name,
                                digest,
                                None,
                            );
                            WasmHostError::IntegrityMismatch {
                                plugin_name: manifest_owned.name.clone(),
                                reason,
                            }
                        })?;
                        signer_key_id = Some(key_id);
                    } else {
                        record_wasm_ledger_event(
                            ledger.as_ref(),
                            "wasm.rejected",
                            &manifest_owned.name,
                            digest,
                            None,
                        );
                        return Err(WasmHostError::IntegrityMismatch {
                            plugin_name: manifest_owned.name.clone(),
                            reason: format!(
                                "manifest requires {} signature verification but no signature verifier is configured",
                                sig.algorithm
                            ),
                        });
                    }
                }
                Ok(VerifiedWasmArtifact {
                    digest,
                    signer_key_id,
                })
            })();
            (bytes, res)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        let verified = verify_res?;
        Ok((bytes, verified))
    }

    /// Async version of [`WasmPluginLoader::compile_file_with_manifest`] that reads the `.wasm`
    /// file, validates its magic header, and computes its BLAKE3 digest once before manifest
    /// verification, `.wasm.sig` ML-DSA-65 verification, and Cranelift JIT compilation.
    ///
    /// When `skip_if_digest` is `Some(active_digest)` with a non-zero digest
    /// (`active_digest != Blake3Hash::ZERO`) matching the computed artifact digest, returns
    /// `Ok(None)` AFTER verifying manifest integrity and [`WasmTrustPolicy::Strict`] `.wasm.sig`
    /// ML-DSA-65 trust—skipping Cranelift JIT compilation while still enforcing key revocation
    /// and sidecar integrity.
    ///
    /// Otherwise reuses the already-read bytes and computed BLAKE3 digest for compilation,
    /// returning `Ok(Some(compiled))`.
    pub async fn compile_file_with_manifest_if_changed_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
        skip_if_digest: Option<Blake3Hash>,
    ) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
        let (path, name, bytes, digest) = self
            .read_and_hash_wasm_file_async(path.as_ref(), manifest)
            .await?;

        let (bytes, verified) = self
            .verify_manifest_integrity_with_digest_async(&name, manifest, bytes, digest)
            .await?;

        let (bytes, signer_key_id) =
            if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
                let (bytes, envelope) = self
                    .load_sidecar_envelope_async(&path, &name, bytes, Some(digest))
                    .await?;
                let sidecar_verified = self
                    .verify_envelope_with_digest_async(&name, digest, envelope)
                    .await?;
                (bytes, sidecar_verified.signer_key_id)
            } else {
                (bytes, verified.signer_key_id)
            };

        if let Some(active_digest) = skip_if_digest
            && active_digest != Blake3Hash::ZERO
            && active_digest == digest
        {
            return Ok(None);
        }

        self.compile_verified_bytes_async_inner(name, bytes, digest, signer_key_id)
            .await
            .map(Some)
    }

    /// Async version of [`WasmPluginLoader::compile_file_with_manifest`] using `tokio::fs` and
    /// offloading single-pass BLAKE3 hashing and ML-DSA-65 signature verification onto Tokio's
    /// blocking pool.
    pub async fn compile_file_with_manifest_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let compiled = self
            .compile_file_with_manifest_if_changed_async(path, manifest, None)
            .await?;
        Ok(compiled.expect("compile_file_with_manifest_if_changed_async with None must compile"))
    }
}
