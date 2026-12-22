use super::runtime::WasmPluginLoader;
use super::{
    CompiledWasmPlugin, InFlightCompileGuard, InFlightCompileReceiver, InFlightCompileSender,
    default_plugin_name_from_path, hash_bytes_async, map_sidecar_read_error, read_file_bounded,
    read_file_bounded_async, resolve_manifest_plugin_name, validate_wasm_component_header,
    validate_wasm_file_path, verify_manifest_integrity_with_digest,
    verify_manifest_integrity_with_known_digest,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{PluginPre, VersionedPluginPre, WasmStoreState, v2};
use crate::manifest::WasmPluginManifest;
use crate::signature::{VerifiedWasmArtifact, WasmSignatureEnvelope, WasmTrustPolicy};
use cordis_core::{Blake3Hash, blake3_hash};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::watch;
use wasmtime::component::{Component as WasmComponent, Linker};

fn has_wasm_sig_suffix(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".wasm.sig"))
}

fn check_confined_target(
    path: &Path,
    canonical_root: &Path,
    canonical_target: &Path,
    is_sig: bool,
) -> Result<(), WasmHostError> {
    let kind = if is_sig { "signature" } else { "module" };
    if !canonical_target.starts_with(canonical_root) || canonical_target == canonical_root {
        return Err(WasmHostError::CapabilityDenied(format!(
            "wasm {kind} path {} resolves to {} which escapes configured module root {}",
            path.display(),
            canonical_target.display(),
            canonical_root.display()
        )));
    }
    if is_sig {
        if !has_wasm_sig_suffix(canonical_target) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which lacks required .wasm.sig suffix",
                path.display(),
                canonical_target.display()
            )));
        }
    } else {
        validate_wasm_file_path(canonical_target)?;
    }
    Ok(())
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
            wasmtime::Error::msg(format!("ABI mismatch: cordis:plugin@0.2.0 component failed to link against 0.2.0-only host imports (ensure no 0.1.0 cordis:plugin/* imports are used): {err}"))
        })?;
        Ok(VersionedPluginPre::V0_2_0(v2::PluginPre::new(
            instance_pre,
        )?))
    } else {
        let instance_pre = linker_v1.instantiate_pre(component).map_err(|err| {
            wasmtime::Error::msg(format!("ABI mismatch: cordis:plugin@0.1.0 component failed to link against 0.1.0-only host imports: {err}"))
        })?;
        Ok(VersionedPluginPre::V0_1_0(PluginPre::new(instance_pre)?))
    }
}

impl WasmPluginLoader {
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

    pub fn compile_signed_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
        envelope: &WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let digest = blake3_hash(bytes);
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
        .map_err(|e| {
            WasmHostError::from(e)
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
        validate_wasm_component_header(None, bytes).map_err(|e| {
            e.with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let component = WasmComponent::new(&self.engine, bytes).map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let plugin_pre =
            instantiate_versioned_plugin_pre(&self.linker_v1, &self.linker_v2, &component)
                .map_err(|e| {
                    WasmHostError::from(e)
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
        validate_wasm_component_header(None, &bytes).map_err(|e| {
            e.with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        loop {
            let mut waiter_rx: Option<InFlightCompileReceiver> = None;
            let mut leader_tx: Option<InFlightCompileSender> = None;
            {
                let mut in_flight = self.lock_in_flight();
                if let Some(existing) = in_flight.get(&digest) {
                    waiter_rx = Some(existing.subscribe());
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
            let l1 = Arc::clone(&self.linker_v1);
            let l2 = Arc::clone(&self.linker_v2);
            let compile_result = tokio::task::spawn_blocking(move || {
                let c = WasmComponent::new(&engine, &bytes)?;
                instantiate_versioned_plugin_pre(&l1, &l2, &c)
            })
            .await
            .map_err(|e| {
                WasmHostError::from(e)
                    .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
            })
            .and_then(|r| {
                r.map_err(|e| {
                    WasmHostError::from(e)
                        .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
                })
            });

            let in_flight_remove = || {
                let mut in_flight = self.lock_in_flight();
                if in_flight.get(&digest).is_some_and(|e| e.same_channel(&tx)) {
                    in_flight.remove(&digest);
                }
            };
            match compile_result {
                Ok(plugin_pre) => {
                    let cached = self.lock_cache().insert(digest, Arc::new(plugin_pre));
                    in_flight_remove();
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
                    let msg = err.to_string();
                    in_flight_remove();
                    guard.disarm();
                    let _ = tx.send(Some(Err(msg)));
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
    ) -> Result<WasmSignatureEnvelope, WasmHostError> {
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
        let reject = || self.record_ledger_event("wasm.rejected", name, blake3_hash(bytes), None);
        let confined = self
            .resolve_confined_sidecar_path(&sig_path)
            .inspect_err(|_| reject())?;
        let sig_bytes =
            read_file_bounded(&confined, self.limits.max_signature_bytes).map_err(|err| {
                reject();
                match err {
                    WasmHostError::Io { path, source } => map_sidecar_read_error(path, source),
                    other => other,
                }
            })?;
        WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| reject())
    }

    async fn load_sidecar_envelope_async(
        &self,
        path: &Path,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<(Vec<u8>, WasmSignatureEnvelope), WasmHostError> {
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
        let confined = match self.resolve_confined_sidecar_path_async(&sig_path).await {
            Ok(p) => p,
            Err(err) => {
                let digest = hash_bytes_async(name, bytes).await?.1;
                self.record_ledger_event("wasm.rejected", name, digest, None);
                return Err(err);
            }
        };
        let sig_bytes =
            match read_file_bounded_async(&confined, self.limits.max_signature_bytes).await {
                Ok(b) => b,
                Err(err) => {
                    let digest = hash_bytes_async(name, bytes).await?.1;
                    self.record_ledger_event("wasm.rejected", name, digest, None);
                    return Err(match err {
                        WasmHostError::Io { path, source } => map_sidecar_read_error(path, source),
                        other => other,
                    });
                }
            };
        match WasmSignatureEnvelope::from_postcard(&sig_bytes) {
            Ok(env) => Ok((bytes, env)),
            Err(err) => {
                let digest = hash_bytes_async(name, bytes).await?.1;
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

    async fn verify_manifest_integrity_with_digest_async(
        &self,
        name: &str,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
        digest: Option<Blake3Hash>,
    ) -> Result<(Vec<u8>, VerifiedWasmArtifact), WasmHostError> {
        let manifest_owned = manifest.clone();
        let signature_verifier = self.signature_verifier.clone();
        let trust_store = Arc::clone(&self.trust_store);
        let ledger = Arc::clone(&self.ledger);
        let (bytes, verify_res) = tokio::task::spawn_blocking(move || {
            let d = digest.unwrap_or_else(|| blake3_hash(&bytes));
            let res = verify_manifest_integrity_with_known_digest(
                &manifest_owned,
                &bytes,
                d,
                signature_verifier.as_ref(),
                trust_store.as_ref(),
                ledger.as_ref(),
            );
            (bytes, res)
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        Ok((bytes, verify_res?))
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
        if let Some(c) = self.canonical_module_root.get() {
            return Ok(c.clone());
        }
        let canon = std::fs::canonicalize(root).map_err(|e| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module root {}: {e}",
                root.display()
            ))
        })?;
        Ok(self.canonical_module_root.get_or_init(|| canon).clone())
    }

    async fn canonical_module_root_async(&self, root: &Path) -> Result<PathBuf, WasmHostError> {
        if let Some(c) = self.canonical_module_root.get() {
            return Ok(c.clone());
        }
        let canon = tokio::fs::canonicalize(root).await.map_err(|e| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module root {}: {e}",
                root.display()
            ))
        })?;
        Ok(self.canonical_module_root.get_or_init(|| canon).clone())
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
        let canonical_target = std::fs::canonicalize(&candidate).map_err(|e| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module path {} within module root {}: {e}",
                path.display(),
                canonical_root.display()
            ))
        })?;
        check_confined_target(path, &canonical_root, &canonical_target, false)?;
        Ok(candidate)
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
        let canonical_target = tokio::fs::canonicalize(&candidate).await.map_err(|e| {
            WasmHostError::CapabilityDenied(format!(
                "failed to canonicalize wasm module path {} within module root {}: {e}",
                path.display(),
                canonical_root.display()
            ))
        })?;
        check_confined_target(path, &canonical_root, &canonical_target, false)?;
        Ok(candidate)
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
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm signature path {} within module root {}: {e}",
                        sig_path.display(),
                        canonical_root.display()
                    )));
                }
                return Err(WasmHostError::MissingSignature {
                    path: sig_path.to_path_buf(),
                });
            }
            Err(e) => {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm signature path {} within module root {}: {e}",
                    sig_path.display(),
                    canonical_root.display()
                )));
            }
        };
        check_confined_target(sig_path, &canonical_root, &canonical_target, true)?;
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
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if tokio::fs::symlink_metadata(&candidate)
                    .await
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    return Err(WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm signature path {} within module root {}: {e}",
                        sig_path.display(),
                        canonical_root.display()
                    )));
                }
                return Err(WasmHostError::MissingSignature {
                    path: sig_path.to_path_buf(),
                });
            }
            Err(e) => {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm signature path {} within module root {}: {e}",
                    sig_path.display(),
                    canonical_root.display()
                )));
            }
        };
        check_confined_target(sig_path, &canonical_root, &canonical_target, true)?;
        Ok(canonical_target)
    }

    pub fn compile_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_file_path(path.as_ref())?;
        let bytes = read_file_bounded(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = default_plugin_name_from_path(&path);
        if self.trust_policy == WasmTrustPolicy::Strict {
            let envelope = self.load_sidecar_envelope(&path, &name, &bytes)?;
            return self.compile_signed_bytes(name, &bytes, &envelope);
        }
        self.compile_verified_bytes_inner(name, &bytes, blake3_hash(&bytes), None)
    }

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
                .load_sidecar_envelope_async(&path, &name, bytes)
                .await?;
            return self.compile_signed_bytes_async(name, bytes, envelope).await;
        }
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }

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

    pub async fn compile_bytes_with_manifest_async(
        &self,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = resolve_manifest_plugin_name(manifest, None);
        let (bytes, verified) = self
            .verify_manifest_integrity_with_digest_async(&name, manifest, bytes, None)
            .await?;
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
        self.compile_verified_bytes_async_inner(name, bytes, verified.digest, signer_key_id)
            .await
    }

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
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
        self.compile_verified_bytes_inner(name, &bytes, verified.digest, signer_key_id)
    }

    pub async fn compile_file_with_manifest_if_changed_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
        skip_if_digest: Option<Blake3Hash>,
    ) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
        let path = self.resolve_confined_file_path_async(path.as_ref()).await?;
        let bytes = read_file_bounded_async(&path, self.limits.max_wasm_module_bytes).await?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = resolve_manifest_plugin_name(manifest, Some(&path));
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        let (bytes, verified) = self
            .verify_manifest_integrity_with_digest_async(&name, manifest, bytes, Some(digest))
            .await?;
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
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

    pub async fn compile_file_with_manifest_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        Ok(self
            .compile_file_with_manifest_if_changed_async(path, manifest, None)
            .await?
            .expect("None skip must compile"))
    }
}
