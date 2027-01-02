use super::*;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfinedArtifactKind {
  Module,
  Signature,
  Provenance,
}
impl ConfinedArtifactKind {
  fn label(self) -> &'static str {
    match self {
      Self::Module => "module",
      Self::Signature => "signature",
      Self::Provenance => "provenance",
    }
  }
}
impl WasmPluginLoader {
  fn module_root_anchor_sync(&self) -> Result<Option<&ModuleRootAnchor>, WasmHostError> {
    let Some(ref root) = self.module_root else {
      return Ok(None);
    };
    if let Some(anchor) = self.module_root_anchor.get() {
      return Ok(Some(anchor));
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let dir = open_dir_nofollow(&canonical_root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm module root {}: {e}", root.display())))?;
    Ok(Some(self.module_root_anchor.get_or_init(|| ModuleRootAnchor { canonical_root, dir })))
  }
  pub(super) fn resolve_confined_path_sync(&self, path: &Path, kind: ConfinedArtifactKind) -> Result<ResolvedModuleTarget<'_>, WasmHostError> {
    match kind {
      ConfinedArtifactKind::Module => validate_wasm_file_path(path)?,
      ConfinedArtifactKind::Signature => {
        if !has_wasm_sig_suffix(path) {
          return Err(WasmHostError::CapabilityDenied(format!("wasm signature path {} lacks required .wasm.sig suffix", path.display())));
        }
      }
      ConfinedArtifactKind::Provenance => {
        if !has_wasm_provenance_suffix(path) {
          return Err(WasmHostError::CapabilityDenied(format!("wasm provenance path {} lacks required .wasm.intoto.json suffix", path.display())));
        }
      }
    }
    let Some(anchor) = self.module_root_anchor_sync()? else {
      return Ok(ResolvedModuleTarget::Unconfined(path.to_path_buf()));
    };
    let label = kind.label();
    let raw_rel = if !path.is_absolute() {
      path
    } else if let Ok(r) = path.strip_prefix(&anchor.canonical_root) {
      r
    } else if let Some(raw_root) = self.module_root.as_deref()
      && let Ok(r) = path.strip_prefix(raw_root)
    {
      r
    } else {
      let matched = path.ancestors().skip(1).find_map(|anc| if std::fs::canonicalize(anc).ok().as_deref() == Some(anchor.canonical_root.as_path()) { path.strip_prefix(anc).ok() } else { None });
      let Some(r) = matched else {
        return Err(WasmHostError::CapabilityDenied(format!("wasm {label} path {} escapes configured module root {}", path.display(), anchor.canonical_root.display())));
      };
      r
    };
    let rel = crate::normalize_confined_rel(raw_rel, path, &anchor.canonical_root, label, "configured module root")?;
    let display = anchor.canonical_root.join(&rel);
    Ok(ResolvedModuleTarget::Confined { anchor, rel, display })
  }
  pub(super) fn read_resolved_file_bounded(target: &ResolvedModuleTarget<'_>, max_bytes: usize, kind: ConfinedArtifactKind) -> Result<Vec<u8>, WasmHostError> {
    let label = kind.label();
    let res = match target {
      ResolvedModuleTarget::Unconfined(path) => read_regular_file_bounded_io(path, max_bytes),
      ResolvedModuleTarget::Confined { anchor, rel, display } => read_regular_file_relative_bounded_io(&anchor.dir, rel, display, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if is_symlink_io_error(&source, &anchor.dir, rel) => {
          if kind == ConfinedArtifactKind::Module
            && let Ok(link_target) = anchor.dir.read_link_contents(rel)
            && let Err(e @ WasmHostError::NativeAddonForbidden { .. }) = validate_wasm_file_path(&link_target)
          {
            return e;
          }
          WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {label} path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
        }
        other => other,
      }),
    };
    res.map_err(|err| match err {
      WasmHostError::Io { path, source } if source.kind() == std::io::ErrorKind::NotFound => match kind {
        ConfinedArtifactKind::Signature => WasmHostError::MissingSignature { path },
        ConfinedArtifactKind::Provenance => WasmHostError::IntegrityMismatch { plugin_name: path.display().to_string(), reason: format!("missing SLSA provenance sidecar {}", path.display()) },
        ConfinedArtifactKind::Module => match target {
          ResolvedModuleTarget::Confined { anchor, .. } => {
            WasmHostError::CapabilityDenied(format!("failed to open wasm module path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
          }
          ResolvedModuleTarget::Unconfined(_) => WasmHostError::Io { path, source },
        },
      },
      other => other,
    })
  }
  fn prepare_dependencies(&self, root_name: &str, root_bytes_len: usize, trust_store: &TrustStore, trust_store_gen: u64) -> Result<Vec<VerifiedDependencyMeta>, WasmHostError> {
    if self.dependencies.is_empty() {
      return Ok(Vec::new());
    }
    if self.dependencies.len() > self.limits.max_composed_dependencies {
      return Err(
        WasmHostError::InvalidArtifact { message: format!("composed dependency count {} exceeds maximum allowed ({})", self.dependencies.len(), self.limits.max_composed_dependencies) }
          .with_context(WasmErrorContext::new(root_name, WasmLifecycleStage::Compile)),
      );
    }
    let require_signature = self.trust_policy == WasmTrustPolicy::Strict;
    let mut total_bytes = root_bytes_len;
    let mut out = Vec::with_capacity(self.dependencies.len());
    for dep in self.dependencies.iter() {
      let dep_name = if dep.name.trim().is_empty() { "wasm-dependency" } else { dep.name.trim() };
      self.check_wasm_bytes_len(dep_name, &dep.bytes)?;
      total_bytes = total_bytes.saturating_add(dep.bytes.len());
      if total_bytes > self.limits.max_wasm_module_bytes {
        return Err(
          WasmHostError::PayloadTooLarge { actual_bytes: total_bytes, max_bytes: self.limits.max_wasm_module_bytes }.with_context(WasmErrorContext::new(dep_name, WasmLifecycleStage::Compile)),
        );
      }
      validate_wasm_component_header(None, &dep.bytes).map_err(|e| e.with_context(WasmErrorContext::new(dep_name, WasmLifecycleStage::Compile)))?;
      let dep_digest = dep.digest();
      if let Some(ref hex) = dep.expected_blake3 {
        let expected = parse_blake3_hex(hex)?;
        if dep_digest != expected {
          self.record_ledger_event("wasm.rejected", dep_name, dep_digest, None);
          return Err(WasmHostError::DigestMismatch { expected, actual: dep_digest });
        }
      }
      let (signer_key_id, verified_validity_window) = if let Some(ref env) = dep.envelope {
        let verified = self.verify_envelope_sync(trust_store, dep_name, dep_digest, env, None, dep.manifest_digest)?;
        (verified.signer_key_id, (env.body.not_before, env.body.expires_at))
      } else if require_signature {
        return Err(self.reject_unsigned(dep_name.to_owned(), dep_digest));
      } else {
        (None, (None, None))
      };
      let (provenance_signer_key_id, provenance_finished_on_unix_secs, verified_provenance_policy) = if let Some(policy) = self.provenance_policy.as_deref() {
        let Some(ref prov_env) = dep.provenance else {
          self.record_ledger_event("wasm.rejected", dep_name, dep_digest, None);
          return Err(WasmHostError::IntegrityMismatch { plugin_name: dep_name.to_owned(), reason: "SLSA provenance policy is configured but dependency has no provenance attestation".into() });
        };
        let now = self.now_unix_secs()?;
        let prov = verify_wasm_provenance_cached_at(trust_store, trust_store_gen, &dep.bytes, dep_digest, prov_env, Some(dep_name), policy, now, &self.verified_provenances)
          .inspect_err(|_| self.record_ledger_event("wasm.rejected", dep_name, dep_digest, None))?;
        (Some(prov.signer_key_id), prov.finished_on_unix_secs, self.provenance_policy.clone())
      } else {
        (None, None, None)
      };
      out.push(VerifiedDependencyMeta {
        name: dep_name.to_owned(),
        digest: dep_digest,
        signer_key_id,
        verified_validity_window,
        provenance_signer_key_id,
        provenance_finished_on_unix_secs,
        verified_provenance_policy,
        capabilities: dep.capabilities.clone(),
        fs_root: dep.fs_root.clone(),
        wasi_policy: dep.wasi_policy.clone(),
      });
    }
    Ok(out)
  }
  fn prepare_input(&self, source: WasmSource, options: CompileOptions) -> Result<Option<PreparedWasmModule>, WasmHostError> {
    let CompileOptions { envelope, mut manifest, provenance, tuf_metadata, skip_if_digest } = options;
    let (bytes, digest, path, source_name) = match source {
      WasmSource::Bytes { name, bytes } => {
        let source_name = if name.trim().is_empty() { "wasm-plugin".to_owned() } else { name };
        self.check_wasm_bytes_len(&source_name, &bytes)?;
        let digest = blake3_hash(&bytes);
        (bytes, digest, None, source_name)
      }
      WasmSource::File(path) => {
        let (resolved_path, bytes, digest) = self.read_verified_wasm_file(&path)?;
        let default_name = default_plugin_name_from_path(&resolved_path);
        (bytes, digest, Some(resolved_path), default_name)
      }
    };
    let require_signature = self.trust_policy == WasmTrustPolicy::Strict;
    if !require_signature
      && envelope.is_none()
      && manifest.is_none()
      && self.provenance_policy.is_none()
      && provenance.is_none()
      && self.tuf_policy.is_none()
      && tuf_metadata.is_none()
      && self.dependencies.is_empty()
    {
      if skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest) {
        return Ok(None);
      }
      let trust_store_gen = self.trust_store_gen.load(Ordering::Acquire);
      return Ok(Some(PreparedWasmModule {
        bytes,
        meta: PreparedWasmMeta {
          name: source_name,
          digest,
          composed_digest: digest,
          signer: None,
          provenance_signer_key_id: None,
          provenance_finished_on_unix_secs: None,
          verified_provenance_policy: None,
          verified_provenance_subject: None,
          verified_manifest_digest: None,
          verified_manifest_envelope: None,
          trust_store_gen,
          verified_validity_window: (None, None),
          dependencies: Vec::new(),
        },
      }));
    }
    let ((trust_store, trust_store_gen), manifest_digest) = (self.load_trust_store(), manifest.as_ref().map(manifest_canonical_digest));
    let dependencies = self.prepare_dependencies(&source_name, bytes.len(), &trust_store, trust_store_gen)?;
    let (v_signer, verified_manifest_envelope, manifest_window) = match manifest.as_mut() {
      Some(m) => {
        let label = if !m.name.trim().is_empty() { m.name.trim() } else { source_name.as_str() };
        let v = self.verify_manifest_integrity(&trust_store, m, label, digest, manifest_digest)?;
        let verified_env = m.signature.take().map(Arc::new);
        let window = verified_env.as_deref().map_or((None, None), |env| (env.body.not_before, env.body.expires_at));
        (v.signer_key_id, verified_env, window)
      }
      None => (None, None, (None, None)),
    };
    let effective_env = if let Some(env) = envelope {
      Some(env)
    } else if require_signature && verified_manifest_envelope.is_none() {
      let Some(p) = path.as_deref() else {
        return Err(self.reject_unsigned(source_name, digest));
      };
      Some(self.load_sidecar_envelope_sync(p, &source_name, &bytes, Some(digest))?)
    } else {
      None
    };
    let (signer, verified_manifest_digest, manifest_sig_verified, verified_validity_window) = if let Some(env) = effective_env.as_ref() {
      if require_signature {
        reject_unbound_policy_overrides(manifest.as_ref(), env, &source_name).inspect_err(|_| self.record_ledger_event("wasm.rejected", &source_name, digest, None))?;
      }
      let check_name = manifest.as_ref().map(|m| m.name.trim()).filter(|s| !s.is_empty()).unwrap_or(source_name.as_str());
      let check_md = manifest_digest.filter(|_| env.body.manifest_digest.is_some());
      let verified = self.verify_envelope_sync(&trust_store, check_name, digest, env, manifest.as_ref().map(|m| m.name.as_str()), check_md)?;
      let (md_verified, env_window) = (env.body.manifest_digest.is_some() && env.body.manifest_digest == manifest_digest, (env.body.not_before, env.body.expires_at));
      let window = if verified_manifest_envelope.is_some() { merge_validity_windows(manifest_window, env_window) } else { env_window };
      (verified.signer_key_id, env.body.manifest_digest, md_verified || env.body.plugin_name.as_deref() == Some(check_name), window)
    } else if verified_manifest_envelope.is_some() {
      (v_signer, manifest_digest, true, manifest_window)
    } else {
      (v_signer, None, false, (None, None))
    };
    let name = if manifest_sig_verified
      && let Some(m) = manifest.as_ref()
      && !m.name.trim().is_empty()
    {
      m.name.trim().to_owned()
    } else {
      source_name
    };
    let (provenance_signer_key_id, provenance_finished_on_unix_secs, verified_provenance_policy, verified_provenance_subject) = if let Some(policy) = self.provenance_policy.as_deref() {
      let prov_env = if let Some(env) = provenance {
        env
      } else if let Some(p) = path.as_deref() {
        self.load_sidecar_provenance_sync(p, &name, digest)?
      } else {
        self.record_ledger_event("wasm.rejected", &name, digest, None);
        return Err(WasmHostError::IntegrityMismatch { plugin_name: name, reason: "SLSA provenance policy is configured but no provenance attestation was provided".into() });
      };
      let now = self.now_unix_secs()?;
      let prov = verify_wasm_provenance_cached_at(&trust_store, trust_store_gen, &bytes, digest, &prov_env, Some(name.as_str()), policy, now, &self.verified_provenances)
        .inspect_err(|_| self.record_ledger_event("wasm.rejected", &name, digest, None))?;
      (Some(prov.signer_key_id), prov.finished_on_unix_secs, self.provenance_policy.clone(), Some(name.clone()))
    } else {
      (None, None, None, None)
    };
    if self.tuf_policy.is_some() || tuf_metadata.is_some() {
      let resolved_bundle = if let Some(bundle) = tuf_metadata {
        Some(bundle)
      } else if let Some(dir) = self.tuf_policy.as_deref().and_then(|p| p.metadata_dir.as_deref()) {
        discover_tuf_bundle_in_dir(dir).inspect_err(|_| self.record_ledger_event("wasm.rejected", &name, digest, None))?
      } else if let Some(dir) = path.as_deref().and_then(Path::parent).filter(|d| !d.as_os_str().is_empty()) {
        discover_tuf_bundle_in_dir(dir).inspect_err(|_| self.record_ledger_event("wasm.rejected", &name, digest, None))?
      } else {
        None
      };
      let Some(bundle) = resolved_bundle else {
        self.record_ledger_event("wasm.rejected", &name, digest, None);
        return Err(WasmHostError::IntegrityMismatch { plugin_name: name, reason: "TUF freshness policy is configured but no TUF metadata bundle (timestamp/snapshot/targets) was provided".into() });
      };
      let target_path = bundle.target_path.as_deref().map(str::trim).filter(|s| !s.is_empty()).or_else(|| path.as_deref().and_then(Path::file_name).and_then(|n| n.to_str())).unwrap_or(name.as_str());
      let targets_threshold = self.tuf_policy.as_deref().map_or(1, |p| p.targets_threshold);
      let now = self.now_unix_secs()?;
      let mut state_guard = lock(&self.tuf_state);
      let mut candidate = state_guard.clone();
      if let Err(err) = verify_tuf_bundle_for_wasm_at(&trust_store, &mut candidate, &bundle, target_path, &bytes, targets_threshold, now) {
        self.record_ledger_event("wasm.rejected", &name, digest, None);
        return Err(WasmHostError::IntegrityMismatch { plugin_name: name, reason: format!("TUF freshness verification failed: {err}") });
      }
      if let Some(state_path) = self.tuf_policy.as_deref().and_then(|p| p.state_path.as_deref())
        && let Err(err) = save_tuf_state_atomic(state_path, &candidate)
      {
        self.record_ledger_event("wasm.rejected", &name, digest, None);
        return Err(WasmHostError::IntegrityMismatch { plugin_name: name, reason: format!("failed to persist TUF rollback state: {err}") });
      }
      *state_guard = candidate;
    }
    let composed_digest = composition_cache_key(digest, &self.dependencies);
    if skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == composed_digest) {
      return Ok(None);
    }
    Ok(Some(PreparedWasmModule {
      bytes,
      meta: PreparedWasmMeta {
        name,
        digest,
        composed_digest,
        signer,
        provenance_signer_key_id,
        provenance_finished_on_unix_secs,
        verified_provenance_policy,
        verified_provenance_subject,
        verified_manifest_digest,
        verified_manifest_envelope,
        trust_store_gen,
        verified_validity_window,
        dependencies,
      },
    }))
  }
  async fn compile_verified_bytes_async_inner(&self, prepared: PreparedWasmModule) -> Result<CompiledWasmPlugin, WasmHostError> {
    let PreparedWasmModule { bytes, meta } = prepared;
    let digest = meta.composed_digest;
    if let Some(c) = self.lookup_cached_component(&digest) {
      drop(bytes);
      return Ok(meta.into_compiled(c));
    }
    let ctx = || WasmErrorContext::new(&meta.name, WasmLifecycleStage::Compile);
    validate_wasm_component_header(None, &bytes).map_err(|e| e.with_context(ctx()))?;
    enum CompileRole {
      Waiter(watch::Receiver<InFlightCompileOutcome>),
      Leader(InFlightCompileSender),
    }
    loop {
      let role = {
        let mut map = self.lock_in_flight();
        if let Some(ex) = map.get(&digest) {
          CompileRole::Waiter(ex.subscribe())
        } else if self.limits.max_cached_components > 0
          && let Some(c) = self.lock_cache().get(&digest).cloned()
        {
          drop(map);
          drop(bytes);
          return Ok(meta.into_compiled(c));
        } else {
          let (tx, _rx) = watch::channel(None);
          map.insert(digest, tx.clone());
          CompileRole::Leader(tx)
        }
      };
      let tx = match role {
        CompileRole::Waiter(mut rx) => match rx.wait_for(Option::is_some).await {
          Ok(g) => match g.as_ref() {
            Some(Ok(c)) => {
              let c = c.clone();
              drop(g);
              drop(bytes);
              return Ok(meta.into_compiled(c));
            }
            Some(Err(m)) => return Err(WasmHostError::InvalidArtifact { message: m.clone() }.with_context(ctx())),
            None => continue,
          },
          Err(_) => continue,
        },
        CompileRole::Leader(tx) => tx,
      };
      let guard = InFlightCompileGuard { map: Arc::clone(&self.in_flight), digest, tx: tx.clone() };
      let (engine, linker, deps) = (self.engine.clone(), Arc::clone(&self.linker), Arc::clone(&self.dependencies));
      let res = tokio::task::spawn_blocking(move || compile_component_pre(&engine, &linker, &bytes, &deps))
        .await
        .map_err(|e| WasmHostError::from(e).with_context(ctx()))
        .and_then(|r| r.map_err(|e| WasmHostError::from(e).with_context(ctx())));
      match res {
        Ok(pre) => {
          let c = if self.limits.max_cached_components == 0 {
            CachedCompiledPlugin { plugin_pre: Arc::new(pre) }
          } else {
            let mut member_digests = Vec::with_capacity(1 + meta.dependencies.len());
            member_digests.push(meta.digest);
            for dep in &meta.dependencies {
              member_digests.push(dep.digest);
            }
            let mut cache = self.lock_cache();
            cache.get(&digest).cloned().unwrap_or_else(|| {
              let e = CachedCompiledPlugin { plugin_pre: Arc::new(pre) };
              cache.insert(digest, e.clone(), &member_digests);
              e
            })
          };
          drop(guard);
          let _ = tx.send(Some(Ok(c.clone())));
          return Ok(meta.into_compiled(c));
        }
        Err(err) => {
          let msg = err.to_string();
          drop(guard);
          let _ = tx.send(Some(Err(msg)));
          return Err(err);
        }
      }
    }
  }
  /// Compiles a WASM plugin from bytes or a `.wasm` file with optional signature envelope, manifest, and skip-if-digest caching.
  pub async fn compile(&self, source: WasmSource, options: CompileOptions) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
    const INLINE_PREPARE_MAX_BYTES: usize = 256 * 1024;
    let is_small_bytes = matches!(&source, WasmSource::Bytes { bytes, .. } if bytes.len() <= INLINE_PREPARE_MAX_BYTES);
    let run_inline = is_small_bytes
      && self.dependencies.is_empty()
      && self.provenance_policy.is_none()
      && options.provenance.is_none()
      && self.tuf_policy.is_none()
      && options.tuf_metadata.is_none()
      && ((self.trust_policy != WasmTrustPolicy::Strict && options.envelope.is_none() && options.manifest.as_ref().is_none_or(|m| m.signature.is_none()))
        || (options.envelope.is_some() || options.manifest.as_ref().is_some_and(|m| m.signature.is_some()))
          && [options.envelope.as_ref(), options.manifest.as_ref().and_then(|m| m.signature.as_ref())]
            .into_iter()
            .flatten()
            .all(|env| lock(&self.verified_signatures).get(&verified_sig_cache_key(env)).is_some()));
    let prepared = if run_inline {
      self.prepare_input(source, options)?
    } else {
      let err_info = match &source {
        WasmSource::Bytes { name, .. } => Err(options.manifest.as_ref().map_or_else(|| name.clone(), |m| resolve_manifest_plugin_name(m, None))),
        WasmSource::File(path) => Ok(path.clone()),
      };
      let loader = self.clone();
      tokio::task::spawn_blocking(move || loader.prepare_input(source, options)).await.map_err(|e| match err_info {
        Ok(path) => WasmHostError::Io { path, source: std::io::Error::other(e.to_string()) },
        Err(name) => WasmHostError::from(e).with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile)),
      })??
    };
    let Some(prepared) = prepared else {
      return Ok(None);
    };
    self.compile_verified_bytes_async_inner(prepared).await.map(Some)
  }
  async fn load_source(&self, source: WasmSource, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let compile_opts = CompileOptions { manifest: options.manifest.clone(), ..Default::default() };
    let compiled = self.compile(source, compile_opts).await?.ok_or_else(|| WasmHostError::InvalidArtifact { message: "compile returned None without skip_if_digest".into() })?;
    let precomputed_md = compiled.verified_manifest_digest;
    self.build_component_from_compiled(compiled, options, precomputed_md)
  }
  /// Compiles a WASM plugin from in-memory bytes and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_bytes(&self, name: impl Into<String>, bytes: impl Into<Vec<u8>>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    self.load_source(WasmSource::bytes(name, bytes.into()), options).await
  }
  /// Compiles a WASM plugin from a `.wasm` file path and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_file(&self, path: impl Into<PathBuf>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    self.load_source(WasmSource::file(path), options).await
  }
}
