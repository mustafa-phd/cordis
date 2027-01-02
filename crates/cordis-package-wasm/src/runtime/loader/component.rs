use super::*;
impl WasmPluginLoader {
  fn current_tuf_state(&self, policy: &TufFreshnessPolicy, plugin_name: &str) -> Result<TufMetadataState, WasmHostError> {
    let mut guard = lock(&self.tuf_state);
    if let Some(state_path) = policy.state_path.as_deref() {
      let disk_state = load_tuf_state(state_path)
        .map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason: format!("failed to load persisted TUF state {}: {e}", state_path.display()) })?;
      let merged = crate::signature::merge_tuf_states(&guard, &disk_state)
        .map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason: format!("failed to merge persisted TUF state {}: {e}", state_path.display()) })?;
      *guard = merged;
    }
    Ok(guard.clone())
  }
  fn revalidate_compiled_dependencies(&self, compiled: &mut CompiledWasmPlugin, trust_store: &TrustStore, tuf_state: Option<&TufMetadataState>) -> Result<(), WasmHostError> {
    if compiled.dependencies.is_empty() {
      return Ok(());
    }
    let now = self.now_unix_secs()?;
    for dep in &mut compiled.dependencies {
      if let Some(key_id) = dep.signer_key_id {
        if let Err(err) = revalidate_cached_signer_at(trust_store, key_id, dep.verified_validity_window, Some(&dep.name), now) {
          if self.trust_policy == WasmTrustPolicy::Strict {
            self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, Some(key_id));
            return Err(err);
          }
          dep.signer_key_id = None;
          dep.verified_validity_window = (None, None);
        }
      } else if self.trust_policy == WasmTrustPolicy::Strict {
        return Err(self.reject_unsigned(dep.name.clone(), dep.digest));
      }
      if let Some(policy) = self.provenance_policy.as_deref() {
        let Some(prov_key_id) = dep.provenance_signer_key_id else {
          self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, None);
          return Err(WasmHostError::IntegrityMismatch {
            plugin_name: dep.name.clone(),
            reason: "SLSA provenance policy is configured but cached dependency has no verified provenance attestation".into(),
          });
        };
        if dep.verified_provenance_policy.as_deref() != Some(policy) {
          self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, Some(prov_key_id));
          return Err(WasmHostError::IntegrityMismatch { plugin_name: dep.name.clone(), reason: "SLSA provenance policy changed since dependency was compiled".into() });
        }
        if let Err(err) = revalidate_cached_signer_at(trust_store, prov_key_id, (None, None), Some(&dep.name), now) {
          self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, Some(prov_key_id));
          return Err(err);
        }
        if let Err(err) = policy.verify_finished_on_freshness(dep.provenance_finished_on_unix_secs, Some(now)) {
          self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, Some(prov_key_id));
          return Err(map_provenance_err(err, Some(&dep.name)));
        }
      }
      if let Some(tuf_policy) = self.tuf_policy.as_deref() {
        let Some(ref tuf_meta) = dep.verified_tuf else {
          self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, None);
          return Err(WasmHostError::IntegrityMismatch { plugin_name: dep.name.clone(), reason: "TUF freshness policy is configured but cached dependency has no verified TUF metadata".into() });
        };
        let state = match tuf_state {
          Some(s) => s,
          None => &self.current_tuf_state(tuf_policy, &dep.name)?,
        };
        if let Err(err) = tuf_meta.revalidate_at(trust_store, tuf_policy, state, &dep.name, now) {
          self.record_ledger_event("wasm.rejected", &dep.name, dep.digest, None);
          return Err(err);
        }
      }
    }
    Ok(())
  }
  pub(super) fn build_component_from_compiled(&self, mut compiled: CompiledWasmPlugin, options: ComponentOptions, precomputed_manifest_digest: Option<Blake3Hash>) -> Result<Component, WasmHostError> {
    let (trust_store, current_gen) = self.load_trust_store();
    let current_tuf_state = self.tuf_policy.as_deref().map(|p| self.current_tuf_state(p, compiled.name())).transpose()?;
    self.revalidate_compiled_dependencies(&mut compiled, &trust_store, current_tuf_state.as_ref())?;
    let deps_all_signed = compiled.dependencies.iter().all(|d| d.signer_key_id.is_some());
    let (inject, limits, wasi_policy, fs_root, capabilities, capability_source, manifest_schema) = if let Some(mut m) = options.manifest {
      let (digest, trimmed_m_name) = (compiled.root_digest, m.name.trim());
      let plugin_name = if !trimmed_m_name.is_empty() { trimmed_m_name.to_owned() } else { compiled.name().to_owned() };
      let actual_md = precomputed_manifest_digest.unwrap_or_else(|| manifest_canonical_digest(&m));
      let already_verified = compiled.signer_key_id.is_some()
        && compiled.trust_store_gen == current_gen
        && compiled.verified_manifest_digest == Some(actual_md)
        && m.signature.as_ref().is_none_or(|env| compiled.verified_manifest_envelope.as_deref() == Some(env));
      if already_verified {
        self.revalidate_compiled_signer(&mut compiled, &trust_store, Some(&plugin_name))?;
        if precomputed_manifest_digest.is_none() {
          m.validate()?;
          self.check_manifest_expected_digest(&m, &plugin_name, digest)?;
        }
      } else {
        let v = self.verify_manifest_integrity(&trust_store, &m, &plugin_name, digest, Some(actual_md))?;
        if let Some(env) = m.signature.take() {
          let window = (env.body.not_before, env.body.expires_at);
          (compiled.signer_key_id, compiled.verified_manifest_digest, compiled.verified_manifest_envelope, compiled.trust_store_gen, compiled.verified_validity_window) =
            (v.signer_key_id, Some(actual_md), Some(Arc::new(env)), current_gen, window);
        } else {
          self.revalidate_compiled_signer(&mut compiled, &trust_store, Some(&plugin_name))?;
          if compiled.signer_key_id.is_some() {
            compiled.trust_store_gen = current_gen;
          }
        }
      }
      let trimmed_m_name = m.name.trim();
      let trimmed_compiled_name = compiled.name().trim();
      let manifest_sig_verified = compiled.signer_key_id.is_some() && compiled.trust_store_gen == current_gen && compiled.verified_manifest_digest == Some(actual_md);
      if self.trust_policy == WasmTrustPolicy::Strict
        && (compiled.signer_key_id().is_none()
          || (compiled.verified_manifest_digest().is_some() && !manifest_sig_verified)
          || (m.has_policy_overrides() && !manifest_sig_verified)
          || (!manifest_sig_verified && !trimmed_m_name.is_empty() && trimmed_m_name != trimmed_compiled_name))
      {
        return Err(self.reject_unsigned(plugin_name, digest));
      }
      let limits = Arc::new(self.resolve_manifest_limits(&m)?);
      let (wasi, fs_root) = (Arc::new(CompiledWasiPolicy::new(self.resolve_manifest_wasi_policy_with_limits(&m, &limits)?, &limits)), self.resolve_manifest_fs_root(&m)?.map(Arc::from));
      let canonical_name = Self::resolve_canonical_plugin_name(trimmed_m_name, trimmed_compiled_name, manifest_sig_verified);
      let trust_verified = compiled.signer_key_id().is_some() && deps_all_signed && (!m.has_policy_overrides() || manifest_sig_verified);
      let caps = WasmCapabilitySet::from_manifest(&m)?.clamp_to_policy_for_plugin(&self.capability_ceiling, canonical_name, trust_verified);
      let inject = if options.inject.iter().next().is_some() { Self::clamp_inject(options.inject, caps.allowed_inject()) } else { Inject::from_names(caps.allowed_inject().iter().cloned()) };
      if canonical_name != compiled.name() {
        compiled.name = canonical_name.to_owned();
      }
      (inject, limits, wasi, fs_root, caps, CapabilitySource::Manifest, m.config_schema.take().map(Arc::new))
    } else {
      self.revalidate_compiled_signer(&mut compiled, &trust_store, None)?;
      if self.trust_policy == WasmTrustPolicy::Strict && (compiled.signer_key_id().is_none() || compiled.verified_manifest_digest().is_some()) {
        return Err(self.reject_unsigned(compiled.name, compiled.root_digest));
      }
      self.validate_loader_wasi_policy()?;
      let caps = self.capability_ceiling.ceiling_for_plugin(compiled.name().trim()).clone();
      let inject = Self::clamp_inject(options.inject, caps.allowed_inject());
      (inject, Arc::clone(&self.limits), Arc::clone(&self.wasi_policy), self.fs_root.clone(), caps, CapabilitySource::Loader, None)
    };
    self.revalidate_compiled_provenance(&compiled, &trust_store, Some(compiled.name()))?;
    if let Some(tuf_policy) = self.tuf_policy.as_deref() {
      let Some(ref tuf_meta) = compiled.verified_tuf else {
        self.record_ledger_event("wasm.rejected", compiled.name(), compiled.root_digest, None);
        return Err(WasmHostError::IntegrityMismatch { plugin_name: compiled.name().to_owned(), reason: "TUF freshness policy is configured but cached plugin has no verified TUF metadata".into() });
      };
      let state = match current_tuf_state.as_ref() {
        Some(s) => s,
        None => &self.current_tuf_state(tuf_policy, compiled.name())?,
      };
      if let Err(err) = tuf_meta.revalidate_at(&trust_store, tuf_policy, state, compiled.name(), self.now_unix_secs()?) {
        self.record_ledger_event("wasm.rejected", compiled.name(), compiled.root_digest, None);
        return Err(err);
      }
    }
    let mut dep_specs = Vec::with_capacity(compiled.dependencies.len());
    for dep in &compiled.dependencies {
      let dep_trusted = dep.signer_key_id.is_some();
      let dep_caps = match dep.capabilities.as_ref() {
        Some(requested) => requested.clamp_to_policy_for_plugin(&self.capability_ceiling, &dep.name, dep_trusted),
        None => WasmCapabilitySet::deny_all(),
      };
      let dep_fs_root = self.resolve_confined_fs_root(dep.fs_root.as_deref())?.map(Arc::from);
      let dep_wasi_raw = match dep.wasi_policy.as_ref() {
        Some(requested) => {
          self.validate_loader_wasi_policy()?;
          requested.validate()?;
          clamp_wasi_with_limits(requested, &self.wasi_policy.policy, &limits)
        }
        None => WasmWasiPolicy::new(),
      };
      let dep_inject = Inject::from_names(dep_caps.allowed_inject().iter().cloned());
      dep_specs.push(DepCapabilitySpec {
        name: Arc::from(dep.name.as_str()),
        inject: dep_inject,
        wasi_policy: Arc::new(CompiledWasiPolicy::new(dep_wasi_raw, &limits)),
        fs_root: dep_fs_root,
        capabilities: Arc::new(dep_caps),
        trusted: dep_trusted,
      });
    }
    let component_name = compiled.name;
    #[cfg(feature = "wasi-http")]
    let max_open_http_streams = limits.max_open_http_streams;
    let spec = Arc::new(ComponentSpec {
      engine: self.engine.clone(),
      plugin_pre: compiled.plugin_pre,
      plugin_name: Arc::from(component_name.as_str()),
      inject: inject.clone(),
      limits,
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: self.wasi_http.for_plugin(max_open_http_streams),
      #[cfg(feature = "wasi-cloud")]
      kv_store: self.kv_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      variables_store: self.variables_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      blob_store: self.blob_store.clone(),
      #[cfg(feature = "wasi-messaging")]
      messaging_broker: self.messaging_broker.clone(),
      #[cfg(feature = "wasi-cloud")]
      sql_store: self.sql_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      secrets_store: self.secrets_store.clone(),
      fs_root,
      log_sink: self.log_sink.clone(),
      capabilities: Arc::new(capabilities),
      capability_source,
      manifest_schema,
      observer: options.observer,
      tick_epoch: Arc::clone(&self.tick_epoch),
      ledger: Arc::clone(&self.ledger),
      digest: compiled.root_digest,
      signer: compiled.signer_key_id,
      dependency_ledger_entries: compiled.dependencies.into_iter().map(|d| (d.name, d.digest, d.signer_key_id)).collect(),
      dep_specs,
    });
    Ok(Self::build_component(component_name, inject, spec))
  }
  fn clamp_inject(inject: Inject, allowed: &std::collections::HashSet<String>) -> Inject {
    if inject.iter().all(|(name, _)| allowed.contains(name)) {
      return inject;
    }
    inject.filter_keys(|name| allowed.contains(name))
  }
  fn build_component(component_name: String, inject: Inject, spec: Arc<ComponentSpec>) -> Component {
    Component::from_executor(Arc::new(move |ctx, raw_config| {
      let spec = Arc::clone(&spec);
      Box::pin(async move {
        let config_bytes: Arc<[u8]> = Arc::from(extract_config_bytes(&raw_config, spec.limits.max_payload_bytes)?);
        if let Some(schema) = spec.manifest_schema.as_deref() {
          validate_manifest_config_bytes(schema, &spec.plugin_name, &config_bytes)?;
        }
        let aborted = Arc::new(AtomicBool::new(false));
        let (ea, aa) = (spec.engine.clone(), Arc::clone(&aborted));
        ctx.fiber().signal().on_abort(move || {
          aa.store(true, Ordering::Release);
          ea.increment_epoch();
        });
        let (handle_slot, resources) = (WasmPluginHandleSlot::new(), PluginResourceRegistry::new(&ctx, spec.limits.max_subscriptions, spec.limits.max_provided_services));
        let delivery_stack = current_active_plugin_stack();
        let (event_delivery, root_ctx) = (LazyEventDelivery::new(spec.limits.event_queue_capacity.max(1), ctx.clone(), spec.observer.clone(), handle_slot.clone(), delivery_stack), ctx.clone());
        let factory = InstanceFactory {
          spec: Arc::clone(&spec),
          ctx: ctx.clone(),
          root_ctx,
          wire: None,
          event_delivery: Arc::clone(&event_delivery),
          handle_slot: handle_slot.clone(),
          resources: Arc::clone(&resources),
          aborted,
          config_bytes,
        };
        let initial = factory.instantiate_and_apply(false).await?;
        #[cfg(feature = "wasi-http")]
        let default_concurrent = if spec.plugin_pre.exports_world(crate::runtime::WasmComponentWorld::WasiHttpProxy) && !spec.plugin_pre.exports_world(crate::runtime::WasmComponentWorld::CordisPlugin)
        {
          crate::limits::DEFAULT_WASI_HTTP_MAX_CONCURRENT_INSTANCES
        } else {
          1
        };
        #[cfg(not(feature = "wasi-http"))]
        let default_concurrent = 1;
        let mut max_concurrent = spec.limits.max_concurrent_instances.unwrap_or(default_concurrent).max(1);
        if spec.limits.enable_pooling_allocator {
          let pool_cap = usize::try_from(spec.limits.pool_total_component_instances.max(1)).unwrap_or(usize::MAX);
          max_concurrent = max_concurrent.min(pool_cap).max(1);
        }
        let (dispose_tx, _dispose_rx) = watch::channel(false);
        let host = Arc::new(PluginInstanceHost {
          permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
          max_concurrent,
          idle: Mutex::new(VecDeque::from([initial])),
          disposing: AtomicBool::new(false),
          disposed: AtomicBool::new(false),
          dispose_tx,
          resources,
          factory,
        });
        let handle = WasmPluginHandle { plugin_name: Arc::clone(&spec.plugin_name), host: Arc::clone(&host) };
        handle_slot.set(handle.clone());
        event_delivery.mark_ready();
        if let Some(obs) = &spec.observer {
          obs.record_handle(handle);
        }
        record_wasm_ledger_event(&spec.ledger, if spec.signer.is_some() { "wasm.load" } else { "wasm.load.unsigned" }, &spec.plugin_name, spec.digest, spec.signer);
        for (dep_name, dep_digest, dep_signer) in &spec.dependency_ledger_entries {
          record_wasm_ledger_event(&spec.ledger, if dep_signer.is_some() { "wasm.load" } else { "wasm.load.unsigned" }, dep_name, *dep_digest, *dep_signer);
        }
        Ok(EffectOutput::async_disposer(move || {
          let (spec, slot, host, event_delivery) = (Arc::clone(&spec), handle_slot.clone(), Arc::clone(&host), Arc::clone(&event_delivery));
          Box::pin(async move {
            host.disposing.store(true, Ordering::Release);
            let _ = host.dispose_tx.send(true);
            host.factory.aborted.store(true, Ordering::Release);
            slot.clear();
            host.resources.close();
            event_delivery.shutdown().await;
            let drain_permits = u32::try_from(host.max_concurrent).unwrap_or(u32::MAX);
            let _all_permits = if let Ok(permits) = host.permits.try_acquire_many(drain_permits) {
              Some(Ok(permits))
            } else {
              spec.engine.increment_epoch();
              run_with_timeout(spec.limits.max_call_duration, host.permits.acquire_many(drain_permits)).await.ok()
            };
            let live_instances = std::mem::take(&mut *lock(&host.idle));
            let mut dispose_err = None;
            for mut live in live_instances {
              if let Err(err) = live.dispose(&spec.plugin_name, true, None).await {
                dispose_err = Some(err);
              }
              drop(live);
            }
            host.resources.drain_all();
            record_wasm_ledger_event(&spec.ledger, "wasm.unload", &spec.plugin_name, spec.digest, spec.signer);
            for (dep_name, dep_digest, dep_signer) in &spec.dependency_ledger_entries {
              record_wasm_ledger_event(&spec.ledger, "wasm.unload", dep_name, *dep_digest, *dep_signer);
            }
            host.disposed.store(true, Ordering::Release);
            if let Some(err) = dispose_err {
              return Err(CoreError::from(err));
            }
            Ok(())
          })
        }))
      })
    }))
    .with_name(component_name)
    .with_inject(inject)
  }
}
