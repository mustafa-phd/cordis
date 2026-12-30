use super::*;
impl WasmPluginLoader {
  pub(super) fn build_component_from_compiled(&self, mut compiled: CompiledWasmPlugin, options: ComponentOptions, precomputed_manifest_digest: Option<Blake3Hash>) -> Result<Component, WasmHostError> {
    let (trust_store, current_gen) = self.load_trust_store();
    let (inject, limits, wasi_policy, fs_root, capabilities, capability_source, manifest_schema) = if let Some(mut m) = options.manifest {
      let (digest, trimmed_m_name) = (compiled.digest(), m.name.trim());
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
      let trust_verified = compiled.signer_key_id().is_some() && (!m.has_policy_overrides() || manifest_sig_verified);
      let caps = WasmCapabilitySet::from_manifest(&m)?.clamp_to_policy_for_plugin(&self.capability_ceiling, canonical_name, trust_verified);
      let inject = if !options.inject.names().is_empty() { Self::clamp_inject(options.inject, caps.allowed_inject()) } else { Inject::from_names(caps.allowed_inject().iter().cloned()) };
      if canonical_name != compiled.name() {
        compiled.name = canonical_name.to_owned();
      }
      (inject, limits, wasi, fs_root, caps, CapabilitySource::Manifest, m.config_schema.take().map(Arc::new))
    } else {
      self.revalidate_compiled_signer(&mut compiled, &trust_store, None)?;
      if self.trust_policy == WasmTrustPolicy::Strict && (compiled.signer_key_id().is_none() || compiled.verified_manifest_digest().is_some()) {
        return Err(self.reject_unsigned(compiled.name, compiled.digest));
      }
      self.validate_loader_wasi_policy()?;
      let caps = self.capability_ceiling.ceiling_for_plugin(compiled.name().trim()).clone();
      let inject = Self::clamp_inject(options.inject, caps.allowed_inject());
      (inject, Arc::clone(&self.limits), Arc::clone(&self.wasi_policy), self.fs_root.clone(), caps, CapabilitySource::Loader, None)
    };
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
      fs_root,
      log_sink: self.log_sink.clone(),
      capabilities: Arc::new(capabilities),
      capability_source,
      manifest_schema,
      observer: options.observer,
      tick_epoch: Arc::clone(&self.tick_epoch),
      ledger: Arc::clone(&self.ledger),
      digest: compiled.digest,
      signer: compiled.signer_key_id,
    });
    Ok(Self::build_component(component_name, inject, spec))
  }
  fn clamp_inject(inject: Inject, allowed: &std::collections::HashSet<String>) -> Inject {
    let names = inject.names();
    if names.iter().all(|n| allowed.contains(n)) {
      return inject;
    }
    let required: std::collections::HashSet<String> = match cordis_core::Context::new().inject(inject, |_| Ok(cordis_core::EffectOutput::None)).map(|f| f.snapshot()) {
      Ok(cordis_core::FiberSnapshot::Pending { missing }) => missing.into_iter().collect(),
      _ => std::collections::HashSet::new(),
    };
    names.into_iter().filter(|n| allowed.contains(n)).fold(Inject::empty(), |out, name| if required.contains(&name) { out.with_name(name) } else { out.optional_name(name) })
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
        let default_concurrent = match spec.plugin_pre.world() {
          crate::runtime::WasmComponentWorld::WasiHttpProxy => crate::limits::DEFAULT_WASI_HTTP_MAX_CONCURRENT_INSTANCES,
          _ => 1,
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
            let _all_permits = match host.permits.try_acquire_many(drain_permits) {
              Ok(permits) => Some(Ok(permits)),
              Err(_) => {
                spec.engine.increment_epoch();
                run_with_timeout(spec.limits.max_call_duration, host.permits.acquire_many(drain_permits)).await.ok()
              }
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
