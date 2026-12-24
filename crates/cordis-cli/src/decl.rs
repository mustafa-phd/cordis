//! CLI-only declarative config, schema, manifest, build types, debouncer, and template registry helpers.

pub mod debouncer {
  //! Bounded O(1) debounced watch coordinator with `max_wait` cap, overflow tracking,
  //! and shared `tokio::select!` channel loop.

  use std::collections::HashSet;
  use std::future::Future;
  use std::hash::Hash;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, Instant};

  pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;

  /// Result of draining a ready batch from [`WatchDebouncer`].
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct WatchBatch<T> {
    pub items: Vec<T>,
    pub overflowed: bool,
  }

  /// Generic bounded debounced watch coordinator shared by `cordis dev`,
  /// worker env hot-reload, and `WasmHmr`.
  #[derive(Debug)]
  pub struct WatchDebouncer<T: Eq + Hash> {
    window: Duration,
    max_wait: Duration,
    max_pending: usize,
    pending: HashSet<T>,
    first_event_at: Option<Instant>,
    deadline: Option<Instant>,
    overflowed: bool,
  }

  impl<T: Eq + Hash> WatchDebouncer<T> {
    pub fn new(window: Duration) -> Self {
      Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
    }

    pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
      Self { window, max_wait: max_wait.max(window), max_pending, pending: HashSet::new(), first_event_at: None, deadline: None, overflowed: false }
    }

    pub fn push(&mut self, item: T, now: Instant) {
      let first = *self.first_event_at.get_or_insert(now);
      if !self.pending.contains(&item) {
        if self.pending.len() >= self.max_pending {
          self.overflowed = true;
        } else {
          self.pending.insert(item);
        }
      }
      self.update_deadline(first, now);
    }

    pub fn mark_overflow(&mut self, now: Instant) {
      let first = *self.first_event_at.get_or_insert(now);
      self.overflowed = true;
      self.update_deadline(first, now);
    }

    pub fn deadline(&self) -> Option<Instant> {
      self.deadline
    }

    pub fn pending_len(&self) -> usize {
      self.pending.len()
    }

    pub fn is_overflowed(&self) -> bool {
      self.overflowed
    }

    pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
      if now < self.deadline? {
        return None;
      }
      self.deadline = None;
      self.first_event_at = None;
      let overflowed = std::mem::take(&mut self.overflowed);
      Some(WatchBatch { items: self.pending.drain().collect(), overflowed })
    }

    fn update_deadline(&mut self, first: Instant, now: Instant) {
      let sliding = now + self.window;
      let capped = first + self.max_wait;
      self.deadline = Some(sliding.min(capped));
    }
  }

  /// Pulls the next debounced [`WatchBatch`] from `rx`, returning `None` when `rx` closes.
  ///
  /// Cancellation-safe: if dropped while awaiting inside `tokio::select!`, any items already
  /// received remain buffered inside `deb` for subsequent polls.
  pub async fn next_debounced_batch<T>(rx: &mut tokio::sync::mpsc::Receiver<T>, overflow: &AtomicBool, deb: &mut WatchDebouncer<T>) -> Option<WatchBatch<T>>
  where
    T: Eq + Hash,
  {
    loop {
      if overflow.swap(false, Ordering::AcqRel) {
        deb.mark_overflow(Instant::now());
      }
      tokio::select! {
        biased;
        _ = async {
          if let Some(dl) = deb.deadline() {
            tokio::time::sleep_until(dl.into()).await;
          } else {
            std::future::pending::<()>().await;
          }
        } => {
          let now = Instant::now();
          if overflow.swap(false, Ordering::AcqRel) {
            deb.mark_overflow(now);
          }
          if let Some(mut batch) = deb.drain_ready(now) {
            if overflow.swap(false, Ordering::AcqRel) {
              batch.overflowed = true;
            }
            return Some(batch);
          }
        }
        maybe_item = rx.recv() => {
          match maybe_item {
            Some(item) => {
              let now = Instant::now();
              deb.push(item, now);
              if overflow.swap(false, Ordering::AcqRel) {
                deb.mark_overflow(now);
              }
            }
            None => return None,
          }
        }
      }
    }
  }

  /// Shared debounced `tokio::select!` watch loop used by `builder`, `worker`, and `hmr`.
  ///
  /// Invokes `on_batch` for each debounced [`WatchBatch`]. Returning `false` from `on_batch`
  /// or closing `rx` exits the loop cleanly.
  pub async fn run_debounced_channel_loop<T, F, Fut>(mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F)
  where
    T: Eq + Hash,
    F: FnMut(WatchBatch<T>) -> Fut,
    Fut: Future<Output = bool>,
  {
    while let Some(batch) = next_debounced_batch(&mut rx, &overflow, &mut deb).await {
      if !on_batch(batch).await {
        break;
      }
    }
  }
}

#[cfg(feature = "template")]
pub mod template_registry {
  use cordis_core::lock::{lock, read};
  use std::collections::HashMap;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};

  pub enum TemplateServiceEvent {
    Added(Arc<cordis_template::TemplateService>),
    Removed(Arc<cordis_template::TemplateService>),
  }

  type TemplateServiceListener = Arc<dyn Fn(TemplateServiceEvent) + Send + Sync>;

  #[derive(Default)]
  struct TemplateServiceRegistryState {
    entries: HashMap<u64, Arc<cordis_template::TemplateService>>,
    listeners: HashMap<u64, TemplateServiceListener>,
    archived_ledger: cordis_integrity::IntegrityLedger,
  }

  /// Tracks active and reloaded `@cordisjs/template` services in O(1) for HMR watching and ledger export.
  #[derive(Clone, Default)]
  pub struct TemplateServiceRegistry {
    state: Arc<Mutex<TemplateServiceRegistryState>>,
    next_id: Arc<AtomicU64>,
  }

  impl TemplateServiceRegistry {
    pub fn new() -> Self {
      Self { state: Arc::new(Mutex::new(TemplateServiceRegistryState::default())), next_id: Arc::new(AtomicU64::new(1)) }
    }

    #[doc(hidden)]
    pub fn identity_key(&self) -> usize {
      Arc::as_ptr(&self.state) as usize
    }

    pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
      let id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let listeners = {
        let mut st = lock(&self.state);
        st.entries.insert(id, Arc::clone(&svc));
        st.listeners.values().cloned().collect::<Vec<_>>()
      };
      for cb in listeners {
        cb(TemplateServiceEvent::Added(Arc::clone(&svc)));
      }
      id
    }

    pub fn unregister(&self, id: u64) {
      let removed = {
        let mut st = lock(&self.state);
        st.entries.remove(&id)
      };
      let Some(svc) = removed else {
        return;
      };
      let archived_entries: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
      let listeners = {
        let mut st = lock(&self.state);
        let still_active = st.entries.values().any(|active| Arc::ptr_eq(&active.cache(), &svc.cache()));
        if !still_active {
          for entry in archived_entries {
            st.archived_ledger.append(entry.kind, entry.payload_hash);
          }
        }
        st.listeners.values().cloned().collect::<Vec<_>>()
      };
      for cb in listeners {
        cb(TemplateServiceEvent::Removed(Arc::clone(&svc)));
      }
    }

    pub fn subscribe<F>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>)
    where
      F: Fn(TemplateServiceEvent) + Send + Sync + 'static,
    {
      let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
      let active = {
        let mut st = lock(&self.state);
        st.listeners.insert(sub_id, Arc::new(cb));
        st.entries.values().cloned().collect::<Vec<_>>()
      };
      let state = Arc::clone(&self.state);
      let unsub: Box<dyn FnOnce() + Send> = Box::new(move || {
        lock(&state).listeners.remove(&sub_id);
      });
      (active, unsub)
    }

    pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
      lock(&self.state).entries.values().cloned().collect()
    }

    pub fn snapshot_unified_ledger(&self, root_cache: Option<Arc<std::sync::RwLock<cordis_template::TemplateCache>>>) -> Option<cordis_integrity::IntegrityLedger> {
      let (active, archived) = {
        let st = lock(&self.state);
        (st.entries.values().cloned().collect::<Vec<_>>(), st.archived_ledger.clone())
      };
      let mut deduped: Vec<Arc<std::sync::RwLock<cordis_template::TemplateCache>>> = Vec::new();
      for cache in root_cache.into_iter().chain(active.into_iter().map(|svc| svc.cache())) {
        if !deduped.iter().any(|c| Arc::ptr_eq(c, &cache)) {
          deduped.push(cache);
        }
      }
      if archived.is_empty() && deduped.is_empty() {
        return None;
      }
      let mut merged = cordis_integrity::IntegrityLedger::new();
      for entry in archived.iter() {
        merged.append(entry.kind.clone(), entry.payload_hash);
      }
      for cache in deduped {
        let guard = read(&cache);
        for entry in guard.ledger().iter() {
          merged.append(entry.kind.clone(), entry.payload_hash);
        }
      }
      Some(merged)
    }
  }
}

#[allow(clippy::module_inception)]
pub mod decl {
  use cordis_spec::ConfigValue;

  pub fn merge_component_inject(comp: &cordis_core::Inject, decl: cordis_core::Inject) -> cordis_core::Inject {
    if decl.names().is_empty() {
      return comp.clone();
    }
    comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
  }

  struct ConfigValueDeserializer<'a> {
    val: &'a ConfigValue,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'a> ConfigValueDeserializer<'a> {
    fn new(val: &'a ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Self {
      Self { val, normalize_keys, skip_null_fields }
    }
  }

  struct ConfigSeqAccess<'a> {
    iter: std::slice::Iter<'a, ConfigValue>,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'de> serde::de::SeqAccess<'de> for ConfigSeqAccess<'_> {
    type Error = serde::de::value::Error;

    fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
      self.iter.next().map(|v| seed.deserialize(ConfigValueDeserializer::new(v, self.normalize_keys, self.skip_null_fields))).transpose()
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.iter.len())
    }
  }

  struct ConfigMapAccess<'a, I> {
    iter: I,
    pending_val: Option<&'a ConfigValue>,
    normalize_keys: bool,
    skip_null_fields: bool,
  }

  impl<'a, 'de, I> serde::de::MapAccess<'de> for ConfigMapAccess<'a, I>
  where
    I: Iterator<Item = &'a (String, ConfigValue)>,
  {
    type Error = serde::de::value::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      use serde::de::IntoDeserializer;
      for (k, v) in &mut self.iter {
        if self.skip_null_fields && matches!(v, ConfigValue::Null) {
          continue;
        }
        self.pending_val = Some(v);
        return if self.normalize_keys {
          match normalize_key(k) {
            std::borrow::Cow::Borrowed(s) => seed.deserialize(s.into_deserializer()).map(Some),
            std::borrow::Cow::Owned(s) => seed.deserialize(s.into_deserializer()).map(Some),
          }
        } else {
          seed.deserialize(k.as_str().into_deserializer()).map(Some)
        };
      }
      Ok(None)
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      let val = self.pending_val.take().ok_or_else(|| serde::de::Error::custom("value requested before key"))?;
      seed.deserialize(ConfigValueDeserializer::new(val, self.normalize_keys, self.skip_null_fields))
    }
  }

  impl<'de> serde::Deserializer<'de> for ConfigValueDeserializer<'_> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Null => visitor.visit_unit(),
        ConfigValue::Bool(b) => visitor.visit_bool(*b),
        ConfigValue::Int(i) => visitor.visit_i64(*i),
        ConfigValue::Float(f) if f.is_finite() => visitor.visit_f64(*f),
        ConfigValue::Float(_) => visitor.visit_unit(),
        ConfigValue::String(s) => visitor.visit_str(s),
        ConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess { iter: items.iter(), normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
        ConfigValue::Object(obj) => visitor.visit_map(ConfigMapAccess { iter: obj.iter(), pending_val: None, normalize_keys: self.normalize_keys, skip_null_fields: self.skip_null_fields }),
      }
    }

    fn deserialize_option<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Null => visitor.visit_none(),
        ConfigValue::Float(f) if !f.is_finite() => visitor.visit_none(),
        _ => visitor.visit_some(self),
      }
    }

    fn deserialize_u8<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u16<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u32<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      self.deserialize_u64(visitor)
    }
    fn deserialize_u64<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      match self.val {
        ConfigValue::Int(i) if *i >= 0 => visitor.visit_u64(*i as u64),
        _ => self.deserialize_any(visitor),
      }
    }

    fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: serde::de::Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
      use serde::de::IntoDeserializer;
      match self.val {
        ConfigValue::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
        ConfigValue::Object(obj) => visitor.visit_enum(serde::de::value::MapAccessDeserializer::new(ConfigMapAccess {
          iter: obj.iter(),
          pending_val: None,
          normalize_keys: self.normalize_keys,
          skip_null_fields: self.skip_null_fields,
        })),
        _ => self.deserialize_any(visitor),
      }
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
  }

  pub fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, serde::de::value::Error> {
    T::deserialize(ConfigValueDeserializer::new(v, normalize_keys, skip_null_fields))
  }

  pub fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, serde::de::value::Error> {
    deserialize_config_value(v, true, false)
  }

  pub fn normalize_key(k: &str) -> std::borrow::Cow<'_, str> {
    if k.bytes().any(|b| b.is_ascii_uppercase()) { std::borrow::Cow::Owned(camel_to_snake(k)) } else { std::borrow::Cow::Borrowed(k) }
  }

  fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
      if ch.is_ascii_uppercase() {
        if i > 0 && !out.ends_with('_') {
          out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
      } else {
        out.push(ch);
      }
    }
    out
  }

  pub fn load_confined_sidecar_manifest(wasm_path: &std::path::Path, base_dir: Option<&std::path::Path>) -> Result<Option<(std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, String> {
    use std::path::Path;
    let (canon_base, target): (std::path::PathBuf, &Path) = match base_dir {
      Some(base) => {
        let canon = std::fs::canonicalize(base).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", base.display()))?;
        let target = if !wasm_path.is_absolute() || wasm_path.starts_with(&canon) {
          wasm_path
        } else if let Ok(rel) = wasm_path.strip_prefix(base) {
          rel
        } else {
          wasm_path
        };
        (canon, target)
      }
      None => {
        let parent = parent_dir_or_dot(wasm_path);
        let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
        let name = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
        (canon, Path::new(name))
      }
    };
    cordis_package_wasm::load_wasm_sidecar_manifest_confined(target, Some(&canon_base), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
  }

  use std::sync::LazyLock;

  use cordis_spec::{ObjectBuilder, SchemaType};

  fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
    for k in keys.split_whitespace() {
      b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
    }
    b
  }

  /// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
  pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
    static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
      let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
      let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
      let opt = |t| SchemaType::Optional { inner: Box::new(t) };
      let arr = || SchemaType::Array { items: Box::new(s()), max_items: None };
      let u8t = SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true };
      let limits = add_opt(
        SchemaType::object().field("max_event_hops", opt(u8t), false),
        concat!(
          "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes ", "max_subscriptions max_provided_services maxProvidedServices max_routes_per_plugin ",
          "max_head_hooks_per_plugin max_active_timers min_timer_interval_ms event_queue_capacity ", "max_concurrent_instances max_table_elements max_instances max_tables max_memories ",
          "init_fuel initial_fuel dispose_fuel epoch_deadline"
        ),
        u,
      )
      .build();
      let stdio = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]) };
      let wasi = add_opt(
        add_opt(
          SchemaType::object().field("stdio_mode", opt(stdio), false).field("env", opt(SchemaType::Map { values: Box::new(s()) }), false).field("args", opt(arr()), false),
          "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
          || SchemaType::Boolean,
        ),
        "max_stdio_line_bytes max_stdio_buffer_bytes",
        u,
      )
      .build();
      let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
      let b = SchemaType::object()
        .field("inject", opt(SchemaType::Union { variants: vec![s(), arr(), SchemaType::object().lenient().build()] }), false)
        .field("limits", opt(limits), false)
        .field("wasi", opt(wasi), false)
        .field("signature", opt(sig), false);
      let b = add_opt(
        b,
        concat!(
          "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv ",
          "allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides"
        ),
        || SchemaType::Union { variants: vec![s(), arr()] },
      );
      let b = add_opt(b, "max_provided_services maxProvidedServices", u);
      let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3", s);
      add_opt(b, "config_schema configSchema", || SchemaType::object().lenient().build()).build()
    });
    &SCHEMA
  }

  use std::collections::{HashMap, HashSet};
  use std::path::{Component as PathComponent, Path, PathBuf};
  use std::sync::{Arc, Mutex};

  use cordis_core::lock::lock;
  use cordis_core::{Component, CoreError, Inject};
  use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
  use cordis_package_wasm::wasm_policy::{is_wasm_path, strip_query_and_fragment};
  use cordis_package_wasm::{
    WasmConfigEntry, WasmConfigField, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmResourceProfile, WasmSignedEnvelope, WasmWasiPolicy, parse_blake3_hex,
  };
  use url::Url;

  pub use crate::cli::env::io::MAX_MANIFEST_FILE_BYTES;
  use cordis_fs::{ConfineError, canonicalize_confined, has_traversal_or_abs, parent_dir_or_dot};

  fn herr(c: &'static str, m: impl std::fmt::Display) -> (&'static str, String) {
    (c, m.to_string())
  }
  fn decl_name(decl: &ConfigValue) -> String {
    decl.get("name").and_then(ConfigValue::as_str).unwrap_or("").to_owned()
  }
  fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
  }
  fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
  }

  // ── Declarative manifest parsing & config lowering ──────────────────────

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum StringOrVec {
    One(String),
    Many(Vec<String>),
  }

  impl StringOrVec {
    fn into_set(self) -> HashSet<String> {
      let items = match self {
        Self::One(s) => vec![s],
        Self::Many(v) => v,
      };
      items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
    }
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum InjectMapVal {
    Bool(bool),
    Null,
    Other(serde::de::IgnoredAny),
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum InjectSpec {
    List(StringOrVec),
    Map(HashMap<String, InjectMapVal>),
  }

  impl InjectSpec {
    fn into_set(self) -> HashSet<String> {
      match self {
        Self::List(l) => l.into_set(),
        Self::Map(m) => m.into_iter().filter(|(_, v)| !matches!(v, InjectMapVal::Bool(false) | InjectMapVal::Null)).filter_map(|(k, _)| (!k.trim().is_empty()).then(|| k.trim().to_owned())).collect(),
      }
    }
  }

  #[derive(serde::Deserialize)]
  #[serde(deny_unknown_fields)]
  struct ConfigFieldSchemaObj {
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    secret: bool,
    #[serde(default)]
    default: Option<cordis_spec::UntaggedConfigValue>,
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum ConfigFieldSchemaSpec {
    Type(String),
    Obj(ConfigFieldSchemaObj),
  }

  impl ConfigFieldSchemaSpec {
    fn into_schema(self) -> Result<WasmConfigFieldSchema, String> {
      let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
      match self {
        Self::Type(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(&s)?)),
        Self::Obj(o) => {
          let ty = parse_ty(&o.field_type)?;
          let mut schema = if o.required { WasmConfigFieldSchema::required(ty) } else { WasmConfigFieldSchema::optional(ty) };
          schema.secret = o.secret;
          schema.default = o.default.map(|v| v.0);
          Ok(schema)
        }
      }
    }
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum ConfigSchemaFlatEntry {
    Bool(bool),
    Spec(ConfigFieldSchemaSpec),
  }

  #[derive(serde::Deserialize)]
  struct ConfigSchemaStructured {
    fields: HashMap<String, ConfigFieldSchemaSpec>,
    #[serde(default)]
    strict: Option<bool>,
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum ConfigSchemaRaw {
    Structured(ConfigSchemaStructured),
    Flat(HashMap<String, ConfigSchemaFlatEntry>),
  }

  fn parse_config_schema(raw: ConfigSchemaRaw) -> Result<WasmConfigSchema, String> {
    let mut schema = WasmConfigSchema::new();
    match raw {
      ConfigSchemaRaw::Structured(s) => {
        if let Some(strict) = s.strict {
          schema.strict = strict;
        }
        for (k, v) in s.fields {
          schema.fields.insert(k, v.into_schema()?);
        }
      }
      ConfigSchemaRaw::Flat(map) => {
        for (k, entry) in map {
          match entry {
            ConfigSchemaFlatEntry::Bool(b) if k == "strict" => schema.strict = b,
            ConfigSchemaFlatEntry::Bool(_) => return Err(format!("config_schema field `{k}`: expected type string or field schema object")),
            ConfigSchemaFlatEntry::Spec(spec) => {
              schema.fields.insert(k, spec.into_schema()?);
            }
          }
        }
      }
    }
    Ok(schema)
  }

  #[derive(Default, serde::Deserialize)]
  struct DeclManifestOverlay {
    #[serde(default)]
    inject: Option<InjectSpec>,
    #[serde(default, alias = "allowed_events")]
    events: Option<StringOrVec>,
    #[serde(default, alias = "allowedOutboundHosts")]
    allowed_outbound_hosts: Option<StringOrVec>,
    #[serde(default, alias = "allowedEnv")]
    allowed_env: Option<StringOrVec>,
    #[serde(default, alias = "allowedKvStores")]
    allowed_kv_stores: Option<StringOrVec>,
    #[serde(default, alias = "allowedVariables")]
    allowed_variables: Option<StringOrVec>,
    #[serde(default, alias = "allowedProvides")]
    allowed_provides: Option<StringOrVec>,
    #[serde(default, alias = "maxProvidedServices")]
    max_provided_services: Option<usize>,
    #[serde(default, alias = "fsRoot")]
    fs_root: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default, alias = "configSchema")]
    config_schema: Option<ConfigSchemaRaw>,
    #[serde(default)]
    signature: Option<WasmSignedEnvelope>,
    #[serde(default, alias = "expected_blake3")]
    blake3: Option<String>,
  }

  pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
    resolve_decl_wasm_manifest_with_sidecar(decl, None)
  }

  fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>) -> Result<WasmPluginManifest, CoreError> {
    let spec = decl_name(decl);
    let logical = decl.spec_id().map(str::trim).filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| {
      if is_wasm_path(&spec) {
        Path::new(strip_query_and_fragment(&spec)).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from).unwrap_or_else(|| spec.clone())
      } else {
        spec.clone()
      }
    });
    let (mut m, signed, sc_path) = match sidecar {
      Some((p, m)) => {
        let s = m.signature.is_some();
        (m, s, Some(p))
      }
      None => (WasmPluginManifest::new(logical.clone()), false, None),
    };
    let overlay: DeclManifestOverlay =
      if matches!(decl, ConfigValue::Object(_)) { deserialize_config_value(decl, false, false).map_err(|e| merr(&spec, e.to_string()))? } else { DeclManifestOverlay::default() };
    let profile = overlay.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| merr(&spec, format!("unknown profile `{s}`")))).transpose()?;
    let limits: Option<WasmManifestLimits> =
      decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| deserialize_config_value(v, true, true).map_err(|e| merr(&spec, e.to_string()))).transpose()?;
    let wasi: Option<WasmWasiPolicy> =
      decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| deserialize_config_value(v, false, true).map_err(|e| merr(&spec, e.to_string()))).transpose()?;
    let config_schema = overlay.config_schema.map(parse_config_schema).transpose().map_err(|e| merr(&spec, e))?;
    let deny = |k: &str| {
      let p = sc_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
      merr(&spec, format!("inline `{k}` cannot alter signed sidecar {p}"))
    };
    let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
      if let Some(v) = v {
        if signed && v != *dst {
          return Err(deny(k));
        }
        if !signed {
          *dst = v;
        }
      }
      Ok(())
    };
    set("inject", overlay.inject.map(InjectSpec::into_set), &mut m.inject)?;
    if !signed && decl.get("intercept").and_then(ConfigValue::as_object).is_some_and(|o| o.iter().any(|(k, _)| k == "std:template" || k == "template")) {
      m.inject.insert("std:template".to_owned());
    }
    set("events", overlay.events.map(StringOrVec::into_set), &mut m.allowed_events)?;
    set("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringOrVec::into_set), &mut m.allowed_outbound_hosts)?;
    set("allowed_env", overlay.allowed_env.map(StringOrVec::into_set), &mut m.allowed_env)?;
    set("allowed_kv_stores", overlay.allowed_kv_stores.map(StringOrVec::into_set), &mut m.allowed_kv_stores)?;
    set("allowed_variables", overlay.allowed_variables.map(StringOrVec::into_set), &mut m.allowed_variables)?;
    set("allowed_provides", overlay.allowed_provides.map(StringOrVec::into_set), &mut m.allowed_provides)?;
    macro_rules! opt {
      ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
        if let Some(v) = $val {
          if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
            return Err(deny($k));
          }
          $dst = Some(v);
        }
      };
    }
    opt!("fs_root", overlay.fs_root => m.fs_root; false);
    opt!("profile", profile => m.profile; false);
    opt!("limits", limits => m.limits; false);
    if let Some(v) = overlay.max_provided_services {
      let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
      if signed && existing != Some(v) {
        return Err(deny("max_provided_services"));
      }
      m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
    }
    opt!("wasi", wasi => m.wasi; false);
    opt!("config_schema", config_schema => m.config_schema; false);
    opt!("signature", overlay.signature => m.signature; false);
    if let Some(raw) = overlay.blake3 {
      parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
      opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
    }
    if m.name.trim().is_empty() {
      m.name = logical;
    }
    m.validate().map_err(|e| merr(&spec, e))?;
    Ok(m)
  }

  pub fn lower_config_value_to_entries(value: &ConfigValue) -> Result<Vec<WasmConfigEntry>, CoreError> {
    let ConfigValue::Object(entries) = value else { return Ok(Vec::new()) };
    entries
      .iter()
      .map(|(k, v)| {
        let mut nodes = Vec::new();
        let value = lower_val(v, 0, &mut nodes)?;
        Ok(WasmConfigEntry { key: k.clone(), value, nodes })
      })
      .collect()
  }

  fn lower_val(val: &ConfigValue, depth: usize, nodes: &mut Vec<WasmConfigValue>) -> Result<WasmConfigValue, CoreError> {
    if depth > 32 || nodes.len() >= 2_048 {
      return Err(CoreError::custom("WASM config exceeds depth or node limit"));
    }
    let push = |v, ns: &mut Vec<WasmConfigValue>| -> Result<u32, CoreError> {
      let lv = lower_val(v, depth + 1, ns)?;
      let idx = ns.len() as u32;
      ns.push(lv);
      Ok(idx)
    };
    match val {
      ConfigValue::Null => Ok(WasmConfigValue::Null),
      ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
      ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
      ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
      ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
      ConfigValue::Array(items) => Ok(WasmConfigValue::Array(items.iter().map(|it| push(it, nodes)).collect::<Result<_, _>>()?)),
      ConfigValue::Object(entries) => Ok(WasmConfigValue::Object(entries.iter().map(|(k, v)| Ok(WasmConfigField { key: k.clone(), node: push(v, nodes)? })).collect::<Result<_, CoreError>>()?)),
    }
  }

  pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
    schema.validate_config_value(spec, cfg).map_err(|e| merr(spec, e))
  }

  // ── Runtime WASM plugin table & spawner ─────────────────────────────────

  #[derive(Clone)]
  pub struct WasmDeclReloadContext {
    pub decl: ConfigValue,
    pub preloaded_manifest: Option<WasmPluginManifest>,
    pub decl_inject: Inject,
    pub base_dir: Option<PathBuf>,
  }

  #[derive(Clone)]
  pub struct ActiveWasmPlugin {
    pub path: PathBuf,
    pub component: Component,
    pub manifest: Arc<WasmPluginManifest>,
    pub observer: WasmPluginObserver,
    pub digest: Blake3Hash,
    pub signer_key_id: Option<Blake3Hash>,
    pub reload_context: Option<WasmDeclReloadContext>,
  }

  #[derive(Default)]
  struct TableInner {
    by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
    by_fiber: HashMap<u64, PathBuf>,
    ledger: IntegrityLedger,
  }

  impl TableInner {
    fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
      if let Some((_, refs)) = self.by_path.get_mut(path)
        && *refs > 1
      {
        *refs -= 1;
        return None;
      }
      let (p, _) = self.by_path.remove(path)?;
      let _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
      Some(p)
    }
  }

  #[derive(Clone, Default)]
  pub struct WasmPluginTable {
    inner: Arc<Mutex<TableInner>>,
  }

  impl WasmPluginTable {
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
      lock(&self.inner).ledger.verify()
    }
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
      lock(&self.inner).ledger.clone()
    }
    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
      lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
    }
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
      let st = lock(&self.inner);
      st.by_path.get(path).or_else(|| std::fs::canonicalize(path).ok().and_then(|c| st.by_path.get(&c))).map(|(p, _)| p.clone())
    }
    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
      let mut st = lock(&self.inner);
      let p = st.by_fiber.remove(&fiber_id)?;
      st.evict(&p)
    }
    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
      let mut st = lock(&self.inner);
      let path = plugin.path.clone();
      let rec = (path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id);
      let _ = st.ledger.append_postcard("include.wasm.load", &rec);
      if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
        if prev == path
          && let Some((slot, _)) = st.by_path.get_mut(&path)
        {
          *slot = plugin;
          return;
        }
        st.evict(&prev);
      }
      st.by_path
        .entry(path)
        .and_modify(|(slot, refs)| {
          *slot = plugin.clone();
          *refs += 1;
        })
        .or_insert((plugin, 1));
    }
  }

  fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
    canonicalize_confined(base, path, false).map_err(|e| match e {
      ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
      ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
      ConfineError::Escapes => format!("`{label}` escapes {}", base.display()),
    })
  }

  pub fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
    let clean = strip_query_and_fragment(spec).trim();
    let Some(base) = base_dir else {
      return if clean.starts_with("file://") {
        Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
      } else {
        Ok(PathBuf::from(clean))
      };
    };
    let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
    let p = Path::new(clean);
    if clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute() {
      return Err(format!("wasm `{spec}` must be relative to {}", base.display()));
    }
    if has_traversal_or_abs(p) {
      return Err(format!("wasm `{spec}` escapes {}", base.display()));
    }
    if !p.components().any(|c| matches!(c, PathComponent::Normal(_))) {
      return Err(format!("wasm `{spec}` has no file component"));
    }
    ensure_confined(&base.join(clean), base, spec)
  }

  fn load_confined_sidecar(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
    load_confined_sidecar_manifest(wasm_path, base_dir)
  }

  #[derive(Clone)]
  pub struct WasmSpawnerState {
    pub loader: Arc<Mutex<Option<WasmPluginLoader>>>,
    profile: WasmResourceProfile,
    pub plugins: WasmPluginTable,
    pub base_dir: Option<PathBuf>,
    pub preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
  }

  impl WasmSpawnerState {
    pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
      Self { loader: Arc::new(Mutex::new(loader)), profile: WasmResourceProfile::Minimal, plugins: WasmPluginTable::default(), base_dir, preloaded_manifests }
    }
    pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
      let mut g = lock(&self.loader);
      if let Some(ref l) = *g {
        return Ok(l.clone());
      }
      let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
      *g = Some(l.clone());
      Ok(l)
    }
  }

  #[doc(hidden)]
  pub fn resolve_wasm_manifest_for_path(
    path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
  ) -> Result<WasmPluginManifest, (&'static str, String)> {
    let disk_sidecar = load_confined_sidecar(path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    let effective_sidecar = match (disk_sidecar, preloaded) {
      (Some((sp, sc)), Some(pm)) => {
        if sc.signature.is_some() {
          if *pm != sc {
            return Err(herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}", sp.display())));
          }
          Some((sp, sc))
        } else {
          Some((PathBuf::from("<cli-manifest>"), pm.clone()))
        }
      }
      (Some(sc), None) => Some(sc),
      (None, Some(pm)) => Some((PathBuf::from("<cli-manifest>"), pm.clone())),
      (None, None) => None,
    };
    let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    if let Some(ref s) = manifest.config_schema {
      validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
    }
    if let Some(l) = loader {
      let pe = |e| herr("WASM_POLICY_DENIED", e);
      l.resolve_manifest_limits(&manifest).map_err(pe)?;
      l.resolve_manifest_wasi_policy(&manifest).map_err(pe)?;
      l.resolve_manifest_fs_root(&manifest).map_err(pe)?;
    }
    Ok(manifest)
  }

  pub fn prepare_wasm_decl(
    decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
  ) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
    let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
    let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
    let manifest = resolve_wasm_manifest_for_path(&path, name, decl, base_dir, loader, preloaded)?;
    Ok((path, manifest))
  }

  use cordis_fs::{FsIntercept, FsPermissionSet, PathInput, resolve_path};
  use serde::Deserialize;
  #[cfg(feature = "template")]
  fn tplerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.template: {m}"))
  }
  fn fserr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.fs: {m}"))
  }
  #[cfg(feature = "template")]
  use cordis_template::TemplateInterceptMeta;

  #[derive(Deserialize)]
  #[serde(untagged)]
  enum FsPermsSpec {
    Null(()),
    One(String),
    Many(Vec<String>),
  }

  impl FsPermsSpec {
    fn into_perms(self) -> Result<FsPermissionSet, CoreError> {
      let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
        "read" | "r" => Ok(FsPermissionSet::READ),
        "write" | "w" => Ok(FsPermissionSet::WRITE),
        "watch" => Ok(FsPermissionSet::WATCH),
        "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
        "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
        "all" | "*" => Ok(FsPermissionSet::ALL),
        "none" => Ok(FsPermissionSet::NONE),
        o => Err(fserr(format!("unknown permission `{o}`"))),
      };
      match self {
        Self::Null(()) => Ok(FsPermissionSet::ALL),
        Self::One(s) => one(&s),
        Self::Many(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, s| Ok(acc | one(s)?)),
      }
    }
  }

  #[derive(Deserialize)]
  struct FsRuleSpec {
    prefix: String,
    #[serde(default)]
    permissions: Option<FsPermsSpec>,
  }

  #[derive(Deserialize)]
  struct FsInterceptObjectSpec {
    #[serde(default, alias = "denyAll", alias = "deny")]
    deny_all: Option<bool>,
    #[serde(default, alias = "readOnly", alias = "read_only")]
    readonly: Option<bool>,
    #[serde(default)]
    permissions: Option<FsPermsSpec>,
    #[serde(default, alias = "baseUrl")]
    base_url: Option<String>,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    rules: Option<Vec<FsRuleSpec>>,
  }

  #[derive(Deserialize)]
  #[serde(untagged)]
  enum FsInterceptSpec {
    Null(()),
    Root(String),
    Obj(FsInterceptObjectSpec),
  }

  fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
    let t = raw.trim();
    if t.is_empty() {
      return Err(fserr("empty path"));
    }
    let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
      let p = format!("{}/", url.path());
      url.set_path(&p);
    }
    Ok(url)
  }

  pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let parsed: FsInterceptSpec = deserialize_config_value(spec, false, false).map_err(|e| fserr(e.to_string()))?;
    let obj = match parsed {
      FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
      FsInterceptSpec::Root(root) => {
        let url = norm_fs_dir(&root)?;
        return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
      }
      FsInterceptSpec::Obj(obj) => obj,
    };
    let base_url = obj.base_url.as_deref().map(norm_fs_dir).transpose()?;
    if obj.deny_all == Some(true) {
      let mut icpt = FsIntercept::deny_all();
      if let Some(url) = base_url {
        icpt = icpt.with_base_url(url);
      }
      return Ok(icpt);
    }
    let norm_pfx = |raw: &str| -> Result<String, CoreError> {
      let t = raw.trim();
      if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
    };
    let has_explicit_perms = obj.permissions.is_some() || obj.readonly == Some(true);
    let perms = match obj.permissions {
      Some(p) => p.into_perms()?,
      None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
      None => FsPermissionSet::ALL,
    };
    let (mut icpt, mut has_base) = (FsIntercept::unrestricted(), false);
    if let Some(url) = base_url {
      icpt = icpt.with_base_url(url);
      has_base = true;
    }
    if let Some(s) = obj.root {
      let url = norm_fs_dir(&s)?;
      icpt = icpt.with_rule(url.as_str(), perms);
      if !has_base {
        icpt = icpt.with_base_url(url);
      }
    }
    if let Some(s) = obj.prefix {
      icpt = icpt.with_rule(norm_pfx(&s)?, perms);
    }
    if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      icpt = icpt.with_scheme(s, perms);
    }
    let has_explicit_rules = obj.rules.is_some();
    for rule in obj.rules.unwrap_or_default() {
      let rperms = rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?;
      icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rperms);
    }
    if icpt.is_unrestricted() {
      if has_explicit_rules {
        let mut denied = FsIntercept::deny_all();
        if let Some(url) = icpt.base_url().cloned() {
          denied = denied.with_base_url(url);
        }
        return Ok(denied);
      }
      if has_explicit_perms {
        if perms.is_empty() {
          let mut denied = FsIntercept::deny_all();
          if let Some(url) = icpt.base_url().cloned() {
            denied = denied.with_base_url(url);
          }
          return Ok(denied);
        }
        icpt = icpt.with_rule("", perms);
      }
    }
    Ok(icpt)
  }

  #[cfg(feature = "template")]
  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct TemplateInterceptObjectSpec {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    required: Option<bool>,
  }

  #[cfg(feature = "template")]
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum TemplateInterceptSpec {
    Namespace(String),
    Obj(TemplateInterceptObjectSpec),
  }

  #[cfg(feature = "template")]
  pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
    if !matches!(spec, ConfigValue::String(_) | ConfigValue::Object(_)) {
      return Err(tplerr(format!("expected string or object, got {}", spec.kind())));
    }
    let has_namespace_field = matches!(spec, ConfigValue::Object(_)) && spec.get("namespace").is_some();
    let parsed: TemplateInterceptSpec = deserialize_config_value(spec, false, false).map_err(|e| tplerr(e.to_string()))?;
    let raw = match parsed {
      TemplateInterceptSpec::Namespace(ns) => ns,
      TemplateInterceptSpec::Obj(obj) => match obj.namespace {
        Some(ns) => ns,
        None if !has_namespace_field && obj.required.is_some() => return Ok(TemplateInterceptMeta { namespace: None }),
        None => return Err(tplerr("namespace must be a non-empty string")),
      },
    };
    let ns = raw.trim();
    if ns.is_empty() {
      return Err(tplerr("namespace must not be empty"));
    }
    if ns.contains('\0') {
      return Err(tplerr("namespace must not contain null bytes"));
    }
    if ns.contains('\\') {
      return Err(tplerr("namespace must not contain backslashes"));
    }
    let path = std::path::Path::new(ns);
    if ns.starts_with('/') || path.is_absolute() {
      return Err(tplerr("namespace must be a relative path"));
    }
    let mut has_normal = false;
    for comp in path.components() {
      match comp {
        std::path::Component::CurDir => {}
        std::path::Component::Normal(_) => has_normal = true,
        std::path::Component::ParentDir => return Err(tplerr("namespace must not contain `..` segments")),
        std::path::Component::RootDir | std::path::Component::Prefix(_) => return Err(tplerr("namespace must be a relative path")),
      }
    }
    if !has_normal || ns.split('/').any(|seg| seg == "..") {
      return Err(tplerr("invalid namespace path"));
    }
    Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
  }

  pub fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
    fn inner<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], anc_disabled: bool, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
      match v {
        ConfigValue::Array(xs) => xs.iter().try_for_each(|i| inner(i, extra_keys, anc_disabled, visit)),
        ConfigValue::Object(es) => {
          let disabled = anc_disabled || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
          if es.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group")
            && let Some(sub) = es.get("config")
          {
            inner(sub, extra_keys, disabled, visit)?;
          }
          for &k in extra_keys {
            if let Some(sub) = es.get(k) {
              inner(sub, extra_keys, disabled, visit)?;
            }
          }
          visit(v, es, disabled)
        }
        _ => Ok(()),
      }
    }
    inner(v, extra_keys, false, visit)
  }

  fn profile_rank(p: cordis_package_wasm::WasmResourceProfile) -> u8 {
    match p {
      cordis_package_wasm::WasmResourceProfile::Minimal => 0,
      cordis_package_wasm::WasmResourceProfile::Standard => 1,
      cordis_package_wasm::WasmResourceProfile::Polyglot => 2,
    }
  }

  pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
    let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
    let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let m: WasmPluginManifest = if is_json {
      serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
    } else {
      cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
    };
    m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
    Ok(m)
  }

  pub fn load_verified_sidecar(cfg_dir: &Path, canon_cfg_dir: Option<&Path>, raw: &str, trust_store: Option<&cordis_package_wasm::TrustStore>, max_wasm_bytes: usize) -> Option<WasmPluginManifest> {
    let store = trust_store?;
    let canon_dir = canon_cfg_dir?;
    let wp = cordis_fs::resolve_relative_path(cfg_dir, raw);
    let (_, sidecar) = load_confined_sidecar_manifest(&wp, Some(cfg_dir)).ok().flatten()?;
    let sig = sidecar.signature.as_ref()?;
    let rel_wasm = if !wp.is_absolute() {
      wp.as_path()
    } else if let Ok(r) = wp.strip_prefix(canon_dir) {
      r
    } else if let Ok(r) = wp.strip_prefix(cfg_dir) {
      r
    } else {
      return None;
    };
    if cordis_fs::has_traversal_or_abs(rel_wasm) {
      return None;
    }
    let anchor = cordis_fs::open_dir_nofollow(canon_dir).ok()?;
    let wasm_bytes = cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, rel_wasm, &wp, max_wasm_bytes).ok()?;
    cordis_package_wasm::verify_wasm_envelope(store, &wasm_bytes, sig, None, Some(&sidecar)).ok()?;
    Some(sidecar)
  }

  pub fn collect_verified_sidecars(
    wasm_plugins: &[String], cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&cordis_package_wasm::TrustStore>, max_wasm_bytes: usize,
  ) -> Vec<(Option<String>, WasmPluginManifest)> {
    if trust_store.is_none() {
      return Vec::new();
    }
    let Ok(canon_cfg_dir) = std::fs::canonicalize(cfg_dir) else {
      return Vec::new();
    };
    let mut verified = Vec::new();
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      if let Some(sidecar) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), raw, trust_store, max_wasm_bytes) {
        let key = Path::new(raw).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned).or_else(|| Some(format!("cli-wasm-{idx}")));
        verified.push((key, sidecar));
      }
    }
    for item in effective_tree {
      let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| -> Result<(), ()> {
        if !disabled
          && let Some(name) = es.get("name").and_then(ConfigValue::as_str)
          && cordis_package_wasm::is_wasm_path(name)
          && let Some(sidecar) = load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), name, trust_store, max_wasm_bytes)
        {
          let decl_key = decl
            .spec_id()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| Path::new(name).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned));
          verified.push((decl_key, sidecar));
        }
        Ok(())
      });
    }
    verified
  }

  pub fn resolve_worker_wasm_profile(
    explicit: Option<cordis_package_wasm::WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>,
    verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  ) -> cordis_package_wasm::WasmResourceProfile {
    if let Some(p) = explicit {
      return p;
    }
    let mut highest = cordis_package_wasm::WasmResourceProfile::Minimal;
    for m in wasm_manifests.values().chain(verified_sidecars.iter().map(|(_, m)| m)) {
      if let Some(p) = m.profile
        && profile_rank(p) > profile_rank(highest)
      {
        highest = p;
      }
    }
    for item in effective_tree {
      let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |_, es, disabled| -> Result<(), ()> {
        if !disabled
          && let Some(raw) = es.get("profile").and_then(ConfigValue::as_str)
          && let Some(p) = cordis_package_wasm::WasmResourceProfile::parse(raw)
          && profile_rank(p) > profile_rank(highest)
        {
          highest = p;
        }
        Ok(())
      });
    }
    highest
  }

  #[derive(Default)]
  struct PluginCeilingAcc {
    inject: HashSet<String>,
    events: HashSet<String>,
    outbound_hosts: HashSet<String>,
    env: HashSet<String>,
    kv_stores: HashSet<String>,
    variables: HashSet<String>,
    provides: HashSet<String>,
  }

  impl PluginCeilingAcc {
    fn merge_manifest(&mut self, m: &WasmPluginManifest) {
      self.inject.extend(m.inject.iter().cloned());
      self.events.extend(m.allowed_events.iter().cloned());
      self.outbound_hosts.extend(m.allowed_outbound_hosts.iter().cloned());
      self.env.extend(m.allowed_env.iter().cloned());
      self.kv_stores.extend(m.allowed_kv_stores.iter().cloned());
      self.variables.extend(m.allowed_variables.iter().cloned());
      self.provides.extend(m.allowed_provides.iter().cloned());
    }

    fn into_capability_set(mut self, env_allow: &HashSet<&str>) -> Result<cordis_package_wasm::WasmCapabilitySet, String> {
      self.env.retain(|k| env_allow.contains(k.as_str()));
      let mut caps = cordis_package_wasm::WasmCapabilitySet::deny_all()
        .with_allowed_inject(self.inject)
        .with_allowed_events(self.events)
        .with_allowed_env(self.env)
        .with_allowed_kv_stores(self.kv_stores)
        .with_allowed_variables(self.variables)
        .with_allowed_provides(self.provides);
      if !self.outbound_hosts.is_empty() {
        caps = caps.with_allowed_outbound_hosts(self.outbound_hosts).map_err(|e| e.to_string())?;
      }
      Ok(caps)
    }
  }

  pub fn resolve_worker_wasm_capabilities(
    wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  ) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
    let cli_inject: Vec<String> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    let env_allow: HashSet<&str> = env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
    let mut per_plugin: HashMap<String, PluginCeilingAcc> = HashMap::new();

    let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli_inject: bool| {
      if !k.is_empty() {
        let entry = per_plugin.entry(k.to_owned()).or_default();
        entry.merge_manifest(m);
        if add_cli_inject && m.signature.is_none() {
          entry.inject.extend(cli_inject.iter().cloned());
        }
      }
    };
    for item in effective_tree {
      let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, _es, disabled| -> Result<(), ()> {
        if !disabled && let Ok(m) = parse_decl_wasm_manifest(decl) {
          merge_for_key(m.name.trim(), &m, true);
        }
        Ok(())
      });
    }
    for (id_key, m) in wasm_manifests {
      for k in [m.name.trim(), id_key.trim()] {
        merge_for_key(k, m, true);
      }
    }
    for (decl_key, sidecar) in verified_sidecars {
      if let Some(dk) = decl_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        merge_for_key(dk, sidecar, false);
      } else {
        merge_for_key(sidecar.name.trim(), sidecar, false);
      }
    }

    let mut ceilings = HashMap::with_capacity(per_plugin.len());
    for (plugin, acc) in per_plugin {
      ceilings.insert(plugin, acc.into_capability_set(&env_allow)?);
    }
    Ok(cordis_package_wasm::WasmCapabilityCeilingPolicy::per_plugin(ceilings))
  }

  pub fn build_cli_wasm_inserts(
    wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], base_dir: &Path, cfg_dir: &Path,
  ) -> Result<(Vec<ConfigValue>, HashMap<String, WasmPluginManifest>), String> {
    let mut manifests = Vec::with_capacity(wasm_manifests.len());
    let mut manifests_by_name: HashMap<String, usize> = HashMap::with_capacity(wasm_manifests.len());
    for raw in wasm_manifests {
      let resolved = cordis_fs::resolve_relative_path(base_dir, raw);
      let manifest = load_wasm_manifest_file(&resolved)?;
      if !manifest.name.is_empty() && manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_some() {
        return Err(format!("duplicate --wasm-manifest name {:?}", manifest.name));
      }
      manifests.push(manifest);
    }
    if wasm_plugins.is_empty() {
      let mut typed_manifests = HashMap::with_capacity(manifests.len());
      for (idx, mut manifest) in manifests.into_iter().enumerate() {
        let name = manifest.name.trim();
        if name.is_empty() {
          let label = wasm_manifests.get(idx).map(String::as_str).unwrap_or("<unnamed>");
          return Err(format!("unnamed --wasm-manifest {label:?} cannot match any cordis.yml plugin without a non-empty `name`"));
        }
        if !wasm_inject.is_empty() && manifest.signature.is_none() {
          manifest.inject.extend(wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
        }
        typed_manifests.insert(name.to_owned(), manifest);
      }
      return Ok((Vec::new(), typed_manifests));
    }
    let mut used = vec![false; manifests.len()];
    let mut matched_indices: Vec<Option<usize>> = vec![None; wasm_plugins.len()];
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      let stem = Path::new(raw).file_stem().and_then(|s| s.to_str());
      if let Some(&m_idx) = stem.and_then(|st| manifests_by_name.get(st))
        && !used[m_idx]
      {
        used[m_idx] = true;
        matched_indices[idx] = Some(m_idx);
      }
    }
    if manifests.len() == wasm_plugins.len() {
      let remaining: Vec<usize> = used.iter().enumerate().filter_map(|(i, &u)| (!u).then_some(i)).collect();
      let mut rem_iter = remaining.into_iter();
      for slot in &mut matched_indices {
        if slot.is_none()
          && let Some(m_idx) = rem_iter.next()
        {
          used[m_idx] = true;
          *slot = Some(m_idx);
        }
      }
    }
    if let Some(unused_idx) = used.iter().position(|&u| !u) {
      let label = if manifests[unused_idx].name.is_empty() { wasm_manifests.get(unused_idx).map(String::as_str).unwrap_or("<unnamed>") } else { manifests[unused_idx].name.as_str() };
      return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
    }
    let canon_cfg_dir = std::fs::canonicalize(cfg_dir).ok();
    let mut inserts = Vec::with_capacity(wasm_plugins.len());
    let mut typed_manifests = HashMap::new();
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      let specifier = {
        let p = Path::new(raw);
        if p.is_absolute()
          && let Some(cb) = canon_cfg_dir.as_deref()
          && let Ok(cp) = cordis_fs::canonicalize_under_canon_root(cb, p, true)
          && let Ok(rel) = cp.strip_prefix(cb)
        {
          rel.to_string_lossy().replace('\\', "/")
        } else {
          raw.clone()
        }
      };
      let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
      let plugin_id = matched.filter(|m| !m.name.is_empty()).map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
      let mut fields: Vec<(String, ConfigValue)> = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier))];
      let trimmed_inject = || wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty());
      let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
        for svc in trimmed_inject() {
          if !base.iter().any(|x| x == svc) {
            base.push(svc.to_owned());
          }
        }
        if !base.is_empty() {
          fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
        }
      };
      if let Some(m) = matched {
        let mut manifest = m.clone();
        if !wasm_inject.is_empty() {
          if manifest.signature.is_some() {
            let mut base: Vec<String> = manifest.inject.iter().cloned().collect();
            base.sort();
            push_inject(&mut fields, base);
          } else {
            manifest.inject.extend(trimmed_inject().map(str::to_owned));
          }
        }
        typed_manifests.insert(plugin_id, manifest);
      } else {
        push_inject(&mut fields, Vec::new());
      }
      inserts.push(ConfigValue::object(fields));
    }
    Ok((inserts, typed_manifests))
  }

  fn is_decl_disabled_val(decl: &ConfigValue) -> bool {
    matches!(decl.get("disabled"), Some(ConfigValue::Bool(true)))
  }

  pub fn spawn_wasm_inner_fiber(
    inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, decl_inject: cordis_core::Inject, wasm: &WasmSpawnerState,
  ) -> Result<cordis_core::Fiber, cordis_core::CoreError> {
    let cerr = |m: String| cordis_core::CoreError::custom(m);
    let loader = wasm.loader()?;
    let (path, manifest) = prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader), &wasm.preloaded_manifests).map_err(|(c, m)| cerr(format!("{c}: {m}")))?;
    let manifest = std::sync::Arc::new(manifest);
    let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
    let inject = merge_component_inject(&loader.resolve_manifest_inject(&manifest), decl_inject.clone());
    let shared = std::sync::Arc::new((path, manifest, loader, wasm.plugins.clone(), inject.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone()));
    let wrapper = cordis_core::Component::from_executor(std::sync::Arc::new(move |ctx, raw_cfg| {
      let shared = std::sync::Arc::clone(&shared);
      Box::pin(async move {
        let (path, manifest, loader, table, child_inject, preloaded_manifest, decl_inject, base_dir) = &*shared;
        let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cordis_core::CoreError::custom("wasm config mismatch"))?;
        if is_decl_disabled_val(&cur) {
          return Ok(cordis_core::EffectOutput::None);
        }
        let compiled = loader
          .compile(cordis_package_wasm::WasmSource::File(path.clone()), cordis_package_wasm::CompileOptions { manifest: Some((**manifest).clone()), ..cordis_package_wasm::CompileOptions::default() })
          .await
          .map_err(|e| cordis_core::CoreError::custom(format!("WASM_COMPILE_FAILED: {e}")))?
          .ok_or_else(|| cordis_core::CoreError::custom("WASM_COMPILE_FAILED: unexpected cache skip"))?;
        let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
        let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
          (cordis_package_wasm::WasmPluginAbiVersion::V1_0_0, Some(v)) => {
            cordis_package_wasm::WasmPluginConfig::from_entries(&lower_config_value_to_entries(v)?).map_err(|e| cordis_core::CoreError::custom(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?
          }
          _ => cordis_package_wasm::WasmPluginConfig::empty(),
        };
        let observer = cordis_package_wasm::WasmPluginObserver::new();
        let component = loader
          .into_component(
            compiled,
            cordis_package_wasm::ComponentOptions { manifest: Some((**manifest).clone()), observer: Some(observer.clone()), ..cordis_package_wasm::ComponentOptions::default() },
          )
          .map_err(|e| cordis_core::CoreError::custom(format!("WASM_POLICY_DENIED: {e}")))?
          .with_inject(child_inject.clone());
        let child = ctx.use_component_with(component.clone(), std::sync::Arc::new(wasm_cfg), cordis_core::FiberOptions::default())?;
        child.await_active().await?;
        let fid = ctx.fiber().id();
        let reload_context = Some(WasmDeclReloadContext { decl: (*cur).clone(), preloaded_manifest: preloaded_manifest.clone(), decl_inject: decl_inject.clone(), base_dir: base_dir.clone() });
        table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: std::sync::Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
        let tbl = table.clone();
        Ok(cordis_core::EffectOutput::async_disposer(move || {
          Box::pin(async move {
            let _ = child.dispose().await;
            let _ = tbl.remove_by_fiber(fid);
            Ok(())
          })
        }))
      })
    }))
    .with_name(format!("wasm:{name}"))
    .with_inject(inject);
    inner_ctx.use_component_with(wrapper, std::sync::Arc::new(decl.clone()), cordis_core::FiberOptions::default())
  }

  fn schema_str() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::String { min_len: None, max_len: None, one_of: None }
  }
  fn schema_enum(vals: &[&str]) -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::String { min_len: None, max_len: None, one_of: Some(vals.iter().map(|&v| v.to_owned()).collect()) }
  }
  fn schema_str_arr() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::Array { items: Box::new(schema_str()), max_items: None }
  }
  fn schema_any_obj() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::object().lenient().build()
  }
  fn schema_u0() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::Integer { min: Some(0), max: None }
  }
  fn schema_u1() -> cordis_spec::SchemaType {
    cordis_spec::SchemaType::Integer { min: Some(1), max: None }
  }
  fn build_obj_schema(mut b: cordis_spec::ObjectBuilder, fields: &[(&str, cordis_spec::SchemaType, bool, &str)]) -> cordis_spec::ObjectBuilder {
    for (k, ty, req, desc) in fields {
      b = b.field(k, ty.clone(), *req);
      if !desc.is_empty() {
        b = b.with_description(*desc);
      }
    }
    b
  }
  fn add_fields(mut b: cordis_spec::ObjectBuilder, keys: &[&str], ty: impl Fn() -> cordis_spec::SchemaType) -> cordis_spec::ObjectBuilder {
    for &k in keys {
      b = b.field(k, ty(), false);
    }
    b
  }

  fn cordis_yml_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      let str_or_arr = || SchemaType::Union { variants: vec![schema_str(), schema_str_arr()] };
      let arr_of = |t: SchemaType| SchemaType::Array { items: Box::new(t), max_items: None };
      let plugin_spec = build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("id", schema_str(), false, "Unique plugin instance identifier"),
          ("name", schema_str(), true, "Built-in @cordisjs/* service name or .wasm plugin path"),
          ("disabled", SchemaType::Boolean, false, "Disable this plugin entry"),
          ("config", schema_any_obj(), false, "Plugin or service configuration object"),
          ("inject", SchemaType::Union { variants: vec![schema_str(), schema_str_arr(), schema_any_obj()] }, false, "Host services injected into the plugin"),
          ("profile", schema_enum(&["minimal", "standard", "polyglot"]), false, ""),
          ("fs_root", schema_str(), false, "Confined filesystem root for WASM plugin"),
          ("limits", schema_any_obj(), false, "WASM resource limit overrides"),
          ("wasi", schema_any_obj(), false, "WASI capability policy"),
        ],
      )
      .build();
      let plugin_build = add_fields(
        build_obj_schema(
          SchemaType::object().lenient(),
          &[
            ("id", schema_str(), false, ""),
            ("source", schema_str(), true, "Plugin source directory"),
            ("toolchain", schema_enum(&["auto", "rust"]), false, ""),
            ("world", schema_enum(&["plugin"]), false, ""),
            ("sign_key", schema_str(), false, "ML-DSA-65 signing secret key path"),
            ("output", schema_str(), true, "Output .wasm artifact path"),
            ("artifact", schema_str(), false, "Intermediate built .wasm artifact path"),
          ],
        ),
        &["watch", "watch_ignore", "ignore_dirs", "watch_extensions", "build"],
        str_or_arr,
      )
      .build();
      build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("plugins", arr_of(plugin_spec.clone()), false, "Plugin and service declarations"),
          ("wasm_plugins", arr_of(plugin_spec), false, "WASM plugin declarations"),
          ("builds", arr_of(plugin_build.clone()), false, "WASM plugin build targets"),
          ("plugin_builds", arr_of(plugin_build), false, "WASM plugin build targets"),
        ],
      )
      .build()
    });
    &SCHEMA
  }

  fn server_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      let port = || SchemaType::Integer { min: Some(0), max: Some(65535) };
      add_fields(
        build_obj_schema(
          SchemaType::object().lenient().field_with_default("host", schema_str(), ConfigValue::String("127.0.0.1".into())).with_description("Bind host address"),
          &[
            ("port", port(), false, "Bind TCP port"),
            ("max_port", port(), false, "Upper port bound for fallback"),
            ("public_url", schema_str(), false, "Externally visible base URL"),
            ("body_limit", schema_u0(), false, "Maximum request body size in bytes"),
            ("force_close_connections", SchemaType::Boolean, false, "Force-close connections on shutdown"),
            ("return_503_on_closing", SchemaType::Boolean, false, "Return HTTP 503 while shutting down"),
            ("workers", schema_u1(), false, "HTTP worker thread count"),
            ("compression", schema_any_obj(), false, "Response compression settings"),
            ("request_id_header", schema_str(), false, ""),
            ("security_headers", schema_any_obj(), false, "HTTP security response header policy"),
            ("health", schema_any_obj(), false, "Liveness and readiness probe configuration"),
            ("error_format", schema_enum(&["json", "text", "html"]), false, ""),
            ("tls", schema_any_obj(), false, "TLS certificate and key configuration"),
          ],
        ),
        &[
          "close_timeout_ms", "max_payload", "heartbeat_interval_ms", "heartbeat_timeout_ms", "keep_alive_ms", "client_request_timeout_ms", "request_timeout_ms", "max_connections", "max_header_bytes",
        ],
        schema_u0,
      )
      .build()
    });
    &SCHEMA
  }

  fn http_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      add_fields(
        build_obj_schema(
          SchemaType::object().lenient(),
          &[
            ("base_url", schema_str(), false, "Default base URL for outbound requests"),
            ("headers", SchemaType::Map { values: Box::new(schema_str()) }, false, "Default request headers"),
            ("timeout", schema_u0(), false, "Total request timeout in milliseconds"),
            ("connect_timeout", schema_u0(), false, "TCP connect timeout in milliseconds"),
            ("redirect", schema_enum(&["follow", "error", "manual"]), false, ""),
            ("auto_decompress", SchemaType::Boolean, false, ""),
            ("max_decompression_ratio", schema_u1(), false, ""),
            ("keep_alive", SchemaType::Boolean, false, ""),
            ("proxy_agent", schema_str(), false, ""),
            ("no_proxy", schema_str_arr(), false, ""),
            ("retry", schema_any_obj(), false, "Retry policy configuration"),
            ("tls", schema_any_obj(), false, "Outbound TLS configuration"),
            ("block_private_ips", SchemaType::Boolean, false, "SSRF protection blocking private IP ranges"),
            ("allow_loopback", SchemaType::Boolean, false, "Permit requests to loopback addresses"),
          ],
        ),
        &["headers_timeout", "body_timeout", "max_redirects", "max_body_bytes", "max_sse_event_bytes"],
        schema_u0,
      )
      .build()
    });
    &SCHEMA
  }

  fn env_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      build_obj_schema(
        SchemaType::object().lenient(),
        &[
          ("mode", schema_str(), false, "Environment mode name (e.g. development, production)"),
          ("env_dir", schema_str(), false, "Directory containing .env files"),
          ("env_file_path", schema_str_arr(), false, "Explicit .env file paths"),
          ("env_prefix", schema_str_arr(), false, "Allowed environment variable prefixes"),
        ],
      )
      .build()
    });
    &SCHEMA
  }

  fn template_config_schema() -> &'static cordis_spec::SchemaType {
    use cordis_spec::SchemaType;
    static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
      build_obj_schema(
        SchemaType::object(),
        &[
          ("max_fuel", schema_u1(), false, "Maximum VM execution fuel per render"),
          ("max_depth", schema_u1(), false, "Maximum template nesting/call depth"),
          ("max_loop_iterations", schema_u1(), false, "Maximum loop iterations per render"),
          ("max_allocations", schema_u1(), false, "Maximum heap allocations per render"),
          ("max_artifacts", schema_u1(), false, "Maximum compiled templates retained in cache"),
          ("max_source_bytes", schema_u1(), false, "Maximum template source file size in bytes"),
          ("max_scoped_per_shard", schema_u1(), false, "Maximum scoped compiled templates per cache shard"),
        ],
      )
      .build()
    });
    &SCHEMA
  }

  pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static cordis_spec::SchemaType, &'static str, &'static str), String> {
    match service {
      None => Ok((cordis_yml_schema(), "cordis.yml", "Cordis application configuration schema")),
      Some("@cordisjs/server" | "server") => Ok((server_config_schema(), "@cordisjs/server", "Cordis HTTP server service configuration")),
      Some("@cordisjs/http" | "http") => Ok((http_config_schema(), "@cordisjs/http", "Cordis HTTP client service configuration")),
      Some("@cordisjs/env" | "env") => Ok((env_config_schema(), "@cordisjs/env", "Cordis environment service configuration")),
      Some("@cordisjs/template" | "template") => Ok((template_config_schema(), "@cordisjs/template", "Cordis template service configuration")),
      Some("wasm-manifest" | "manifest") => Ok((decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
      Some(s) => Err(format!("unknown service `{s}` for schema export")),
    }
  }
}

pub mod build_types {
  use std::fmt;
  use std::path::{Path, PathBuf};

  use cordis_fs::{ensure_parent, non_empty_parent, parent_dir_or_dot, read_bounded_bytes, read_bounded_bytes_async};
  use cordis_integrity::{ML_DSA_65_SECRET_KEY_LEN, MlDsa65SecretKey, Zeroizing};
  use serde::{Deserialize, Serialize};

  use crate::decl::decl::load_confined_sidecar_manifest;
  use cordis_package_wasm::{decode_postcard, find_forbidden_native_extension, is_wasm_path};

  pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
  pub const DEFAULT_WIT_WORLD: &str = "plugin";
  pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin"];
  pub const SECRET_KEY_FILE_VERSION: u16 = 1;
  pub use crate::cli::env::io::MAX_KEY_FILE_BYTES;
  #[cfg(feature = "builder")]
  pub use crate::cli::env::io::{MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES};
  pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
    &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];

  #[derive(Serialize, Deserialize)]
  pub struct SecretKeyFileEnvelope {
    pub version: u16,
    pub secret_key_bytes: Zeroizing<Vec<u8>>,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum PluginToolchain {
    Auto,
    Rust,
  }

  impl PluginToolchain {
    pub fn parse(raw: &str) -> Result<Self, String> {
      match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Self::Auto),
        "rust" | "rs" | "cargo" => Ok(Self::Rust),
        o => Err(format!(
          "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust; \
           for other languages, configure an explicit `build: [...]` command in cordis.yml)"
        )),
      }
    }

    pub const fn as_str(self) -> &'static str {
      match self {
        Self::Auto => "auto",
        Self::Rust => "rust",
      }
    }
  }

  impl fmt::Display for PluginToolchain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(self.as_str())
    }
  }

  pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
    match raw.trim() {
      "plugin" => Ok("plugin"),
      o => Err(format!("unsupported WIT world \"{o}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct PluginPolicyError {
    pub path: String,
    pub reason: String,
  }

  impl fmt::Display for PluginPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "plugin policy violation for {:?}: {}", self.path, self.reason)
    }
  }
  impl std::error::Error for PluginPolicyError {}

  pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
    let t = path.trim();
    let perr = |r: String| PluginPolicyError { path: path.into(), reason: r };
    if t.is_empty() {
      Err(perr("plugin path cannot be empty".into()))
    } else if let Some(ext) = find_forbidden_native_extension(t) {
      Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")))
    } else if !is_wasm_path(t) {
      Err(perr("only .wasm plugin modules are supported".into()))
    } else {
      Ok(())
    }
  }

  fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
      One(String),
      Many(Vec<String>),
      Null,
    }
    Ok(match OneOrMany::deserialize(d)? {
      OneOrMany::One(s) => vec![s],
      OneOrMany::Many(v) => v,
      OneOrMany::Null => Vec::new(),
    })
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct PluginBuildConfig {
    #[serde(default)]
    pub id: Option<String>,
    pub source: String,
    #[serde(default)]
    pub toolchain: Option<PluginToolchain>,
    #[serde(default)]
    pub world: Option<String>,
    #[serde(default)]
    pub sign_key: Option<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_ignore: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub ignore_dirs: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub watch_extensions: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")]
    pub build: Vec<String>,
    #[serde(alias = "name")]
    pub output: String,
    #[serde(default)]
    pub artifact: Option<String>,
  }

  impl PluginBuildConfig {
    pub fn validate(&self) -> Result<(), PluginPolicyError> {
      let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
      if self.source.trim().is_empty() {
        return Err(perr("plugin build `source` path cannot be empty"));
      }
      validate_wasm_plugin_path(&self.output)?;
      if let Some(ref a) = self.artifact {
        validate_wasm_plugin_path(a)?;
      }
      if let Some(ref w) = self.world {
        validate_wit_world(w).map_err(|r| perr(&r))?;
      }
      if self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty()) {
        return Err(perr("plugin build `sign_key` path cannot be empty"));
      }
      if self.build.first().is_some_and(|p| p.trim().is_empty()) {
        return Err(perr("plugin build command program (argv[0]) cannot be empty"));
      }
      Ok(())
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct BuildRunOptions {
    pub target: String,
    pub world: Option<String>,
    pub release: bool,
    pub jobs: Option<usize>,
    pub sign_key: Option<String>,
  }

  impl Default for BuildRunOptions {
    fn default() -> Self {
      Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None }
    }
  }

  pub fn resolve_wasm_signing_plugin_name(wasm_path: &Path, explicit_override: Option<&str>, explicit_id: Option<&str>) -> Option<String> {
    explicit_override
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(String::from)
      .or_else(|| load_confined_sidecar_manifest(wasm_path, None).ok().flatten().map(|(_, m)| m.name).filter(|s| !s.trim().is_empty()))
      .or_else(|| explicit_id.map(str::trim).filter(|s| !s.is_empty()).map(String::from))
      .or_else(|| wasm_path.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from))
  }

  pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let meta = std::fs::metadata(path).map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
      let mode = meta.permissions().mode() & 0o777;
      if mode & 0o077 != 0 {
        return Err(format!("refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)", path.display(), mode));
      }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
  }

  pub fn decode_secret_key(b: &Zeroizing<Vec<u8>>, p: &Path) -> Result<MlDsa65SecretKey, String> {
    if b.len() == ML_DSA_65_SECRET_KEY_LEN {
      return MlDsa65SecretKey::try_from_slice(b).map_err(|e| format!("invalid raw secret key: {e}"));
    }
    let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| format!("invalid secret key envelope: {e}"))?;
    if env.version != SECRET_KEY_FILE_VERSION {
      return Err(format!("unsupported secret key version {} in {}", env.version, p.display()));
    }
    MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))
  }

  pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
    decode_secret_key(&Zeroizing::new(read_bounded_bytes(p, MAX_KEY_FILE_BYTES).map_err(|e| format!("read secret key: {e}"))?), p)
  }

  pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
    let raw = read_bounded_bytes_async(p, MAX_KEY_FILE_BYTES).await.map_err(|e| format!("read secret key: {e}"))?;
    decode_secret_key(&Zeroizing::new(raw), p)
  }

  fn random_temp_sibling(p: &Path) -> std::result::Result<PathBuf, String> {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&r);
    let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
    Ok(non_empty_parent(p).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
  }

  fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> std::result::Result<(), String> {
    use std::io::Write;
    let parent = parent_dir_or_dot(p);
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("create {lbl}: {e}"))?;
    let name = p.file_name().ok_or_else(|| format!("create {lbl}: path {} has no file name", p.display()))?;
    let mut f = cordis_fs::open_file_nofollow_in(&canon_parent, Path::new(name), cordis_fs::SafeOpenOptions::write_create_new().with_mode(mode)).map_err(|e| format!("create {lbl}: {e}"))?;
    if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
      drop(f);
      let _ = std::fs::remove_file(p);
      return Err(format!("write {lbl}: {e}"));
    }
    Ok(())
  }

  pub fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> std::result::Result<(), String> {
    use std::io::ErrorKind;
    ensure_parent(p)?;
    match std::fs::symlink_metadata(p) {
      Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
      Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
      Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(format!("inspect {lbl}: {e}")),
    }
    let tmp = random_temp_sibling(p)?;
    create_and_write_file(&tmp, b, mode, "temp key")?;
    std::fs::rename(&tmp, p).map_err(|e| {
      let _ = std::fs::remove_file(&tmp);
      format!("replace {lbl}: {e}")
    })
  }

  pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> std::result::Result<(), String> {
    write_file_atomic_with_mode(p, b, 0o644, lbl, true)
  }

  pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
    let mut store = cordis_package_wasm::TrustStore::new();
    for raw in paths {
      let res = match base {
        Some(b) => cordis_fs::resolve_relative_path(b, raw),
        None => PathBuf::from(raw),
      };
      store.extend_from(cordis_package_wasm::TrustStore::load_from_path(&res).map_err(|e| format!("load trust key: {e}"))?);
    }
    Ok(store)
  }

  #[derive(Debug, Clone)]
  pub struct KeygenOutput {
    pub secret_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub key_id: cordis_integrity::Blake3Hash,
  }
  impl fmt::Display for KeygenOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nKey ID     : {}", self.secret_key_path.display(), self.public_key_path.display(), self.key_id.to_hex())
    }
  }

  #[derive(Debug, Clone)]
  pub struct SignWasmOutput {
    pub wasm_path: PathBuf,
    pub signature_path: PathBuf,
    pub digest: cordis_integrity::Blake3Hash,
    pub signer_key_id: cordis_integrity::Blake3Hash,
    pub plugin_name: String,
  }
  impl fmt::Display for SignWasmOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(
        f,
        "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
        self.wasm_path.display(),
        self.signature_path.display(),
        self.plugin_name,
        self.digest.to_hex(),
        self.signer_key_id.to_hex()
      )
    }
  }

  #[derive(Debug, Clone)]
  pub struct SignLedgerOutput {
    pub ledger_path: PathBuf,
    pub signature_path: PathBuf,
    pub entry_count: u64,
    pub head_hash: cordis_integrity::Blake3Hash,
    pub signer_key_id: cordis_integrity::Blake3Hash,
  }
  impl fmt::Display for SignLedgerOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(
        f,
        "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
        self.ledger_path.display(),
        self.signature_path.display(),
        self.entry_count,
        self.head_hash.to_hex(),
        self.signer_key_id.to_hex()
      )
    }
  }

  #[derive(Debug, Clone)]
  pub struct VerifyLedgerOutput {
    pub ledger_path: PathBuf,
    pub signature_path: Option<PathBuf>,
    pub entry_count: u64,
    pub head_hash: cordis_integrity::Blake3Hash,
    pub signer_key_id: Option<cordis_integrity::Blake3Hash>,
  }
  impl fmt::Display for VerifyLedgerOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match (&self.signature_path, &self.signer_key_id) {
        (Some(sig), Some(kid)) => write!(
          f,
          "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
          self.ledger_path.display(),
          sig.display(),
          self.entry_count,
          self.head_hash.to_hex(),
          kid.to_hex()
        ),
        _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
      }
    }
  }

  #[derive(Debug, Clone)]
  pub struct VerifyWasmOutput {
    pub wasm_path: PathBuf,
    pub signature_path: PathBuf,
    pub digest: cordis_integrity::Blake3Hash,
    pub signer_key_id: cordis_integrity::Blake3Hash,
    pub plugin_name: Option<String>,
  }
  impl fmt::Display for VerifyWasmOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(
        f,
        "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
        self.wasm_path.display(),
        self.signature_path.display(),
        self.plugin_name.as_deref().unwrap_or("<unspecified>"),
        self.digest.to_hex(),
        self.signer_key_id.to_hex()
      )
    }
  }

  const MAX_WASM_BYTES: usize = 64 * 1024 * 1024;
  const MAX_LEDGER_BYTES: usize = 16 * 1024 * 1024;
  const MAX_SIG_BYTES: usize = 256 * 1024;

  fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
    let b = read_bounded_bytes(p, MAX_WASM_BYTES).map_err(|e| format!("read wasm: {e}"))?;
    cordis_package_wasm::validate_wasm_component_header(Some(p), &b).map_err(|e| format!("invalid WASM component: {e}"))?;
    Ok(b)
  }

  pub fn keygen_to_files(out_secret: &str, out_public: &str, force: bool) -> Result<KeygenOutput, String> {
    use cordis_integrity::codec::PostcardCodec;
    let (sk_p, pk_p) = (PathBuf::from(out_secret), PathBuf::from(out_public));
    let kp = cordis_integrity::MlDsa65Keypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
    let key_id = kp.public_key().key_id();
    let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: Zeroizing::new(kp.secret_key().try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec()) };
    let sk_b = Zeroizing::new(cordis_package_wasm::encode_postcard(&env).map_err(|e| format!("encode secret key: {e}"))?);
    let pk_b = kp.public_key().to_postcard().map_err(|e| format!("encode public key: {e}"))?;
    write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", force)?;
    if let Err(err) = write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", force) {
      if !force {
        let _ = std::fs::remove_file(&sk_p);
      }
      return Err(err);
    }
    Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, key_id })
  }

  pub fn sign_wasm_file(wasm_path: &str, secret_key_path: &str, plugin_name: Option<&str>, out_path: Option<&str>) -> Result<SignWasmOutput, String> {
    let wp = PathBuf::from(wasm_path);
    let sk_path = Path::new(secret_key_path);
    validate_secret_key_permissions(sk_path)?;
    let (bytes, sk) = (read_valid_wasm(&wp)?, load_secret_key(sk_path)?);
    let pname = resolve_wasm_signing_plugin_name(&wp, plugin_name, None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
    let env = cordis_package_wasm::sign_wasm_artifact(&sk, &bytes, Some(pname.clone()), None).map_err(|e| format!("sign failed: {e}"))?;
    let sp = out_path.map_or_else(|| cordis_package_wasm::wasm_signature_sidecar_path(&wp), PathBuf::from);
    write_file_atomic(&sp, &cordis_package_wasm::encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
    Ok(SignWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: pname })
  }

  pub fn sign_ledger_file(ledger_path: &str, secret_key_path: &str, out_path: Option<&str>) -> Result<SignLedgerOutput, String> {
    let lp = PathBuf::from(ledger_path);
    let sk_path = Path::new(secret_key_path);
    validate_secret_key_permissions(sk_path)?;
    let raw = read_bounded_bytes(&lp, MAX_LEDGER_BYTES).map_err(|e| format!("read ledger: {e}"))?;
    let ledger = cordis_integrity::IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
    let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| format!("sign checkpoint: {e}"))?;
    let sp = out_path.map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
    write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
    Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count: cp.entry_count, head_hash: cp.head_hash, signer_key_id: cp.key_id })
  }

  pub fn verify_ledger_file(ledger_path: &str, sig_path: Option<&str>, trust_keys: &[String]) -> Result<VerifyLedgerOutput, String> {
    let lp = PathBuf::from(ledger_path);
    let raw = read_bounded_bytes(&lp, MAX_LEDGER_BYTES).map_err(|e| format!("read ledger: {e}"))?;
    let ledger = cordis_integrity::IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
    let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
    if sig_path.is_none() && trust_keys.is_empty() {
      return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
    }
    if trust_keys.is_empty() {
      return Err("missing required `--trust-key <path>` to verify ledger checkpoint".to_owned());
    }
    let sp = sig_path.map_or_else(|| cordis_integrity::LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
    let sig_raw = read_bounded_bytes(&sp, MAX_SIG_BYTES).map_err(|e| format!("read checkpoint: {e}"))?;
    let cp = cordis_integrity::LedgerCheckpoint::from_postcard(&sig_raw).map_err(|e| format!("invalid checkpoint: {e}"))?;
    let store = load_trust_store_from_paths(trust_keys, None)?;
    let Some(pk) = store.get(&cp.key_id) else {
      return Err(format!("verify checkpoint failed: untrusted signer key {}", cp.key_id.to_hex()));
    };
    ledger.verify_checkpoint(&cp, pk).map_err(|e| format!("verify checkpoint failed: {e}"))?;
    Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
  }

  pub fn verify_wasm_file(wasm_path: &str, sig_path: Option<&str>, trust_keys: &[String], plugin_name: Option<&str>) -> Result<VerifyWasmOutput, String> {
    if trust_keys.is_empty() {
      return Err("missing required `--trust-key <path>` to verify WASM signature".to_owned());
    }
    let wp = PathBuf::from(wasm_path);
    let bytes = read_valid_wasm(&wp)?;
    let sp = sig_path.map_or_else(|| cordis_package_wasm::wasm_signature_sidecar_path(&wp), PathBuf::from);
    let raw = read_bounded_bytes(&sp, MAX_SIG_BYTES).map_err(|e| format!("read sig: {e}"))?;
    let env = cordis_package_wasm::decode_wasm_envelope(&raw).map_err(|e| format!("invalid sig: {e}"))?;
    let store = load_trust_store_from_paths(trust_keys, None)?;
    cordis_package_wasm::verify_wasm_envelope(&store, &bytes, &env, plugin_name, None).map_err(|e| format!("verify failed: {e}"))?;
    Ok(VerifyWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: env.body.plugin_name })
  }
}

pub mod config_env {
  use std::collections::{BTreeMap, HashMap};

  use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
  use serde::{Deserialize, Serialize};

  pub const GROUP_NAME: &str = "@cordisjs/group";
  pub const MAX_INTERPOLATION_DEPTH: usize = 64;
  pub const DEFAULT_ENV_SEPARATOR: &str = "__";
  pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];
  const DEPTH_MSG: &str = "interpolation recursion depth limit exceeded";

  pub type OriginMap = HashMap<Vec<PathSegment>, String>;

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SourceLocation {
    pub filename: String,
    pub line: usize,
    pub column: usize,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct InterpolationIssue {
    pub key: String,
    pub path: Vec<PathSegment>,
    pub message: String,
    pub location: Option<SourceLocation>,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct InterpolateEnvResponse {
    pub value: ConfigValue,
    pub issues: Vec<InterpolationIssue>,
  }

  pub trait EnvLookup {
    fn get_var(&self, key: &str) -> Option<&str>;
  }

  impl EnvLookup for BTreeMap<String, String> {
    fn get_var(&self, key: &str) -> Option<&str> {
      self.get(key).map(String::as_str)
    }
  }
  impl EnvLookup for HashMap<String, String> {
    fn get_var(&self, key: &str) -> Option<&str> {
      self.get(key).map(String::as_str)
    }
  }

  fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
  }

  pub fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
    match v {
      ConfigValue::Object(es) if !es.is_empty() => {
        for (k, val) in es {
          pos_path.push(PathSegment::Key(k.clone()));
          record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
      ConfigValue::Array(xs) if !xs.is_empty() => {
        for (i, val) in xs.iter().enumerate() {
          pos_path.push(PathSegment::Index(i));
          record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
      _ if !pos_path.is_empty() => {
        out.insert(pos_path.clone(), source.to_owned());
      }
      _ => {}
    }
  }

  /// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
  pub fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
    let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
      if let Some(orig) = origins {
        record_leaf_origins(overlay, pos_path, ov_src, orig);
      }
      return overlay.clone();
    };
    let mut merged = b.clone();
    for (k, v) in o {
      if origins.is_some() {
        pos_path.push(PathSegment::Key(k.clone()));
      }
      let next_val = match merged.get(k) {
        Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
        None => {
          if let Some(orig) = origins.as_deref_mut() {
            record_leaf_origins(v, pos_path, ov_src, orig);
          }
          v.clone()
        }
      };
      if origins.is_some() {
        pos_path.pop();
      }
      merged.insert(k.clone(), next_val);
    }
    ConfigValue::Object(merged)
  }

  pub fn interpolate_env(v: &ConfigValue, env: &BTreeMap<String, String>, base: &[PathSegment]) -> InterpolateEnvResponse {
    interpolate_env_with(v, env, base)
  }

  pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
    let (mut path, mut issues) = (base.to_vec(), Vec::new());
    let value = interpolate_walk(v, env, &mut path, &mut issues, None, 0);
    InterpolateEnvResponse { value, issues }
  }

  pub fn interpolate_env_items<E: EnvLookup>(items: &[ConfigValue], env: &E, base: &[PathSegment]) -> (Vec<ConfigValue>, Vec<InterpolationIssue>) {
    let (mut path, mut issues) = (base.to_vec(), Vec::new());
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
      path.push(PathSegment::Index(idx));
      let val = interpolate_walk(item, env, &mut path, &mut issues, None, 1);
      path.pop();
      out.push(val);
    }
    (out, issues)
  }

  fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
    issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
  }

  pub fn interpolate_walk<E: EnvLookup>(
    v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
  ) -> ConfigValue {
    if depth >= MAX_INTERPOLATION_DEPTH {
      push_issue(issues, "", path, DEPTH_MSG);
      return ConfigValue::Null;
    }
    match v {
      ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
        let mut used_vars = Vec::new();
        let mut resolved = String::with_capacity(s.len());
        let mut interp = Interp { env, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
        cordis_fs::env::expand_template(s, &mut resolved, depth, &mut interp);
        if !used_vars.is_empty()
          && let Some(pv) = pos_vars
          && !path.is_empty()
        {
          pv.insert(path.clone(), used_vars);
        }
        ConfigValue::String(resolved)
      }
      ConfigValue::Array(items) => ConfigValue::Array(
        items
          .iter()
          .enumerate()
          .map(|(idx, item)| {
            path.push(PathSegment::Index(idx));
            let val = interpolate_walk(item, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
            path.pop();
            val
          })
          .collect(),
      ),
      ConfigValue::Object(entries) => ConfigValue::object(
        entries
          .iter()
          .map(|(k, v)| {
            path.push(PathSegment::Key(k.clone()));
            let val = interpolate_walk(v, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
            let key = match path.pop() {
              Some(PathSegment::Key(k)) => k,
              _ => k.clone(),
            };
            (key, val)
          })
          .collect::<Vec<_>>(),
      ),
      _ => v.clone(),
    }
  }

  struct Interp<'a, E: EnvLookup> {
    env: &'a E,
    path: &'a [PathSegment],
    issues: &'a mut Vec<InterpolationIssue>,
    used_vars: Option<&'a mut Vec<String>>,
  }

  impl<E: EnvLookup> Interp<'_, E> {
    fn record_var(&mut self, var: &str) {
      if let Some(vars) = self.used_vars.as_deref_mut()
        && !vars.iter().any(|existing| existing == var)
      {
        vars.push(var.to_owned());
      }
    }
  }

  impl<E: EnvLookup> cordis_fs::env::ExpandHooks for Interp<'_, E> {
    fn max_depth(&self) -> usize {
      MAX_INTERPOLATION_DEPTH
    }
    fn escape_double_dollar_brace(&self) -> bool {
      true
    }
    fn on_depth_exceeded(&mut self) {
      push_issue(self.issues, "", self.path, DEPTH_MSG);
    }
    fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
      let b = expr.as_bytes();
      let op = b.windows(2).position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?')).map(|p| (p, b[p + 1]));
      match op {
        Some((pos, kind)) if is_var(&expr[..pos]) => {
          let var = &expr[..pos];
          self.record_var(var);
          if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
            out.push_str(v);
            return Some(false);
          }
          if kind == b'-' {
            let def_raw = &expr[pos + 2..];
            if def_raw.as_bytes().contains(&b'$') {
              cordis_fs::env::expand_template(def_raw, out, depth + 1, self);
            } else {
              out.push_str(def_raw);
            }
            Some(false)
          } else {
            let custom = &expr[pos + 2..];
            let msg = if custom.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {custom}") };
            push_issue(self.issues, var, self.path, msg);
            Some(false)
          }
        }
        None if is_var(expr) => {
          self.record_var(expr);
          match self.env.get_var(expr) {
            Some(v) => out.push_str(v),
            None => {
              let msg = format!("missing environment variable {expr}");
              push_issue(self.issues, expr, self.path, msg);
            }
          }
          Some(false)
        }
        _ => None,
      }
    }
  }

  fn is_var(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
  }

  /// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
  pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
    match raw {
      "" => ConfigValue::String(String::new()),
      "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
      "true" | "True" | "TRUE" => ConfigValue::Bool(true),
      "false" | "False" | "FALSE" => ConfigValue::Bool(false),
      _ => {
        if let Ok(n) = raw.parse::<i64>() {
          return ConfigValue::Int(n);
        }
        if raw.contains(['.', 'e', 'E'])
          && let Ok(f) = raw.parse::<f64>()
          && f.is_finite()
        {
          return ConfigValue::Float(f);
        }
        ConfigValue::String(raw.to_owned())
      }
    }
  }

  pub fn find_decl_pos_path_mode(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment], exact: bool) -> Option<Vec<PathSegment>> {
    for (idx, item) in items.iter().enumerate() {
      let mut cur = prefix.to_vec();
      cur.push(PathSegment::Index(idx));
      if item.spec_id().is_some_and(|id| if exact { id == target_id } else { id.eq_ignore_ascii_case(target_id) }) {
        return Some(cur);
      }
      if let Some(members) = group_members(item) {
        cur.push(PathSegment::Key("config".to_owned()));
        if let Some(found) = find_decl_pos_path_mode(members, target_id, &cur, exact) {
          return Some(found);
        }
      }
    }
    None
  }

  fn find_decl_pos_path_ci(items: &[ConfigValue], target_id: &str, prefix: &[PathSegment]) -> Option<Vec<PathSegment>> {
    find_decl_pos_path_mode(items, target_id, prefix, true).or_else(|| find_decl_pos_path_mode(items, target_id, prefix, false))
  }

  fn resolve_pos_path_mut<'a>(mut cur: &'a mut ConfigValue, pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    for seg in pos_path {
      cur = match (cur, seg) {
        (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
        (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
        _ => return None,
      };
    }
    Some(cur)
  }

  fn resolve_items_pos_path_mut<'a>(items: &'a mut [ConfigValue], pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    let (PathSegment::Index(first), rest) = (pos_path.first()?, &pos_path[1..]) else { return None };
    resolve_pos_path_mut(items.get_mut(*first)?, rest)
  }

  fn resolve_obj_key(obj: &ConfigObject, seg: &str, lowercase_new: bool) -> String {
    if obj.contains_key(seg) {
      seg.to_owned()
    } else if let Some((k, _)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg)) {
      k.clone()
    } else if lowercase_new {
      seg.to_ascii_lowercase()
    } else {
      seg.to_owned()
    }
  }

  pub struct OriginTrack<'a> {
    pub base_pos: &'a [PathSegment],
    pub source: &'a str,
    pub file_origins: &'a mut OriginMap,
    pub env_origins: &'a mut OriginMap,
  }

  fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, value: &ConfigValue) {
    if let Some(o) = origins.as_mut() {
      o.file_origins.retain(|p, _| !p.starts_with(pos_path));
      o.env_origins.retain(|p, _| !p.starts_with(pos_path));
      record_leaf_origins(value, pos_path, o.source, o.file_origins);
    }
  }

  pub fn set_nested_value(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
    if segments.is_empty() {
      return None;
    }
    let (mut resolved_keys, mut pos_path, mut cur) = (Vec::with_capacity(segments.len()), origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
    for (idx, seg) in segments.iter().enumerate() {
      let is_last = idx + 1 == segments.len();
      match cur {
        ConfigValue::Object(obj) => {
          let key = resolve_obj_key(obj, seg, lowercase_new);
          resolved_keys.push(key.clone());
          if origins.is_some() {
            pos_path.push(PathSegment::Key(key.clone()));
          }
          if is_last {
            apply_origin_leaf(&mut origins, &mut pos_path, &value);
            obj.insert(key, value);
            return Some(resolved_keys);
          }
          if !obj.contains_key(&key) {
            obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
          }
          cur = obj.get_mut(&key)?;
          if !allow_array_index {
            cur.as_object_mut()?;
          }
        }
        ConfigValue::Array(xs) if allow_array_index => {
          let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
          resolved_keys.push(i.to_string());
          if origins.is_some() {
            pos_path.push(PathSegment::Index(i));
          }
          if is_last {
            apply_origin_leaf(&mut origins, &mut pos_path, &value);
            xs[i] = value;
            return Some(resolved_keys);
          }
          cur = xs.get_mut(i)?;
        }
        _ => return None,
      }
    }
    None
  }

  fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
    DECL_RESERVED_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(first)) || decl.as_object_ref().is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
  }

  fn format_canonical_path(decl_id: &str, keys: &[String]) -> String {
    let mut out = String::with_capacity(decl_id.len() + keys.iter().map(|k| k.len() + 1).sum::<usize>());
    out.push_str(decl_id);
    for key in keys {
      out.push('.');
      out.push_str(key);
    }
    out
  }

  fn set_decl_field(
    decl: &mut ConfigValue, segs: &[&str], value: ConfigValue, into_config: bool, lowercase_new: bool, allow_array_index: bool, origins: Option<OriginTrack<'_>>,
  ) -> Option<Vec<String>> {
    if into_config {
      let mut path = Vec::with_capacity(segs.len() + 1);
      path.push("config");
      path.extend_from_slice(segs);
      set_nested_value(decl, &path, value, lowercase_new, allow_array_index, origins)
    } else {
      set_nested_value(decl, segs, value, lowercase_new, allow_array_index, origins)
    }
  }

  /// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
  /// and binds coerced scalar values into matching declarations in `items`.
  pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
    if prefix.is_empty() || env.is_empty() || items.is_empty() {
      return Vec::new();
    }
    let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
    let prefix_has_sep = prefix.ends_with(sep);
    let mut matches: Vec<(&str, &str, &str)> = env
      .iter()
      .filter_map(|(k, v)| {
        let after = k.strip_prefix(prefix)?;
        let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
        (!rest.is_empty() && !rest.contains('\0')).then_some((k.as_str(), rest, v.as_str()))
      })
      .collect();
    matches.sort_unstable_by_key(|(k, _, _)| *k);
    let mut applied = Vec::with_capacity(matches.len());
    for (env_var, rest, raw_val) in matches {
      let segs: Vec<&str> = rest.split(sep).collect();
      if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id") {
        continue;
      }
      let Some(pos) = find_decl_pos_path_ci(items, segs[0], &[]) else { continue };
      let Some(decl) = resolve_items_pos_path_mut(items, &pos) else { continue };
      let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };
      let into_cfg = !is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
      if let Some(keys) = set_decl_field(decl, &segs[1..], coerce_env_scalar(raw_val), into_cfg, true, false, None) {
        applied.push((format_canonical_path(&decl_id, &keys), env_var.to_owned()));
      }
    }
    applied
  }

  pub fn apply_cli_overrides_to_items(
    items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>, parse_val: impl Fn(&str) -> ConfigValue,
  ) -> Vec<(String, String)> {
    if items.is_empty() || overrides.is_empty() {
      return Vec::new();
    }
    let mut applied = Vec::with_capacity(overrides.len());
    for (raw_key, raw_val) in overrides {
      let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
      if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
        continue;
      }
      let pos = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()).map(|i| vec![PathSegment::Index(i)]).or_else(|| find_decl_pos_path_ci(items, segs[0], &[]));
      let Some(pos) = pos else { continue };
      let Some(target) = resolve_items_pos_path_mut(items, &pos) else { continue };
      let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
      let track = origins.as_mut().map(|(fo, eo)| OriginTrack { base_pos: &pos, source: "cli", file_origins: fo, env_origins: eo });
      let into_cfg = !is_reserved_or_existing_field(target, segs[1]);
      if let Some(keys) = set_decl_field(target, &segs[1..], parse_val(raw_val), into_cfg, false, true, track) {
        applied.push((format_canonical_path(&decl_id, &keys), raw_key.clone()));
      }
    }
    applied
  }

  fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
    let mut counts = HashMap::with_capacity(xs.len());
    for id in xs.iter().filter_map(ConfigValue::spec_id) {
      *counts.entry(id).or_insert(0) += 1;
    }
    counts
  }

  fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
    match item.spec_id() {
      Some(id) if counts.get(id) == Some(&1) && !id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id) => id.to_owned(),
      _ => idx.to_string(),
    }
  }

  fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
    xs.iter()
      .enumerate()
      .find(|(_, it)| it.spec_id() == Some(seg))
      .or_else(|| xs.iter().enumerate().find(|(_, it)| it.spec_name() == Some(seg)))
      .or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
  }

  pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
    let (mut cur, mut sem, mut pos) = (v, String::new(), Vec::new());
    let push = |p: &mut String, s: &str| {
      if !p.is_empty() {
        p.push('.');
      }
      p.push_str(s);
    };
    for seg in key_path.split('.').filter(|s| !s.is_empty()) {
      match cur {
        ConfigValue::Object(es) => {
          if let Some(val) = es.get(seg) {
            push(&mut sem, seg);
            pos.push(PathSegment::Key(seg.to_owned()));
            cur = val;
          } else if cur.spec_name().is_some()
            && let Some(val) = es.get("config").and_then(ConfigValue::as_object_ref).and_then(|c| c.get(seg))
          {
            push(&mut sem, "config");
            push(&mut sem, seg);
            pos.extend([PathSegment::Key("config".into()), PathSegment::Key(seg.to_owned())]);
            cur = val;
          } else {
            return None;
          }
        }
        ConfigValue::Array(xs) => {
          let (idx, item) = find_array_element(xs, seg)?;
          push(&mut sem, &array_semantic_segment(item, idx, xs.len(), &array_spec_id_counts(xs)));
          pos.push(PathSegment::Index(idx));
          cur = item;
        }
        _ => return None,
      }
    }
    Some((cur, sem, pos))
  }

  pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
    lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
  }

  pub struct DiffLeaf {
    pub path: String,
    pub positional_path: Vec<PathSegment>,
    pub value: ConfigValue,
  }

  pub fn collect_diff_leaves(v: &ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeaf>) {
    let next_p = |seg: &str| if prefix.is_empty() { seg.to_owned() } else { format!("{prefix}.{seg}") };
    match v {
      ConfigValue::Object(es) if !es.is_empty() => {
        for (k, val) in es {
          pos.push(PathSegment::Key(k.clone()));
          collect_diff_leaves(val, &next_p(k), pos, out);
          pos.pop();
        }
      }
      ConfigValue::Array(xs) if !xs.is_empty() => {
        let counts = array_spec_id_counts(xs);
        for (i, val) in xs.iter().enumerate() {
          pos.push(PathSegment::Index(i));
          collect_diff_leaves(val, &next_p(&array_semantic_segment(val, i, xs.len(), &counts)), pos, out);
          pos.pop();
        }
      }
      other if !prefix.is_empty() => out.push(DiffLeaf { path: prefix.to_owned(), positional_path: pos.clone(), value: other.clone() }),
      _ => {}
    }
  }
}
