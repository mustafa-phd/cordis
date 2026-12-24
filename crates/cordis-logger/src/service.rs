use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use cordis_core::lock::lock;

use crate::level::{LogLevelFilter, LoggerLevel, LoggerType, env_filter, level_allows};
use crate::message::{Bindings, BindingsArc, LogValue, Message};
use crate::sink::{ConsoleExporter, Exporter, ExporterConfig};

#[derive(Clone, Copy)]
enum LevelRule {
  Fallback,
  Static(u8),
  Dynamic,
}
fn classify_levels(cfg: &ExporterConfig) -> LevelRule {
  match cfg.levels.as_ref().filter(|m| !m.is_empty()) {
    None => LevelRule::Fallback,
    Some(m) if m.len() == 1 => m.get("default").copied().map_or(LevelRule::Dynamic, LevelRule::Static),
    Some(_) => LevelRule::Dynamic,
  }
}

type Entry = (u64, Arc<dyn Exporter>, ExporterConfig, LevelRule, Arc<(AtomicU64, AtomicU64)>);
type RegistryMeta = (u64, Option<u64>);

const FAST_EXACT_BIT: u32 = 1 << 16;
const FAST_CAN_OVERRIDE_BIT: u32 = 1 << 17;

const fn max_non_off(a: u8, b: u8) -> u8 {
  match (a == u8::MAX, b == u8::MAX) {
    (true, true) => u8::MAX,
    (true, false) => b,
    (false, true) => a,
    (false, false) => {
      if a >= b {
        a
      } else {
        b
      }
    }
  }
}

const fn pack_fast(max_level: u8, exact_level: Option<u8>, can_override: bool) -> u32 {
  let mut bits = max_level as u32;
  if let Some(exact) = exact_level {
    bits |= ((exact as u32) << 8) | FAST_EXACT_BIT;
  }
  if can_override {
    bits |= FAST_CAN_OVERRIDE_BIT;
  }
  bits
}

#[derive(Clone)]
struct DispatchSnapshot {
  exporters: Vec<Entry>,
  env_filter: Option<LogLevelFilter>,
}
impl DispatchSnapshot {
  fn fallback(&self, name: &str, level_override: Option<u8>) -> Option<u8> {
    self.env_filter.as_ref().and_then(|f| f.effective_level(name)).or(level_override)
  }
  fn entry_allows(&self, entry: &Entry, name: &str, level: u8, level_override: Option<u8>, fb_cache: &mut Option<Option<u8>>) -> bool {
    let limit = match entry.3 {
      LevelRule::Static(l) => l,
      LevelRule::Fallback => fb_cache.get_or_insert_with(|| self.fallback(name, level_override)).unwrap_or(LoggerLevel::Info.as_u8()),
      LevelRule::Dynamic => {
        let fb = *fb_cache.get_or_insert_with(|| self.fallback(name, level_override));
        entry.2.effective_level(name, fb)
      }
    };
    level_allows(limit, level)
  }
}
fn compute_fast_level(snap: &DispatchSnapshot) -> u32 {
  if snap.exporters.is_empty() {
    return pack_fast(u8::MAX, Some(u8::MAX), false);
  }
  let info = LoggerLevel::Info.as_u8();
  let (env_uniform, env_max, env_can_override) = match snap.env_filter.as_ref() {
    None => (Some(info), info, true),
    Some(f) => {
      let mut m = f.default_level().unwrap_or(info);
      for (_, lvl) in f.targets() {
        m = max_non_off(m, lvl);
      }
      let uniform = (f.targets_len() == 0).then_some(f.default_level().unwrap_or(info));
      (uniform, m, f.default_level().is_none())
    }
  };
  let mut max_lvl = u8::MAX;
  let mut exact: Option<u8> = Some(u8::MAX);
  let mut can_override = false;
  for (_, _, cfg, rule, _) in &snap.exporters {
    match *rule {
      LevelRule::Static(l) => {
        max_lvl = max_non_off(max_lvl, l);
        exact = exact.map(|e| max_non_off(e, l));
      }
      LevelRule::Fallback => {
        max_lvl = max_non_off(max_lvl, env_max);
        exact = exact.zip(env_uniform).map(|(e, u)| max_non_off(e, u));
        can_override |= env_can_override;
      }
      LevelRule::Dynamic => {
        exact = None;
        if let Some(map) = cfg.levels.as_ref() {
          for &lvl in map.values() {
            max_lvl = max_non_off(max_lvl, lvl);
          }
          if !map.contains_key("default") {
            max_lvl = max_non_off(max_lvl, env_max);
            can_override |= env_can_override;
          }
        }
      }
    }
  }
  pack_fast(max_lvl, exact, can_override)
}

struct ServiceInner {
  fast_level: AtomicU32,
  snapshot: ArcSwap<DispatchSnapshot>,
  reg: Mutex<RegistryMeta>,
  empty_bindings: BindingsArc,
  logger_name: Arc<str>,
  seq: AtomicU64,
}

#[derive(Clone)]
pub struct LoggerService {
  inner: Arc<ServiceInner>,
}
impl Default for LoggerService {
  fn default() -> Self {
    Self::new()
  }
}
impl LoggerService {
  pub fn new() -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let env_filter = env_filter(|k| std::env::var(k).ok());
    #[cfg(target_arch = "wasm32")]
    let env_filter = None;
    let snap = Arc::new(DispatchSnapshot { exporters: vec![(1, Arc::new(ConsoleExporter::new()), ExporterConfig::default(), LevelRule::Fallback, Arc::default())], env_filter });
    let fast = compute_fast_level(&snap);
    let inner = ServiceInner {
      fast_level: AtomicU32::new(fast),
      snapshot: ArcSwap::new(snap),
      reg: Mutex::new((1, Some(1))),
      empty_bindings: Arc::default(),
      logger_name: Arc::from("logger"),
      seq: AtomicU64::new(0),
    };
    Self { inner: Arc::new(inner) }
  }
  fn snapshot(&self) -> Guard<Arc<DispatchSnapshot>> {
    self.inner.snapshot.load()
  }
  fn update_snapshot<R>(&self, f: impl FnOnce(&mut RegistryMeta, &mut DispatchSnapshot) -> Option<R>) -> Option<R> {
    let mut reg = lock(&self.inner.reg);
    let mut next = (**self.inner.snapshot.load()).clone();
    let out = f(&mut reg, &mut next)?;
    let fast = compute_fast_level(&next);
    self.inner.snapshot.store(Arc::new(next));
    self.inner.fast_level.store(fast, Ordering::Release);
    Some(out)
  }
  fn fast_check(&self, level: u8, level_override: Option<u8>) -> Option<bool> {
    if level == u8::MAX {
      return Some(false);
    }
    let packed = self.inner.fast_level.load(Ordering::Acquire);
    let max_level = (packed & 0xFF) as u8;
    if let Some(ov) = level_override {
      let bound = if (packed & FAST_CAN_OVERRIDE_BIT) != 0 { max_non_off(max_level, ov) } else { max_level };
      return (!level_allows(bound, level)).then_some(false);
    }
    if (packed & FAST_EXACT_BIT) != 0 {
      return Some(level_allows(((packed >> 8) & 0xFF) as u8, level));
    }
    (!level_allows(max_level, level)).then_some(false)
  }
  pub fn console_exporter_id(&self) -> Option<u64> {
    lock(&self.inner.reg).1
  }
  pub fn register_exporter(&self, exp: Arc<dyn Exporter>) -> u64 {
    let cfg = exp.config();
    let rule = classify_levels(&cfg);
    self
      .update_snapshot(|reg, next| {
        reg.0 += 1;
        next.exporters.push((reg.0, exp, cfg, rule, Arc::default()));
        Some(reg.0)
      })
      .unwrap_or(0)
  }
  pub fn remove_exporter(&self, id: u64) -> bool {
    self
      .update_snapshot(|reg, next| {
        next.exporters.remove(next.exporters.iter().position(|e| e.0 == id)?);
        if reg.1 == Some(id) {
          reg.1 = None;
        }
        Some(())
      })
      .is_some()
  }
  pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(&self, get_var: F) {
    self.set_level_filter(env_filter(get_var));
  }
  pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
    self.update_snapshot(|_, next| {
      next.env_filter = filter;
      Some(())
    });
  }
  pub fn level_filter(&self) -> Option<LogLevelFilter> {
    self.snapshot().env_filter.clone()
  }
  pub fn flush(&self) {
    self.inner.snapshot.load_full().exporters.iter().for_each(|e| e.1.flush());
  }
  pub fn logger(&self, name: impl Into<String>) -> Logger {
    let name = name.into();
    let shared_name = Arc::from(name.as_str());
    Logger { name, level: None, bindings: Arc::clone(&self.inner.empty_bindings), shared_name, service: self.clone() }
  }
  pub fn is_enabled(&self, level: u8, name: &str, level_override: Option<u8>) -> bool {
    if let Some(enabled) = self.fast_check(level, level_override) {
      return enabled;
    }
    let snap = self.snapshot();
    let mut fb_cache = None;
    snap.exporters.iter().any(|e| snap.entry_allows(e, name, level, level_override, &mut fb_cache))
  }
  fn dispatch(&self, meta: (LoggerType, u8, bool), name: &str, shared_name: &Arc<str>, level_override: Option<u8>, args: Vec<LogValue>, make_bindings: &mut dyn FnMut() -> Bindings) {
    let (kind, level, is_report) = meta;
    if self.fast_check(level, level_override) == Some(false) {
      return;
    }
    let snap = self.snapshot();
    if snap.exporters.is_empty() {
      return;
    }
    let (mut fb_cache, mut args, mut msg, mut failures) = (None, Some(args), None::<Arc<Message>>, Vec::new());
    let mut mk = || {
      let msg_name = if shared_name.as_ref() == name { Arc::clone(shared_name) } else { Arc::from(name) };
      let sn = self.inner.seq.fetch_add(1, Ordering::Relaxed) + 1;
      Arc::new(Message { sn, ts: cordis_core::now_epoch_ms(), name: msg_name, kind, level, args: args.take().unwrap_or_default(), bindings: make_bindings() })
    };
    for entry in snap.exporters.iter().filter(|e| snap.entry_allows(e, name, level, level_override, &mut fb_cache)) {
      let (_, exp, cfg, _, st) = entry;
      let m = msg.get_or_insert_with(&mut mk);
      match exp.export_with_config(m, cfg) {
        Ok(()) if !is_report => {
          st.0.fetch_max(m.sn, Ordering::AcqRel);
        }
        Err(err)
          if !is_report
            && st
              .1
              .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                let ok = st.0.load(Ordering::Acquire);
                (r == 0 || (r < ok && ok < m.sn)).then_some(m.sn)
              })
              .is_ok() =>
        {
          failures.push(err);
        }
        _ => {}
      }
    }
    drop(snap);
    for err in failures {
      self.dispatch((LoggerType::Error, 0, true), &self.inner.logger_name, &self.inner.logger_name, None, vec![LogValue::String(err)], &mut || {
        Bindings::from_parent(Arc::clone(&self.inner.empty_bindings))
      });
    }
  }
}
impl cordis_core::Service for LoggerService {
  const NAME: &'static str = "std:logger";
  type Metadata = ();
}

fn merge_bindings<K: Into<String>>(base: &BindingsArc, extra: impl IntoIterator<Item = (K, LogValue)>) -> BindingsArc {
  let mut iter = extra.into_iter();
  let Some((k, v)) = iter.next() else { return Arc::clone(base) };
  let mut map = (**base).clone();
  map.insert(k.into(), v);
  map.extend(iter.map(|(k, v)| (k.into(), v)));
  Arc::new(map)
}

#[derive(Clone)]
pub struct Logger {
  pub name: String,
  pub level: Option<u8>,
  pub bindings: BindingsArc,
  shared_name: Arc<str>,
  service: LoggerService,
}
macro_rules! impl_logger_levels {
  ($($m:ident, $mf:ident => $kind:ident, $lvl:expr);+ $(;)?) => {
    $(
      pub fn $m(&self, args: Vec<LogValue>) { self.log(LoggerType::$kind, $lvl, args); }
      pub fn $mf<K: Into<String>>(&self, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) { self.log_with_fields(LoggerType::$kind, $lvl, args, fields); }
    )+
  };
}
impl Logger {
  pub fn child<K: Into<String>>(&self, extra: impl IntoIterator<Item = (K, LogValue)>) -> Self {
    Self { name: self.name.clone(), level: self.level, bindings: merge_bindings(&self.bindings, extra), shared_name: Arc::clone(&self.shared_name), service: self.service.clone() }
  }
  pub fn is_enabled(&self, level: u8) -> bool {
    self.service.is_enabled(level, &self.name, self.level)
  }
  pub fn log(&self, kind: LoggerType, level: u8, args: Vec<LogValue>) {
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || Bindings::from_parent(Arc::clone(&self.bindings)));
  }
  pub fn log_with_fields<K: Into<String>>(&self, kind: LoggerType, level: u8, args: Vec<LogValue>, fields: impl IntoIterator<Item = (K, LogValue)>) {
    let mut fields = Some(fields);
    self.service.dispatch((kind, level, false), &self.name, &self.shared_name, self.level, args, &mut || Bindings::with_overlay(Arc::clone(&self.bindings), fields.take().into_iter().flatten()));
  }
  impl_logger_levels!(error, error_fields => Error, 0; warn, warn_fields => Warn, 1; info, info_fields => Info, 2; debug, debug_fields => Debug, 3; trace, trace_fields => Trace, 4);
}
