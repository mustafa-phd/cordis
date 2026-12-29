use crate::WasmRpcCallerContext;
use cordis_core::lock::{read, write};
use cordis_integrity::fxhash::FxHashMap;
use std::sync::{Arc, RwLock};
type VarProvider = Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>;
#[derive(Default)]
struct VariablesInner {
  values: FxHashMap<String, String>,
  sorted_keys: Vec<String>,
}
#[derive(Clone, Default)]
pub struct VariablesStore {
  inner: Arc<RwLock<VariablesInner>>,
  provider: Option<VarProvider>,
}
impl VariablesStore {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
    let (key, value) = (key.into(), value.into());
    let mut g = write(&self.inner);
    if g.values.insert(key.clone(), value).is_none()
      && let Err(pos) = g.sorted_keys.binary_search(&key)
    {
      g.sorted_keys.insert(pos, key);
    }
  }
  pub fn get(&self, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    if let Some(v) = read(&self.inner).values.get(key).cloned() {
      return Some(v);
    }
    self.provider.as_ref().and_then(|p| p(caller, key))
  }
  pub fn with_provider<F: Fn(&WasmRpcCallerContext, &str) -> Option<String> + Send + Sync + 'static>(mut self, provider: F) -> Self {
    self.provider = Some(Arc::new(provider));
    self
  }
  pub fn list_keys(&self, caller: &WasmRpcCallerContext) -> Vec<String> {
    let g = read(&self.inner);
    let Some(allowed) = caller.allowed_variables() else { return g.sorted_keys.clone() };
    if self.provider.is_none() && g.sorted_keys.len() <= allowed.len().saturating_mul(2) {
      return g.sorted_keys.iter().filter(|k| allowed.contains(*k)).cloned().collect();
    }
    let mut keys: Vec<String> = if allowed.len() <= g.values.len() {
      allowed.iter().filter(|k| g.values.contains_key(*k) || self.provider.as_ref().is_some_and(|p| p(caller, k).is_some())).cloned().collect()
    } else {
      let mut out: Vec<String> = g.values.keys().filter(|k| allowed.contains(*k)).cloned().collect();
      if let Some(p) = &self.provider {
        out.extend(allowed.iter().filter(|k| !g.values.contains_key(*k) && p(caller, k).is_some()).cloned());
      }
      out
    };
    keys.sort_unstable();
    keys
  }
}
