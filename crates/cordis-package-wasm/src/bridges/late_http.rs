use cordis_core::lock::{read, write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

type BridgeSlot = (Option<(u64, Arc<crate::WasmRpcService>)>, Option<Arc<crate::WasmRpcService>>);

#[derive(Clone, Default)]
pub struct LateBindingHttpBridge {
  inner: Arc<RwLock<BridgeSlot>>,
  next_id: Arc<AtomicU64>,
}

impl LateBindingHttpBridge {
  pub fn new() -> Self {
    Self { inner: Arc::default(), next_id: Arc::new(AtomicU64::new(1)) }
  }
  fn w(&self) -> std::sync::RwLockWriteGuard<'_, BridgeSlot> {
    write(&self.inner)
  }
  pub fn set_fallback(&self, s: Arc<crate::WasmRpcService>) {
    self.w().1 = Some(s);
  }
  pub fn set_active(&self, s: Arc<crate::WasmRpcService>) -> u64 {
    let g = self.next_id.fetch_add(1, Ordering::Relaxed);
    self.w().0 = Some((g, s));
    g
  }
  pub fn clear_active_if(&self, id: u64) -> bool {
    let mut g = self.w();
    let hit = g.0.as_ref().is_some_and(|(x, _)| *x == id);
    if hit {
      g.0 = None;
    }
    hit
  }
  pub fn clear_all(&self) {
    *self.w() = (None, None);
  }
  pub fn as_rpc_service(&self) -> crate::WasmRpcService {
    let inner = Arc::clone(&self.inner);
    crate::WasmRpcService::new_with_context(crate::wire::services::SERVICE_HTTP, move |caller, method, payload| {
      let target = {
        let g = read(&inner);
        g.0.as_ref().map(|(_, s)| Arc::clone(s)).or_else(|| g.1.clone())
      };
      let (caller, method) = (caller.clone(), method.to_owned());
      Box::pin(async move {
        match target {
          Some(s) => s.call_with_context(&caller, &method, payload).await,
          None => Err("http service is not currently active".into()),
        }
      })
    })
  }
}
