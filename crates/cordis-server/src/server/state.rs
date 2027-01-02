use super::router::{CompiledRouteTable, PrefixIndex, RouteTable};
use super::{HttpMiddleware, OnErrorHook, OnResponseHook, OnResponseSyncHook, OnSendHook, PreHook, Res};
use crate::protocol::*;
use crate::runtime::request::{AppStateMap, RouteStep};
use ::ntex::http::header::{HeaderName, HeaderValue};
use cordis_core::lock::{lock, read, write};
use cordis_core::{CachePadded, Context, EffectOutput, FastBuildHasher};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Notify;

pub(super) struct RouteEntry {
  pub(super) desc: Arc<RouteDescriptor>,
  pub(super) handler: HttpMiddleware,
  pub(super) scoped_state: Option<Arc<AppStateMap>>,
  pub(super) static_step: Arc<RouteStep>,
  #[cfg(feature = "cors")]
  pub(super) preflight_cors: Option<HttpMiddleware>,
}

impl RouteEntry {
  pub(super) fn new(desc: Arc<RouteDescriptor>, handler: HttpMiddleware, scoped_state: Option<Arc<AppStateMap>>, #[cfg(feature = "cors")] preflight_cors: Option<HttpMiddleware>) -> Arc<Self> {
    let static_step = RouteStep::new(None, Some(Arc::clone(&desc)), scoped_state.clone());
    Arc::new(Self {
      desc,
      handler,
      scoped_state,
      static_step,
      #[cfg(feature = "cors")]
      preflight_cors,
    })
  }
}

type FallbackEntry = (Arc<RouteDescriptor>, HttpMiddleware, Option<Arc<AppStateMap>>);
type NtexRuntime = (ntex::server::Server, ntex::rt::System, Option<std::thread::JoinHandle<()>>);

#[derive(Clone)]
pub(super) struct PrefixTable<T> {
  pub(super) index: PrefixIndex,
  pub(super) items: HashMap<u64, T, FastBuildHasher>,
}

impl<T> Default for PrefixTable<T> {
  fn default() -> Self {
    Self { index: PrefixIndex::default(), items: HashMap::default() }
  }
}

impl<T> PrefixTable<T> {
  pub(super) fn insert(&mut self, id: u64, prefix: &str, val: T) {
    self.items.insert(id, val);
    self.index.insert(id, prefix);
  }

  pub(super) fn remove(&mut self, id: u64) -> bool {
    self.items.remove(&id).map(|_| self.index.remove(id)).is_some()
  }
}

#[derive(Default)]
pub(super) struct GlobalHookSnapshot {
  pub(super) pre_handlers: Arc<[PreHook]>,
  pub(super) middlewares: Arc<[HttpMiddleware]>,
  pub(super) on_send: Arc<[OnSendHook]>,
  pub(super) on_error: Arc<[OnErrorHook]>,
  pub(super) on_response: Arc<[OnResponseHook]>,
  pub(super) on_response_sync: Arc<[OnResponseSyncHook]>,
}

#[derive(Default)]
pub(super) struct GlobalHooks {
  pub(super) pre_handlers: Vec<(u64, PreHook)>,
  pub(super) middlewares: Vec<(u64, HttpMiddleware)>,
  pub(super) on_send: Vec<(u64, OnSendHook)>,
  pub(super) on_error: Vec<(u64, OnErrorHook)>,
  pub(super) on_response: Vec<(u64, OnResponseHook)>,
  pub(super) on_response_sync: Vec<(u64, OnResponseSyncHook)>,
}

#[derive(Clone, Default)]
pub(super) struct DispatchSnapshot {
  pub(super) routes: Arc<CompiledRouteTable<Arc<RouteEntry>>>,
  pub(super) global_hooks: Arc<GlobalHookSnapshot>,
  pub(super) app_state: Arc<AppStateMap>,
  pub(super) fallbacks: Arc<PrefixTable<Arc<FallbackEntry>>>,
  pub(super) error_hooks: Arc<PrefixTable<OnErrorHook>>,
}

#[derive(Default)]
pub(super) struct DispatchMutable {
  pub(super) routes: RouteTable<Arc<RouteEntry>>,
  pub(super) routes_dirty: bool,
  pub(super) global_hooks: GlobalHooks,
  pub(super) app_state: Arc<AppStateMap>,
  pub(super) fallbacks: PrefixTable<Arc<FallbackEntry>>,
  pub(super) fallbacks_dirty: bool,
  pub(super) error_hooks: PrefixTable<OnErrorHook>,
  pub(super) error_hooks_dirty: bool,
}

pub(super) static NEXT_SERVER_STATE_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
  static DISPATCH_CACHE: std::cell::RefCell<(u64, u64, std::sync::Weak<DispatchSnapshot>)> = const { std::cell::RefCell::new((0, 0, std::sync::Weak::new())) };
}

#[derive(Default)]
pub(super) struct ServerFlags {
  pub(super) closing: AtomicBool,
  pub(super) has_app_state: AtomicBool,
  pub(super) has_global_hooks: AtomicBool,
  pub(super) has_error_hooks: AtomicBool,
  pub(super) has_on_response: AtomicBool,
  pub(super) has_fallbacks: AtomicBool,
  pub(super) has_route_timeout_override: AtomicBool,
  #[cfg(feature = "acl")]
  pub(super) has_route_host_acl: AtomicBool,
  #[cfg(feature = "cors")]
  pub(super) has_route_cors: AtomicBool,
  pub(super) dispatch_dirty: AtomicBool,
}

#[derive(Default)]
pub(super) struct ServerIds {
  pub(super) route: AtomicU64,
  pub(super) fallback: AtomicU64,
  pub(super) hook: AtomicU64,
  pub(super) dispatch_ver: AtomicU64,
}

pub(super) struct ServerState {
  pub(super) state_id: u64,
  pub(super) ctx: Context,
  pub(super) config: ServerConfig,
  #[cfg(feature = "compression")]
  pub(super) request_decompression: Option<Arc<RequestDecompressionConfig>>,
  #[cfg(feature = "forwarded")]
  pub(super) trust_proxy: Option<Arc<crate::middleware::forwarded::TrustProxyMatcher>>,
  pub(super) request_id_header: Option<HeaderName>,
  pub(super) security_headers: Vec<(HeaderName, HeaderValue)>,
  pub(super) bound_port: u16,
  pub(super) bound_addr: Option<SocketAddr>,
  pub(super) bound_unix_socket: Option<String>,
  #[cfg(feature = "tls")]
  pub(super) tls_reload: Option<crate::tls::TlsReloadHandle>,
  #[cfg(unix)]
  pub(super) unix_socket_cleanup: Mutex<Option<super::UnixSocketCleanup>>,
  pub(super) flags: ServerFlags,
  pub(super) ids: ServerIds,
  pub(super) drain: Notify,
  pub(super) dispatch_pub: RwLock<Arc<DispatchSnapshot>>,
  pub(super) dispatch_write: Mutex<DispatchMutable>,
  pub(super) runtime: Mutex<Option<NtexRuntime>>,
  pub(super) active: CachePadded<AtomicUsize>,
  pub(super) req_id: CachePadded<AtomicU64>,
}

const _: () = {
  const LINE: usize = align_of::<CachePadded<()>>();
  assert!(LINE >= 64);
  assert!(align_of::<CachePadded<AtomicUsize>>() == LINE);
  assert!(align_of::<CachePadded<AtomicU64>>() == LINE);
  assert!(size_of::<CachePadded<AtomicUsize>>() == LINE);
  assert!(size_of::<CachePadded<AtomicU64>>() == LINE);
  let active_line = std::mem::offset_of!(ServerState, active) / LINE;
  let req_line = std::mem::offset_of!(ServerState, req_id) / LINE;
  let flags_start = std::mem::offset_of!(ServerState, flags) / LINE;
  let flags_end = (std::mem::offset_of!(ServerState, flags) + size_of::<ServerFlags>() - 1) / LINE;
  let ids_start = std::mem::offset_of!(ServerState, ids) / LINE;
  let ids_end = (std::mem::offset_of!(ServerState, ids) + size_of::<ServerIds>() - 1) / LINE;
  assert!(active_line != req_line);
  assert!(active_line != flags_start && active_line != flags_end);
  assert!(active_line != ids_start && active_line != ids_end);
  assert!(req_line != flags_start && req_line != flags_end);
  assert!(req_line != ids_start && req_line != ids_end);
};

impl ServerState {
  pub(super) fn sync_hook_flags(&self, m: &DispatchMutable, next: &mut DispatchSnapshot) {
    let g = &m.global_hooks;
    fn to_arc<T: Clone>(v: &[(u64, T)]) -> Arc<[T]> {
      v.iter().map(|(_, h)| h.clone()).collect()
    }
    next.global_hooks = Arc::new(GlobalHookSnapshot {
      pre_handlers: to_arc(&g.pre_handlers),
      middlewares: to_arc(&g.middlewares),
      on_send: to_arc(&g.on_send),
      on_error: to_arc(&g.on_error),
      on_response: to_arc(&g.on_response),
      on_response_sync: to_arc(&g.on_response_sync),
    });
    self.flags.has_global_hooks.store(!g.pre_handlers.is_empty() || !g.middlewares.is_empty() || !g.on_send.is_empty(), Ordering::Release);
    self.flags.has_error_hooks.store(!g.on_error.is_empty() || !m.error_hooks.items.is_empty(), Ordering::Release);
    self.flags.has_on_response.store(!g.on_response.is_empty() || !g.on_response_sync.is_empty(), Ordering::Release);
  }

  fn remove_global_hook(&self, id: u64) {
    self.update_dispatch(|m, next| {
      m.global_hooks.pre_handlers.retain(|(hid, _)| *hid != id);
      m.global_hooks.middlewares.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_send.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_error.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_response.retain(|(hid, _)| *hid != id);
      m.global_hooks.on_response_sync.retain(|(hid, _)| *hid != id);
      m.error_hooks_dirty |= m.error_hooks.remove(id);
      self.sync_hook_flags(m, next);
    })
  }

  fn commit_dispatch_locked(&self, m: &mut DispatchMutable, mut next: DispatchSnapshot) -> (Arc<DispatchSnapshot>, Arc<DispatchSnapshot>, u64) {
    if std::mem::take(&mut m.routes_dirty) {
      next.routes = Arc::new(m.routes.compile_snapshot());
    }
    if std::mem::take(&mut m.fallbacks_dirty) {
      next.fallbacks = Arc::new(m.fallbacks.clone());
    }
    if std::mem::take(&mut m.error_hooks_dirty) {
      next.error_hooks = Arc::new(m.error_hooks.clone());
    }
    let snap = Arc::new(next);
    let old = std::mem::replace(&mut *write(&self.dispatch_pub), Arc::clone(&snap));
    let ver = self.ids.dispatch_ver.fetch_add(1, Ordering::Release) + 1;
    self.flags.dispatch_dirty.store(false, Ordering::Release);
    (snap, old, ver)
  }

  pub(super) fn load_dispatch(&self) -> Arc<DispatchSnapshot> {
    let cache_set = |ver, snap: &Arc<DispatchSnapshot>| DISPATCH_CACHE.with(|c| *c.borrow_mut() = (self.state_id, ver, Arc::downgrade(snap)));
    if self.flags.dispatch_dirty.load(Ordering::Acquire) {
      let mut m = lock(&self.dispatch_write);
      if m.routes_dirty || m.fallbacks_dirty || m.error_hooks_dirty {
        let next = (**read(&self.dispatch_pub)).clone();
        let (snap, old, ver) = self.commit_dispatch_locked(&mut m, next);
        drop((m, old));
        cache_set(ver, &snap);
        return snap;
      }
      self.flags.dispatch_dirty.store(false, Ordering::Release);
    }
    let ver = self.ids.dispatch_ver.load(Ordering::Acquire);
    DISPATCH_CACHE
      .with(|c| {
        let b = c.borrow();
        (b.0 == self.state_id && b.1 == ver).then(|| b.2.upgrade()).flatten()
      })
      .unwrap_or_else(|| {
        let snap = Arc::clone(&read(&self.dispatch_pub));
        cache_set(ver, &snap);
        snap
      })
  }

  pub(super) fn update_dispatch<R>(&self, f: impl FnOnce(&mut DispatchMutable, &mut DispatchSnapshot) -> R) -> R {
    let (out, old_pub) = {
      let mut m = lock(&self.dispatch_write);
      let mut next = (**read(&self.dispatch_pub)).clone();
      let out = f(&mut m, &mut next);
      let (_, old_pub, _) = self.commit_dispatch_locked(&mut m, next);
      (out, old_pub)
    };
    drop(old_pub);
    out
  }
  #[inline]
  pub(super) fn try_acquire_active(&self) -> Option<ActiveGuard<'_>> {
    let max = self.config.max_concurrent_requests;
    if max == 0 {
      self.active.fetch_add(1, Ordering::AcqRel);
      Some(ActiveGuard(Some(self)))
    } else {
      self.active.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < max).then_some(cur + 1)).ok().map(|_| ActiveGuard(Some(self)))
    }
  }

  #[inline]
  fn release_active(&self) {
    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
      self.drain.notify_waiters();
    }
  }
}

#[cfg(unix)]
impl Drop for ServerState {
  fn drop(&mut self) {
    if let Some(cleanup) = self.unix_socket_cleanup.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || drop(cleanup)));
      } else {
        drop(cleanup);
      }
    }
  }
}

pub(super) struct ActiveGuard<'a>(Option<&'a ServerState>);

impl ActiveGuard<'_> {
  #[inline]
  pub(super) fn into_owned(mut self, state: &Arc<ServerState>) -> OwnedActiveGuard {
    debug_assert!(self.0.is_some_and(|s| std::ptr::eq(s, Arc::as_ptr(state))));
    self.0 = None;
    OwnedActiveGuard(Arc::clone(state))
  }
}

impl Drop for ActiveGuard<'_> {
  fn drop(&mut self) {
    if let Some(state) = self.0.take() {
      state.release_active();
    }
  }
}

pub(super) struct OwnedActiveGuard(Arc<ServerState>);

impl Drop for OwnedActiveGuard {
  fn drop(&mut self) {
    self.0.release_active();
  }
}

macro_rules! dispose_handle {
  ($name:ident, |$st:ident, $id:ident| $body:block) => {
    pub struct $name {
      pub(super) id: u64,
      pub(super) state: Arc<ServerState>,
      pub(super) disposed: AtomicBool,
    }
    impl $name {
      pub(super) fn register(ctx: &Context, name: &'static str, id: u64, state: &Arc<ServerState>) -> Res<Arc<Self>> {
        let handle = Arc::new(Self { id, state: Arc::clone(state), disposed: AtomicBool::new(false) });
        let hd = Arc::clone(&handle);
        ctx.effect(
          move || {
            let hd = Arc::clone(&hd);
            Ok(EffectOutput::sync(move || Ok(hd.dispose())))
          },
          Some(name),
        )?;
        Ok(handle)
      }
      pub fn dispose(&self) {
        if !self.disposed.swap(true, Ordering::AcqRel) {
          let ($st, $id) = (&self.state, self.id);
          $body
        }
      }
    }
  };
}

dispose_handle!(HttpRoute, |st, id| {
  st.update_dispatch(|m, _| m.routes_dirty |= m.routes.remove(id));
});

dispose_handle!(FallbackHandle, |st, id| {
  st.update_dispatch(|m, _| {
    if m.fallbacks.remove(id) {
      m.fallbacks_dirty = true;
      st.flags.has_fallbacks.store(!m.fallbacks.items.is_empty(), Ordering::Release);
    }
  });
});

dispose_handle!(ServerHookHandle, |st, id| {
  st.remove_global_hook(id);
});
