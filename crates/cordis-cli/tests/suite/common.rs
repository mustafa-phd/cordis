use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

/// Shared RAII temporary directory for all `cordis-cli` integration tests.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
  pub(crate) fn new(prefix: &str) -> Self {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("cordis-cli-test-{prefix}-{pid}-{id}"));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create temp dir");
    Self(path)
  }

  #[cfg(all(unix, feature = "runtime"))]
  pub(crate) fn from_existing(path: PathBuf) -> Self {
    Self(path)
  }

  pub(crate) fn path(&self) -> &Path {
    &self.0
  }
}

impl Deref for TempDir {
  type Target = Path;

  fn deref(&self) -> &Self::Target {
    &self.0
  }
}

impl AsRef<Path> for TempDir {
  fn as_ref(&self) -> &Path {
    &self.0
  }
}

impl AsRef<std::ffi::OsStr> for TempDir {
  fn as_ref(&self) -> &std::ffi::OsStr {
    self.0.as_os_str()
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) async fn wait_notified(notify: &tokio::sync::Notify, timeout: std::time::Duration, mut pred: impl FnMut() -> bool) -> bool {
  tokio::time::timeout(timeout, async {
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if pred() {
        return true;
      }
      notified.await;
    }
  })
  .await
  .unwrap_or(false)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn subscribe_service_notify(rt: &cordis_cli::runtime::worker::NativeRuntime) -> (std::sync::Arc<tokio::sync::Notify>, cordis_core::Disposable) {
  let notify = std::sync::Arc::new(tokio::sync::Notify::new());
  let notify_c = std::sync::Arc::clone(&notify);
  let sub = rt
    .ctx()
    .events()
    .on::<cordis_core::ServiceEvent, _>(
      move |_| {
        notify_c.notify_one();
        Ok(())
      },
      cordis_core::EventOptions::default(),
    )
    .expect("subscribe to service events");
  (notify, sub)
}

#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub(crate) async fn wait_watcher_ready(watcher: &std::sync::Arc<cordis_fs::Watcher>) {
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let tx = std::sync::Mutex::new(Some(tx));
  let _unsub = watcher.on_ready(move || {
    if let Some(tx) = tx.lock().unwrap().take() {
      let _ = tx.send(());
    }
  });
  tokio::time::timeout(std::time::Duration::from_secs(4), rx).await.expect("watcher ready timeout").expect("watcher ready signal");
}

#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub(crate) async fn spawn_test_http_server<F, Fut>(handler: F) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>)
where
  F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
  Fut: std::future::Future<Output = ()> + Send + 'static,
{
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind test HTTP listener");
  let addr = listener.local_addr().expect("test HTTP local_addr");
  let handler = std::sync::Arc::new(handler);
  let task = tokio::spawn(async move {
    while let Ok((sock, _)) = listener.accept().await {
      let h = std::sync::Arc::clone(&handler);
      tokio::spawn(async move { h(sock).await });
    }
  });
  (addr, task)
}

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub(crate) fn free_loopback_port() -> u16 {
  let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
  probe.local_addr().expect("loopback local_addr").port()
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) mod wasm_helpers {
  #[cfg(feature = "hmr")]
  use std::sync::Arc;

  #[cfg(feature = "hmr")]
  use cordis_fs::local::LocalFs;
  #[cfg(feature = "hmr")]
  use cordis_fs::{Fs, FsProvider};
  #[cfg(feature = "hmr")]
  use serde::{Deserialize, Serialize};

  pub(crate) fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
      use std::fmt::Write;
      let _ = write!(out, "\\{b:02x}");
    }
    out
  }

  const GUEST_EXPORT_WAT: &str = r#"
  (func $lifted_apply (param "config" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "apply") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-call") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $guest_inst
    (export "apply" (func $lifted_apply))
    (export "on-event" (func $lifted_on_event))
    (export "on-call" (func $lifted_on_call))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
"#;

  /// Builds a minimal Component Model `.wasm` binary implementing `cordis:plugin/guest@1.0.0`
  /// that returns `call_bytes` from `on-call`.
  pub(crate) fn build_static_plugin_wasm(call_bytes: &[u8], _event_bytes: &[u8]) -> Vec<u8> {
    let call_hex = escape_wat_bytes(call_bytes);
    let call_len = call_bytes.len();

    let wat = format!(
      r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (data (i32.const 512) "{call_hex}")

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $t_ptr i32) (param $t_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {call_len}))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
{GUEST_EXPORT_WAT}
)
"#
    );

    wat::parse_str(&wat).expect("valid static component WAT")
  }

  /// Builds a Component Model `.wasm` binary whose `guest.apply` traps with `unreachable`.
  #[cfg(feature = "hmr")]
  pub(crate) fn build_trapping_init_plugin_wasm() -> Vec<u8> {
    let wat = format!(
      r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )

    (func (export "apply") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      unreachable
    )

    (func (export "on-event") (param $t_ptr i32) (param $t_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-call") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
{GUEST_EXPORT_WAT}
)
"#
    );
    wat::parse_str(&wat).expect("valid trapping component WAT")
  }

  #[cfg(feature = "hmr")]
  pub(crate) fn setup_local_fs() -> Fs {
    let fs = Fs::new();
    let local = Arc::new(LocalFs::new());
    let guard = fs.mount("file:", local as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
  }

  #[cfg(feature = "hmr")]
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub(crate) struct PluginVersion {
    pub(crate) version: String,
    pub(crate) build: u32,
  }

  #[cfg(feature = "hmr")]
  pub(crate) fn extract_body_bytes(resp: ntex::web::HttpResponse) -> ntex::util::Bytes {
    match resp.body() {
      ntex::http::body::ResponseBody::Body(ntex::http::body::Body::Bytes(bytes)) => bytes.clone(),
      other => panic!("expected in-memory Bytes body, got: {other:?}"),
    }
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[allow(unused_imports)]
pub(crate) use wasm_helpers::*;
