use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_fs::local::LocalFs;
use cordis_fs::{Fs, FsProvider};
use serde::{Deserialize, Serialize};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cordis-hmr-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn escape_wat_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "\\{b:02x}");
    }
    out
}

const V2_TYPES_WAT: &str = r#"
  (type $header' (record (field "name" string) (field "value" string)))
  (export $header "header" (type $header'))
  (type $key-value' (record (field "key" string) (field "value" string)))
  (export $key-value "key-value" (type $key-value'))
  (type $config-field' (record (field "key" string) (field "node" u32)))
  (export $config-field "config-field" (type $config-field'))
  (type $config-value' (variant
    (case "null-val")
    (case "bool-val" bool)
    (case "int-val" s64)
    (case "float-val" f64)
    (case "string-val" string)
    (case "array-val" (list u32))
    (case "object-val" (list $config-field))
  ))
  (export $config-value "config-value" (type $config-value'))
  (type $config-entry' (record (field "key" string) (field "value" $config-value) (field "nodes" (list $config-value))))
  (export $config-entry "config-entry" (type $config-entry'))
  (type $http-request-envelope' (record
    (field "method" string)
    (field "url" string)
    (field "path" string)
    (field "query" (list $key-value))
    (field "headers" (list $header))
    (field "params" (list $key-value))
    (field "body" (list u8))
  ))
  (export $http-request-envelope "http-request-envelope" (type $http-request-envelope'))
  (type $http-response-envelope' (record
    (field "status" u16)
    (field "status-text" string)
    (field "headers" (list $header))
    (field "body" (list u8))
  ))
  (export $http-response-envelope "http-response-envelope" (type $http-response-envelope'))
  (type $watch-event-kind' (enum "create" "modify" "remove" "any" "create-dir" "remove-dir"))
  (export $watch-event-kind "watch-event-kind" (type $watch-event-kind'))
  (type $watch-event' (record (field "path" string) (field "kind" $watch-event-kind)))
  (export $watch-event "watch-event" (type $watch-event'))
  (type $page-info' (record (field "path" string) (field "title" string)))
  (export $page-info "page-info" (type $page-info'))
  (type $meta-element' (record (field "name" string) (field "content" string)))
  (export $meta-element "meta-element" (type $meta-element'))
  (type $link-element' (record (field "rel" string) (field "href" string)))
  (export $link-element "link-element" (type $link-element'))
  (type $head-element' (variant
    (case "meta" $meta-element)
    (case "link" $link-element)
    (case "style" string)
  ))
  (export $head-element "head-element" (type $head-element'))
"#;

const V2_EXTRA_CORE_EXPORTS_WAT: &str = r#"
    (func (export "on-http-request") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store16 (i32.const 260) (i32.const 200))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.store (i32.const 268) (i32.const 0))
      (i32.store (i32.const 272) (i32.const 0))
      (i32.store (i32.const 276) (i32.const 0))
      (i32.store (i32.const 280) (i32.const 0))
      (i32.store (i32.const 284) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-fs-watch") (param i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-head") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-ssr-slot") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
"#;

const V2_LIFECYCLE_EXPORT_WAT: &str = r#"
  (func $lifted_init (param "config" (list $config-entry)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_http_request (param "event-name" string) (param "request" $http-request-envelope) (result (result $http-response-envelope (error string)))
    (canon lift (core func $impl_inst "on-http-request") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_fs_watch (param "event-name" string) (param "event" $watch-event) (result (result (error string)))
    (canon lift (core func $impl_inst "on-fs-watch") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_head (param "event-name" string) (param "page" $page-info) (result (result (list $head-element) (error string)))
    (canon lift (core func $impl_inst "on-ssr-head") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_ssr_slot (param "event-name" string) (param "slot-name" string) (param "props" (list $config-entry)) (result (result string (error string)))
    (canon lift (core func $impl_inst "on-ssr-slot") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "on-http-request" (func $lifted_on_http_request))
    (export "on-fs-watch" (func $lifted_on_fs_watch))
    (export "on-ssr-head" (func $lifted_on_ssr_head))
    (export "on-ssr-slot" (func $lifted_on_ssr_slot))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.2.0" (instance $lifecycle_inst))
"#;

/// Builds a minimal Component Model `.wasm` binary implementing `cordis:plugin/lifecycle@0.2.0`
/// that returns `init_bytes` from `init` and `event_bytes` from `on-event`.
pub(crate) fn build_static_plugin_wasm(init_bytes: &[u8], event_bytes: &[u8]) -> Vec<u8> {
    let init_hex = escape_wat_bytes(init_bytes);
    let init_len = init_bytes.len();
    let event_hex = escape_wat_bytes(event_bytes);
    let event_len = event_bytes.len();

    let wat = format!(
        r#"
(component
{V2_TYPES_WAT}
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

    (data (i32.const 512) "{init_hex}")
    (data (i32.const 1536) "{event_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 512))
      (i32.store (i32.const 264) (i32.const {init_len}))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 1536))
      (i32.store (i32.const 264) (i32.const {event_len}))
      (i32.const 256)
    )
{V2_EXTRA_CORE_EXPORTS_WAT}
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
{V2_LIFECYCLE_EXPORT_WAT}
)
"#
    );

    wat::parse_str(&wat).expect("valid static component WAT")
}

/// Builds a Component Model `.wasm` binary whose `lifecycle.init` traps with `unreachable`.
pub(crate) fn build_trapping_init_plugin_wasm() -> Vec<u8> {
    let wat = format!(
        r#"
(component
{V2_TYPES_WAT}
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

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      unreachable
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
{V2_EXTRA_CORE_EXPORTS_WAT}
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
{V2_LIFECYCLE_EXPORT_WAT}
)
"#
    );
    wat::parse_str(&wat).expect("valid trapping component WAT")
}

pub(crate) fn setup_local_fs() -> Fs {
    let fs = Fs::new();
    let local = Arc::new(LocalFs::new());
    let guard = fs.mount("file:", local as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    fs
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PluginVersion {
    pub(crate) version: String,
    pub(crate) build: u32,
}

pub(crate) fn extract_body_bytes(resp: ntex::web::HttpResponse) -> ntex::util::Bytes {
    match resp.body() {
        ntex::http::body::ResponseBody::Body(ntex::http::body::Body::Bytes(bytes)) => bytes.clone(),
        other => panic!("expected in-memory Bytes body, got: {other:?}"),
    }
}
