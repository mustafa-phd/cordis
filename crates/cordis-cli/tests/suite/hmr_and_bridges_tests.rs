#[cfg(all(feature = "hmr", feature = "template", feature = "builder"))]
use crate::common::wait_watcher_ready;
#[cfg(feature = "hmr")]
use crate::common::{
  HmrTestClient, PluginVersion, SseBodyStream, allow_unsigned_wasm_loader as test_loader, build_trapping_init_plugin_wasm, extract_body_bytes, next_hmr_event, next_sse_chunk, setup_local_fs,
  strict_wasm_loader, write_signed_wasm,
};
use crate::common::{TestProject, assert_err_contains, build_static_plugin_wasm, cfg_val, md as mkd, no_env_opts, ps, wr};
#[cfg(any(feature = "json", feature = "template", all(feature = "hmr", feature = "builder")))]
use cordis_cli::WorkerConfig;
#[cfg(all(feature = "hmr", feature = "builder"))]
use cordis_cli::sync_hmr_wasm_plugins;
#[cfg(all(feature = "server", feature = "hmr", feature = "template"))]
use cordis_cli::wasm_bridges::ServerRouteRegistry;
#[cfg(feature = "ssr")]
use cordis_cli::wasm_bridges::ssr::{MAX_COLLECTED_HEAD_BYTES, MAX_COLLECTED_HEAD_ELEMENTS, MAX_GLOBAL_HEAD_HOOKS, MAX_GLOBAL_SLOT_PROVIDERS};
#[cfg(feature = "ssr")]
use cordis_cli::wasm_bridges::{SsrBridge, ssr_rpc_service};
use cordis_cli::wasm_bridges::{WasmFsScope, fs_rpc_service};
use cordis_cli::{CheckOptions, CheckStatus, DoctorOptions, build_dependency_graph_from_value, parse_fs_intercept, parse_yaml, run_check, run_doctor};
#[cfg(any(feature = "hmr", feature = "template"))]
use cordis_cli::{ComponentMap, Include, IncludeConfig};
#[cfg(all(feature = "builder", any(feature = "hmr", feature = "template")))]
use cordis_cli::{DevOptions, run_dev};
#[cfg(feature = "hmr")]
use cordis_cli::{
  HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrConfig, HmrError, HmrHttpControl, HmrReloadRequest, HmrReloadResponse, JS_CONTENT_TYPE, POSTCARD_CONTENT_TYPE,
  ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr, decode_postcard, is_css_path, is_forbidden_native_extension, is_wasm_path, loopback_bind_addr,
};
#[cfg(all(feature = "hmr", feature = "template"))]
use cordis_cli::{TemplateServiceRegistry, register_builtin_components_with_wasm_loader};
#[cfg(any(feature = "hmr", feature = "template"))]
use cordis_core::Component;
#[cfg(feature = "template")]
use cordis_core::EffectOutput;
#[cfg(any(feature = "hmr", feature = "ssr", feature = "template"))]
use cordis_core::{Context, FiberOptions, FiberSnapshot};
use cordis_fs::{Fs, FsPermissionSet, LocalFs};
#[cfg(feature = "hmr")]
use cordis_fs::{FsProvider, MemoryFs};
#[cfg(all(feature = "hmr", feature = "template"))]
use cordis_integrity::IntegrityLedger;
#[cfg(any(feature = "hmr", feature = "json"))]
use cordis_integrity::MlDsa65Keypair;
#[cfg(feature = "hmr")]
use cordis_integrity::{TrustStore, blake3_hash};
#[cfg(all(feature = "hmr", feature = "template"))]
use cordis_logger::LoggerService;
use cordis_package_sdk::fs::{RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest,
  RenderFragmentResponse, SlotProviderSource, UnregisterSlotProviderRequest,
};
#[cfg(any(feature = "ssr", feature = "template"))]
use cordis_package_wasm::WasmPluginHandleSlot;
#[cfg(any(feature = "hmr", feature = "ssr", feature = "template", feature = "json"))]
use cordis_package_wasm::WasmPluginManifest;
#[cfg(any(feature = "hmr", feature = "json"))]
use cordis_package_wasm::sign_wasm_artifact;
#[cfg(feature = "hmr")]
use cordis_package_wasm::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmPluginLoader, WasmWasiPolicy, encode_wasm_envelope};
#[cfg(any(feature = "hmr", feature = "ssr", feature = "template"))]
use cordis_package_wasm::{WasmPluginConfig, WasmPluginObserver};
use cordis_package_wasm::{WasmResourceLimits, WasmRpcCallerContext, encode_postcard};
use cordis_spec::ConfigValue;
#[cfg(all(feature = "hmr", feature = "template"))]
use cordis_template::TEMPLATE_SERVICE_NAME;
#[cfg(feature = "template")]
use cordis_template::{TemplateConfig, TemplateService};
#[cfg(any(feature = "hmr", feature = "template"))]
use std::collections::HashMap;
use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "hmr")]
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "hmr")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "hmr")]
use std::time::Duration;
use url::Url;
fn chk_opts(path: &Path, extra: Vec<String>) -> CheckOptions {
  CheckOptions { path: ps(path), extra_plugins: extra, env: no_env_opts(), config_overrides: Vec::new(), json: false, graph: None }
}
#[cfg(feature = "template")]
fn tpl_html(svc: &TemplateService, path: &str) -> String {
  svc.render(path, &HashMap::new()).unwrap().html
}
#[cfg(feature = "hmr")]
fn write_wasm_atomic(path: &Path, bytes: &[u8]) {
  #[cfg(feature = "builder")]
  cordis_cli::atomic_write_wasm(path, bytes).expect("atomic_write_wasm");
  #[cfg(not(feature = "builder"))]
  {
    let tmp = path.with_extension("wasm.tmp");
    wr(&tmp, bytes);
    std::fs::rename(&tmp, path).expect("rename temp wasm");
  }
}
#[cfg(feature = "hmr")]
async fn load_comp(loader: &WasmPluginLoader, path: &Path, man: &WasmPluginManifest, obs: Option<WasmPluginObserver>) -> Component {
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::File(path.to_path_buf()), cordis_package_wasm::CompileOptions { manifest: Some(man.clone()), ..Default::default() })
    .await
    .map(|o| o.unwrap())
    .expect("compile wasm");
  loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man.clone()), observer: obs }).expect("into_component")
}
#[cfg(feature = "hmr")]
async fn mount_comp(ctx: &Context, comp: Component) {
  let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount component");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
}
#[cfg(feature = "hmr")]
fn v_bytes(version: &str, build: u32, ev: &[u8]) -> Vec<u8> {
  build_static_plugin_wasm(&encode_postcard(&PluginVersion { version: version.into(), build }).unwrap(), ev)
}
#[cfg(feature = "hmr")]
async fn watch_ready(hmr: &WasmHmr, dir: &Path) -> (Fs, Arc<cordis_fs::Watcher>) {
  let fs = setup_local_fs();
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(dir).expect("dir file:// URL")).await.expect("watch_dir_async");
  (fs, watcher)
}
#[cfg(feature = "hmr")]
async fn setup_hmr_plugin(tag: &str, file: &str, name: &str, cfg: HmrConfig, bytes: &[u8], obs: Option<WasmPluginObserver>) -> (TestProject, std::path::PathBuf, Context, WasmPluginLoader, WasmHmr) {
  let dir = TestProject::new(tag);
  let wasm_path = dir.path().join(file);
  wr(&wasm_path, bytes);
  let ctx = Context::new();
  let loader = test_loader();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), cfg);
  let man = WasmPluginManifest::new(name);
  let comp = load_comp(&loader, &wasm_path, &man, obs.clone()).await;
  hmr.register(&wasm_path, comp.clone(), man, obs).unwrap();
  mount_comp(&ctx, comp).await;
  (dir, wasm_path, ctx, loader, hmr)
}
#[cfg(feature = "ssr")]
async fn ssr_call<T: serde::Serialize>(svc: &cordis_package_wasm::WasmRpcService, caller: &WasmRpcCallerContext, method: &str, req: &T) -> Result<Vec<u8>, String> {
  svc.call_with_context(caller, method, encode_postcard(req).unwrap()).await
}
#[cfg(feature = "hmr")]
#[test]
fn path_helpers_and_protocol_roundtrip() {
  assert!(is_css_path("app.css") && is_css_path("/styles/main.CSS?t=123#top") && !is_css_path(".css") && !is_css_path("/styles/") && !is_css_path("plugin.wasm") && is_wasm_path("plugin.wasm"));
  for ext in ["native.so", "native.dll", "native.dylib", "native.node"] {
    assert!(is_forbidden_native_extension(ext));
  }
  let addr = loopback_bind_addr(4321);
  assert_eq!((addr.ip(), addr.port()), (IpAddr::V4(Ipv4Addr::LOCALHOST), 4321));
  let err = ReloadError { phase: ReloadErrorPhase::SettleRollback, plugin_name: "demo".into(), path: "/tmp/demo.wasm".into(), message: "trapped".into(), fiber_ids: vec![7] };
  assert!(err.to_string().contains("demo") && err.to_string().contains("trapped"));
  let req = HmrReloadRequest { paths: vec!["/a.wasm".into()] };
  assert_eq!(decode_postcard::<HmrReloadRequest>(&encode_postcard(&req).unwrap()).unwrap(), req);
  let resp = HmrReloadResponse {
    results: vec![
      ReloadEvent::Connected { latest_seq: 1 },
      ReloadEvent::FullReload { reason: "lagged".into() },
      ReloadEvent::Reloaded { path: "/a.wasm".into(), plugin_name: "a".into(), replaced_fibers: 1 },
      ReloadEvent::Failed { path: "/a.wasm".into(), error: err },
      ReloadEvent::Skipped { path: "/b.wasm".into(), reason: "duplicate".into() },
      ReloadEvent::Custom { event: "app:ping".into(), payload: "ok".into() },
      ReloadEvent::CssUpdated { path: "/a.css".into(), href: "/a.css".into(), timestamp_ms: 42 },
    ],
  };
  for (ev, ty) in resp.results.iter().zip(["connected", "full-reload", "reloaded", "failed", "skipped", "custom", "css-update"]) {
    assert_eq!(ev.event_type(), ty);
  }
  assert_eq!(decode_postcard::<HmrReloadResponse>(&encode_postcard(&resp).unwrap()).unwrap(), resp);
}
#[cfg(feature = "hmr")]
#[test]
fn hmr_client_propagates_csp_nonce_to_shadow_dom_styles() {
  let js = include_str!("../../assets/hmr_client.js");
  assert!(js.contains("document.currentScript") && js.contains("n.nonce = sn") && js.contains("setAttribute('nonce', sn)"));
  let node_script = r#"
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(process.argv[1], 'utf8');
function runCase(currentScript) {
  const defs = new Map();
  class MockNode {
    constructor(tag) { this.tagName = tag; this.children = []; this.attrs = {}; this.textContent = ''; this.className = ''; this.nonce = ''; }
    appendChild(c) { this.children.push(c); return c; }
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); }
    get firstChild() { return this.children[0] || null; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
    addEventListener() {}
    remove() {}
  }
  class MockHTMLElement extends MockNode {
    constructor() { super('custom'); }
    attachShadow() { this._shadow = new MockNode('#shadow'); return this._shadow; }
  }
  const win = { addEventListener() {}, removeEventListener() {}, location: { href: 'http://localhost:3000/', origin: 'http://localhost:3000', reload() {} } };
  const doc = {
    currentScript,
    createElement(tag) { return new MockNode(tag); },
    querySelector() { return null; },
    body: new MockNode('body'),
  };
  const ctx = vm.createContext({
    window: win,
    document: doc,
    HTMLElement: MockHTMLElement,
    URL,
    customElements: { get(n) { return defs.get(n); }, define(n, c) { defs.set(n, c); } },
  });
  vm.runInContext(code, ctx);
  const Overlay = defs.get('cordis-error-overlay');
  const Status = defs.get('cordis-hmr-status');
  const o = new Overlay();
  o.setError({ phase: 'compile', plugin_name: 'demo', message: 'boom' });
  const s = new Status();
  s.setStatus('HMR reconnecting...');
  const oStyle = o._shadow.children.find((c) => c.tagName === 'style');
  const sStyle = s._shadow.children.find((c) => c.tagName === 'style');
  return { oNonce: oStyle.nonce, oAttr: oStyle.getAttribute('nonce'), sNonce: sStyle.nonce, sAttr: sStyle.getAttribute('nonce') };
}
const c1 = runCase({ src: 'http://localhost:3000/hmr/client.js', nonce: 'csp-nonce-idl-1' });
if (c1.oNonce !== 'csp-nonce-idl-1' || c1.oAttr !== 'csp-nonce-idl-1' || c1.sNonce !== 'csp-nonce-idl-1' || c1.sAttr !== 'csp-nonce-idl-1') {
  throw new Error('IDL nonce mismatch: ' + JSON.stringify(c1));
}
const c2 = runCase({ src: 'http://localhost:3000/hmr/client.js', getAttribute(k) { return k === 'nonce' ? 'csp-nonce-attr-2' : null; } });
if (c2.oNonce !== 'csp-nonce-attr-2' || c2.oAttr !== 'csp-nonce-attr-2' || c2.sNonce !== 'csp-nonce-attr-2' || c2.sAttr !== 'csp-nonce-attr-2') {
  throw new Error('Attr nonce mismatch: ' + JSON.stringify(c2));
}
const c3 = runCase({ src: 'http://localhost:3000/hmr/client.js' });
if (c3.oNonce !== '' || c3.oAttr !== null || c3.sNonce !== '' || c3.sAttr !== null) {
  throw new Error('Empty nonce mismatch: ' + JSON.stringify(c3));
}
"#;
  let js_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/hmr_client.js");
  let out = std::process::Command::new("node").args(["-e", node_script]).arg(&js_path).output().expect("execute node to verify hmr_client.js CSP nonce");
  assert!(out.status.success(), "node CSP nonce check failed:\n{}", String::from_utf8_lossy(&out.stderr));
}
#[cfg(feature = "hmr")]
#[test]
fn hmr_client_preserves_csp_nonce_on_swapped_stylesheets() {
  let js = include_str!("../../assets/hmr_client.js");
  assert!(js.contains("nx.nonce = ln") && js.contains("nx.setAttribute('nonce', ln)"));
  let node_script = r#"
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(process.argv[1], 'utf8');
function runSwapCase({ currentScript, linkNonce, linkAttrNonce, triggerSecondSwap }) {
  const listeners = new Map();
  const inserted = [];
  class MockLink {
    constructor(href, nonce, attrNonce) {
      this.tagName = 'LINK';
      this.dataset = {};
      this.attrs = { rel: 'stylesheet', href };
      if (attrNonce !== undefined && attrNonce !== null) this.attrs.nonce = attrNonce;
      this.nonce = nonce || '';
      this.href = href;
      this.parentNode = null;
      this.onload = null;
      this.onerror = null;
    }
    get nextSibling() {
      if (!this.parentNode) return null;
      const i = this.parentNode.children.indexOf(this);
      return i >= 0 && i + 1 < this.parentNode.children.length ? this.parentNode.children[i + 1] : null;
    }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    cloneNode() {
      // Simulate real browser behavior: attributes are cloned, internal [[CryptographicNonce]] IDL property is NOT copied.
      const c = new MockLink(this.attrs.href, '', this.getAttribute('nonce'));
      c.attrs = { ...this.attrs };
      c.dataset = { ...this.dataset };
      c.nonce = '';
      return c;
    }
  }
  const head = {
    children: [],
    insertBefore(node, ref) {
      const idx = ref ? this.children.indexOf(ref) : -1;
      if (idx >= 0) this.children.splice(idx, 0, node);
      else this.children.push(node);
      node.parentNode = this;
      // Record nonce state AT insertion time (when the browser performs CSP enforcement).
      inserted.push({
        href: node.href,
        nonceAtInsert: node.nonce,
        attrAtInsert: node.getAttribute('nonce'),
        node,
      });
      // Simulate browser nonce-hiding after insertion: clear content attribute while retaining IDL property.
      if (Object.prototype.hasOwnProperty.call(node.attrs, 'nonce')) node.attrs.nonce = '';
      return node;
    },
    removeChild(node) {
      const idx = this.children.indexOf(node);
      if (idx >= 0) this.children.splice(idx, 1);
      node.parentNode = null;
    },
  };
  const initialLink = new MockLink('/styles/app.css', linkNonce, linkAttrNonce);
  initialLink.parentNode = head;
  head.children.push(initialLink);
  class MockEventSource {
    constructor() {}
    addEventListener(type, fn) { listeners.set(type, fn); }
    close() {}
  }
  const win = { addEventListener() {}, removeEventListener() {}, location: { href: 'http://localhost:3000/', origin: 'http://localhost:3000', reload() {} } };
  const doc = {
    currentScript,
    querySelector() { return null; },
    querySelectorAll(sel) {
      if (sel === 'link[rel="stylesheet"]') return head.children.slice();
      return [];
    },
    body: { appendChild() {} },
  };
  const ctx = vm.createContext({
    window: win,
    document: doc,
    EventSource: MockEventSource,
    URL,
  });
  vm.runInContext(code, ctx);
  const onCssUpdate = listeners.get('css-update');
  if (typeof onCssUpdate !== 'function') throw new Error('missing css-update listener');
  onCssUpdate({ data: JSON.stringify({ event: { href: '/styles/app.css', timestamp_ms: 1001 } }) });
  if (triggerSecondSwap) {
    inserted[0].node.onload();
    onCssUpdate({ data: JSON.stringify({ event: { href: '/styles/app.css', timestamp_ms: 1002 } }) });
  }
  return inserted.map(({ href, nonceAtInsert, attrAtInsert }) => ({ href, nonceAtInsert, attrAtInsert }));
}
// 1. Original <link> IDL nonce is preferred over currentScript nonce (even when content attribute was stripped to ''),
//    and survives repeated hot swaps after onload.
const r1 = runSwapCase({
  currentScript: { src: 'http://localhost:3000/hmr/client.js', nonce: 'script-nonce-1' },
  linkNonce: 'link-nonce-1',
  linkAttrNonce: '',
  triggerSecondSwap: true,
});
if (
  r1.length !== 2 ||
  r1[0].nonceAtInsert !== 'link-nonce-1' || r1[0].attrAtInsert !== 'link-nonce-1' ||
  r1[1].nonceAtInsert !== 'link-nonce-1' || r1[1].attrAtInsert !== 'link-nonce-1'
) {
  throw new Error('Case 1 failed: ' + JSON.stringify(r1));
}
// 2. Fallback to currentScript IDL nonce when original <link> has no nonce.
const r2 = runSwapCase({
  currentScript: { src: 'http://localhost:3000/hmr/client.js', nonce: 'script-nonce-2' },
  linkNonce: '',
  linkAttrNonce: null,
  triggerSecondSwap: false,
});
if (r2.length !== 1 || r2[0].nonceAtInsert !== 'script-nonce-2' || r2[0].attrAtInsert !== 'script-nonce-2') {
  throw new Error('Case 2 failed: ' + JSON.stringify(r2));
}
// 3. Original <link> content attribute nonce is preferred over currentScript nonce when IDL property is empty.
const r3 = runSwapCase({
  currentScript: { src: 'http://localhost:3000/hmr/client.js', nonce: 'script-nonce-3' },
  linkNonce: '',
  linkAttrNonce: 'link-attr-3',
  triggerSecondSwap: false,
});
if (r3.length !== 1 || r3[0].nonceAtInsert !== 'link-attr-3' || r3[0].attrAtInsert !== 'link-attr-3') {
  throw new Error('Case 3 failed: ' + JSON.stringify(r3));
}
// 4. Fallback to currentScript attribute nonce when original <link> has no nonce and script IDL nonce is absent.
const r4 = runSwapCase({
  currentScript: { src: 'http://localhost:3000/hmr/client.js', getAttribute(k) { return k === 'nonce' ? 'script-attr-4' : null; } },
  linkNonce: '',
  linkAttrNonce: null,
  triggerSecondSwap: false,
});
if (r4.length !== 1 || r4[0].nonceAtInsert !== 'script-attr-4' || r4[0].attrAtInsert !== 'script-attr-4') {
  throw new Error('Case 4 failed: ' + JSON.stringify(r4));
}
// 5. Neither <link> nor currentScript has a nonce -> no nonce applied.
const r5 = runSwapCase({
  currentScript: { src: 'http://localhost:3000/hmr/client.js' },
  linkNonce: '',
  linkAttrNonce: null,
  triggerSecondSwap: false,
});
if (r5.length !== 1 || r5[0].nonceAtInsert !== '' || r5[0].attrAtInsert !== null) {
  throw new Error('Case 5 failed: ' + JSON.stringify(r5));
}
"#;
  let js_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/hmr_client.js");
  let out = std::process::Command::new("node").args(["-e", node_script]).arg(&js_path).output().expect("execute node to verify swapCss CSP nonce");
  assert!(out.status.success(), "node swapCss CSP nonce check failed:\n{}", String::from_utf8_lossy(&out.stderr));
}
#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_reload_compile_failure_and_settle_rollback, async {
  let dir = TestProject::new("lifecycle");
  let wasm_path = dir.path().join("counter.wasm");
  let (w1, w2) = (v_bytes("v1", 1, b"ev1"), v_bytes("v2", 2, b"ev2"));
  wr(&wasm_path, &w1);
  let (ctx, loader, hmr) = crate::common::hmr_unsigned_harness();
  let man = WasmPluginManifest::new("counter");
  let dummy = load_comp(&loader, &wasm_path, &man, None).await;
  assert!(matches!(hmr.register(dir.path().join("bad.so"), dummy.clone(), man.clone(), None), Err(HmrError::ForbiddenNativeExtension(_))));
  assert!(matches!(hmr.register(dir.path().join("bad.js"), dummy, man.clone(), None), Err(HmrError::Invalid(_))));
  let obs1 = WasmPluginObserver::new();
  let comp1 = load_comp(&loader, &wasm_path, &man, Some(obs1.clone())).await;
  hmr.register(&wasm_path, comp1.clone(), man, Some(obs1)).unwrap();
  mount_comp(&ctx, comp1).await;
  let gen1 = hmr.component_generation(&wasm_path).unwrap();
  assert_eq!(gen1, 1);
  assert_eq!(hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 1);
  wr(&wasm_path, &w2);
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "counter"));
  let gen2 = hmr.component_generation(&wasm_path).unwrap();
  assert_ne!(gen2, gen1);
  assert_eq!(hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 2);
  wr(&wasm_path, b"not-valid-wasm");
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);
  wr(&wasm_path, build_trapping_init_plugin_wasm());
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::SettleRollback, ref fiber_ids, .. }, .. } if !fiber_ids.is_empty()));
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);
  wr(&wasm_path, &w2);
  let pstr = ps(&wasm_path);
  let batch = hmr.reload_paths(&[pstr.clone(), pstr]).await;
  assert_eq!(batch.len(), 2);
  assert!(matches!(batch[0], ReloadEvent::Reloaded { .. }));
  assert!(matches!(batch[1], ReloadEvent::Skipped { ref reason, .. } if reason == "duplicate"));
  assert!(hmr.unregister(&wasm_path) && !hmr.unregister(&wasm_path));
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Skipped { ref reason, .. } if reason == "not registered"));
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(watch_dir_debounces_wasm_digest_skip_and_css_updates, async {
  let (wasm_v1, wasm_v2) = (v_bytes("v1", 1, b"e1"), v_bytes("v2", 2, b"e2"));
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin("watch", "mod.wasm", "watched", HmrConfig { debounce: Duration::from_millis(30), ..Default::default() }, &wasm_v1, None).await;
  let initial_gen = hmr.component_generation(&wasm_path).unwrap();
  let styles_dir = dir.path().join("styles");
  mkd(&styles_dir);
  let css_path = styles_dir.join("app.css");
  wr(&css_path, "body { color: black; }");
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  write_wasm_atomic(&wasm_path, &wasm_v1);
  let ev0 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev0, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "got: {ev0:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);
  write_wasm_atomic(&wasm_path, &wasm_v2);
  let ev1 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { ref plugin_name, .. } if plugin_name == "watched"));
  write_wasm_atomic(&wasm_path, &wasm_v2);
  let ev2 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. })).await;
  assert!(matches!(ev2, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")));
  wr(&css_path, "body { color: green; }");
  let ev3 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::CssUpdated { .. })).await;
  assert!(matches!(ev3, ReloadEvent::CssUpdated { ref href, .. } if href == "/styles/app.css"));
  assert_err_contains(hmr.publish_custom_event("", "x"), "invalid custom event");
  assert_err_contains(hmr.publish_custom_event("bad event!", "x"), "invalid custom event");
  let custom = hmr.publish_custom_event("app:ready", "ok").unwrap();
  assert!(matches!(custom.event, ReloadEvent::Custom { ref event, ref payload } if event == "app:ready" && payload == "ok"));
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(http_control_security_auth_client_js_reload_and_sse, async {
  let (_dir, _wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin("http", "svc.wasm", "svc", HmrConfig::default(), &v_bytes("v1", 1, b"e1"), None).await;
  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();
  assert_eq!(token.len(), 64);
  let client = HmrTestClient::new(&ctrl);
  let bearer = format!("Bearer {token}");
  for bad_host in ["evil.com:3000", "127.0.0.2:3000", "localhost@evil.com", "0.0.0.0:3000"] {
    assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", bad_host)], &[]).await.status, 403, "host {bad_host}");
  }
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000"), ("sec-fetch-site", "cross-site")], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("origin", "https://evil.example")], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-site")], &[]).await.status, 403);
  assert_eq!(
    client.send("POST", HMR_RELOAD_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-site"), ("origin", "http://localhost:5173"), ("authorization", &bearer)], &[]).await.status,
    403
  );
  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "[::1]:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  assert_eq!(resp_js.headers.get("cache-control").unwrap(), "no-store");
  assert_eq!(resp_js.headers.get("content-type").unwrap(), JS_CONTENT_TYPE);
  let set_cookie = resp_js.headers.get("set-cookie").unwrap();
  assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict") && set_cookie.contains("Path=/hmr/events"));
  let events_cookie_token = set_cookie.split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert!(!events_cookie_token.is_empty() && events_cookie_token != token && !set_cookie.contains(&token));
  let js_body = String::from_utf8(extract_body_bytes(resp_js)).unwrap();
  let trimmed_js = js_body.trim();
  assert!(trimmed_js.starts_with(";(function () {") && trimmed_js.ends_with("})()") && trimmed_js.contains("'use strict'"));
  {
    let (bytes, mut stack, mut i) = (js_body.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
      match bytes[i] {
        b'\'' | b'"' | b'`' => {
          let (q, mut closed) = (bytes[i], false);
          i += 1;
          while i < bytes.len() {
            if bytes[i] == b'\\' {
              i += 2;
              continue;
            }
            if bytes[i] == q {
              closed = true;
              i += 1;
              break;
            }
            i += 1;
          }
          assert!(closed, "unterminated JS string literal");
        }
        b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
          i += 2;
          while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
          }
        }
        b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
          i += 2;
          let mut closed = false;
          while i + 1 < bytes.len() {
            if bytes[i] == b'*' && bytes[i + 1] == b'/' {
              closed = true;
              i += 2;
              break;
            }
            i += 1;
          }
          assert!(closed, "unterminated JS block comment");
        }
        b'(' | b'{' | b'[' => {
          stack.push(bytes[i] as char);
          i += 1;
        }
        b')' | b'}' | b']' => {
          let exp = if bytes[i] == b')' {
            '('
          } else if bytes[i] == b'}' {
            '{'
          } else {
            '['
          };
          assert_eq!(stack.pop(), Some(exp), "unbalanced JS delimiter at {i}");
          i += 1;
        }
        _ => i += 1,
      }
    }
    assert!(stack.is_empty(), "unclosed JS delimiters: {stack:?}");
  }
  for required in [
    "window.__CORDIS_HMR_CLIENT__ = Object.freeze({ on, off, once })", "cordis-error-overlay", "cordis-hmr-status", "attachShadow({ mode: 'open' })", "customElements.define(OT, E)",
    "customElements.define(ST, S)", "reportError", "rr('/hmr/events')", "rr('/hmr/client.js')", "new EventSource(EU, { withCredentials: true })",
    "fetch(CU, { method: 'HEAD', credentials: 'include', cache: 'no-store' })", "HMR reconnecting...", "Math.min(rd * 2, 5000)", "src.onerror = function ()", "src.addEventListener('connected'",
    "src.addEventListener('failed'", "src.addEventListener('reloaded'", "src.addEventListener('skipped'", "src.addEventListener('full-reload'", "src.addEventListener('custom'",
    "src.addEventListener('css-update'", "window.location.reload()", "function swapCss(href, ts)", "link[rel=\"stylesheet\"]", "cloneNode(false)", "cordisHmrPending", "searchParams.set('t'",
    "insertBefore(nx, l.nextSibling)", "n.onload = function ()", "n.onerror = function ()",
  ] {
    assert!(js_body.contains(required), "missing `{required}`");
  }
  for forbidden in ["RegExp", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "console.", "eval(", "Function("] {
    assert!(!js_body.contains(forbidden), "forbidden `{forbidden}`");
  }
  let resp_head = client.send("HEAD", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000"), ("origin", "http://localhost:5173"), ("sec-fetch-site", "same-site")], &[]).await;
  assert_eq!(resp_head.status, 204);
  assert_eq!(resp_head.headers.get("access-control-allow-origin").unwrap(), "http://localhost:5173");
  assert_eq!(resp_head.headers.get("access-control-allow-credentials").unwrap(), "true");
  let head_sc = resp_head.headers.get("set-cookie").unwrap();
  assert!(head_sc.contains(&format!("{HMR_SESSION_COOKIE_NAME}={events_cookie_token}")) && !head_sc.contains(&token));
  let cookie_hdr = format!("{HMR_SESSION_COOKIE_NAME}={events_cookie_token}");
  let cookie_as_bearer = format!("Bearer {events_cookie_token}");
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie_hdr), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &cookie_as_bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", "application/json")], &[]).await.status, 415);
  let reload_resp = client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await;
  assert_eq!((reload_resp.status, reload_resp.headers.get("content-type").unwrap()), (200, POSTCARD_CONTENT_TYPE));
  let parsed: HmrReloadResponse = decode_postcard(&extract_body_bytes(reload_resp)).unwrap();
  assert_eq!(parsed.results.len(), 1);
  assert!(matches!(parsed.results[0], ReloadEvent::Reloaded { .. }));
  let raw_token_cookie = format!("{HMR_SESSION_COOKIE_NAME}={token}");
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await.status, 401);
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &raw_token_cookie)], &[]).await.status, 401);
  let mut sse_resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie_hdr)], &[]).await;
  assert_eq!((sse_resp.status, sse_resp.headers.get("content-type").unwrap()), (200, SSE_CONTENT_TYPE));
  let first_frame = next_sse_chunk(&mut sse_resp).await;
  assert!(first_frame.contains("event: connected\n"));
  let json: serde_json::Value = serde_json::from_str(first_frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()).unwrap();
  assert_eq!(json.get("type").and_then(|v| v.as_str()), Some("connected"));
  assert!(json.get("event").and_then(|v| v.get("latest_seq")).is_some());
  let mut sse_resp2 = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await;
  let mut sse = SseBodyStream::from_response(&mut sse_resp2);
  let _ = sse.next_chunk().await;
  hmr.publish_event(ReloadEvent::Failed {
    path: "/svc.wasm".into(),
    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: "svc".into(), path: "/svc.wasm".into(), message: "bad bytecode".into(), fiber_ids: vec![] },
  });
  let frame = sse.next_chunk().await;
  assert!(frame.contains("event: failed\n"));
  let v: serde_json::Value = serde_json::from_str(frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()).unwrap();
  assert_eq!(v.get("type").and_then(|x| x.as_str()), Some("failed"));
  assert_eq!(v.get("event").and_then(|e| e.get("error")).and_then(|e| e.get("phase")).and_then(|x| x.as_str()), Some("compile"));
  assert_eq!(client.send("GET", "/hmr/does-not-exist", &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await.status, 404);
  for bad_host in ["2130706433", "0x7f000001", "[::ffff:127.0.0.1]", "[0:0:0:0:0:0:0:1]", "localhost:0", "localhost\\evil", "user@localhost:3000", "@localhost:3000"] {
    assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", bad_host)], &[]).await.status, 403, "host {bad_host:?}");
  }
  for bad_origin in [
    "http://2130706433:3000", "http://0x7f000001:3000", "http://[::ffff:127.0.0.1]:3000", "http://[0:0:0:0:0:0:0:1]:3000", "http://localhost:0", "http://localhost\\evil.com",
    "http://user:pass@localhost:3000", "http://@localhost:3000", "http://localhost:3000/", "http://localhost:", "http://localhost?", "http://localhost#",
  ] {
    assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("origin", bad_origin)], &[]).await.status, 403, "origin {bad_origin:?}");
  }
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-site"), ("referer", "http://localhost:5173/app/index.html?x=1")], &[]).await.status, 200);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", "same-origin"), ("sec-fetch-site", "same-origin")], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "localhost:3000"), ("sec-fetch-site", &"a".repeat(33))], &[]).await.status, 403);
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(http_auth_headers_cookies_and_reload_status_codes, async {
  let (_dir, _wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin("http-auth", "auth.wasm", "auth", HmrConfig::default(), &v_bytes("v1", 1, b"e1"), None).await;
  let empty_ctrl = HmrHttpControl::with_token(hmr.clone(), "");
  let empty_client = HmrTestClient::new(&empty_ctrl);
  assert_eq!(empty_client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await.status, 401);
  assert_eq!(empty_client.send("HEAD", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await.status, 401);
  let empty_cookie = format!("{HMR_SESSION_COOKIE_NAME}=");
  assert_eq!(empty_client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &empty_cookie)], &[]).await.status, 401);
  assert_eq!(empty_client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", "Bearer "), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);
  let ctrl = HmrHttpControl::with_token(hmr.clone(), "secret-token-123");
  let token = ctrl.auth_token();
  let bearer = format!("Bearer {token}");
  let client = HmrTestClient::new(&ctrl);
  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  let cookie_token = resp_js.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);
  for bad_auth in ["Basic dXNlcjpwYXNz".to_owned(), "Bearer wrong-token".to_owned(), "Bearer".to_owned(), "Bearersecret-token-123".to_owned(), format!("Bearer {cookie_token}")] {
    assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bad_auth), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status, 401);
  }
  let ci_bearer = format!(" bearer  {token} ");
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &ci_bearer), ("content-type", "application/x-postcard; charset=utf-8")], &[]).await.status, 200);
  for (hdr, code) in [
    (format!("{HMR_SESSION_COOKIE_NAME}=wrong"), 401),
    (format!("{HMR_SESSION_COOKIE_NAME}={token}"), 401),
    (format!("{HMR_SESSION_COOKIE_NAME}=\"{cookie_token}\""), 200),
    (format!("pad={}; {HMR_SESSION_COOKIE_NAME}={cookie_token}", "a".repeat(4100)), 401),
    (format!("{}; {HMR_SESSION_COOKIE_NAME}={cookie_token}", (0..64).map(|i| format!("k{i}=v{i}")).collect::<Vec<_>>().join("; ")), 401),
  ] {
    assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &hdr)], &[]).await.status, code);
  }
  assert_eq!(
    client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("authorization", &bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[]).await.status,
    401
  );
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000"), ("host", "localhost:3000")], &[]).await.status, 403);
  assert_eq!(client.send("GET", HMR_CLIENT_ROUTE, &[("host", &format!("localhost:{}", "3".repeat(130)))], &[]).await.status, 403);
  assert_eq!(
    client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", &format!("{POSTCARD_CONTENT_TYPE}; p={}", "x".repeat(260)))], &[]).await.status,
    415
  );
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", POSTCARD_CONTENT_TYPE)], &[0xff, 0xff, 0xff]).await.status, 400);
  assert_eq!(client.send("POST", "/hmr/unknown", &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await.status, 404);
  assert_eq!(client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer), ("content-type", "text/plain")], &[]).await.status, 415);
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(signed_ml_dsa_65_reload_strict_and_tamper_rejection, async {
  let dir = TestProject::new("signed-hmr");
  let wasm_path = dir.path().join("signed.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
  let kp = MlDsa65Keypair::generate().unwrap();
  let loader = strict_wasm_loader(&[kp.public_key()]);
  let (wasm_v1, wasm_v2, wasm_v3) = (v_bytes("v1", 1, b"e1"), v_bytes("v2", 2, b"e2"), v_bytes("v3", 3, b"e3"));
  let sign_to = |bytes: &[u8], out: &Path| wr(out, encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), bytes, Some("signed".into()), None).unwrap()).unwrap());
  wr(&wasm_path, &wasm_v1);
  sign_to(&wasm_v1, &sig_path);
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let (man, obs1) = (WasmPluginManifest::new("signed"), WasmPluginObserver::new());
  let comp1 = load_comp(&loader, &wasm_path, &man, Some(obs1.clone())).await;
  hmr.register(&wasm_path, comp1.clone(), man, Some(obs1)).unwrap();
  mount_comp(&ctx, comp1).await;
  let gen1 = hmr.component_generation(&wasm_path).unwrap();
  wr(&wasm_path, &wasm_v2);
  sign_to(&wasm_v2, &sig_path);
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  let gen2 = hmr.component_generation(&wasm_path).unwrap();
  assert_ne!(gen2, gen1);
  wr(&wasm_path, &wasm_v3);
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  sign_to(&wasm_v3, &sig_path);
  sign_to(&wasm_v3, &dir.path().join("signed.wasm.SIG"));
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await, ReloadEvent::Reloaded { .. }));
  assert_ne!(hmr.component_generation(&wasm_path).unwrap(), gen2);
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(sse_backpressure_lagged_and_closed, async {
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  let ctrl = HmrHttpControl::new(hmr.clone());
  let bearer = format!("Bearer {}", ctrl.auth_token());
  let client = HmrTestClient::new(&ctrl);
  let mut resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await;
  assert_eq!(resp.status, 200);
  let mut sse = SseBodyStream::from_response(&mut resp);
  assert!(sse.next_chunk().await.contains("event: connected\n"));
  for i in 0..(HmrConfig::default().channel_capacity + 16) {
    hmr.publish_event(ReloadEvent::Custom { event: "burst".into(), payload: i.to_string() });
  }
  assert!(sse.next_chunk().await.contains("event: full-reload\n"));
  client.close().await;
  drop((ctrl, hmr));
  let ended = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      match sse.next_chunk_raw().await {
        None => return true,
        Some(Ok(_)) => continue,
        Some(Err(_)) => return false,
      }
    }
  })
  .await
  .expect("stream close timeout");
  assert!(ended);
});
#[cfg(feature = "hmr")]
#[tokio::test]
async fn sse_subscriber_cap_rejects_excess_and_restores_capacity_on_disconnect() {
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  let ctrl = HmrHttpControl::new(hmr.clone()).with_max_sse_subscribers(2);
  let bearer = format!("Bearer {}", ctrl.auth_token());
  let client = HmrTestClient::new(&ctrl);
  let hdrs = [("host", "127.0.0.1:3000"), ("authorization", bearer.as_str())];
  let mut r1 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r1.status, 200);
  let mut sse1 = SseBodyStream::from_response(&mut r1);
  assert!(sse1.next_chunk().await.contains("event: connected\n"));
  let mut r2 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r2.status, 200);
  let mut sse2 = SseBodyStream::from_response(&mut r2);
  assert!(sse2.next_chunk().await.contains("event: connected\n"));
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await.status, 429);
  drop((sse1, r1));
  let mut r4 = client.send("GET", HMR_EVENTS_ROUTE, &hdrs, &[]).await;
  assert_eq!(r4.status, 200);
  let mut sse4 = SseBodyStream::from_response(&mut r4);
  assert!(sse4.next_chunk().await.contains("event: connected\n"));
  drop((sse2, r2, sse4, r4));
}
#[cfg(feature = "hmr")]
crate::common::mt_test!(watcher_non_file_skip_custom_event_limits_concurrency_and_burst_debounce, async {
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin(
    "concurrency",
    "conc.wasm",
    "conc",
    HmrConfig { debounce: Duration::from_millis(250), max_wait: Duration::from_millis(750), ..Default::default() },
    &v_bytes("v1", 1, b"e1"),
    None,
  )
  .await;
  assert!(hmr.publish_custom_event("a".repeat(128), "ok").is_ok());
  assert_err_contains(hmr.publish_custom_event("a".repeat(129), "ok"), "invalid custom event");
  assert!(hmr.publish_custom_event("app:max", "p".repeat(64 * 1024)).is_ok());
  assert_err_contains(hmr.publish_custom_event("app:over", "p".repeat(64 * 1024 + 1)), "invalid custom event");
  let mem_fs = Fs::new();
  let _guard = mem_fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>);
  let mut rx = hmr.subscribe();
  let _mem_watcher = hmr.watch_dir_async(&mem_fs, Url::parse("mem:///").unwrap()).await.unwrap();
  mem_fs.write_file(Url::parse("mem:///plug.wasm").unwrap(), b"wasm".as_slice()).await.unwrap();
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { reason, .. } if reason == "non-file:// URL")).await, ReloadEvent::Skipped { .. }));
  wr(&wasm_path, v_bytes("v2", 2, b"e2"));
  let joins: Vec<_> = (0..4)
    .map(|_| {
      let (h, p) = (hmr.clone(), wasm_path.clone());
      tokio::spawn(async move { h.reload_path(&p).await })
    })
    .collect();
  for j in joins {
    assert!(matches!(j.await.unwrap(), ReloadEvent::Reloaded { .. }));
  }
  let (_local_fs, _local_watcher) = watch_ready(&hmr, dir.path()).await;
  let mut burst_rx = hmr.subscribe();
  for build in 10..15u32 {
    write_wasm_atomic(&wasm_path, &v_bytes(&format!("v{build}"), build, b"eb"));
  }
  assert!(matches!(next_hmr_event(&mut burst_rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await, ReloadEvent::Reloaded { .. }));
  let mut extra = 0usize;
  while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(400), burst_rx.recv()).await {
    if matches!(env.event, ReloadEvent::Reloaded { .. }) {
      extra += 1;
    }
  }
  assert!(1 + extra < 5, "burst writes (5) should coalesce below write count, saw {} reloads", 1 + extra);
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_hmr_continuous_writes_reload_within_max_wait, async {
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin(
    "hmr-max-wait",
    "plugin.wasm",
    "starve-test",
    HmrConfig { debounce: Duration::from_millis(160), max_wait: Duration::from_millis(320), ..Default::default() },
    &v_bytes("v0", 0, b"e0"),
    None,
  )
  .await;
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  let mut rx = hmr.subscribe();
  let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
  let writer_done = Arc::new(AtomicBool::new(false));
  let (writer_done_c, wasm_path_c, wasm_a, wasm_b) = (Arc::clone(&writer_done), wasm_path.clone(), v_bytes("va", 1, b"ea"), v_bytes("vb", 2, b"eb"));
  let writer = tokio::spawn(async move {
    for build in 1..=100u32 {
      if *stop_rx.borrow() {
        break;
      }
      write_wasm_atomic(&wasm_path_c, if build % 2 == 1 { &wasm_a } else { &wasm_b });
      if tokio::time::timeout(Duration::from_millis(75), stop_rx.changed()).await.is_ok() {
        break;
      }
    }
    writer_done_c.store(true, Ordering::Release);
  });
  let reloaded_while_writing = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      match rx.recv().await {
        Ok(env) if matches!(env.event, ReloadEvent::Reloaded { .. }) => return !writer_done.load(Ordering::Acquire),
        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
        Err(_) => return false,
      }
    }
  })
  .await
  .expect("continuous writes should trigger reload within max_wait");
  assert!(reloaded_while_writing);
  let _ = stop_tx.send(true);
  writer.await.unwrap();
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_hmr_burst_overflow_recovers_with_full_reload_and_plugin_sweep, async {
  let (dir, wasm_path, _ctx, _loader, hmr) = setup_hmr_plugin(
    "hmr-overflow",
    "plugin.wasm",
    "overflow-test",
    HmrConfig { debounce: Duration::from_millis(80), max_wait: Duration::from_millis(250), max_pending: 2, channel_capacity: 4 },
    &v_bytes("v1", 1, b"e1"),
    None,
  )
  .await;
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  let mut rx = hmr.subscribe();
  for i in 0..10u32 {
    wr(dir.path().join(format!("style_{i}.css")), format!("body {{ z-index: {i}; }}"));
  }
  write_wasm_atomic(&wasm_path, &v_bytes("v2", 2, b"e2"));
  let events = tokio::time::timeout(Duration::from_secs(5), async {
    let mut seen = Vec::new();
    loop {
      match rx.recv().await {
        Ok(env) => {
          let is_full = matches!(env.event, ReloadEvent::FullReload { .. });
          seen.push(env.event);
          if is_full {
            break;
          }
        }
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
        Err(_) => break,
      }
    }
    seen
  })
  .await
  .expect("overflow recovery timeout");
  let reloaded_idx = events.iter().position(|e| matches!(e, ReloadEvent::Reloaded { .. })).unwrap_or_else(|| panic!("expected Reloaded, got: {events:?}"));
  let full_idx = events.iter().position(|e| matches!(e, ReloadEvent::FullReload { .. })).unwrap_or_else(|| panic!("expected FullReload, got: {events:?}"));
  assert!(reloaded_idx < full_idx, "expected Reloaded before FullReload: {events:?}");
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_sig_sidecar_change_or_removal_forces_reverification_with_unchanged_wasm, async {
  let dir = TestProject::new("sig-only-reverify");
  let wasm_path = dir.path().join("plugin.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
  let kp = MlDsa65Keypair::generate().unwrap();
  let loader = strict_wasm_loader(&[kp.public_key()]);
  let wasm_bytes = v_bytes("v1", 1, b"ev1");
  let valid_sig = encode_wasm_envelope(&sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("plugin".into()), None).unwrap()).unwrap();
  wr(&wasm_path, &wasm_bytes);
  wr(&sig_path, &valid_sig);
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let (man, obs) = (WasmPluginManifest::new("plugin"), WasmPluginObserver::new());
  let comp = load_comp(&loader, &wasm_path, &man, Some(obs.clone())).await;
  hmr.register(&wasm_path, comp.clone(), man, Some(obs)).unwrap();
  mount_comp(&ctx, comp).await;
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { .. }));
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  let mut bad_sig = valid_sig.clone();
  if let Some(last) = bad_sig.last_mut() {
    *last ^= 0xff;
  }
  wr(&sig_path, &bad_sig);
  let ev1 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev1, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "got: {ev1:?}");
  std::fs::remove_file(&sig_path).unwrap();
  let ev2 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev2, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "got: {ev2:?}");
  wr(&sig_path, &valid_sig);
  let ev3 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev3, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "got: {ev3:?}");
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(strict_hmr_reload_enforces_manifest_policy_overrides_digests_and_manifest_name, async {
  let dir = TestProject::new("strict-manifest-checks");
  let kp = MlDsa65Keypair::generate().unwrap();
  let (strict_loader, permissive_loader) = (strict_wasm_loader(&[kp.public_key()]), test_loader());
  let (v1_bytes, v2_bytes) = (v_bytes("v1", 1, b"ev1"), v_bytes("v2", 2, b"ev2"));
  let renamed_path = dir.path().join("artifact_file.wasm");
  let renamed_man = WasmPluginManifest::new("custom-manifest-name");
  write_signed_wasm(&kp, &renamed_path, &v1_bytes, Some("custom-manifest-name"));
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), strict_loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let obs = WasmPluginObserver::new();
  let comp1 = load_comp(&strict_loader, &renamed_path, &renamed_man, Some(obs.clone())).await;
  hmr.register(&renamed_path, comp1.clone(), renamed_man, Some(obs)).unwrap();
  mount_comp(&ctx, comp1).await;
  write_signed_wasm(&kp, &renamed_path, &v2_bytes, Some("custom-manifest-name"));
  let reloaded = hmr.reload_path(&renamed_path).await;
  assert!(matches!(reloaded, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "custom-manifest-name"), "got: {reloaded:?}");
  assert_eq!(hmr.latest_observer(&renamed_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 2);
  let mut rx = hmr.subscribe();
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  write_wasm_atomic(&renamed_path, &v2_bytes);
  let skipped = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. })).await;
  assert!(matches!(skipped, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")));
  watcher.dispose();
  let override_path = dir.path().join("override_plugin.wasm");
  write_signed_wasm(&kp, &override_path, &v1_bytes, Some("override_plugin"));
  let override_man = WasmPluginManifest::new("override_plugin").with_allowed_env(["CORDIS_DEMO"]);
  let override_comp = load_comp(&permissive_loader, &override_path, &override_man, None).await;
  hmr.register(&override_path, override_comp.clone(), override_man, None).unwrap();
  mount_comp(&ctx, override_comp).await;
  let override_gen = hmr.component_generation(&override_path).unwrap();
  assert!(matches!(hmr.reload_path(&override_path).await, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.component_generation(&override_path).unwrap(), override_gen);
  let blake3_path = dir.path().join("pinned_blake3.wasm");
  write_signed_wasm(&kp, &blake3_path, &v1_bytes, Some("pinned_blake3"));
  let blake3_man = WasmPluginManifest::new("pinned_blake3").with_expected_blake3(blake3_hash(&v1_bytes).to_hex());
  let blake3_comp = load_comp(&strict_loader, &blake3_path, &blake3_man, None).await;
  hmr.register(&blake3_path, blake3_comp.clone(), blake3_man, None).unwrap();
  mount_comp(&ctx, blake3_comp).await;
  let blake3_gen = hmr.component_generation(&blake3_path).unwrap();
  write_signed_wasm(&kp, &blake3_path, &v2_bytes, Some("pinned_blake3"));
  assert!(matches!(hmr.reload_path(&blake3_path).await, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }));
  assert_eq!(hmr.component_generation(&blake3_path).unwrap(), blake3_gen);
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(wasm_sig_unchanged_rewrite_skips_and_changed_sig_reloads, async {
  let dir = TestProject::new("sig-digest-dedup");
  let wasm_path = dir.path().join("signed.wasm");
  let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
  let (kp1, kp2) = (MlDsa65Keypair::generate().unwrap(), MlDsa65Keypair::generate().unwrap());
  let loader = strict_wasm_loader(&[kp1.public_key(), kp2.public_key()]);
  let wasm_bytes = v_bytes("v1", 1, b"ev1");
  let sig1 = encode_wasm_envelope(&sign_wasm_artifact(kp1.secret_key(), &wasm_bytes, Some("signed".into()), None).unwrap()).unwrap();
  let sig2 = encode_wasm_envelope(&sign_wasm_artifact(kp2.secret_key(), &wasm_bytes, Some("signed".into()), None).unwrap()).unwrap();
  assert_ne!(sig1, sig2);
  wr(&wasm_path, &wasm_bytes);
  wr(&sig_path, &sig1);
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("signed");
  let comp = load_comp(&loader, &wasm_path, &man, None).await;
  hmr.register(&wasm_path, comp.clone(), man, None).unwrap();
  let initial_gen = hmr.component_generation(&wasm_path).unwrap();
  mount_comp(&ctx, comp).await;
  let mut rx = hmr.subscribe();
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  wr(&sig_path, &sig1);
  let ev_skip = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_skip, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "got: {ev_skip:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);
  wr(&sig_path, &sig2);
  let ev_reload = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_reload, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "got: {ev_reload:?}");
  assert_ne!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);
  watcher.dispose();
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(watch_dir_skips_ignored_build_and_vcs_directories, async {
  let dir = TestProject::new("watch-dir-ignores");
  dir.create_dir("target/debug");
  dir.create_dir(".git/objects");
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let mut rx = hmr.subscribe();
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  wr(dir.path().join("target/debug/out.css"), "body { color: red; }\n");
  wr(dir.path().join(".git/objects/out.css"), "body { color: blue; }\n");
  wr(dir.path().join("real.css"), "body { color: green; }\n");
  let ev = tokio::time::timeout(Duration::from_secs(4), async { rx.recv().await.unwrap().event }).await.expect("receive CssUpdated");
  assert!(matches!(ev, ReloadEvent::CssUpdated { ref path, .. } if path.ends_with("real.css")), "got: {ev:?}");
  watcher.dispose();
  hmr.dispose();
});
#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(watch_dir_reuses_primary_watcher_for_templates_without_skipped_or_ignored_dir_invalidation, async {
  let dir = TestProject::new("watch-dir-template-reuse");
  let target_sub = dir.path().join("target/debug");
  mkd(&target_sub);
  let tpl_path = dir.path().join("page.cordis");
  wr(&tpl_path, "<p>v1</p>");
  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  tpl_svc.register_template(&tpl_path, "<p>v1</p>").unwrap();
  let _prov = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let hmr = WasmHmr::new(ctx, test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let mut rx = hmr.subscribe();
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  wr(target_sub.join("ignored.cordis"), "<p>ignored</p>");
  std::fs::remove_dir_all(&target_sub).unwrap();
  wr(&tpl_path, "<p>v2</p>");
  let first_ev = tokio::time::timeout(Duration::from_secs(4), async { rx.recv().await.unwrap().event }).await.expect("receive FullReload");
  assert!(matches!(first_ev, ReloadEvent::FullReload { ref reason } if reason.contains("page.cordis")), "got: {first_ev:?}");
  while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await {
    assert!(!matches!(env.event, ReloadEvent::Skipped { .. }), "got: {:?}", env.event);
  }
  watcher.dispose();
  hmr.dispose();
});
#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(template_hmr_coalesces_burst_edits_and_invalidates_deduplicated_child_realms, async {
  let dir = TestProject::new("template-debounce-realms");
  let (page_a, page_b, page_c) = (dir.path().join("a.cordis"), dir.path().join("b.cordis"), dir.path().join("c.cordis"));
  for (p, s) in [(&page_a, "<p>a1</p>"), (&page_b, "<p>b1</p>"), (&page_c, "<p>c1</p>")] {
    wr(p, s);
  }
  let root_ctx = Context::new();
  let root_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let _root_prov = root_ctx.provide(Arc::clone(&root_svc)).unwrap();
  let (svc_a, svc_b) = (Arc::new(TemplateService::with_config(TemplateConfig::default())), Arc::new(TemplateService::with_config(TemplateConfig::default())));
  let mount_iso = |svc: &Arc<TemplateService>| {
    let s = Arc::clone(svc);
    root_ctx
      .isolate::<TemplateService>(None)
      .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&s))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
      .unwrap()
  };
  let (fiber_a, fiber_b, fiber_b_dup) = (mount_iso(&svc_a), mount_iso(&svc_b), mount_iso(&svc_b));
  let fiber_inherit = root_ctx.use_component(Component::new(|_: Context| Ok(EffectOutput::children(vec![])))).unwrap();
  for f in [&fiber_a, &fiber_b, &fiber_b_dup, &fiber_inherit] {
    assert_eq!(f.settle().await, FiberSnapshot::Active);
  }
  for svc in [&root_svc, &svc_a, &svc_b] {
    for (n, s) in [("a.cordis", "<p>a1</p>"), ("b.cordis", "<p>b1</p>"), ("c.cordis", "<p>c1</p>")] {
      svc.register_template(n, s).unwrap();
    }
  }
  let hmr = WasmHmr::new(root_ctx.clone(), test_loader(), HmrConfig { debounce: Duration::from_millis(250), max_wait: Duration::from_millis(750), ..Default::default() });
  let fs = setup_local_fs();
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(dir.path()).unwrap()).await.unwrap();
  assert_eq!(hmr.attach_child_template_watchers(&watcher, [fiber_a, fiber_b, fiber_b_dup, fiber_inherit]), 2);
  let mut rx = hmr.subscribe();
  for (p, s) in [(&page_a, "<p>a2</p>"), (&page_b, "<p>b2</p>"), (&page_c, "<p>c2</p>")] {
    wr(p, s);
  }
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  let mut extra = 0usize;
  while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await {
    if matches!(env.event, ReloadEvent::FullReload { .. }) {
      extra += 1;
    }
  }
  assert!(1 + extra < 3, "burst writes (3) should coalesce below write count, saw {} FullReloads", 1 + extra);
  for svc in [&root_svc, &svc_a, &svc_b] {
    for (tpl, expected) in [("a.cordis", "<p>a2</p>"), ("b.cordis", "<p>b2</p>"), ("c.cordis", "<p>c2</p>")] {
      assert_eq!(tpl_html(svc, tpl), expected);
    }
  }
  watcher.dispose();
  hmr.dispose();
});
#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_tracks_isolated_grouped_and_reloaded_services_via_registry() {
  let dir = TestProject::new("template-registry-hmr");
  let page = dir.write_file("page.cordis", "<p>v1</p>");
  let cfg_path = dir.write_file(
    "cordis.yml",
    "- id: iso-tpl\n  name: \"@cordisjs/template\"\n  isolate:\n    \"std:template\": true\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: grp-tpl\n      name: \"@cordisjs/template\"\n",
  );
  let cfg = WorkerConfig { path: ps(&cfg_path), base_url: Some(ps(dir.path())), watch: true, env: no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");
  let initial_svcs = rt.template_services().active_services();
  assert_eq!(initial_svcs.len(), 2);
  for svc in &initial_svcs {
    svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  }
  let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: Duration::from_millis(60), max_wait: Duration::from_millis(200), ..Default::default() });
  hmr.bind_template_registry(rt.template_services());
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  let mut rx = hmr.subscribe();
  wr(&page, "<p>v2</p>");
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  for svc in &initial_svcs {
    assert_eq!(tpl_html(svc, "page.cordis"), "<p>v2</p>");
  }
  let old_svcs = initial_svcs;
  for svc in &old_svcs {
    svc.register_template("page.cordis", "<p>stale</p>").unwrap();
  }
  let tpl_changed = Arc::new(tokio::sync::Notify::new());
  let tpl_changed_cb = Arc::clone(&tpl_changed);
  let (_, unsub_tpl) = rt.template_services().subscribe(move |_| tpl_changed_cb.notify_waiters());
  wr(&cfg_path, "- id: reloaded-tpl\n  name: \"@cordisjs/template\"\n  isolate:\n    \"std:template\": reloaded\n");
  let new_svc = tokio::time::timeout(Duration::from_secs(4), async {
    loop {
      let n = tpl_changed.notified();
      tokio::pin!(n);
      n.as_mut().enable();
      let active = rt.template_services().active_services();
      if active.len() == 1 && old_svcs.iter().all(|old| !Arc::ptr_eq(&old.cache(), &active[0].cache())) {
        return active.into_iter().next().unwrap();
      }
      n.await;
    }
  })
  .await
  .expect("cordis.yml hot-reload must swap TemplateService");
  unsub_tpl();
  new_svc.register_template("page.cordis", "<p>v2</p>").unwrap();
  while rx.try_recv().is_ok() {}
  wr(&page, "<p>v3</p>");
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  assert_eq!(tpl_html(&new_svc, "page.cordis"), "<p>v3</p>");
  for old in &old_svcs {
    assert_eq!(tpl_html(old, "page.cordis"), "<p>stale</p>");
  }
  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_allows_ancestor_build_and_out_dirs_while_ignoring_inner_dist() {
  let base = TestProject::new("ancestor-ignored");
  let project_dir = base.path().join("build/out/my-site");
  let (pages_dir, inner_dist) = (project_dir.join("pages"), project_dir.join("dist"));
  mkd(&pages_dir);
  mkd(&inner_dist);
  let (home_tpl, dist_tpl, cfg_path) = (pages_dir.join("home.cordis"), inner_dist.join("generated.cordis"), project_dir.join("cordis.yml"));
  wr(&home_tpl, "<p>home1</p>");
  wr(&dist_tpl, "<p>dist1</p>");
  wr(&cfg_path, "- id: tpl\n  name: \"@cordisjs/template\"\n");
  let cfg = WorkerConfig { path: ps(&cfg_path), base_url: Some(ps(&project_dir)), watch: false, env: no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");
  let svc = rt.template_services().active_services().into_iter().next().unwrap();
  svc.register_template("pages/home.cordis", "<p>home1</p>").unwrap();
  let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: Duration::from_millis(60), max_wait: Duration::from_millis(200), ..Default::default() });
  hmr.bind_template_registry(rt.template_services());
  let (_fs, watcher) = watch_ready(&hmr, &project_dir).await;
  let mut rx = hmr.subscribe();
  wr(&dist_tpl, "<p>dist2</p>");
  let dist_ev = tokio::time::timeout(Duration::from_millis(300), async {
    loop {
      let env = rx.recv().await.unwrap();
      if matches!(env.event, ReloadEvent::FullReload { .. }) {
        return env.event;
      }
    }
  })
  .await;
  assert!(dist_ev.is_err(), "edits under <project_root>/dist must stay ignored, got {dist_ev:?}");
  wr(&home_tpl, "<p>home2</p>");
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  assert_eq!(tpl_html(&svc, "pages/home.cordis"), "<p>home2</p>");
  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn native_runtime_ledger_out_collects_root_isolated_grouped_and_reloaded_template_ledgers() {
  let dir = TestProject::new("template-ledger-out");
  let ledger_path = dir.path().join("unified.ledger");
  let cfg_path = dir.write_file(
    "cordis.yml",
    "- id: iso-tpl\n  name: \"@cordisjs/template\"\n  isolate:\n    \"std:template\": true\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: grp-tpl\n      name: \"@cordisjs/template\"\n      isolate:\n        \"std:template\": grp\n",
  );
  let cfg = WorkerConfig { path: ps(&cfg_path), base_url: Some(ps(dir.path())), watch: false, ledger_out: Some(ps(&ledger_path)), env: no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.expect("boot runtime");
  let root_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let _root_prov = rt.ctx().provide(Arc::clone(&root_svc)).unwrap();
  root_svc.register_template("root.cordis", "<p>root</p>").unwrap();
  let initial_svcs = rt.template_services().active_services();
  assert_eq!(initial_svcs.len(), 2);
  initial_svcs[0].register_template("iso.cordis", "<p>iso</p>").unwrap();
  initial_svcs[1].register_template("grp.cordis", "<p>grp</p>").unwrap();
  wr(
    &cfg_path,
    "- id: reloaded-tpl\n  name: \"@cordisjs/template\"\n  isolate:\n    \"std:template\": reloaded\n- id: grp\n  name: \"@cordisjs/group\"\n  config:\n    - id: grp-tpl\n      name: \"@cordisjs/template\"\n      isolate:\n        \"std:template\": grp\n",
  );
  rt.include().refresh().await.unwrap();
  rt.include().settle().await.unwrap();
  let post_svcs = rt.template_services().active_services();
  assert_eq!(post_svcs.len(), 2);
  let reloaded_svc = post_svcs.iter().find(|s| initial_svcs.iter().all(|old| !Arc::ptr_eq(&old.cache(), &s.cache()))).unwrap();
  reloaded_svc.register_template("reloaded.cordis", "<p>reloaded</p>").unwrap();
  let expected_entries: HashSet<_> = [&root_svc, &initial_svcs[0], &initial_svcs[1], reloaded_svc]
    .into_iter()
    .flat_map(|s| cordis_core::lock::read(&s.cache()).ledger().iter().map(|e| (e.kind.clone(), e.payload_hash)).collect::<Vec<_>>())
    .collect();
  assert!(expected_entries.len() >= 4);
  rt.shutdown().await;
  let unified = IntegrityLedger::from_postcard_verified(&std::fs::read(&ledger_path).unwrap()).unwrap();
  let exported: HashSet<_> = unified.iter().map(|e| (e.kind.clone(), e.payload_hash)).collect();
  for entry in &expected_entries {
    assert!(exported.contains(entry), "missing template ledger entry {entry:?}");
  }
}
#[cfg(feature = "hmr")]
#[tokio::test]
async fn wasm_hmr_declarative_reload_preserves_overrides_inject_and_enforces_policies_with_rollback() {
  let dir = TestProject::new("hmr-decl-reload");
  let (wasm_path, sidecar_path) = (dir.path().join("plug.wasm"), dir.path().join("plug.wasm.postcard"));
  wr(&wasm_path, build_static_plugin_wasm(b"v1", b"ev1"));
  dir.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n  inject: [\"std:custom\"]\n  events: [\"ev1\", \"ev2\"]\n  config:\n    mode: \"ok\"\n");
  let ctx = Context::new();
  let _prov = ctx.provide_named("std:custom", Arc::new(42u32)).unwrap();
  let fs = setup_local_fs();
  let mut cli_man = WasmPluginManifest::new("plug");
  cli_man.allowed_events.insert("ev_cli".into());
  let preloaded = HashMap::from([("plug".to_owned(), cli_man)]);
  let loader = test_loader().with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2", "ev_cli"]);
  let icfg = IncludeConfig { path: Url::from_file_path(dir.cfg_path()).unwrap().to_string(), wasm_manifests: preloaded, ..Default::default() };
  let inc = Include::start_with_wasm_loader(ctx.clone(), fs, icfg, ComponentMap::new(), loader.clone()).await.unwrap();
  inc.settle().await.unwrap();
  let p = inc.wasm_plugins().all().into_iter().next().unwrap();
  assert!(p.reload_context.is_some() && p.component.inject_deps().contains("std:custom"));
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader.clone());
  hmr.register_with_reload_context(&p.path, p.component.clone(), (*p.manifest).clone(), Some(p.observer.clone()), p.reload_context.clone()).unwrap();
  wr(&wasm_path, build_static_plugin_wasm(b"v2", b"ev2"));
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { .. }));
  let comp_v2 = hmr.get_component(&wasm_path).unwrap();
  let man_v2 = hmr.manifest(&wasm_path).unwrap();
  assert!(comp_v2.inject_deps().contains("std:custom") && man_v2.allowed_events.contains("ev1") && man_v2.allowed_events.contains("ev2"));
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut signed_sc = WasmPluginManifest::new("plug");
  signed_sc.allowed_events.insert("ev1".into());
  crate::common::sign_manifest_in_place(&kp, &mut signed_sc, &std::fs::read(&wasm_path).unwrap());
  wr(&sidecar_path, encode_postcard(&signed_sc).unwrap());
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { .. }));
  assert_eq!(hmr.manifest(&wasm_path).unwrap().allowed_events, man_v2.allowed_events);
  let _ = std::fs::remove_file(&sidecar_path);
  let mut bad_schema_rc = p.reload_context.clone().unwrap();
  let mut schema_man = WasmPluginManifest::new("plug");
  schema_man.config_schema =
    Some(WasmConfigSchema { strict: true, fields: BTreeMap::from([("mode".into(), WasmConfigFieldSchema { field_type: WasmConfigFieldType::Int, required: true, secret: false, default: None })]) });
  bad_schema_rc.preloaded_manifest = Some(schema_man);
  hmr.register_with_reload_context(&p.path, comp_v2.clone(), (*man_v2).clone(), None, Some(bad_schema_rc)).unwrap();
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { ref error, .. } if error.message.contains("INVALID_WASM_CONFIG")));
  let mut bad_wasi_rc = p.reload_context.clone().unwrap();
  let mut wasi_man = WasmPluginManifest::new("plug");
  wasi_man.wasi = Some(WasmWasiPolicy { env: BTreeMap::from([("BAD=KEY".into(), "val".into())]), ..Default::default() });
  bad_wasi_rc.preloaded_manifest = Some(wasi_man);
  hmr.register_with_reload_context(&p.path, comp_v2.clone(), (*man_v2).clone(), None, Some(bad_wasi_rc)).unwrap();
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { ref error, .. } if error.message.contains("WASM_POLICY_DENIED") || error.message.contains("INVALID_WASM_MANIFEST")));
  let direct_path = dir.path().join("direct.wasm");
  wr(&direct_path, build_static_plugin_wasm(b"d1", b"ev1"));
  let direct_man = WasmPluginManifest::new("direct");
  let direct_comp = load_comp(&loader, &direct_path, &direct_man, None).await.with_inject(["std:custom"]);
  let direct_fiber = ctx.use_component_with(direct_comp.clone(), Arc::new(WasmPluginConfig::default()), FiberOptions::default()).unwrap();
  direct_fiber.settle().await;
  hmr.register(&direct_path, direct_comp, direct_man, None).unwrap();
  wr(&direct_path, build_static_plugin_wasm(b"d2", b"ev1"));
  assert!(matches!(hmr.reload_path(&direct_path).await, ReloadEvent::Reloaded { .. }));
  assert!(hmr.get_component(&direct_path).unwrap().inject_deps().contains("std:custom"));
  let _ = direct_fiber.dispose().await;
  hmr.dispose();
  inc.dispose().await.unwrap();
}
#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn declarative_hmr_binds_template_registry_and_deduplicates_registry_refs_ownership() {
  let dir = TestProject::new("hmr-decl-tpl-reg");
  let page = dir.write_file("page.cordis", "<p>v1</p>");
  let (ctx, fs, logger_svc, loader, tpl_reg, comps) = (Context::new(), setup_local_fs(), LoggerService::new(), test_loader(), TemplateServiceRegistry::new(), ComponentMap::new());
  register_builtin_components_with_wasm_loader(
    &comps,
    cordis_cli::BuiltinComponentDeps {
      fs: fs.clone(),
      logger: logger_svc.logger("test"),
      base_dir: Some(dir.path().to_path_buf()),
      env_map: None,
      route_registry: ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: Some(loader),
      env_reload: None,
      template_registry: Some(tpl_reg.clone()),
    },
  );
  let hmr_fiber = ctx.use_component_with(comps.get("@cordisjs/hmr").unwrap(), Arc::new(cfg_val!(null)), FiberOptions::default()).unwrap();
  hmr_fiber.settle().await;
  let hmr = ctx.get_named::<WasmHmr>("std:hmr").unwrap();
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(dir.path()).unwrap()).await.unwrap();
  let mut rx = hmr.subscribe();
  let tpl_fiber = ctx.use_component_with(comps.get("@cordisjs/template").unwrap(), Arc::new(cfg_val!(null)), FiberOptions::default()).unwrap();
  tpl_fiber.settle().await;
  let active = tpl_reg.active_services();
  assert_eq!(active.len(), 1);
  let decl_svc = Arc::clone(&active[0]);
  decl_svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  wr(&page, "<p>v2</p>");
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  assert_eq!(tpl_html(&decl_svc, "page.cordis"), "<p>v2</p>");
  hmr.bind_template_registry(&tpl_reg);
  hmr.bind_template_registry(&tpl_reg);
  let manual_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  manual_svc.register_template("page.cordis", "<p>manual</p>").unwrap();
  hmr.attach_template_watcher(Arc::clone(&watcher), manual_svc.cache());
  let reg_id = tpl_reg.register(Arc::clone(&manual_svc));
  tpl_reg.unregister(reg_id);
  manual_svc.register_template("page.cordis", "<p>after-remove</p>").unwrap();
  decl_svc.register_template("page.cordis", "<p>v2</p>").unwrap();
  while rx.try_recv().is_ok() {}
  wr(&page, "<p>v3</p>");
  let _ = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(tpl_html(&decl_svc, "page.cordis"), "<p>v3</p>");
  assert_eq!(tpl_html(&manual_svc, "page.cordis"), "<p>after-remove</p>");
  let _ = tpl_fiber.dispose().await;
  watcher.dispose();
  let _ = hmr_fiber.dispose().await;
}
#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test]
async fn dev_rebuild_sync_hmr_preserves_reload_context_overrides_confinement_and_injections() {
  let dir = TestProject::new("hmr-dev-rebuild-context");
  let (wasm_path, sidecar_path) = (dir.path().join("plug.wasm"), dir.path().join("plug.wasm.postcard"));
  wr(&wasm_path, build_static_plugin_wasm(b"v1", b"ev1"));
  dir.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n  inject:\n    - std:custom\n  events:\n    - ev1\n    - ev2\n  config:\n    mode: dev\n");
  let ctx = Context::new();
  let _prov = ctx.provide_named("std:custom", Arc::new(99u32)).unwrap();
  let fs = setup_local_fs();
  let mut cli_man = WasmPluginManifest::new("plug");
  cli_man.allowed_events.insert("ev_cli".into());
  let loader = test_loader().with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2", "ev_cli"]);
  let icfg = IncludeConfig { path: Url::from_file_path(dir.cfg_path()).unwrap().to_string(), wasm_manifests: HashMap::from([("plug".to_owned(), cli_man)]), ..Default::default() };
  let inc = Include::start_with_wasm_loader(ctx.clone(), fs, icfg, ComponentMap::new(), loader.clone()).await.unwrap();
  inc.settle().await.unwrap();
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader);
  assert!(hmr.get_component(&wasm_path).is_none());
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert!(hmr.get_component(&wasm_path).is_some());
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  wr(&wasm_path, build_static_plugin_wasm(b"v2", b"ev2"));
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { .. }));
  let man_v2 = hmr.manifest(&wasm_path).unwrap();
  assert!(hmr.get_component(&wasm_path).unwrap().inject_deps().contains("std:custom") && man_v2.allowed_events.contains("ev1") && man_v2.allowed_events.contains("ev2"));
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut signed_sc = WasmPluginManifest::new("plug");
  signed_sc.allowed_events.insert("ev1".into());
  crate::common::sign_manifest_in_place(&kp, &mut signed_sc, &std::fs::read(&wasm_path).unwrap());
  wr(&sidecar_path, encode_postcard(&signed_sc).unwrap());
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { .. }));
  assert_eq!(hmr.manifest(&wasm_path).unwrap().allowed_events, man_v2.allowed_events);
  hmr.dispose();
  inc.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}
#[cfg(feature = "builder")]
fn write_dummy_exec(dir: &Path, name: &str, body: &str) {
  mkd(dir);
  let p = dir.join(name);
  wr(&p, body);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
  }
}
#[cfg(feature = "builder")]
#[test]
fn doctor_toolchain_probes_pass_fail_custom_auto_and_no_builds() {
  let dir = TestProject::new("doctor-toolchains");
  let doc = |p: &Path, target: Option<&str>, env: &BTreeMap<String, String>| {
    run_doctor(&DoctorOptions { path: ps(p), target: target.map(str::to_owned), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() }, Some(env), Some(dir.path()))
  };
  let find = |rep: &cordis_cli::DoctorReport, name: &str| rep.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("missing {name}")).clone();
  let cfg_empty = dir.write_file("empty.yml", "plugins: []\n");
  let empty_rep = doc(&cfg_empty, None, &BTreeMap::new());
  assert!(!empty_rep.has_failures() && !empty_rep.checks.iter().any(|c| c.name.starts_with("toolchain:")));
  for (sub, toml) in [("rust_plug", Some("[package]\nname = \"p\"\nversion = \"0.1.0\"\n")), ("explicit_rust_plug", Some("[package]\nname = \"q\"\nversion = \"0.1.0\"\n")), ("custom_plug", None)] {
    mkd(dir.path().join(sub));
    if let Some(t) = toml {
      wr(dir.path().join(sub).join("Cargo.toml"), t);
    }
  }
  let cfg_builds = dir.write_file(
    "builds.yml",
    "builds:\n  - id: auto-rust\n    source: rust_plug\n    output: dist/rust.wasm\n  - id: explicit-rust\n    source: explicit_rust_plug\n    toolchain: rust\n    output: dist/explicit-rust.wasm\n  - id: custom-mod\n    source: custom_plug\n    build: [my-custom-compiler, --emit-wasm]\n    output: dist/custom.wasm\n",
  );
  let empty_path_env = BTreeMap::from([("PATH".to_owned(), ps(dir.path().join("empty_bin")))]);
  let fail_rep = doc(&cfg_builds, None, &empty_path_env);
  assert!(fail_rep.has_failures());
  for (id, needle) in [("toolchain:auto-rust", "cargo"), ("toolchain:explicit-rust", "cargo"), ("toolchain:custom-mod", "my-custom-compiler")] {
    let c = find(&fail_rep, id);
    assert_eq!(c.status, CheckStatus::Fail);
    assert!(c.message.contains(needle), "got: {}", c.message);
  }
  let (bin_dir, sysroot_dir) = (dir.path().join("bin"), dir.path().join("sysroot"));
  mkd(sysroot_dir.join("lib/rustlib"));
  for tool in ["cargo", "my-custom-compiler"] {
    write_dummy_exec(&bin_dir, tool, "#!/bin/sh\nexit 0\n");
  }
  write_dummy_exec(&bin_dir, "rustc", &format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", sysroot_dir.display()));
  let pass_env = BTreeMap::from([("PATH".to_owned(), ps(&bin_dir))]);
  let missing_rep = doc(&cfg_builds, None, &pass_env);
  assert!(missing_rep.has_failures());
  let mr = find(&missing_rep, "toolchain:auto-rust");
  assert_eq!(mr.status, CheckStatus::Fail);
  assert!(mr.message.contains("rustup target add wasm32-wasip2"));
  assert_eq!(find(&missing_rep, "toolchain:custom-mod").status, CheckStatus::Pass);
  mkd(sysroot_dir.join("lib/rustlib/wasm32-wasip2"));
  let pass_rep = doc(&cfg_builds, None, &pass_env);
  assert!(!pass_rep.has_failures());
  for id in ["toolchain:auto-rust", "toolchain:explicit-rust", "toolchain:custom-mod"] {
    assert_eq!(find(&pass_rep, id).status, CheckStatus::Pass);
  }
  let custom_missing = doc(&cfg_builds, Some("wasm32-wasip1"), &pass_env);
  assert!(custom_missing.has_failures() && find(&custom_missing, "toolchain:auto-rust").message.contains("rustup target add wasm32-wasip1"));
  mkd(sysroot_dir.join("lib/rustlib/wasm32-wasip1"));
  assert!(!doc(&cfg_builds, Some("wasm32-wasip1"), &pass_env).has_failures());
}
#[test]
fn check_resolves_relative_extra_wasm_paths_against_config_dir() {
  let dir = TestProject::new("check-rel-wasm");
  let cfg_dir = dir.path().join("app");
  mkd(cfg_dir.join("dist"));
  wr(cfg_dir.join("dist/plug.wasm"), build_static_plugin_wasm(b"ok", b"ev"));
  let cfg_path = cfg_dir.join("cordis.yml");
  wr(&cfg_path, "plugins: []\n");
  let penv = BTreeMap::new();
  assert!(run_check(&chk_opts(&cfg_path, vec!["dist/plug.wasm".into()]), Some(&penv)).is_ok());
  let missing_rep = run_check(&chk_opts(&cfg_path, vec!["dist/missing.wasm".into()]), Some(&penv));
  assert!(!missing_rep.is_ok() && missing_rep.diagnostics.iter().any(|d| d.kind == "missing_file" && d.message.contains("missing.wasm")));
}
#[test]
fn diagnostics_skip_disabled_plugins_and_groups_while_rejecting_native() {
  let dir = TestProject::new("diag-disabled");
  let penv = BTreeMap::new();
  wr(dir.path().join("active.wasm"), build_static_plugin_wasm(b"ok", b"ev"));
  let cfg_ok = dir.write_file(
    "cordis.yml",
    "plugins:\n  - id: active-plug\n    name: active.wasm\n  - id: disabled-missing-wasm\n    name: does_not_exist.wasm\n    disabled: true\n  - id: disabled-invalid-builtin\n    name: \"@cordisjs/server\"\n    disabled: true\n    config:\n      port: \"not-a-number\"\n  - id: disabled-group\n    name: \"@cordisjs/group\"\n    disabled: true\n    config:\n      - id: child-in-disabled-group\n        name: missing_in_group.wasm\n      - id: nested-group\n        name: \"@cordisjs/group\"\n        config:\n          - id: deep-child\n            name: deep_missing.wasm\n",
  );
  assert!(run_check(&chk_opts(&cfg_ok, vec![]), Some(&penv)).is_ok());
  let doc_rep = run_doctor(&DoctorOptions { path: ps(&cfg_ok), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() }, Some(&penv), Some(dir.path()));
  assert!(!doc_rep.has_failures());
  assert!(doc_rep.checks.iter().any(|c| c.name == "plugin:active.wasm" && c.status == CheckStatus::Pass));
  assert!(!doc_rep.checks.iter().any(|c| c.name.contains("does_not_exist.wasm") || c.name.contains("missing_in_group.wasm") || c.name.contains("deep_missing.wasm")));
  let graph = build_dependency_graph_from_value(&parse_yaml(&std::fs::read_to_string(&cfg_ok).unwrap()).value);
  assert_eq!((graph.nodes, graph.edges), (vec!["root".to_owned(), "active-plug".to_owned()], vec![("root".to_owned(), "active-plug".to_owned())]));
  let cfg_native = dir.write_file(
    "native_disabled.yml",
    "plugins:\n  - id: disabled-native-direct\n    name: evil.so\n    disabled: true\n  - id: disabled-group\n    name: \"@cordisjs/group\"\n    disabled: true\n    config:\n      - id: disabled-native-nested\n        name: addon.node\n",
  );
  let native_rep = run_check(&chk_opts(&cfg_native, vec![]), Some(&penv));
  assert!(!native_rep.is_ok());
  for p in ["evil.so", "addon.node"] {
    assert!(native_rep.diagnostics.iter().any(|d| d.kind == "plugin_policy" && d.path.as_deref() == Some(p)));
  }
}
#[cfg(feature = "json")]
crate::common::mt_test!(cli_wasm_manifest_name_first_partial_duplicate_unmatched_and_signed, async {
  let dir = TestProject::new("cli-wasm-manifests").with_empty_config();
  let (wasm_a, wasm_b) = (dir.path().join("alpha.wasm"), dir.path().join("beta.wasm"));
  let wasm_bytes = build_static_plugin_wasm(b"ok", b"ev");
  wr(&wasm_a, &wasm_bytes);
  wr(&wasm_b, &wasm_bytes);
  let man_a = dir.write_file("alpha.manifest.json", r#"{"name":"alpha","allowed_events":["ev:alpha"]}"#);
  let man_b = dir.write_file("beta.manifest.json", r#"{"name":"beta","allowed_events":["ev:beta"]}"#);
  let mk_cfg = |plugins: Vec<String>, manifests: Vec<String>| WorkerConfig {
    base_url: Some(ps(dir.path())),
    path: ps(dir.cfg_path()),
    env: no_env_opts(),
    allow_unsigned_wasm: true,
    wasm_plugins: plugins,
    wasm_manifests: manifests,
    ..Default::default()
  };
  let penv = BTreeMap::new();
  let rt = crate::common::boot_runtime_with_env(&mk_cfg(vec!["./alpha.wasm".into(), "./beta.wasm".into()], vec![ps(&man_b), ps(&man_a)]), &penv).await;
  let loaded = rt.include().wasm_plugins().all();
  let by_name: BTreeMap<_, _> = loaded.iter().map(|p| (p.manifest.name.as_str(), &p.manifest.allowed_events)).collect();
  assert!(by_name["alpha"].contains("ev:alpha") && !by_name["alpha"].contains("ev:beta") && by_name["beta"].contains("ev:beta") && !by_name["beta"].contains("ev:alpha"));
  rt.shutdown().await;
  let man_custom = dir.write_file("custom.manifest.json", r#"{"name":"custom-alpha","allowed_events":["ev:custom-alpha"]}"#);
  let rt_ooo = crate::common::try_boot_runtime_with_env(&mk_cfg(vec!["./alpha.wasm".into(), "./beta.wasm".into()], vec![ps(&man_b), ps(&man_custom)]), Some(&penv)).await.unwrap();
  let loaded_ooo = rt_ooo.include().wasm_plugins().all();
  let (a_ooo, b_ooo) = (loaded_ooo.iter().find(|p| p.path.ends_with("alpha.wasm")).unwrap(), loaded_ooo.iter().find(|p| p.path.ends_with("beta.wasm")).unwrap());
  assert!(a_ooo.manifest.allowed_events.contains("ev:custom-alpha") && !a_ooo.manifest.allowed_events.contains("ev:beta"));
  assert!(b_ooo.manifest.allowed_events.contains("ev:beta") && !b_ooo.manifest.allowed_events.contains("ev:custom-alpha"));
  rt_ooo.shutdown().await;
  let rt_p = crate::common::try_boot_runtime_with_env(&mk_cfg(vec!["./alpha.wasm".into(), "./beta.wasm".into()], vec![ps(&man_b)]), Some(&penv)).await.unwrap();
  let loaded_p = rt_p.include().wasm_plugins().all();
  assert!(!loaded_p.iter().find(|p| p.path.ends_with("alpha.wasm")).unwrap().manifest.allowed_events.contains("ev:beta"));
  assert!(loaded_p.iter().find(|p| p.path.ends_with("beta.wasm")).unwrap().manifest.allowed_events.contains("ev:beta"));
  rt_p.shutdown().await;
  for (file, json, plugins, expected) in [
    ("gamma.manifest.json", r#"{"name":"gamma","allowed_events":["ev:gamma"]}"#, vec!["./alpha.wasm", "./beta.wasm"], "unmatched"),
    ("unnamed.manifest.json", r#"{"name":"","allowed_events":["ev:anon"]}"#, vec!["./alpha.wasm", "./beta.wasm"], "unmatched"),
    ("alpha_dup.manifest.json", r#"{"name":"alpha","allowed_events":["ev:alpha2"]}"#, vec!["./alpha.wasm"], "duplicate"),
  ] {
    let mp = dir.write_file(file, json);
    let mans = if expected == "duplicate" { vec![ps(&man_a), ps(&mp)] } else { vec![ps(&mp)] };
    let err = crate::common::try_boot_runtime_with_env(&mk_cfg(plugins.into_iter().map(str::to_owned).collect(), mans), Some(&penv)).await.err().unwrap();
    assert!(err.to_string().contains(expected), "got: {err}");
  }
  let _wasm_a2 = dir.write_file("sub/alpha.wasm", &wasm_bytes);
  let rt_same = crate::common::try_boot_runtime_with_env(&mk_cfg(vec!["./alpha.wasm".into(), "./sub/alpha.wasm".into()], vec![ps(&man_a)]), Some(&penv)).await.unwrap();
  assert_eq!(rt_same.include().wasm_plugins().all().iter().filter(|p| p.manifest.allowed_events.contains("ev:alpha")).count(), 1);
  rt_same.shutdown().await;
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut signed_man = WasmPluginManifest::new("alpha");
  signed_man.allowed_events.insert("ev:signed".into());
  signed_man.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(signed_man.name.clone()), Some(&signed_man)).unwrap());
  let man_signed = dir.write_file("alpha_signed.manifest.json", serde_json::to_string(&signed_man).unwrap());
  let rt_s = crate::common::try_boot_runtime_with_trust_keys(&mk_cfg(vec!["./alpha.wasm".into()], vec![ps(&man_signed)]), Some(&penv), &[kp.public_key().clone()]).await.unwrap();
  assert!(rt_s.include().wasm_plugins().all()[0].manifest.signature.is_some());
  rt_s.shutdown().await;
});
#[cfg(unix)]
crate::common::mt_test!(fs_bridge_remove_and_rename_preserve_leaf_symlinks_and_force_missing, async {
  let dir = TestProject::new("fs-symlinks");
  let (sandbox, outside) = (dir.path().join("sandbox"), dir.path().join("outside"));
  let sub = sandbox.join("sub");
  mkd(&sub);
  mkd(&outside);
  let (target, link1) = (sub.join("target.txt"), sub.join("link1.txt"));
  wr(&target, b"precious");
  symlink(&target, &link1).unwrap();
  let fs = Fs::with_base_url(Url::from_directory_path(&sandbox).unwrap()).unwrap();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let rpc = fs_rpc_service(WasmFsScope::new(fs, Url::from_directory_path(&sandbox).unwrap()).unwrap());
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_fs_root(Some("sub".into()));
  let rm = |p: &str, force: bool| {
    let (rpc, plugin, req) = (rpc.clone(), plugin.clone(), encode_postcard(&FsRemoveRequest { path: p.into(), recursive: false, force }).unwrap());
    async move { rpc.call_with_context(&plugin, "remove", req).await }
  };
  let mv = |from: &str, to: &str| {
    let (rpc, plugin, req) = (rpc.clone(), plugin.clone(), encode_postcard(&FsRenameRequest { from: from.into(), to: to.into() }).unwrap());
    async move { rpc.call_with_context(&plugin, "rename", req).await }
  };
  rm("link1.txt", false).await.unwrap();
  assert!(std::fs::symlink_metadata(&link1).is_err() && std::fs::read(&target).unwrap() == b"precious");
  let link2 = sub.join("link2.txt");
  symlink(&target, &link2).unwrap();
  assert_err_contains(mv("link2.txt", "moved_link.txt").await, "escap");
  assert!(std::fs::symlink_metadata(&link2).unwrap().file_type().is_symlink() && std::fs::symlink_metadata(sub.join("moved_link.txt")).is_err() && std::fs::read(&target).unwrap() == b"precious");
  wr(sub.join("other.txt"), b"new-content");
  assert_err_contains(mv("other.txt", "link2.txt").await, "escap");
  assert_eq!((std::fs::read(&target).unwrap(), std::fs::read(sub.join("other.txt")).unwrap()), (b"precious".to_vec(), b"new-content".to_vec()));
  mv("other.txt", "moved_regular.txt").await.unwrap();
  assert_eq!(std::fs::read(sub.join("moved_regular.txt")).unwrap(), b"new-content");
  rm("no/such/dir/file.txt", true).await.unwrap();
  rm("target.txt/child", true).await.unwrap();
  let dangling = sub.join("dangling_link");
  symlink(sub.join("nonexistent_target"), &dangling).unwrap();
  rm("dangling_link", true).await.unwrap();
  assert_eq!(std::fs::symlink_metadata(&dangling).unwrap_err().kind(), std::io::ErrorKind::NotFound);
  let outside_secret = outside.join("secret.txt");
  wr(&outside_secret, b"secret");
  symlink(&outside, sub.join("escape_dir")).unwrap();
  assert_err_contains(rm("escape_dir/secret.txt", true).await, "escap");
  assert!(outside_secret.is_file());
});
#[cfg(feature = "ssr")]
crate::common::mt_test!(ssr_bridge_enforces_global_caps_and_collect_head_caps, async {
  let (_bridge, svc) = crate::common::ssr_rpc_pair();
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: MAX_GLOBAL_HEAD_HOOKS + 10, ..Default::default() };
  let extra = WasmRpcCallerContext::for_plugin(99, Arc::new(HashSet::new()), &limits);
  for i in 0..MAX_GLOBAL_HEAD_HOOKS {
    let c = WasmRpcCallerContext::for_plugin((i % 8) as u64 + 1, Arc::new(HashSet::new()), &limits);
    ssr_call(&svc, &c, "register_head_hook", &RegisterHeadHookRequest { priority: i as i32, event_name: format!("h{i}") }).await.unwrap();
  }
  assert_err_contains(ssr_call(&svc, &extra, "register_head_hook", &RegisterHeadHookRequest { priority: 999, event_name: "overflow".into() }).await, "global head hook limit exceeded");
  for i in 0..MAX_GLOBAL_SLOT_PROVIDERS {
    let c = WasmRpcCallerContext::for_plugin((i % 8) as u64 + 1, Arc::new(HashSet::new()), &limits);
    ssr_call(&svc, &c, "register_slot_provider", &RegisterSlotProviderRequest { priority: i as i32, slot_name: "hero".into(), source: SlotProviderSource::Text("ok".into()) }).await.unwrap();
  }
  assert_err_contains(
    ssr_call(&svc, &extra, "register_slot_provider", &RegisterSlotProviderRequest { priority: 999, slot_name: "hero".into(), source: SlotProviderSource::Text("overflow".into()) }).await,
    "global slot provider limit exceeded",
  );
  let (dir, ctx, loader) = (TestProject::new("ssr-caps"), Context::new(), crate::common::allow_unsigned_wasm_loader());
  let boot_handle = |name: &'static str, payload: Vec<u8>| {
    let (p, ctx, loader) = (dir.path().join(format!("{name}.wasm")), ctx.clone(), loader.clone());
    async move {
      wr(&p, build_static_plugin_wasm(&payload, b""));
      let (obs, man) = (WasmPluginObserver::new(), WasmPluginManifest::new(name));
      let compiled = loader.compile(cordis_package_wasm::WasmSource::File(p), cordis_package_wasm::CompileOptions { manifest: Some(man.clone()), ..Default::default() }).await.unwrap().unwrap();
      let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man), observer: Some(obs.clone()) }).unwrap();
      assert_eq!(ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap().settle().await, FiberSnapshot::Active);
      let slot = WasmPluginHandleSlot::new();
      slot.set(obs.latest_handle().unwrap());
      slot
    }
  };
  let many_els: Vec<_> = (0..(MAX_COLLECTED_HEAD_ELEMENTS + 25)).map(|i| SsrHeadElement::Meta { name: "description".into(), content: format!("v{i}") }).collect();
  let (bridge_el, svc_el) = crate::common::ssr_rpc_pair();
  let c_many = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_plugin_handle(boot_handle("many", encode_postcard(&many_els).unwrap()).await);
  ssr_call(&svc_el, &c_many, "register_head_hook", &RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).await.unwrap();
  assert_eq!(bridge_el.collect_head_elements("/", "Home").await.len(), MAX_COLLECTED_HEAD_ELEMENTS);
  let (bridge_b, svc_b) = crate::common::ssr_rpc_pair();
  let big_els = vec![SsrHeadElement::Style("a".repeat(32 * 1024))];
  let c_big = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_trusted(true).with_plugin_handle(boot_handle("big", encode_postcard(&big_els).unwrap()).await);
  for i in 0..((MAX_COLLECTED_HEAD_BYTES / (32 * 1024)) + 2) {
    ssr_call(&svc_b, &c_big, "register_head_hook", &RegisterHeadHookRequest { priority: i as i32, event_name: format!("head-{i}") }).await.unwrap();
  }
  assert_eq!(bridge_b.collect_head_elements("/", "Home").await.len(), MAX_COLLECTED_HEAD_BYTES / (32 * 1024));
});
#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_builder_caps_slot_output_bounds_and_priority_ordering() {
  use cordis_package_wasm::decode_postcard as dec;
  let bridge = SsrBridge::new().with_max_global_head_hooks(2).with_max_global_slot_providers(3).with_max_rendered_slot_bytes(10);
  let svc = ssr_rpc_service(bridge.clone());
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, max_slot_providers_per_plugin: 2, ..Default::default() };
  let (o1, o2) = (WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits), WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits));
  let reg_slot = |owner: &WasmRpcCallerContext, prio: i32, slot: &str, text: &str| {
    let (svc, owner, req) =
      (svc.clone(), owner.clone(), encode_postcard(&RegisterSlotProviderRequest { priority: prio, slot_name: slot.into(), source: SlotProviderSource::Text(text.into()) }).unwrap());
    async move { svc.call_with_context(&owner, "register_slot_provider", req).await }
  };
  ssr_call(&svc, &o1, "register_head_hook", &RegisterHeadHookRequest { priority: 10, event_name: "h1".into() }).await.unwrap();
  ssr_call(&svc, &o2, "register_head_hook", &RegisterHeadHookRequest { priority: 5, event_name: "h2".into() }).await.unwrap();
  assert_err_contains(ssr_call(&svc, &o1, "register_head_hook", &RegisterHeadHookRequest { priority: 1, event_name: "h3".into() }).await, "global head hook limit exceeded (max 2)");
  let _s1: RegisterSlotProviderResponse = dec(&reg_slot(&o1, 20, "banner", "low").await.unwrap()).unwrap();
  assert_err_contains(reg_slot(&o1, 5, "banner", "hi<>&\"123456").await, "exceeds maximum allowed (10 bytes)");
  let s2: RegisterSlotProviderResponse = dec(&reg_slot(&o1, 5, "banner", "hi<>&\"1234").await.unwrap()).unwrap();
  assert_err_contains(reg_slot(&o1, 1, "other", "x").await, "slot provider limit exceeded (max 2)");
  reg_slot(&o2, 1, "utf8", "ééééé").await.unwrap();
  assert_err_contains(reg_slot(&o2, 2, "utf8", "z").await, "global slot provider limit exceeded (max 3)");
  let escaped = bridge.render_slot("banner", &[]).await.unwrap();
  assert!(escaped.len() <= 10 && escaped == "hi&lt;&gt;");
  let utf8_r = bridge.render_slot("utf8", &[]).await.unwrap();
  assert!(utf8_r.len() <= 10 && utf8_r == "ééééé");
  let frag: RenderFragmentResponse =
    dec(&ssr_call(&svc, &WasmRpcCallerContext::host(), "render_fragment", &RenderFragmentRequest { path: "/".into(), fragment: "banner".into(), props: vec![] }).await.unwrap()).unwrap();
  assert_eq!(frag.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("hi<>&\"1234".into())]));
  ssr_call(&svc, &o1, "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id: s2.slot_id }).await.unwrap();
  assert_eq!(bridge.render_slot("banner", &[]).await.as_deref(), Some("low"));
  reg_slot(&o1, 1, "banner", "top").await.unwrap();
  assert_eq!(bridge.render_slot("banner", &[]).await.as_deref(), Some("top"));
}
#[cfg(all(feature = "hmr", feature = "builder"))]
crate::common::mt_test!(hmr_watches_and_atomically_reloads_sidecar_manifest_with_rollback, async {
  let dir = TestProject::new("hmr-sidecar-manifest");
  let (wasm_path, sidecar_path) = (dir.path().join("plug.wasm"), dir.path().join("plug.wasm.postcard"));
  let v1_bytes = build_static_plugin_wasm(b"v1", b"ev1");
  wr(&wasm_path, &v1_bytes);
  let mut m1 = WasmPluginManifest::new("plug-v1").with_expected_blake3(blake3_hash(&v1_bytes).to_hex());
  m1.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(128 * 1024), ..Default::default() });
  wr(&sidecar_path, encode_postcard(&m1).unwrap());
  let (ctx, loader) = (Context::new(), test_loader());
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), max_wait: Duration::from_millis(120), ..Default::default() });
  let obs = WasmPluginObserver::new();
  let comp = load_comp(&loader, &wasm_path, &m1, Some(obs.clone())).await;
  hmr.register(&wasm_path, comp.clone(), m1.clone(), Some(obs)).unwrap();
  mount_comp(&ctx, comp).await;
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  let mut rx = hmr.subscribe();
  let mut m1_u = m1.clone();
  m1_u.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(256 * 1024), ..Default::default() });
  wr(&sidecar_path, encode_postcard(&m1_u).unwrap());
  let ev1 = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "got: {ev1:?}");
  assert_eq!(hmr.manifest(&wasm_path).unwrap().limits.as_ref().and_then(|l| l.max_payload_bytes), Some(256 * 1024));
  let v2_bytes = build_static_plugin_wasm(b"v2", b"ev2");
  let mut m2 = WasmPluginManifest::new("plug-v2").with_expected_blake3(blake3_hash(&v2_bytes).to_hex());
  m2.limits = Some(cordis_package_wasm::WasmManifestLimits { max_payload_bytes: Some(512 * 1024), ..Default::default() });
  wr(&wasm_path, &v2_bytes);
  wr(&sidecar_path, encode_postcard(&m2).unwrap());
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "plug-v2"));
  assert_eq!(hmr.manifest(&wasm_path).unwrap().name, "plug-v2");
  let trap_bytes = build_trapping_init_plugin_wasm();
  let m3 = WasmPluginManifest::new("plug-v3-bad").with_expected_blake3(blake3_hash(&trap_bytes).to_hex());
  wr(&wasm_path, &trap_bytes);
  wr(&sidecar_path, encode_postcard(&m3).unwrap());
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Failed { ref error, .. } if error.phase == ReloadErrorPhase::SettleRollback));
  assert_eq!(hmr.manifest(&wasm_path).unwrap().name, "plug-v2");
  hmr.dispose();
});
#[cfg(all(feature = "hmr", feature = "builder"))]
crate::common::mt_test!(dev_no_hmr_skips_hmr_server_and_rebuilds_cleanly, async {
  let dir = TestProject::new("dev-no-hmr");
  let marker_src = dir.write_file("src_plug/main.rs", "// v1\n");
  let out_wasm = dir.path().join("dist/plug.wasm");
  let fixture_wasm = dir.write_file("fixture.wasm", build_static_plugin_wasm(b"ok", b"ev"));
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: plug\n  name: dist/plug.wasm\n  builds:\n    - id: plug\n      source: src_plug\n      toolchain: rust\n      build: [cp, \"{}\", \"{}\"]\n      output: dist/plug.wasm\n",
      fixture_wasm.display(),
      out_wasm.display()
    ),
  );
  let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let hmr_port = blocker.local_addr().unwrap().port();
  let dev_opts = DevOptions {
    config: WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() },
    env: no_env_opts(),
    debounce_ms: 40,
    hmr_port,
    hmr_port_explicit: true,
    strict_port: true,
    no_hmr: true,
    ..Default::default()
  };
  let env_res = cordis_cli::load_cli_env_for_config(&dev_opts.config.path, &dev_opts.config.env, Some(&BTreeMap::new())).unwrap();
  let ((ready_tx, ready_rx), (tx, rx)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel());
  let dev_task = tokio::spawn(async move {
    run_dev(dev_opts, cordis_cli::DevExec { cli_env: Some(&env_res), ..Default::default() }, async move {
      let _ = ready_tx.send(());
      let _ = rx.await;
    })
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), ready_rx).await.unwrap().unwrap();
  assert!(out_wasm.is_file());
  drop(blocker);
  let watch_fs = setup_local_fs();
  let out_dir = out_wasm.parent().unwrap();
  let out_url = Url::from_directory_path(std::fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf())).unwrap();
  let (chg_tx, mut chg_rx) = tokio::sync::mpsc::channel::<()>(8);
  let out_name = out_wasm.file_name().unwrap().to_string_lossy().into_owned();
  let out_watcher = watch_fs
    .watch_async_with(
      out_url,
      cordis_fs::WatchOptions {
        debounce_ms: Some(10),
        filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, _| rel.replace('\\', "/").ends_with(&out_name)))),
        recursive: true,
        ..Default::default()
      },
    )
    .await
    .unwrap();
  let out_unsub = out_watcher.on_change(move |_| {
    let _ = chg_tx.try_send(());
  });
  wait_watcher_ready(&out_watcher).await;
  let v2_bytes = build_static_plugin_wasm(b"v2-rebuilt", b"ev");
  wr(&fixture_wasm, &v2_bytes);
  wr(&marker_src, "// v2\n");
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while std::fs::read(&out_wasm).ok().as_deref() != Some(v2_bytes.as_slice()) {
    tokio::time::timeout_at(deadline, chg_rx.recv()).await.unwrap().unwrap();
  }
  out_unsub();
  out_watcher.dispose();
  let _ = tx.send(());
  assert_eq!(dev_task.await.unwrap().unwrap(), 0);
});
#[cfg(feature = "json")]
crate::common::mt_test!(cli_wasm_manifest_applies_to_cordis_yml_plugins_and_rejects_unnamed, async {
  let dir = TestProject::new("cli-wasm-manifest-yml");
  dir.write_file("alpha.wasm", build_static_plugin_wasm(b"ok", b"ev"));
  let cfg_path = dir.write_file("cordis.yml", "- id: alpha\n  name: \"./alpha.wasm\"\n");
  let man_a = dir.write_file("alpha.manifest.json", r#"{"name":"alpha","allowed_events":["ev:from-cli-manifest"]}"#);
  let cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), env: no_env_opts(), allow_unsigned_wasm: true, wasm_manifests: vec![ps(&man_a)], ..Default::default() };
  let penv = BTreeMap::new();
  let rt = crate::common::boot_runtime_with_env(&cfg, &penv).await;
  let loaded = rt.include().wasm_plugins().all();
  assert!(loaded.len() == 1 && loaded[0].manifest.allowed_events.contains("ev:from-cli-manifest"));
  rt.shutdown().await;
  let unnamed = dir.write_file("unnamed.manifest.json", r#"{"name":"","allowed_events":["ev:anon"]}"#);
  let err = crate::common::try_boot_runtime_with_env(&WorkerConfig { wasm_manifests: vec![ps(&unnamed)], ..cfg }, Some(&penv)).await.err().unwrap();
  assert!(err.to_string().contains("unnamed"), "got: {err}");
});
#[cfg(feature = "hmr")]
#[tokio::test]
async fn wasm_hmr_respects_configured_channel_capacity_and_clamps_zero() {
  let (ctx, loader) = (Context::new(), WasmPluginLoader::new(WasmResourceLimits::default()).unwrap());
  for (cap, count) in [(0, 2), (2, 3)] {
    let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { channel_capacity: cap, ..Default::default() });
    let mut rx = hmr.subscribe();
    for i in 0..count {
      hmr.publish_event(ReloadEvent::FullReload { reason: format!("e{i}") });
    }
    assert!(matches!(tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap(), Err(tokio::sync::broadcast::error::RecvError::Lagged(1))));
  }
  ctx.fiber().dispose().await.unwrap();
}
#[cfg(feature = "template")]
#[tokio::test]
async fn template_config_schema_and_parser_validate_all_seven_limits_and_reject_unknown_keys() {
  let keys = ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard"];
  #[cfg(feature = "json")]
  {
    let schema: serde_json::Value = serde_json::from_str(&cordis_cli::export_config_json_schema(Some("@cordisjs/template")).unwrap()).unwrap();
    let props = schema["properties"].as_object().unwrap();
    for key in keys {
      assert_eq!(props.get(key).and_then(|v| v["minimum"].as_u64()), Some(1));
    }
    assert_eq!(schema["additionalProperties"].as_bool(), Some(false));
  }
  #[cfg(feature = "template")]
  {
    let dir = TestProject::new("tpl-cfg-limits");
    let boot_with = |yaml: &str| {
      let p = dir.write_file("cordis.yml", yaml);
      WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&p), env: no_env_opts(), ..Default::default() }
    };
    let valid_cfg = boot_with(
      "- id: tpl\n  name: '@cordisjs/template'\n  config:\n    max_fuel: 1000\n    max_depth: 16\n    max_loop_iterations: 500\n    max_allocations: 2000\n    max_artifacts: 64\n    max_source_bytes: 8192\n    max_scoped_per_shard: 32\n",
    );
    crate::common::boot_runtime(&valid_cfg).await.shutdown().await;
    for key in keys {
      let err = crate::common::try_boot_runtime(&boot_with(&format!("- id: tpl\n  name: '@cordisjs/template'\n  config:\n    {key}: 0\n"))).await.err().unwrap();
      assert!(err.to_string().contains(key) || err.to_string().contains(">= 1"));
    }
    let err = crate::common::try_boot_runtime(&boot_with("- id: tpl\n  name: '@cordisjs/template'\n  config:\n    unknown_knob: 1\n")).await.err().unwrap();
    assert!(err.to_string().contains("unknown_knob") || err.to_string().contains("unknown field"));
  }
}
#[test]
fn parse_fs_intercept_standalone_restrictions_fail_closed() {
  let parsed = parse_fs_intercept(&ConfigValue::object(vec![("read_only".into(), cfg_val!(true))])).unwrap();
  let rules = parsed.rules().unwrap();
  assert!(rules.len() == 1 && !rules[0].permissions.contains(FsPermissionSet::WRITE) && rules[0].permissions.contains(FsPermissionSet::READ));
  assert_err_contains(parse_fs_intercept(&ConfigValue::object(vec![("root".into(), cfg_val!("data")), ("typo".into(), cfg_val!(true))])), "invalid intercept.fs");
}
#[cfg(all(feature = "hmr", feature = "builder"))]
crate::common::mt_test!(sync_hmr_wasm_plugins_refreshes_after_config_reload_and_preserves_normal_hmr, async {
  let dir = TestProject::new("hmr-sync-config-reload");
  let wasm_path = dir.write_file("plug.wasm", build_static_plugin_wasm(b"v1", b"ev1"));
  let cfg_path = dir.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n  inject:\n    - std:custom\n  events:\n    - ev1\n");
  let ctx = Context::new();
  let (_p1, _p2) = (ctx.provide_named("std:custom", Arc::new(1u32)).unwrap(), ctx.provide_named("std:extra", Arc::new(2u32)).unwrap());
  let loader = test_loader().with_allowed_inject(["std:custom", "std:extra"]).with_allowed_events(["ev1", "ev2"]);
  let inc = Include::start_with_wasm_loader(
    ctx.clone(),
    setup_local_fs(),
    IncludeConfig { path: Url::from_file_path(&cfg_path).unwrap().to_string(), ..Default::default() },
    ComponentMap::new(),
    loader.clone(),
  )
  .await
  .unwrap();
  inc.settle().await.unwrap();
  let hmr = WasmHmr::with_defaults(ctx.clone(), loader);
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert_eq!(hmr.component_generation(&wasm_path), Some(1));
  wr(&wasm_path, build_static_plugin_wasm(b"v2", b"ev1"));
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  let hmr_comp_id = hmr.get_component(&wasm_path).unwrap().id();
  assert_eq!(hmr.component_generation(&wasm_path), Some(2));
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert_eq!((hmr.get_component(&wasm_path).unwrap().id(), hmr.component_generation(&wasm_path)), (hmr_comp_id, Some(2)));
  wr(&cfg_path, "- id: plug\n  name: ./plug.wasm\n  inject:\n    - std:custom\n    - std:extra\n  events:\n    - ev1\n    - ev2\n");
  inc.refresh().await.unwrap();
  inc.settle().await.unwrap();
  sync_hmr_wasm_plugins(&hmr, &inc.wasm_plugins());
  assert_eq!(hmr.component_generation(&wasm_path), Some(1));
  assert_ne!(hmr.get_component(&wasm_path).unwrap().id(), hmr_comp_id);
  wr(&wasm_path, build_static_plugin_wasm(b"v3", b"ev2"));
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { replaced_fibers, .. } if replaced_fibers >= 1));
  assert!(hmr.get_component(&wasm_path).unwrap().inject_deps().contains("std:extra") && hmr.manifest(&wasm_path).unwrap().allowed_events.contains("ev2"));
  hmr.dispose();
  inc.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
});
#[cfg(feature = "template")]
#[tokio::test]
async fn template_component_preloads_from_disk_auto_registers_ssr_and_normalizes_intercept_alias() {
  let dir = TestProject::new("template-preload-ssr-alias");
  dir.write_file("pages/index.cordis", "<h1>Hello</h1>");
  dir.write_file("cordis.yml", "- id: tpl\n  name: \"@cordisjs/template\"\n  intercept:\n    template:\n      namespace: \"pages\"\n");
  let cfg = WorkerConfig { path: ps(dir.cfg_path()), base_url: Some(ps(dir.path())), watch: false, env: no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.unwrap();
  let active = rt.template_services().active_services();
  assert_eq!((active.len(), tpl_html(&active[0], "pages/index.cordis").as_str()), (1, "<h1>Hello</h1>"));
  #[cfg(feature = "ssr")]
  assert!(rt.ctx().get_named::<cordis_package_wasm::WasmRpcService>(cordis_package_sdk::SERVICE_SSR).is_some());
  let ws_alias = TestProject::new("template-intercept-alias");
  ws_alias.write_file("cordis.yml", "- id: reader\n  name: tpl-probe\n  inject:\n    - template\n  intercept:\n    template:\n      namespace: \"pages\"\n");
  let alias_ctx = Context::new();
  let alias_tpl = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  alias_tpl.register_template("pages/hello.cordis", "<span>scoped</span>").unwrap();
  let _prov = alias_ctx.provide(alias_tpl).unwrap();
  let seen_html = Arc::new(std::sync::Mutex::new(None::<String>));
  let seen_cb = Arc::clone(&seen_html);
  let comps = ComponentMap::new();
  comps.register(
    "tpl-probe",
    Component::new(move |ctx| {
      let scoped = ctx.get_service::<TemplateService>().unwrap();
      let resp = TemplateService::call_with_cancel(&scoped, cordis_template::TemplateRequest { path: "hello.cordis".into(), props: HashMap::new() }, None).unwrap();
      *seen_cb.lock().unwrap() = Some(resp.html);
      Ok(EffectOutput::None)
    }),
  );
  let (alias_fs, _alias_mount) = ws_alias.local_fs();
  let inc = Include::start(alias_ctx, alias_fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(seen_html.lock().unwrap().as_deref(), Some("<span>scoped</span>"));
  inc.dispose().await.unwrap();
  rt.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_recompiles_before_full_reload_and_evicts_on_delete() {
  let dir = TestProject::new("template-hmr-reload-delete");
  let page = dir.write_file("index.cordis", "<p>initial</p>");
  dir.write_file("cordis.yml", "- id: tpl\n  name: \"@cordisjs/template\"\n");
  let cfg = WorkerConfig { path: ps(dir.cfg_path()), base_url: Some(ps(dir.path())), watch: false, env: no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.unwrap();
  let svc = rt.template_services().active_services().into_iter().next().unwrap();
  assert_eq!(tpl_html(&svc, "index.cordis"), "<p>initial</p>");
  let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: Duration::from_millis(50), max_wait: Duration::from_millis(150), ..Default::default() });
  hmr.bind_template_registry(rt.template_services());
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  let mut rx = hmr.subscribe();
  wr(&page, "<p>updated</p>");
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  assert_eq!(tpl_html(&svc, "index.cordis"), "<p>updated</p>");
  std::fs::remove_file(&page).unwrap();
  assert!(matches!(next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  assert!(svc.get_by_path("index.cordis").is_none());
  watcher.dispose();
  hmr.dispose();
  rt.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test]
async fn sync_hmr_unregisters_removed_plugins_and_include_reload_watch_fires_after_settle() {
  let dir = TestProject::new("hmr-sync-unregister-and-watch");
  let bytes = build_static_plugin_wasm(b"ok", b"ev");
  let (wasm_a, wasm_b, wasm_c) = (dir.write_file("dir_a/a.wasm", &bytes), dir.write_file("dir_b/b.wasm", &bytes), dir.write_file("dir_c/c.wasm", &bytes));
  dir.write_file("cordis.yml", "- id: plug-a\n  name: ./dir_a/a.wasm\n- id: plug-b\n  name: ./dir_b/b.wasm\n");
  let cfg = WorkerConfig { path: ps(dir.cfg_path()), base_url: Some(ps(dir.path())), watch: false, allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.unwrap();
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  let mut reload_rx = rt.include().subscribe_reload();
  sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());
  assert!(hmr.component_generation(&wasm_a).is_some() && hmr.component_generation(&wasm_b).is_some() && hmr.component_generation(&wasm_c).is_none());
  dir.write_file("cordis.yml", "- id: plug-b\n  name: ./dir_b/b.wasm\n- id: plug-c\n  name: ./dir_c/c.wasm\n");
  rt.include().refresh().await.unwrap();
  reload_rx.changed().await.unwrap();
  rt.include().settle().await.unwrap();
  sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());
  assert!(hmr.component_generation(&wasm_a).is_none() && hmr.component_generation(&wasm_b).is_some() && hmr.component_generation(&wasm_c).is_some());
  hmr.dispose();
  rt.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
struct TemplateHmrHarness {
  port: u16,
  rt: cordis_cli::NativeRuntime,
  hmr: WasmHmr,
  watcher: Arc<cordis_fs::Watcher>,
  rx: tokio::sync::broadcast::Receiver<cordis_cli::HmrEventEnvelope>,
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
impl TemplateHmrHarness {
  async fn boot(dir: &TestProject, hmr_cfg: HmrConfig) -> Self {
    dir.write_file(
      "cordis.yml",
      "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \"pages\"\n    render_options:\n      nonce_policy: \"disabled\"\n      emit_link_headers: false\n    routes:\n      \"/\": \"index.cordis\"\n",
    );
    let rt = crate::common::try_boot_runtime_with_env(&dir.worker_config_no_env(), None).await.unwrap();
    let port = rt.ctx().get_service::<cordis_server::Server>().unwrap().port();
    let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), hmr_cfg);
    hmr.bind_template_registry(rt.template_services());
    let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
    let rx = hmr.subscribe();
    Self { port, rt, hmr, watcher, rx }
  }
  async fn get(&self, path: &str) -> String {
    crate::common::send_raw_http_get(self.port, path).await
  }
  async fn shutdown(self) {
    self.watcher.dispose();
    self.hmr.dispose();
    self.rt.shutdown().await;
  }
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test]
async fn template_routes_render_over_http_and_update_after_hmr_edit() {
  let dir = TestProject::new("template-routes-http-hmr");
  let page = dir.write_file("pages/index.cordis", "<h1>Hello v1</h1>");
  let mut h = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(50), max_wait: Duration::from_millis(150), ..Default::default() }).await;
  let r1 = h.get("/").await;
  assert!(r1.starts_with("HTTP/1.1 200") && r1.contains("<h1>Hello v1</h1>"));
  wr(&page, "<h1>Hello v2</h1>");
  assert!(matches!(next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await, ReloadEvent::FullReload { .. }));
  let r2 = h.get("/").await;
  assert!(r2.starts_with("HTTP/1.1 200") && r2.contains("<h1>Hello v2</h1>"));
  h.shutdown().await;
}
#[cfg(feature = "template")]
#[tokio::test]
async fn template_startup_accepts_dot_and_dot_slash_dir_and_rejects_escapes() {
  let dir = TestProject::new("template-dir-dot-and-escapes");
  dir.write_file("index.cordis", "<h1>Root</h1>");
  dir.write_file("nested/about.cordis", "<p>About</p>");
  for dir_val in [".", "./"] {
    dir.write_file("cordis.yml", format!("- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \"{dir_val}\"\n"));
    let rt = crate::common::try_boot_runtime_with_env(&dir.worker_config_no_env(), None).await.unwrap();
    let active = rt.template_services().active_services();
    assert_eq!(active.len(), 1);
    assert_eq!(tpl_html(&active[0], "index.cordis"), "<h1>Root</h1>");
    assert_eq!(tpl_html(&active[0], "nested/about.cordis"), "<p>About</p>");
    rt.shutdown().await;
  }
  for bad in ["..", "../outside", "/tmp"] {
    dir.write_file("cordis.yml", format!("- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \"{bad}\"\n"));
    let err = crate::common::try_boot_runtime_with_env(&dir.worker_config_no_env(), None).await.err().unwrap().to_string();
    assert!(err.contains("confined"), "expected confinement error for `{bad}`, got: {err}");
  }
}
#[cfg(all(unix, feature = "template"))]
#[tokio::test]
async fn template_startup_rejects_symlinked_dir_and_intermediate_dir_escapes() {
  let outside = TestProject::new("template-symlink-outside");
  outside.write_file("secret.cordis", "<p>SECRET</p>");
  outside.write_file("sub/nested_secret.cordis", "<p>NESTED_SECRET</p>");
  let dir = TestProject::new("template-symlink-escape");
  dir.write_file("pages/ok.cordis", "<p>OK</p>");
  dir.write_file("pages/real/child.cordis", "<p>CHILD</p>");
  symlink(outside.path(), dir.path().join("ext_link")).unwrap();
  symlink(outside.path(), dir.path().join("pages/linked_parent")).unwrap();
  symlink(outside.path().join("secret.cordis"), dir.path().join("pages/linked_leaf.cordis")).unwrap();
  for escape_dir in ["ext_link", "ext_link/sub"] {
    dir.write_file("cordis.yml", format!("- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \"{escape_dir}\"\n"));
    let err = crate::common::try_boot_runtime_with_env(&dir.worker_config_no_env(), None).await.err().unwrap().to_string();
    assert!(err.contains("escapes base directory") && !err.contains("Escapes"), "expected symlink escape error for `{escape_dir}`, got: {err}");
  }
  dir.write_file("cordis.yml", "- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \"pages\"\n");
  let rt = crate::common::try_boot_runtime_with_env(&dir.worker_config_no_env(), None).await.unwrap();
  let svc = rt.template_services().active_services().into_iter().next().unwrap();
  assert_eq!(tpl_html(&svc, "ok.cordis"), "<p>OK</p>");
  assert_eq!(tpl_html(&svc, "real/child.cordis"), "<p>CHILD</p>");
  assert!(svc.get_by_path("linked_parent/secret.cordis").is_none());
  assert!(svc.get_by_path("linked_parent/sub/nested_secret.cordis").is_none());
  assert!(svc.get_by_path("linked_leaf.cordis").is_none());
  rt.shutdown().await;
  dir.write_file("cordis.yml", "- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: \".\"\n");
  let rt = crate::common::try_boot_runtime_with_env(&dir.worker_config_no_env(), None).await.unwrap();
  let svc = rt.template_services().active_services().into_iter().next().unwrap();
  assert_eq!(tpl_html(&svc, "pages/ok.cordis"), "<p>OK</p>");
  assert!(svc.get_by_path("ext_link/secret.cordis").is_none());
  assert!(svc.get_by_path("ext_link/sub/nested_secret.cordis").is_none());
  assert!(svc.get_by_path("pages/linked_parent/secret.cordis").is_none());
  assert!(svc.get_by_path("pages/linked_leaf.cordis").is_none());
  rt.shutdown().await;
}
#[cfg(feature = "template")]
#[test]
fn template_schema_validates_dir_root_routes_and_render_options() {
  let (schema, _, _) = cordis_cli::builtin_config_schema(Some("@cordisjs/template")).unwrap();
  let valid_map = cfg_val!({
    "dir": "pages", "root": "pages", "routes": { "/": "index.cordis", "/stream": { "template": "stream.cordis", "stream": true } },
    "render_options": { "nonce_policy": "disabled", "error_mode": "strict", "streaming_mode": "in_order", "boundary_timeout_ms": 1000, "render_timeout_ms": 0, "max_output_bytes": 65536, "max_suspense_boundaries": 8, "emit_link_headers": false }
  });
  assert!(schema.validate(&valid_map).is_ok());
  assert!(schema.validate(&cfg_val!({ "dir": "pages", "routes": [{ "path": "/", "template": "index.cordis", "stream": false }] })).is_ok());
  assert_err_contains(schema.validate(&cfg_val!({ "dir": "pages", "bogus_field": 1 })), "bogus_field");
}
#[cfg(feature = "template")]
#[test]
fn template_schema_composes_cordis_template_config_schema_with_full_parity() {
  use cordis_spec::{ObjectAdditional, SchemaKind};
  let (cli_schema, title, _) = cordis_cli::builtin_config_schema(Some("@cordisjs/template")).unwrap();
  let (alias_schema, alias_title, _) = cordis_cli::builtin_config_schema(Some("template")).unwrap();
  assert_eq!((title, alias_title), ("@cordisjs/template", "@cordisjs/template"));
  assert!(std::ptr::eq(cli_schema, alias_schema));
  let crate_schema = cordis_template::config_schema();
  let cli_only = ["dir", "root", "routes"];
  assert_eq!(cli_schema.clone().omit(cli_only), *crate_schema);
  let SchemaKind::Object { fields: cli_fields, additional: cli_add, .. } = cli_schema.kind() else { panic!() };
  let SchemaKind::Object { fields: crate_fields, additional: crate_add, .. } = crate_schema.kind() else { panic!() };
  assert_eq!((cli_add, crate_add), (&ObjectAdditional::Closed, &ObjectAdditional::Closed));
  for k in cli_only {
    assert!(cli_fields.contains_key(k) && !crate_fields.contains_key(k));
  }
  for k in ["max_fuel", "max_depth", "max_loop_iterations", "max_allocations", "max_artifacts", "max_source_bytes", "max_scoped_per_shard", "max_concurrent_renders"] {
    assert_eq!(cli_fields.get(k), crate_fields.get(k));
    assert!(cli_schema.validate(&cfg_val!({ k => 1 })).is_ok());
    let err = cli_schema.validate(&cfg_val!({ k => 0 })).unwrap_err();
    assert_eq!(err.path, format!("$.{k}"));
    assert!(!err.message.is_empty(), "expected validation message for {k}");
  }
  assert_eq!(cli_fields.get("render_permit_timeout_ms"), crate_fields.get("render_permit_timeout_ms"));
  assert!(cli_schema.validate(&cfg_val!({ "render_permit_timeout_ms": 0 })).is_ok());
  let permit_err = cli_schema.validate(&cfg_val!({ "render_permit_timeout_ms": -1 })).unwrap_err();
  assert_eq!(permit_err.path, "$.render_permit_timeout_ms");
  assert!(!permit_err.message.is_empty());
  let ro_field = cli_fields.get("render_options").unwrap();
  assert_eq!(Some(ro_field), crate_fields.get("render_options"));
  let SchemaKind::Object { fields: ro_fields, additional: ro_add, .. } = ro_field.schema.kind() else { panic!() };
  assert_eq!((ro_add, ro_fields.len()), (&ObjectAdditional::Closed, 10));
  for k in [
    "nonce_policy", "error_mode", "streaming_mode", "boundary_timeout_ms", "render_timeout_ms", "max_output_bytes", "max_suspense_boundaries", "emit_link_headers", "bootstrap_scripts",
    "bootstrap_modules",
  ] {
    assert!(ro_fields.contains_key(k));
  }
  let full_valid = cfg_val!({
    "max_fuel": 10000, "max_depth": 32, "max_loop_iterations": 1000, "max_allocations": 4096, "max_artifacts": 64, "max_source_bytes": 65536, "max_scoped_per_shard": 32,
    "max_concurrent_renders": 16, "render_permit_timeout_ms": 0, "dir": "pages", "root": "pages", "routes": { "/": "index.cordis", "/stream": { "template": "stream.cordis", "stream": true } },
    "render_options": { "nonce_policy": "per-request", "error_mode": "fallback", "streaming_mode": "out-of-order", "boundary_timeout_ms": 0, "render_timeout_ms": 5000, "max_output_bytes": 1024, "max_suspense_boundaries": 4, "emit_link_headers": true }
  });
  assert!(cli_schema.validate(&full_valid).is_ok());
  for (bad, expected_path, msg_needle) in [
    (cfg_val!({ "render_options": { "nonce_policy": "invalid" } }), "$.render_options.nonce_policy", ""),
    (cfg_val!({ "render_options": { "error_mode": "lenient" } }), "$.render_options.error_mode", ""),
    (cfg_val!({ "render_options": { "streaming_mode": "random" } }), "$.render_options.streaming_mode", ""),
    (cfg_val!({ "render_options": { "boundary_timeout_ms": -1 } }), "$.render_options.boundary_timeout_ms", ""),
    (cfg_val!({ "render_options": { "render_timeout_ms": -1 } }), "$.render_options.render_timeout_ms", ""),
    (cfg_val!({ "render_options": { "max_output_bytes": 0 } }), "$.render_options.max_output_bytes", ""),
    (cfg_val!({ "render_options": { "max_suspense_boundaries": 0 } }), "$.render_options.max_suspense_boundaries", ""),
    (cfg_val!({ "render_options": { "emit_link_headers": "yes" } }), "$.render_options.emit_link_headers", ""),
    (cfg_val!({ "render_options": { "unknown_render_opt": true } }), "$.render_options", "unknown_render_opt"),
    (cfg_val!({ "unknown_top_level": true }), "$", "unknown_top_level"),
  ] {
    let err = cli_schema.validate(&bad).unwrap_err();
    assert_eq!(err.path, expected_path, "bad: {bad:?}, err: {err}");
    assert!(!err.message.is_empty() && err.message.contains(msg_needle), "expected message containing {msg_needle:?} for {expected_path}, got: {}", err.message);
  }
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_reloads_reverse_dependents_and_enforces_root_dir_eviction_and_isolation() {
  let dir = TestProject::new("template-hmr-rev-deps-and-root");
  let badge = dir.write_file("pages/badge.cordis", "<span>Badge v1</span>");
  dir.write_file("pages/index.cordis", "---\nimport Badge from './badge.cordis';\n---\n<main><Badge /></main>");
  let extra = dir.write_file("pages/extra.cordis", "<p>Extra</p>");
  let outside = dir.write_file("outside.cordis", "<p>Outside v1</p>");
  let mut h = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(120), ..Default::default() }).await;
  let r1 = h.get("/").await;
  assert!(r1.starts_with("HTTP/1.1 200") && r1.contains("Badge v1"));
  wr(&badge, "<span>Badge v2</span>");
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  let r2 = h.get("/").await;
  assert!(r2.starts_with("HTTP/1.1 200") && r2.contains("Badge v2"));
  wr(&outside, "<p>Outside v2</p>");
  wr(&badge, "<span>Badge v3</span>");
  if let ReloadEvent::FullReload { reason } = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await {
    assert!(!reason.contains("outside.cordis"), "reason: {reason}");
  }
  let r3 = h.get("/").await;
  assert!(r3.starts_with("HTTP/1.1 200") && r3.contains("Badge v3"));
  let svcs = h.rt.template_services().active_services();
  assert_err_contains(svcs[0].render("outside.cordis", &HashMap::new()), "outside.cordis");
  assert!(svcs[0].render("extra.cordis", &HashMap::new()).is_ok());
  std::fs::remove_file(&extra).unwrap();
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_err_contains(svcs[0].render("extra.cordis", &HashMap::new()), "extra.cordis");
  h.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_overflow_rescans_and_reloads_template_cache() {
  let dir = TestProject::new("template-hmr-overflow-rescan");
  let (index, other) = (dir.write_file("pages/index.cordis", "<h1>Overflow v1</h1>"), dir.write_file("pages/other.cordis", "<p>Other v1</p>"));
  let mut h = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(60), max_wait: Duration::from_millis(200), max_pending: 1, ..Default::default() }).await;
  wr(&index, "<h1>Overflow v2</h1>");
  wr(&other, "<p>Other v2</p>");
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { reason } if reason.contains("overflow"))).await;
  let resp = h.get("/").await;
  assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("Overflow v2"));
  h.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_single_file_o1_reload_and_compile_error_overlay() {
  let dir = TestProject::new("template-hmr-o1-and-compile-err");
  let index = dir.write_file("pages/index.cordis", "<h1>Initial v1</h1>");
  for i in 0..40 {
    dir.write_file(&format!("pages/sibling_{i:02}.cordis"), format!("<p>Sibling {i}</p>"));
  }
  let mut h = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(120), ..Default::default() }).await;
  let cache = h.rt.template_services().active_services().into_iter().next().unwrap().cache();
  assert!(!cordis_core::lock::write(&cache).remove_path(Path::new("sibling_00.cordis")).is_empty());
  assert!(cordis_core::lock::read(&cache).get_by_path(Path::new("sibling_00.cordis")).is_none());
  wr(&index, "<h1>Updated v2</h1>");
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  let resp = h.get("/").await;
  assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("Updated v2"));
  assert!(cordis_core::lock::read(&cache).get_by_path(Path::new("sibling_00.cordis")).is_none());
  wr(&index, "<div>{ unclosed");
  match next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::FullReload { .. })).await {
    ReloadEvent::Failed { path, error } => assert!(path.contains("index.cordis") && error.phase == ReloadErrorPhase::Compile && !error.message.is_empty()),
    other => panic!("expected Failed, got: {other:?}"),
  }
  assert!(matches!(h.rx.try_recv(), Err(tokio::sync::broadcast::error::TryRecvError::Empty)));
  wr(&index, "<h1>Recovered v3</h1>");
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  let r3 = h.get("/").await;
  assert!(r3.starts_with("HTTP/1.1 200") && r3.contains("Recovered v3"));
  h.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "builder"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_reload_preserves_cli_inject_for_unsigned_plugin_and_ignores_for_signed() {
  let dir = TestProject::new("hmr-cli-inject-reload");
  let (unsigned_path, signed_path) = (dir.path().join("unsigned.wasm"), dir.path().join("signed.wasm"));
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.write_file("dev.ml-dsa-65.pk", kp.public_key().to_bytes());
  let (v1, v2) = (v_bytes("1.0.0", 1, b"ev1"), v_bytes("2.0.0", 2, b"ev2"));
  wr(&unsigned_path, &v1);
  write_signed_wasm(&kp, &signed_path, &v1, Some("signed-plug"));
  dir.write_file("cordis.yml", "- id: unsigned-plug\n  name: ./unsigned.wasm\n- id: signed-plug\n  name: ./signed.wasm\n");
  let cfg = WorkerConfig {
    path: ps(dir.cfg_path()),
    base_url: Some(ps(dir.path())),
    watch: false,
    allow_unsigned_wasm: true,
    trust_keys: vec![ps(&pk_path)],
    wasm_inject: vec!["fs".into()],
    env: no_env_opts(),
    ..Default::default()
  };
  let rt = crate::common::try_boot_runtime_with_env(&cfg, None).await.unwrap();
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());
  assert!(hmr.get_component(&unsigned_path).unwrap().inject_deps().contains("fs") && !hmr.get_component(&signed_path).unwrap().inject_deps().contains("fs"));
  write_wasm_atomic(&unsigned_path, &v2);
  write_signed_wasm(&kp, &signed_path, &v2, Some("signed-plug"));
  let events = hmr.reload_paths(&[ps(&unsigned_path), ps(&signed_path)]).await;
  assert!(events.len() == 2 && events.iter().all(|e| matches!(e, ReloadEvent::Reloaded { .. })));
  assert!(hmr.get_component(&unsigned_path).unwrap().inject_deps().contains("fs") && !hmr.get_component(&signed_path).unwrap().inject_deps().contains("fs"));
  hmr.dispose();
  rt.shutdown().await;
}
#[cfg(all(unix, feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_evicts_deleted_nested_files_and_dirs_under_symlinked_root() {
  let dir = TestProject::new("template-hmr-symlink-eviction");
  let (real_root, symlink_root, outside_dir) = (dir.path().join("real_pages"), dir.path().join("linked_pages"), dir.path().join("outside"));
  mkd(real_root.join("sub"));
  mkd(real_root.join("nested/deep"));
  mkd(&outside_dir);
  for (p, s) in [("sub/page.cordis", "<p>page</p>"), ("nested/deep/leaf.cordis", "<p>leaf</p>"), ("keep.cordis", "<p>keep</p>")] {
    wr(real_root.join(p), s);
  }
  let outside_file = outside_dir.join("other.cordis");
  wr(&outside_file, "<p>outside</p>");
  symlink(&real_root, &symlink_root).unwrap();
  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  for (p, s) in [("sub/page.cordis", "<p>page</p>"), ("nested/deep/leaf.cordis", "<p>leaf</p>"), ("keep.cordis", "<p>keep</p>")] {
    svc.register_template(p, s).unwrap();
  }
  let registry = TemplateServiceRegistry::new();
  registry.register_with_root(Arc::clone(&svc), Some(symlink_root.clone()));
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  hmr.bind_template_registry(&registry);
  let (sym_page, sym_leaf, sym_keep) = (symlink_root.join("sub/page.cordis"), symlink_root.join("nested/deep/leaf.cordis"), symlink_root.join("keep.cordis"));
  assert!(hmr.reload_template_paths(&[(sym_page.clone(), cordis_fs::WatchEventKind::Modify), (sym_leaf, cordis_fs::WatchEventKind::Modify), (sym_keep, cordis_fs::WatchEventKind::Modify)]).await.0);
  assert!(svc.get_by_path("sub/page.cordis").is_some() && svc.get_by_path("nested/deep/leaf.cordis").is_some() && svc.get_by_path("keep.cordis").is_some());
  std::fs::remove_file(&sym_page).unwrap();
  assert!(hmr.reload_template_paths(&[(sym_page, cordis_fs::WatchEventKind::Remove)]).await.0);
  assert!(svc.get_by_path("sub/page.cordis").is_none() && svc.get_by_path("nested/deep/leaf.cordis").is_some());
  let sym_nested = symlink_root.join("nested");
  std::fs::remove_dir_all(&sym_nested).unwrap();
  assert!(hmr.reload_template_paths(&[(sym_nested, cordis_fs::WatchEventKind::RemoveDir)]).await.0);
  assert!(svc.get_by_path("nested/deep/leaf.cordis").is_none() && svc.get_by_path("keep.cordis").is_some());
  std::fs::remove_file(&outside_file).unwrap();
  assert!(!hmr.reload_template_paths(&[(outside_file, cordis_fs::WatchEventKind::Remove)]).await.0 && svc.get_by_path("keep.cordis").is_some());
  // 4. Intermediate directory symlink escaping root and broken symlink must be strictly rejected.
  let secret_dir = dir.path().join("secret_outside");
  std::fs::create_dir_all(&secret_dir).unwrap();
  std::fs::write(secret_dir.join("leak.cordis"), "<p>leaked</p>").unwrap();
  symlink(&secret_dir, real_root.join("escape_dir")).unwrap();
  symlink(dir.path().join("does_not_exist_dir"), real_root.join("broken_dir")).unwrap();
  assert!(!hmr.reload_template_paths(&[(symlink_root.join("escape_dir/leak.cordis"), cordis_fs::WatchEventKind::Modify)]).await.0, "intermediate symlink escaping root must be rejected");
  assert!(svc.get_by_path("escape_dir/leak.cordis").is_none(), "escaped template must never enter TemplateCache");
  assert!(!hmr.reload_template_paths(&[(symlink_root.join("broken_dir/ghost.cordis"), cordis_fs::WatchEventKind::Modify)]).await.0, "broken symlink inside root must be rejected");
  assert!(svc.get_by_path("broken_dir/ghost.cordis").is_none(), "broken symlink template must never enter TemplateCache");
  hmr.dispose();
}
#[cfg(all(feature = "hmr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_live_dir_move_and_recreate_recovers_via_watcher_events() {
  let dir = TestProject::new("template-hmr-live-dir-recovery");
  dir.write_file("pages/index.cordis", "<h1>Home</h1>");
  dir.write_file("pages/sub/card.cordis", "<div>Card v1</div>");
  let mut h = TemplateHmrHarness::boot(&dir, HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(120), ..Default::default() }).await;
  let svc = h.rt.template_services().active_services().into_iter().next().unwrap();
  assert_eq!(tpl_html(&svc, "sub/card.cordis"), "<div>Card v1</div>");
  let sub_dir = dir.path().join("pages/sub");
  let moved_out = dir.path().join("staged_sub");
  std::fs::rename(&sub_dir, &moved_out).unwrap();
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(svc.get_by_path("sub/card.cordis").is_none(), "moving sub dir out must evict sub/card.cordis");
  wr(moved_out.join("card.cordis"), "<div>Card v2 recovered</div>");
  std::fs::rename(&moved_out, &sub_dir).unwrap();
  let _ = next_hmr_event(&mut h.rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(tpl_html(&svc, "sub/card.cordis"), "<div>Card v2 recovered</div>");
  h.shutdown().await;
}
#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_hmr_enforces_custom_max_source_bytes_and_capdir_symlink_confinement() {
  let dir = TestProject::new("template-hmr-limits-and-capdir");
  let pages_dir = dir.create_dir("pages");
  let page_path = dir.write_file("pages/small.cordis", "<p>ok</p>");
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 64, ..TemplateConfig::default() }));
  svc.register_template("small.cordis", "<p>ok</p>").unwrap();
  let registry = TemplateServiceRegistry::new();
  registry.register_with_root(Arc::clone(&svc), Some(pages_dir.clone()));
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  hmr.bind_template_registry(&registry);
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, &pages_dir).await;
  wr(&page_path, format!("<p>{}</p>", "x".repeat(128)));
  match next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::FullReload { .. })).await {
    ReloadEvent::Failed { path, error } => {
      assert!(path.contains("small.cordis") && error.phase == ReloadErrorPhase::Compile && error.message.contains("64"), "unexpected error: {error:?}");
    }
    other => panic!("expected Failed for oversized template, got: {other:?}"),
  }
  assert_eq!(tpl_html(&svc, "small.cordis"), "<p>ok</p>");
  wr(&page_path, "<p>fits-in-64</p>");
  let _ = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(tpl_html(&svc, "small.cordis"), "<p>fits-in-64</p>");
  #[cfg(unix)]
  {
    let real_sub = dir.create_dir("pages/real_sub");
    wr(real_sub.join("secret.cordis"), "<p>via-symlink</p>");
    let inner_link = pages_dir.join("inner_link");
    symlink(&real_sub, &inner_link).unwrap();
    let sym_event_path = inner_link.join("secret.cordis");
    assert!(hmr.reload_template_paths(&[(sym_event_path, cordis_fs::WatchEventKind::Modify)]).await.0);
    assert!(svc.get_by_path("real_sub/secret.cordis").is_none(), "intermediate symlink inside root must be rejected by CapDir O_NOFOLLOW");
    assert!(svc.get_by_path("inner_link/secret.cordis").is_none(), "symlinked path must never enter TemplateCache");
  }
  hmr.dispose();
}
#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(template_hmr_live_create_dir_recovers_evicted_templates_under_on_remove_only, async {
  let dir = TestProject::new("template-hmr-live-createdir");
  let tpl_root = dir.create_dir("templates");
  let sub_dir = tpl_root.join("pages/sub");
  mkd(&sub_dir);
  wr(sub_dir.join("card.cordis"), "<p>v1</p>");
  let staging = dir.create_dir("staging_sub");
  wr(staging.join("card.cordis"), "<p>recovered</p>");
  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template("pages/sub/card.cordis", "<p>v1</p>").unwrap();
  let registry = TemplateServiceRegistry::new();
  registry.register_with_root(Arc::clone(&svc), Some(tpl_root.clone()));
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(160), ..Default::default() });
  hmr.bind_template_registry(&registry);
  assert!(hmr.reload_template_paths(&[(sub_dir.join("card.cordis"), cordis_fs::WatchEventKind::Modify)]).await.0);
  let (_fs, watcher) = watch_ready(&hmr, &tpl_root).await;
  let mut rx = hmr.subscribe();
  std::fs::remove_dir_all(&sub_dir).unwrap();
  next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert!(svc.get_by_path("pages/sub/card.cordis").is_none(), "template must be evicted after removing its directory");
  while rx.try_recv().is_ok() {}
  // Atomically rename a pre-populated directory back into place so only directory events fire.
  std::fs::rename(&staging, &sub_dir).unwrap();
  next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(tpl_html(&svc, "pages/sub/card.cordis"), "<p>recovered</p>");
  watcher.dispose();
  hmr.dispose();
});
#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(template_hmr_enforces_max_source_bytes_and_capdir_confinement, async {
  let dir = TestProject::new("template-hmr-max-source-capdir");
  let tpl_root = dir.create_dir("templates");
  let big_path = tpl_root.join("big.cordis");
  let small_path = tpl_root.join("small.cordis");
  let big_pad = "x".repeat(4 * 1024 * 1024 + 1024);
  let big_tpl = format!("<!-- {big_pad} --><p>big-ok</p>");
  wr(&big_path, "<p>init-big</p>");
  wr(&small_path, "<p>ok</p>");
  let big_limit = 5 * 1024 * 1024;
  let big_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: big_limit, ..Default::default() }));
  big_svc.register_template("big.cordis", "<p>init-big</p>").unwrap();
  big_svc.register_template("small.cordis", "<p>ok</p>").unwrap();
  let small_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 32, ..Default::default() }));
  small_svc.register_template("small.cordis", "<p>ok</p>").unwrap();
  let registry = TemplateServiceRegistry::new();
  registry.register_with_root(Arc::clone(&big_svc), Some(tpl_root.clone()));
  registry.register_with_root(Arc::clone(&small_svc), Some(tpl_root.clone()));
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(40), max_wait: Duration::from_millis(160), ..Default::default() });
  hmr.bind_template_registry(&registry);
  // 1. Reload > 4 MiB template succeeds when max_source_bytes > 4 MiB.
  let before_big = big_svc.get_by_path("big.cordis").unwrap();
  wr(&big_path, &big_tpl);
  assert!(hmr.reload_template_paths(&[(big_path.clone(), cordis_fs::WatchEventKind::Modify)]).await.0);
  let after_big = big_svc.get_by_path("big.cordis").unwrap();
  assert!(!Arc::ptr_eq(&before_big, &after_big), ">4 MiB template must be recompiled and replaced when max_source_bytes > 4 MiB");
  // 2. Same file exceeds small_svc limit (32 B) but fits big_svc limit; source_cache must not leak between limits.
  let over_small = "<p>this template definitely exceeds thirty-two bytes</p>";
  wr(&small_path, over_small);
  assert!(hmr.reload_template_paths(&[(small_path.clone(), cordis_fs::WatchEventKind::Modify)]).await.0);
  assert_eq!(tpl_html(&big_svc, "small.cordis"), over_small);
  assert_eq!(tpl_html(&small_svc, "small.cordis"), "<p>ok</p>");
  // 3. Directory eviction + recovery honors custom max_source_bytes (recovers >4 MiB for big_svc, skips oversized for small_svc).
  {
    let _ = cordis_core::lock::write(&big_svc.cache()).remove_path("big.cordis");
    let _ = cordis_core::lock::write(&small_svc.cache()).remove_path("small.cordis");
  }
  assert!(big_svc.get_by_path("big.cordis").is_none() && small_svc.get_by_path("small.cordis").is_none());
  assert!(hmr.reload_template_paths(&[(tpl_root.clone(), cordis_fs::WatchEventKind::CreateDir)]).await.0);
  assert!(big_svc.get_by_path("big.cordis").is_some(), "big_svc must recover >4 MiB template via CapDir");
  assert!(small_svc.get_by_path("small.cordis").is_none(), "small_svc must not recover template exceeding its max_source_bytes");
  // 4. Intermediate directory symlink inside root pointing to a real subdir inside root must be rejected by CapDir nofollow.
  #[cfg(unix)]
  {
    let real_sub = tpl_root.join("real_sub");
    mkd(&real_sub);
    wr(real_sub.join("inner.cordis"), "<p>inner</p>");
    symlink(&real_sub, tpl_root.join("sym_sub")).unwrap();
    let sym_event_path = tpl_root.join("sym_sub/inner.cordis");
    let mut rx = hmr.subscribe();
    let (_fs, watcher) = watch_ready(&hmr, &tpl_root).await;
    let _ = hmr.reload_template_paths(&[(sym_event_path, cordis_fs::WatchEventKind::Modify)]).await;
    assert!(big_svc.get_by_path("sym_sub/inner.cordis").is_none(), "intermediate directory symlink must not be loaded");
    assert!(big_svc.get_by_path("real_sub/inner.cordis").is_none(), "symlinked path must not populate real_sub entry");
    while rx.try_recv().is_ok() {}
    watcher.dispose();
  }
  // 5. Unanchored cache without root_dir or watcher must fail closed.
  let bare_cache = Arc::new(std::sync::RwLock::new(cordis_template::TemplateCache::default()));
  let (_ctx2, _loader2, hmr2) = crate::common::hmr_unsigned_harness();
  let bare_reg = TemplateServiceRegistry::new();
  let bare_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  bare_reg.register_with_root(Arc::clone(&bare_svc), None);
  hmr2.bind_template_registry(&bare_reg);
  let _ = bare_cache;
  assert!(!hmr2.reload_template_paths(&[(small_path, cordis_fs::WatchEventKind::Modify)]).await.0);
  assert!(bare_svc.get_by_path("small.cordis").is_none());
  hmr2.dispose();
  hmr.dispose();
});
#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_watcher_reload_without_module_root_enforces_live_trust_revocation_and_expiry_on_unchanged_digest, async {
  let dir = TestProject::new("hmr-live-trust-no-root");
  let wasm_path = dir.path().join("signed.wasm");
  let kp = MlDsa65Keypair::generate().unwrap();
  let loader = strict_wasm_loader(&[kp.public_key()]);
  assert!(loader.module_root().is_none());
  let wasm_bytes = v_bytes("v1", 1, b"ev1");
  write_signed_wasm(&kp, &wasm_path, &wasm_bytes, Some("signed"));
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let (man, obs) = (WasmPluginManifest::new("signed"), WasmPluginObserver::new());
  let comp = load_comp(&loader, &wasm_path, &man, Some(obs.clone())).await;
  hmr.register(&wasm_path, comp.clone(), man, Some(obs)).unwrap();
  mount_comp(&ctx, comp).await;
  let initial_gen = hmr.component_generation(&wasm_path).unwrap();
  let initial_ledger = loader.ledger_len();
  let mut rx = hmr.subscribe();
  let (_fs, watcher) = watch_ready(&hmr, dir.path()).await;
  // 1. Valid unchanged artifact skips Wasmtime recompilation.
  write_wasm_atomic(&wasm_path, &wasm_bytes);
  let ev_skip = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_skip, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "got: {ev_skip:?}");
  assert_eq!((loader.ledger_len(), loader.cached_component_count()), (initial_ledger, 1));
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);
  // 2. Live TrustStore key revocation rejects unchanged artifact and preserves active fiber.
  let mut revoked_store = TrustStore::new();
  let key_id = revoked_store.insert(kp.public_key().clone()).unwrap();
  revoked_store.revoke(key_id);
  loader.replace_trust_store(revoked_store);
  write_wasm_atomic(&wasm_path, &wasm_bytes);
  let ev_revoked = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev_revoked, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "expected Failed on revoked key, got: {ev_revoked:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);
  assert_eq!(hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 1);
  // 3. Live TrustStore key expiry rejects unchanged artifact and preserves active fiber.
  let mut expired_store = TrustStore::new();
  expired_store.insert_with_window(kp.public_key().clone(), None, Some(1)).unwrap();
  loader.replace_trust_store(expired_store);
  write_wasm_atomic(&wasm_path, &wasm_bytes);
  let ev_expired = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Failed { .. } | ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. })).await;
  assert!(
    matches!(ev_expired, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. } if message.to_ascii_lowercase().contains("expir")),
    "expected Failed on expired key, got: {ev_expired:?}"
  );
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), initial_gen);
  assert_eq!(hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 1);
  watcher.dispose();
  hmr.dispose();
});
#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(watch_dir_and_child_template_watchers_retain_template_service_for_lock_free_reload, async {
  let dir = TestProject::new("template-service-retention");
  let page = dir.write_file("page.cordis", "<p>v1</p>");
  let root_ctx = Context::new();
  let root_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 32, ..Default::default() }));
  root_svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  let _root_prov = root_ctx.provide(Arc::clone(&root_svc)).unwrap();
  let child_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 32, ..Default::default() }));
  child_svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  let child_clone = Arc::clone(&child_svc);
  let child_fiber = root_ctx
    .isolate::<TemplateService>(None)
    .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&child_clone))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
    .unwrap();
  assert_eq!(child_fiber.settle().await, FiberSnapshot::Active);
  let hmr = WasmHmr::new(root_ctx, test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let fs = setup_local_fs();
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(dir.path()).unwrap()).await.unwrap();
  assert_eq!(hmr.attach_child_template_watchers(&watcher, [child_fiber]), 1);
  // 1. Both root (via watch_dir) and child (via attach_child_template_watchers) enforce their custom max_source_bytes (32 B).
  wr(&page, "<p>this template source is longer than thirty-two bytes</p>");
  assert!(hmr.reload_template_paths(&[(page.clone(), cordis_fs::WatchEventKind::Modify)]).await.0);
  assert_eq!(tpl_html(&root_svc, "page.cordis"), "<p>v1</p>");
  assert_eq!(tpl_html(&child_svc, "page.cordis"), "<p>v1</p>");
  // 2. Compilation runs lock-free via TemplateService::register_template: holding read locks on both caches
  //    while compiling an invalid template must complete without deadlocking on a write lock.
  wr(&page, "{#if a}<p>unclosed");
  let (locked_tx, locked_rx) = std::sync::mpsc::channel();
  let (release_tx, release_rx) = std::sync::mpsc::channel();
  let (root_cache, child_cache) = (root_svc.cache(), child_svc.cache());
  let holder = std::thread::spawn(move || {
    let _root_read = cordis_core::lock::read(&root_cache);
    let _child_read = cordis_core::lock::read(&child_cache);
    let _ = locked_tx.send(());
    let _ = release_rx.recv();
  });
  locked_rx.recv().unwrap();
  let res = tokio::time::timeout(Duration::from_secs(3), hmr.reload_template_paths(&[(page.clone(), cordis_fs::WatchEventKind::Modify)])).await;
  let _ = release_tx.send(());
  holder.join().unwrap();
  assert!(res.is_ok(), "template reload deadlocked on write lock instead of using lock-free TemplateService");
  // 3. Valid small update still reloads both services cleanly.
  wr(&page, "<p>v2</p>");
  assert!(hmr.reload_template_paths(&[(page, cordis_fs::WatchEventKind::Modify)]).await.0);
  assert_eq!(tpl_html(&root_svc, "page.cordis"), "<p>v2</p>");
  assert_eq!(tpl_html(&child_svc, "page.cordis"), "<p>v2</p>");
  watcher.dispose();
  hmr.dispose();
});

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn attach_child_template_watchers_evicts_disposed_fibers_and_preserves_shared_service() {
  let dir = TestProject::new("child-template-evict");
  let page = dir.write_file("page.cordis", "<p>v1</p>");
  let root_ctx = Context::new();
  let svc_solo = Arc::new(TemplateService::new());
  let svc_shared = Arc::new(TemplateService::new());
  for svc in [&svc_solo, &svc_shared] {
    svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  }
  let mount_iso = |svc: &Arc<TemplateService>| {
    let s = Arc::clone(svc);
    root_ctx
      .isolate::<TemplateService>(None)
      .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&s))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
      .unwrap()
  };
  let (fiber_solo, fiber_shared_a, fiber_shared_b) = (mount_iso(&svc_solo), mount_iso(&svc_shared), mount_iso(&svc_shared));
  for f in [&fiber_solo, &fiber_shared_a, &fiber_shared_b] {
    assert_eq!(f.settle().await, FiberSnapshot::Active);
  }
  let hmr = WasmHmr::new(root_ctx, test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let fs = setup_local_fs();
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(dir.path()).unwrap()).await.unwrap();
  assert_eq!(hmr.attach_child_template_watchers(&watcher, [fiber_solo.clone(), fiber_shared_a.clone(), fiber_shared_b.clone()]), 2);

  // Disposing solo fiber evicts svc_solo immediately while svc_shared continues receiving reloads.
  fiber_solo.dispose().await.unwrap();
  wr(&page, "<p>v2</p>");
  assert!(hmr.reload_template_paths(&[(page.clone(), cordis_fs::WatchEventKind::Modify)]).await.0);
  assert_eq!(tpl_html(&svc_solo, "page.cordis"), "<p>v1</p>");
  assert_eq!(tpl_html(&svc_shared, "page.cordis"), "<p>v2</p>");

  // Disposing only one owner of svc_shared keeps svc_shared tracked until the last owner disposes.
  fiber_shared_a.dispose().await.unwrap();
  wr(&page, "<p>v3</p>");
  assert!(hmr.reload_template_paths(&[(page.clone(), cordis_fs::WatchEventKind::Modify)]).await.0);
  assert_eq!(tpl_html(&svc_shared, "page.cordis"), "<p>v3</p>");

  // Disposing the final owner evicts svc_shared as well.
  fiber_shared_b.dispose().await.unwrap();
  wr(&page, "<p>v4</p>");
  assert!(!hmr.reload_template_paths(&[(page, cordis_fs::WatchEventKind::Modify)]).await.0);
  assert_eq!(tpl_html(&svc_shared, "page.cordis"), "<p>v3</p>");

  watcher.dispose();
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_preload_logs_syntax_and_size_limit_errors_while_loading_valid_siblings() {
  struct VecExporter(Arc<std::sync::Mutex<Vec<String>>>);
  impl cordis_logger::Exporter for VecExporter {
    fn export(&self, msg: &cordis_logger::Message) -> Result<(), String> {
      self.0.lock().unwrap().push(msg.args.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "));
      Ok(())
    }
  }
  let dir = TestProject::new("tpl-preload-errors");
  dir.write_file("views/good.cordis", "<p>hello</p>");
  dir.write_file("views/broken.cordis", "{% if unclosed %}");
  dir.write_file("views/huge.cordis", format!("<p>{}</p>", "x".repeat(512)));
  let cfg_path = dir.write_file("cordis.yml", "- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: views\n    max_source_bytes: 128\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), ..Default::default() };
  let log_svc = cordis_cli::build_logger(&cfg).unwrap();
  let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  log_svc.register_exporter(Arc::new(VecExporter(Arc::clone(&captured))));
  let rt = cordis_cli::NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.unwrap();
  let svc = rt.ctx().get_service::<TemplateService>().expect("template service");
  assert_eq!(tpl_html(&svc, "good.cordis"), "<p>hello</p>");
  assert!(svc.get_by_path("broken.cordis").is_none());
  assert!(svc.get_by_path("huge.cordis").is_none());
  let logs = captured.lock().unwrap().join("\n");
  assert!(logs.contains("broken.cordis"), "expected syntax error log for broken.cordis, got:\n{logs}");
  assert!(logs.contains("huge.cordis"), "expected size-limit error log for huge.cordis, got:\n{logs}");
  rt.shutdown().await;
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_dir_recovery_and_overflow_rescan_emit_failed_events() {
  let dir = TestProject::new("tpl-hmr-recovery-rescan-errors");
  let tpl_root = dir.create_dir("views");
  dir.write_file("views/good.cordis", "<p>good</p>");
  dir.write_file("views/bad.cordis", "{% if unclosed %}");
  dir.write_file("views/huge.cordis", format!("<p>{}</p>", "z".repeat(512)));
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 128, ..Default::default() }));
  let reg = TemplateServiceRegistry::new();
  let _id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root.clone()));
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx, test_loader(), HmrConfig { debounce: Duration::from_millis(20), ..Default::default() });
  hmr.bind_template_registry(&reg);
  let mut rx = hmr.subscribe();

  // 1. Directory recovery (CreateDir) must recover good.cordis and return Compile errors for bad.cordis & huge.cordis.
  let (touched, errs) = hmr.reload_template_paths(&[(tpl_root.clone(), cordis_fs::WatchEventKind::CreateDir)]).await;
  assert!(touched);
  assert_eq!(tpl_html(&svc, "good.cordis"), "<p>good</p>");
  assert!(errs.iter().any(|e| e.phase == ReloadErrorPhase::Compile && e.path.contains("bad.cordis")), "missing bad.cordis error: {errs:?}");
  assert!(errs.iter().any(|e| e.phase == ReloadErrorPhase::Compile && e.path.contains("huge.cordis")), "missing huge.cordis error: {errs:?}");
  assert!(svc.get_by_path("good.cordis").is_some() && svc.get_by_path("bad.cordis").is_none() && svc.get_by_path("huge.cordis").is_none());

  // 2. Overflow rescan must emit ReloadEvent::Failed for both invalid and oversized templates while keeping good.cordis active.
  let rescan_errs = hmr.rescan_all_template_caches().await;
  assert!(rescan_errs.len() >= 2, "expected >=2 rescan errors, got: {rescan_errs:?}");
  let mut failed_paths = Vec::new();
  while let Ok(env) = rx.try_recv() {
    if let ReloadEvent::Failed { path, error } = env.event {
      assert_eq!(error.phase, ReloadErrorPhase::Compile);
      failed_paths.push(path);
    }
  }
  assert!(failed_paths.iter().any(|p| p.contains("bad.cordis")), "missing Failed event for bad.cordis: {failed_paths:?}");
  assert!(failed_paths.iter().any(|p| p.contains("huge.cordis")), "missing Failed event for huge.cordis: {failed_paths:?}");
  assert_eq!(tpl_html(&svc, "good.cordis"), "<p>good</p>");
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template", unix))]
#[tokio::test]
async fn template_hmr_overlapping_roots_isolate_source_cache_across_order() {
  use std::os::unix::fs::symlink;
  let dir = TestProject::new("tpl-hmr-overlapping-roots");
  let parent_root = dir.create_dir("parent");
  let real_child = dir.create_dir("parent/real_child");
  let page_real = dir.write_file("parent/real_child/page.cordis", "<p>v1</p>");
  let sym_child = parent_root.join("linked");
  symlink(&real_child, &sym_child).unwrap();
  let event_path = sym_child.join("page.cordis");

  // Run multiple iterations to exercise both HashMap iteration orders between parent_svc and child_svc.
  for iter in 0..8 {
    let parent_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 1024, ..Default::default() }));
    let child_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 1024, ..Default::default() }));
    let reg = TemplateServiceRegistry::new();
    if iter % 2 == 0 {
      let _ = reg.register_with_root(Arc::clone(&parent_svc), Some(parent_root.clone()));
      let _ = reg.register_with_root(Arc::clone(&child_svc), Some(real_child.clone()));
    } else {
      let _ = reg.register_with_root(Arc::clone(&child_svc), Some(real_child.clone()));
      let _ = reg.register_with_root(Arc::clone(&parent_svc), Some(parent_root.clone()));
    }
    let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig::default());
    hmr.bind_template_registry(&reg);
    wr(&page_real, format!("<p>iter-{iter}</p>"));
    let (touched, errs) = hmr.reload_template_paths(&[(event_path.clone(), cordis_fs::WatchEventKind::Modify)]).await;
    assert!(touched);
    assert_eq!(tpl_html(&child_svc, "page.cordis"), format!("<p>iter-{iter}</p>"), "child cache must reload cleanly on iter {iter}");
    assert!(parent_svc.get_by_path("linked/page.cordis").is_none(), "parent cache must reject symlinked template on iter {iter}");
    assert!(parent_svc.get_by_path("real_child/page.cordis").is_none(), "parent cache must not populate real_child via symlink on iter {iter}");
    assert_eq!(errs.len(), 1, "only parent cache should error on symlink confinement (iter {iter}): {errs:?}");
    hmr.dispose();
  }
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_rescan_preserves_compile_failed_tracked_templates_until_deleted() {
  let dir = TestProject::new("tpl-hmr-rescan-compile-fail");
  let tpl_root = dir.create_dir("views");
  let page = dir.write_file("views/page.cordis", "<p>v1</p>");
  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let reg = TemplateServiceRegistry::new();
  let _id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root));
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig::default());
  hmr.bind_template_registry(&reg);

  assert!(hmr.rescan_all_template_caches().await.is_empty());
  assert_eq!(tpl_html(&svc, "page.cordis"), "<p>v1</p>");

  // Break existing tracked template and add a brand-new broken template.
  wr(&page, "{% if unclosed %}");
  let _brand_new_bad = dir.write_file("views/new_bad.cordis", "{% if broken %}");
  let errs = hmr.rescan_all_template_caches().await;
  assert!(errs.iter().any(|e| e.phase == ReloadErrorPhase::Compile && e.path.contains("page.cordis")), "missing page.cordis compile error: {errs:?}");
  assert!(errs.iter().any(|e| e.phase == ReloadErrorPhase::Compile && e.path.contains("new_bad.cordis")), "missing new_bad.cordis compile error: {errs:?}");
  // Last-good template stays cached and tracked; brand-new compile-failed template is NOT cached.
  assert_eq!(tpl_html(&svc, "page.cordis"), "<p>v1</p>");
  assert!(svc.get_by_path("new_bad.cordis").is_none());

  // Deleting the compile-failed tracked template must now evict it on the next rescan.
  std::fs::remove_file(&page).unwrap();
  let _ = hmr.rescan_all_template_caches().await;
  assert!(svc.get_by_path("page.cordis").is_none(), "deleted template must be evicted after prior compile failure");
  assert!(svc.get_by_path("new_bad.cordis").is_none());
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_rescan_preserves_tracked_templates_on_non_not_found_read_errors() {
  let dir = TestProject::new("tpl-hmr-rescan-read-err");
  let tpl_root = dir.create_dir("views");
  let page = dir.write_file("views/page.cordis", "<p>v1</p>");
  let svc = Arc::new(TemplateService::with_config(TemplateConfig { max_source_bytes: 128, ..Default::default() }));
  let reg = TemplateServiceRegistry::new();
  let _id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root));
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig::default());
  hmr.bind_template_registry(&reg);

  assert!(hmr.rescan_all_template_caches().await.is_empty());
  assert_eq!(tpl_html(&svc, "page.cordis"), "<p>v1</p>");

  // Overwrite tracked template with oversized content (non-NotFound read error) and add a brand-new oversized file.
  wr(&page, format!("<p>{}</p>", "x".repeat(512)));
  let _brand_new_huge = dir.write_file("views/new_huge.cordis", format!("<p>{}</p>", "y".repeat(512)));
  let errs = hmr.rescan_all_template_caches().await;
  assert!(errs.iter().any(|e| e.phase == ReloadErrorPhase::Compile && e.path.contains("page.cordis")), "missing page.cordis read error: {errs:?}");
  assert!(errs.iter().any(|e| e.phase == ReloadErrorPhase::Compile && e.path.contains("new_huge.cordis")), "missing new_huge.cordis read error: {errs:?}");
  // Tracked template must stay cached and tracked; brand-new unreadable template must not enter cache.
  assert_eq!(tpl_html(&svc, "page.cordis"), "<p>v1</p>");
  assert!(svc.get_by_path("new_huge.cordis").is_none());

  // Deleting page.cordis afterwards must evict it cleanly.
  std::fs::remove_file(&page).unwrap();
  let _ = hmr.rescan_all_template_caches().await;
  assert!(svc.get_by_path("page.cordis").is_none(), "deleted template must be evicted after prior read error");
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_rescan_preserves_cache_on_root_failure_and_reloads_healthy_roots() {
  // 1. Single-root missing & non-directory root failure must preserve cached templates and known_paths.
  let dir = TestProject::new("tpl-hmr-rescan-root-fail");
  let tpl_root = dir.create_dir("views");
  dir.write_file("views/home.cordis", "<p>home</p>");
  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let reg = TemplateServiceRegistry::new();
  let _id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root.clone()));
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig::default());
  hmr.bind_template_registry(&reg);

  assert!(hmr.rescan_all_template_caches().await.is_empty());
  assert_eq!(tpl_html(&svc, "home.cordis"), "<p>home</p>");
  // Stop any live OS watcher spawned by bind_template_registry before deleting the root so
  // OnRemoveOnly eviction callbacks cannot race with rescan_all_template_caches().
  hmr.active_watchers().into_iter().for_each(|w| w.dispose());

  // Missing root (canonicalize -> NotFound): cache must remain intact.
  std::fs::remove_dir_all(&tpl_root).unwrap();
  let _ = hmr.rescan_all_template_caches().await;
  assert_eq!(tpl_html(&svc, "home.cordis"), "<p>home</p>");

  // Non-directory root (open_dir_nofollow -> non-NotFound error): error reported, cache preserved.
  wr(&tpl_root, "not-a-directory");
  let errs = hmr.rescan_all_template_caches().await;
  assert!(!errs.is_empty(), "expected root open failure error");
  assert_eq!(tpl_html(&svc, "home.cordis"), "<p>home</p>");
  hmr.dispose();

  // 2. Multi-root: when one watched root fails, prev_known entries stay cached while healthy root reloads.
  let multi_dir = TestProject::new("tpl-hmr-rescan-multi-root-fail");
  let root_a = multi_dir.create_dir("root_a");
  let root_b = multi_dir.create_dir("root_b");
  multi_dir.write_file("root_a/a.cordis", "<p>a-v1</p>");
  let b_file = multi_dir.write_file("root_b/b.cordis", "<p>b-v1</p>");
  let fs = setup_local_fs();
  let multi_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let multi_reg = TemplateServiceRegistry::new();
  let _multi_id = multi_reg.register(Arc::clone(&multi_svc));
  let multi_hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_secs(60), ..Default::default() });
  let watch_a = multi_hmr.watch_dir_async(&fs, Url::from_directory_path(&root_a).unwrap()).await.unwrap();
  let watch_b = multi_hmr.watch_dir_async(&fs, Url::from_directory_path(&root_b).unwrap()).await.unwrap();
  multi_hmr.bind_template_registry(&multi_reg);

  assert!(multi_hmr.rescan_all_template_caches().await.is_empty());
  assert_eq!(tpl_html(&multi_svc, "a.cordis"), "<p>a-v1</p>");
  assert_eq!(tpl_html(&multi_svc, "b.cordis"), "<p>b-v1</p>");

  // Synchronously dispose the live OS watchers before removing root_a so watch_a's OnRemoveOnly
  // eviction cannot race with rescan_all_template_caches() while keeping both roots registered.
  watch_a.dispose();
  watch_b.dispose();

  // Remove root_a while updating b.cordis and adding c.cordis in healthy root_b.
  std::fs::remove_dir_all(&root_a).unwrap();
  wr(&b_file, "<p>b-v2</p>");
  multi_dir.write_file("root_b/c.cordis", "<p>c-v1</p>");
  let _ = multi_hmr.rescan_all_template_caches().await;
  assert_eq!(tpl_html(&multi_svc, "a.cordis"), "<p>a-v1</p>", "template from failed root must remain cached");
  assert_eq!(tpl_html(&multi_svc, "b.cordis"), "<p>b-v2</p>", "template from healthy root must reload");
  assert_eq!(tpl_html(&multi_svc, "c.cordis"), "<p>c-v1</p>", "new template from healthy root must load");
  multi_hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_dir_replacement_refreshes_modified_and_evicts_deleted_templates() {
  let dir = TestProject::new("tpl-hmr-dir-replacement");
  let tpl_root = dir.create_dir("views");
  let sub_dir = dir.create_dir("views/sub");
  let keep = dir.write_file("views/sub/keep.cordis", "<p>v1</p>");
  let drop_tpl = dir.write_file("views/sub/drop.cordis", "<p>drop-v1</p>");

  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template("sub/keep.cordis", "<p>v1</p>").unwrap();
  svc.register_template("sub/drop.cordis", "<p>drop-v1</p>").unwrap();
  let reg = TemplateServiceRegistry::new();
  let _reg_id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root.clone()));

  let fs = setup_local_fs();
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_secs(60), ..Default::default() });
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(&tpl_root).unwrap()).await.unwrap();
  hmr.bind_template_registry(&reg);
  let _ = hmr.wait_watchers_ready().await;

  // Replace directory contents and trigger CreateDir, Any, and RemoveDir recovery events.
  for (kind, version, expect_drop) in [(cordis_fs::WatchEventKind::CreateDir, "v2", true), (cordis_fs::WatchEventKind::Any, "v3", false), (cordis_fs::WatchEventKind::RemoveDir, "v4", false)] {
    wr(&keep, format!("<p>{version}</p>"));
    if expect_drop && drop_tpl.exists() {
      std::fs::remove_file(&drop_tpl).unwrap();
    }
    let (_, errs) = hmr.reload_template_paths(&[(sub_dir.clone(), kind)]).await;
    assert!(errs.is_empty(), "{kind:?}: unexpected reload errors: {errs:?}");
    assert_eq!(tpl_html(&svc, "sub/keep.cordis"), format!("<p>{version}</p>"), "{kind:?}: modified template must be refreshed");
    assert!(svc.get_by_path("sub/drop.cordis").is_none(), "{kind:?}: deleted template must be evicted");
  }

  watcher.dispose();
  hmr.dispose();
}

#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_reload_with_module_root_enforces_confinement_and_compiles_from_single_confined_read, async {
  let root_dir = TestProject::new("hmr-mod-root-in");
  let outside_dir = TestProject::new("hmr-mod-root-out");
  let inside_path = root_dir.path().join("inside.wasm");
  let outside_path = outside_dir.path().join("outside.wasm");
  let (wasm_v1, wasm_v2) = (v_bytes("v1", 1, b"e1"), v_bytes("v2", 2, b"e2"));
  wr(&inside_path, &wasm_v1);
  wr(&outside_path, &wasm_v1);

  let kp = MlDsa65Keypair::generate().unwrap();
  write_signed_wasm(&kp, &inside_path, &wasm_v1, Some("inside"));

  let loader = strict_wasm_loader(&[kp.public_key()]).with_module_root(root_dir.path());
  assert!(loader.module_root().is_some());

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });

  // 1. Register inside.wasm and mount its active fiber.
  let (in_man, in_obs) = (WasmPluginManifest::new("inside"), WasmPluginObserver::new());
  let in_comp = load_comp(&loader, &inside_path, &in_man, Some(in_obs.clone())).await;
  hmr.register(&inside_path, in_comp.clone(), in_man, Some(in_obs)).unwrap();
  mount_comp(&ctx, in_comp).await;

  // 2. Register an out-of-root plugin (compiled via an unconfined loader) and verify reload_one rejects it.
  let unconfined_loader = test_loader();
  let out_man = WasmPluginManifest::new("outside");
  let out_comp = load_comp(&unconfined_loader, &outside_path, &out_man, None).await;
  hmr.register(&outside_path, out_comp, out_man, None).unwrap();
  let out_ev = hmr.reload_path(&outside_path).await;
  assert!(
    matches!(out_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. } if message.contains("escapes configured module root")),
    "expected module-root escape rejection, got: {out_ev:?}"
  );

  // 3. Valid in-root signed reload succeeds from the single confined read and updates active fiber.
  let gen1 = hmr.component_generation(&inside_path).unwrap();
  write_signed_wasm(&kp, &inside_path, &wasm_v2, Some("inside"));
  let ok_ev = hmr.reload_path(&inside_path).await;
  assert!(matches!(ok_ev, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "expected Reloaded, got: {ok_ev:?}");
  assert_eq!(hmr.component_generation(&inside_path).unwrap(), gen1 + 1);
  assert_eq!(hmr.latest_observer(&inside_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 2);

  // 4. Symlink swapped in-place under module_root pointing outside must be rejected.
  #[cfg(unix)]
  {
    let swap_path = root_dir.path().join("swap.wasm");
    write_signed_wasm(&kp, &swap_path, &wasm_v1, Some("swap"));
    let swap_man = WasmPluginManifest::new("swap");
    let swap_comp = load_comp(&loader, &swap_path, &swap_man, None).await;
    hmr.register(&swap_path, swap_comp, swap_man, None).unwrap();
    std::fs::remove_file(&swap_path).unwrap();
    symlink(&outside_path, &swap_path).unwrap();
    let sym_ev = hmr.reload_path(&swap_path).await;
    assert!(
      matches!(sym_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. } if message.contains("symlink rejected")),
      "expected symlink rejection under module_root, got: {sym_ev:?}"
    );
  }

  // 5. Enforces max_wasm_module_bytes on the single confined read with module_root set.
  let small_path = root_dir.path().join("small.wasm");
  let small_loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: wasm_v1.len(), ..Default::default() })
    .unwrap()
    .with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
    .with_module_root(root_dir.path());
  wr(&small_path, &wasm_v1);
  let small_man = WasmPluginManifest::new("small");
  let small_comp = load_comp(&small_loader, &small_path, &small_man, None).await;
  let small_hmr = WasmHmr::new(Context::new(), small_loader.clone(), HmrConfig::default());
  small_hmr.register(&small_path, small_comp, small_man, None).unwrap();
  wr(&small_path, vec![0u8; wasm_v1.len() + 64]);
  let big_ev = small_hmr.reload_path(&small_path).await;
  assert!(
    matches!(big_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. } if message.contains("exceeds maximum") || message.contains("too large")),
    "expected FileTooLarge failure, got: {big_ev:?}"
  );
  small_hmr.dispose();

  // 6. Live TrustStore revocation is enforced under module_root too.
  let mut revoked_store = TrustStore::new();
  let key_id = revoked_store.insert(kp.public_key().clone()).unwrap();
  revoked_store.revoke(key_id);
  loader.replace_trust_store(revoked_store);
  let rev_ev = hmr.reload_path(&inside_path).await;
  let key_id_hex = key_id.to_string();
  assert!(
    matches!(rev_ev, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. } if message.contains("revoked ML-DSA-65 signing key") && message.contains(&key_id_hex)),
    "expected Failed on revoked key {key_id_hex} with module_root, got: {rev_ev:?}"
  );
  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_sse_single_pass_encodes_all_reload_event_variants, async {
  let (_ctx, _loader, hmr) = crate::common::hmr_unsigned_harness();
  let ctrl = HmrHttpControl::new(hmr.clone());
  let bearer = format!("Bearer {}", ctrl.auth_token());
  let client = HmrTestClient::new(&ctrl);
  let mut resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &bearer)], &[]).await;
  assert_eq!(resp.status, 200);
  let mut sse = SseBodyStream::from_response(&mut resp);

  let parse_frame = |frame: &str| -> serde_json::Value {
    let data = frame.lines().find_map(|l| l.strip_prefix("data: ")).expect("SSE data line");
    serde_json::from_str(data).expect("valid SSE JSON")
  };

  let connected = parse_frame(&sse.next_chunk().await);
  assert_eq!(connected["type"], "connected");
  assert_eq!(connected["event"], serde_json::json!({ "latest_seq": 0 }));

  let cases: Vec<(ReloadEvent, &str, serde_json::Value)> = vec![
    (ReloadEvent::FullReload { reason: "config changed".into() }, "full-reload", serde_json::json!({ "reason": "config changed" })),
    (ReloadEvent::Reloaded { path: "/p.wasm".into(), plugin_name: "p".into(), replaced_fibers: 2 }, "reloaded", serde_json::json!({ "path": "/p.wasm", "plugin_name": "p", "replaced_fibers": 2 })),
    (
      ReloadEvent::Failed {
        path: "/bad.wasm".into(),
        error: ReloadError { phase: ReloadErrorPhase::SettleRollback, plugin_name: "bad".into(), path: "/bad.wasm".into(), message: "boom".into(), fiber_ids: vec![7] },
      },
      "failed",
      serde_json::json!({
        "path": "/bad.wasm",
        "error": { "phase": "settle_rollback", "plugin_name": "bad", "path": "/bad.wasm", "message": "boom", "fiber_ids": [7] }
      }),
    ),
    (ReloadEvent::Skipped { path: "/s.wasm".into(), reason: "duplicate".into() }, "skipped", serde_json::json!({ "path": "/s.wasm", "reason": "duplicate" })),
    (ReloadEvent::Custom { event: "app:ping".into(), payload: "ok".into() }, "custom", serde_json::json!({ "event": "app:ping", "payload": "ok" })),
    (ReloadEvent::CssUpdated { path: "/a.css".into(), href: "/a.css".into(), timestamp_ms: 42 }, "css-update", serde_json::json!({ "path": "/a.css", "href": "/a.css", "timestamp_ms": 42 })),
  ];

  for (ev, expected_type, expected_body) in cases {
    let env = hmr.publish_event(ev);
    let frame = sse.next_chunk().await;
    assert!(frame.contains(&format!("id: {}\n", env.seq)));
    assert!(frame.contains(&format!("event: {expected_type}\n")));
    let v = parse_frame(&frame);
    assert_eq!(v["seq"], env.seq);
    assert_eq!(v["timestamp_ms"], env.timestamp_ms);
    assert_eq!(v["type"], expected_type);
    assert_eq!(v["event"], expected_body);
  }
  client.close().await;
});

#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(hmr_dynamically_registered_external_template_root_starts_watcher_and_invalidates, async {
  let cfg_dir = TestProject::new("hmr-dyn-tpl-cfg");
  let ext_dir = TestProject::new("hmr-dyn-tpl-ext");
  let page = ext_dir.write_file("page.cordis", "<p>ext-v1</p>");

  let fs = setup_local_fs();
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let cfg_watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(cfg_dir.path()).unwrap()).await.unwrap();
  let registry = TemplateServiceRegistry::new();
  hmr.bind_template_registry(&registry);

  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template("page.cordis", "<p>ext-v1</p>").unwrap();
  let _reg_id = registry.register_with_root(Arc::clone(&svc), Some(ext_dir.path().to_path_buf()));

  let watchers = hmr.wait_watchers_ready().await;
  assert!(watchers.len() >= 2, "expected WasmHmr to start a dedicated watcher for external template root, got {}", watchers.len());

  let mut rx = hmr.subscribe();
  wr(&page, "<p>ext-v2</p>");

  let reloaded = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      match rx.recv().await {
        Ok(env) if matches!(env.event, ReloadEvent::FullReload { .. }) => return true,
        Ok(_) => continue,
        Err(_) => return false,
      }
    }
  })
  .await
  .unwrap_or(false);
  assert!(reloaded, "editing dynamically registered external template root must trigger HMR reload");
  assert_eq!(tpl_html(&svc, "page.cordis"), "<p>ext-v2</p>");

  cfg_watcher.dispose();
  hmr.dispose();
});

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn template_hmr_rescan_and_dir_recovery_preserve_canonical_absolute_keys_without_root_dir() {
  let dir = TestProject::new("tpl-hmr-abs-keys-recovery");
  let views_dir = dir.create_dir("views");
  let sub_dir = dir.create_dir("views/sub");
  let page_path = dir.write_file("views/page.cordis", "<p>page-v1</p>");
  let card_path = dir.write_file("views/sub/card.cordis", "<p>card-v1</p>");
  let abs_page = std::fs::canonicalize(&page_path).unwrap();
  let abs_card = std::fs::canonicalize(&card_path).unwrap();

  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template(&abs_page, "<p>page-v1</p>").unwrap();
  svc.register_template(&abs_card, "<p>card-v1</p>").unwrap();
  let reg = TemplateServiceRegistry::new();
  let _reg_id = reg.register(Arc::clone(&svc));

  let fs = setup_local_fs();
  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_secs(60), ..Default::default() });
  let watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(&views_dir).unwrap()).await.unwrap();
  hmr.bind_template_registry(&reg);

  // Overflow rescan must update and preserve canonical absolute keys without evicting them or inserting relative duplicates.
  wr(&page_path, "<p>page-v2</p>");
  let rescan_errs = hmr.rescan_all_template_caches().await;
  assert!(rescan_errs.is_empty(), "unexpected rescan errors: {rescan_errs:?}");
  assert_eq!(tpl_html(&svc, abs_page.to_str().unwrap()), "<p>page-v2</p>");
  assert!(svc.get_by_path("page.cordis").is_none(), "rescan must not insert relative key when canonical absolute key is tracked");
  assert!(svc.get_by_path(abs_card.to_str().unwrap()).is_some());

  // Directory recovery (evict + restore_evicted_templates) must also restore canonical absolute keys.
  wr(&card_path, "<p>card-v2</p>");
  let (_, rec_errs) = hmr.reload_template_paths(&[(sub_dir.clone(), cordis_fs::WatchEventKind::CreateDir)]).await;
  assert!(rec_errs.is_empty(), "unexpected recovery errors: {rec_errs:?}");
  assert_eq!(tpl_html(&svc, abs_card.to_str().unwrap()), "<p>card-v2</p>");
  assert!(svc.get_by_path("sub/card.cordis").is_none(), "dir recovery must not insert relative key when canonical absolute key is tracked");

  watcher.dispose();
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template"))]
struct FailOnceWatchFixture {
  provider: Arc<dyn FsProvider>,
  calls: Arc<std::sync::atomic::AtomicUsize>,
  watchers: Arc<std::sync::Mutex<Vec<Arc<cordis_fs::Watcher>>>>,
}

#[cfg(all(feature = "hmr", feature = "template"))]
fn fail_once_watch_fs(error_message: &'static str) -> FailOnceWatchFixture {
  let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let watchers = Arc::new(std::sync::Mutex::new(Vec::new()));
  let (calls_c, watchers_c) = (Arc::clone(&calls), Arc::clone(&watchers));
  let provider: Arc<dyn FsProvider> = Arc::new(crate::common::HookFsProvider::watch_only(move |w| {
    let n = calls_c.fetch_add(1, Ordering::SeqCst);
    watchers_c.lock().unwrap().push(Arc::clone(w));
    if n == 0 {
      w.emit_error(cordis_fs::FsError::new(cordis_fs::FsErrorCode::Unknown, Some(w.url().clone()), error_message));
    } else {
      w.emit_ready();
    }
    Ok(Box::new(|| {}))
  }));
  FailOnceWatchFixture { provider, calls, watchers }
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn watch_dir_async_failure_leaves_no_stale_state_and_allows_retry() {
  let dir = TestProject::new("hmr-watch-async-fail-retry");
  let url = Url::from_directory_path(dir.path()).unwrap();

  // 1. Failed watch_dir_async leaves active_watchers empty, disposes the failed watcher,
  //    attaches zero template watchers, and allows a direct retry on the same directory.
  let FailOnceWatchFixture { provider, watchers, .. } = fail_once_watch_fs("simulated startup failure");
  let fs = Fs::new();
  let _mount = fs.mount("file:", provider).unwrap();

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  ctx.provide::<TemplateService>(Arc::clone(&tpl_svc)).unwrap();
  let hmr = WasmHmr::with_defaults(ctx, test_loader());

  let err = match hmr.watch_dir_async(&fs, url.clone()).await {
    Err(err) => err,
    Ok(_) => panic!("first watch_dir_async must fail"),
  };
  assert!(matches!(err, HmrError::Fs(_)), "expected HmrError::Fs, got {err:?}");
  assert!(hmr.active_watchers().is_empty(), "failed watch_dir_async must not register stale watcher");
  {
    let ws = watchers.lock().unwrap();
    assert_eq!(ws.len(), 1);
    assert!(ws[0].is_closed(), "failed watcher must be disposed");
  }

  // Retry on the exact same directory must succeed.
  let retry_watcher = hmr.watch_dir_async(&fs, url.clone()).await.expect("retry watch_dir_async must succeed");
  assert_eq!(hmr.active_watchers().len(), 1);
  assert!(!retry_watcher.is_closed());
  hmr.dispose();

  // 2. Failed watch_dir_async keeps is_dir_watched false and leaves watch_fs unset so
  //    ensure_template_root_watched falls back to LocalFs without reusing the failed provider.
  let FailOnceWatchFixture { provider: provider2, calls: calls2, .. } = fail_once_watch_fs("simulated startup failure");
  let fs2 = Fs::new();
  let _mount2 = fs2.mount("file:", provider2).unwrap();
  let hmr2 = WasmHmr::with_defaults(Context::new(), test_loader());

  let Err(watch_err) = hmr2.watch_dir_async(&fs2, url.clone()).await else { panic!("expected simulated startup failure") };
  assert!(watch_err.to_string().contains("simulated startup failure"), "unexpected watch_dir_async error: {watch_err}");
  assert!(hmr2.active_watchers().is_empty());

  let registry = TemplateServiceRegistry::new();
  hmr2.bind_template_registry(&registry);
  let svc2 = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let _reg_id = registry.register_with_root(Arc::clone(&svc2), Some(dir.path().to_path_buf()));

  let ready = hmr2.wait_watchers_ready().await;
  assert_eq!(ready.len(), 1, "ensure_template_root_watched must not be blocked by failed watch_dir_async");
  assert_eq!(hmr2.active_watchers().len(), 1, "ensure_template_root_watched must not be blocked by failed watch_dir_async");
  assert_eq!(calls2.load(Ordering::SeqCst), 1, "failed watch_dir_async must not persist failing watch_fs");
  hmr2.dispose();

  // 3. Failed watch_dir_async on a parent dir does not block retrying on a subdirectory
  //    and delivering live reload events once a subsequent watch_dir_async succeeds.
  let sub_dir = dir.create_dir("sub");
  let css_path = sub_dir.join("retry.css");
  wr(&css_path, "body { color: black; }");
  let FailOnceWatchFixture { provider: provider3, .. } = fail_once_watch_fs("simulated startup failure");
  let fail_fs = Fs::new();
  let _fail_mount = fail_fs.mount("file:", provider3).unwrap();
  let hmr3 = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });

  assert!(matches!(hmr3.watch_dir_async(&fail_fs, url).await, Err(HmrError::Fs(_))));
  assert!(hmr3.active_watchers().is_empty());

  let mut rx = hmr3.subscribe();
  let (_local_fs, _live_watcher) = watch_ready(&hmr3, &sub_dir).await;
  assert_eq!(hmr3.active_watchers().len(), 1);
  wr(&css_path, "body { color: blue; }");
  let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::CssUpdated { .. })).await;
  assert!(matches!(ev, ReloadEvent::CssUpdated { ref href, .. } if href == "/retry.css"), "got: {ev:?}");
  hmr3.dispose();
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn watch_dir_async_cancellation_disposes_pending_watcher() {
  use cordis_fs::Watcher;
  use std::future::Future;
  use std::sync::Mutex as StdMutex;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::task::Poll;

  let dir = TestProject::new("hmr-watch-async-cancel");
  let url = Url::from_directory_path(dir.path()).unwrap();
  let watch_called = Arc::new(AtomicBool::new(false));
  let watcher = Arc::new(StdMutex::new(None::<Arc<Watcher>>));
  let (called_c, watcher_c) = (Arc::clone(&watch_called), Arc::clone(&watcher));
  let provider: Arc<dyn FsProvider> = Arc::new(crate::common::HookFsProvider::watch_only(move |w| {
    *watcher_c.lock().unwrap() = Some(Arc::clone(w));
    called_c.store(true, Ordering::Release);
    Ok(Box::new(|| {}))
  }));
  let fs = Fs::new();
  let _mount = fs.mount("file:", provider).unwrap();

  let hmr = WasmHmr::with_defaults(Context::new(), test_loader());
  {
    let watch_fut = hmr.watch_dir_async(&fs, url);
    tokio::pin!(watch_fut);
    std::future::poll_fn(|cx| {
      let called_before_poll = watch_called.load(Ordering::Acquire);
      match watch_fut.as_mut().poll(cx) {
        Poll::Ready(_) => panic!("watch_dir_async should stay pending until ready"),
        Poll::Pending if called_before_poll => Poll::Ready(()),
        Poll::Pending => Poll::Pending,
      }
    })
    .await;
    // Dropping `watch_fut` here cancels it while awaiting `wait_ready()`.
  }

  let pending = watcher.lock().unwrap().clone().expect("provider watch should have been invoked");
  assert!(pending.is_closed(), "dropping watch_dir_async future must dispose the pending watcher");
  #[cfg(feature = "template")]
  assert!(hmr.active_watchers().is_empty(), "cancelled watch_dir_async must not leave stale watcher state");
  hmr.dispose();
}

#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(wait_watchers_ready_awaits_local_fs_template_watchers_and_prunes_failed_registrations, async {
  // 1. Real LocalFs: bind_template_registry starts a synchronous watcher for a pre-registered root;
  //    wait_watchers_ready awaits OS readiness so an immediate write reloads both the root and
  //    a child fiber's isolated TemplateService attached to the already-watched root.
  let dir = TestProject::new("hmr-wait-watchers-ready").with_file("root/hello.cordis", "<p>root-v1</p>").with_file("root/child.cordis", "<p>child-v1</p>");
  let root_dir = dir.join("root");

  let ctx = Context::new();
  let root_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  root_svc.register_template("hello.cordis", "<p>root-v1</p>").unwrap();

  let child_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  child_svc.register_template("child.cordis", "<p>child-v1</p>").unwrap();
  let child_svc_ref = Arc::clone(&child_svc);
  let child_fiber = ctx
    .isolate::<TemplateService>(None)
    .use_component(Component::new(move |c: Context| Ok(EffectOutput::children(vec![c.provide(Arc::clone(&child_svc_ref))?]))).with_provide([TEMPLATE_SERVICE_NAME]))
    .unwrap();
  assert_eq!(child_fiber.settle().await, FiberSnapshot::Active);

  let registry = TemplateServiceRegistry::new();
  let _reg_id = registry.register_with_root(Arc::clone(&root_svc), Some(root_dir.clone()));

  let hmr = WasmHmr::new(ctx, test_loader(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let mut rx = hmr.subscribe();
  hmr.bind_template_registry(&registry);

  let ready = hmr.wait_watchers_ready().await;
  assert_eq!(ready.len(), 1, "registry root watcher must become ready");
  assert!(ready[0].is_ready(), "returned watcher must be OS-ready");
  assert_eq!(hmr.attach_child_template_watchers(&ready[0], [child_fiber]), 1, "child fiber template watcher must attach to pre-watched root");

  wr(root_dir.join("hello.cordis"), "<p>root-v2</p>");
  let _ = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(tpl_html(&root_svc, "hello.cordis"), "<p>root-v2</p>");

  wr(root_dir.join("child.cordis"), "<p>child-v2</p>");
  let _ = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::FullReload { .. })).await;
  assert_eq!(tpl_html(&child_svc, "child.cordis"), "<p>child-v2</p>");
  hmr.dispose();

  // 2. Failed watch_dir_async disposes the failed watcher and leaves active_watchers empty so retry succeeds.
  let FailOnceWatchFixture { provider, watchers, .. } = fail_once_watch_fs("simulated async watch failure");
  let fs = Fs::new();
  let _mount = fs.mount("file:", provider).unwrap();
  let hmr2 = WasmHmr::with_defaults(Context::new(), test_loader());
  let url = Url::from_directory_path(&root_dir).unwrap();

  let err = match hmr2.watch_dir_async(&fs, url.clone()).await {
    Err(e) => e,
    Ok(_) => panic!("first watch_dir_async must fail"),
  };
  assert!(matches!(err, HmrError::Fs(_)), "expected HmrError::Fs, got: {err:?}");
  assert!(hmr2.active_watchers().is_empty(), "failed watcher must not remain in active_watchers");
  let ready2 = hmr2.wait_watchers_ready().await;
  assert!(ready2.is_empty(), "failed watcher must not be returned as ready");
  assert!(watchers.lock().unwrap()[0].is_closed(), "failed watcher must be disposed");

  let retried = hmr2.watch_dir_async(&fs, url).await.expect("retry after failed watcher must succeed");
  assert!(retried.is_ready());
  assert_eq!(hmr2.active_watchers().len(), 1);
  hmr2.dispose();
});

#[cfg(feature = "hmr")]
#[test]
fn sidecar_manifest_wasm_name_handles_non_ascii_without_panicking() {
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("🦀.postcard"), None);
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("ééééééééé"), None);
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("🦀"), None);
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name(""), None);
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("日本語.manifest.postcard"), Some("日本語.wasm".into()));
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("αβγ.wasm.postcard"), Some("αβγ.wasm".into()));
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("🦀.WASM.POSTCARD"), Some("🦀.WASM".into()));
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("🦀.MANIFEST.POSTCARD"), Some("🦀.wasm".into()));
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name("plugin.manifest.json"), None);
  assert_eq!(WasmHmr::sidecar_manifest_wasm_name(".manifest.postcard"), None);
}

#[cfg(feature = "hmr")]
#[test]
fn hmr_encode_sse_matches_exact_json_wire_format_for_all_variants() {
  use cordis_cli::HmrEventEnvelope;

  let cases: Vec<(HmrEventEnvelope, serde_json::Value)> = vec![
    (
      HmrEventEnvelope { seq: 1, timestamp_ms: 1001, event: ReloadEvent::Connected { latest_seq: 42 } },
      serde_json::json!({ "seq": 1, "timestamp_ms": 1001, "type": "connected", "event": { "latest_seq": 42 } }),
    ),
    (
      HmrEventEnvelope { seq: 2, timestamp_ms: 1002, event: ReloadEvent::FullReload { reason: "lagged 3 \"quoted\"\nline".into() } },
      serde_json::json!({ "seq": 2, "timestamp_ms": 1002, "type": "full-reload", "event": { "reason": "lagged 3 \"quoted\"\nline" } }),
    ),
    (
      HmrEventEnvelope { seq: 3, timestamp_ms: 1003, event: ReloadEvent::Reloaded { path: "/app/a.wasm".into(), plugin_name: "alpha".into(), replaced_fibers: 2 } },
      serde_json::json!({
        "seq": 3,
        "timestamp_ms": 1003,
        "type": "reloaded",
        "event": { "path": "/app/a.wasm", "plugin_name": "alpha", "replaced_fibers": 2 }
      }),
    ),
    (
      HmrEventEnvelope {
        seq: 4,
        timestamp_ms: 1004,
        event: ReloadEvent::Failed {
          path: "/app/b.wasm".into(),
          error: ReloadError { phase: ReloadErrorPhase::SettleRollback, plugin_name: "beta".into(), path: "/app/b.wasm".into(), message: "boom".into(), fiber_ids: vec![7, 9] },
        },
      },
      serde_json::json!({
        "seq": 4,
        "timestamp_ms": 1004,
        "type": "failed",
        "event": {
          "path": "/app/b.wasm",
          "error": {
            "phase": "settle_rollback",
            "plugin_name": "beta",
            "path": "/app/b.wasm",
            "message": "boom",
            "fiber_ids": [7, 9]
          }
        }
      }),
    ),
    (
      HmrEventEnvelope { seq: 5, timestamp_ms: 1005, event: ReloadEvent::Skipped { path: "/app/c.wasm".into(), reason: "unchanged".into() } },
      serde_json::json!({ "seq": 5, "timestamp_ms": 1005, "type": "skipped", "event": { "path": "/app/c.wasm", "reason": "unchanged" } }),
    ),
    (
      HmrEventEnvelope { seq: 6, timestamp_ms: 1006, event: ReloadEvent::Custom { event: "tpl:reload".into(), payload: "/index.cordis".into() } },
      serde_json::json!({ "seq": 6, "timestamp_ms": 1006, "type": "custom", "event": { "event": "tpl:reload", "payload": "/index.cordis" } }),
    ),
    (
      HmrEventEnvelope { seq: 7, timestamp_ms: 1007, event: ReloadEvent::CssUpdated { path: "/app/main.css".into(), href: "/main.css".into(), timestamp_ms: 9999 } },
      serde_json::json!({
        "seq": 7,
        "timestamp_ms": 1007,
        "type": "css-update",
        "event": { "path": "/app/main.css", "href": "/main.css", "timestamp_ms": 9999 }
      }),
    ),
  ];

  for (env, expected) in cases {
    let raw = String::from_utf8(HmrHttpControl::encode_sse(&env).unwrap().into_bytes().to_vec()).unwrap();
    let expected_prefix = format!("id: {}\nevent: {}\ndata: ", env.seq, env.event.event_type());
    assert!(raw.starts_with(&expected_prefix), "unexpected SSE header: {raw:?}");
    assert!(raw.ends_with("\n\n"), "SSE frame must end with blank line: {raw:?}");
    let json_str = &raw[expected_prefix.len()..raw.len() - 2];
    let parsed: serde_json::Value = serde_json::from_str(json_str).expect("valid SSE JSON payload");
    assert_eq!(parsed, expected, "SSE payload wire mismatch for {}", env.event.event_type());
  }
}

#[cfg(all(unix, feature = "hmr", feature = "template"))]
crate::common::mt_test!(hmr_template_watcher_recovers_symlinked_and_later_created_roots, async {
  use std::os::unix::fs::symlink;

  async fn wait_template_reload(rx: &mut tokio::sync::broadcast::Receiver<cordis_cli::HmrEventEnvelope>) -> bool {
    tokio::time::timeout(Duration::from_secs(5), async {
      while let Ok(env) = rx.recv().await {
        if let ReloadEvent::FullReload { reason } = env.event
          && reason.contains("template")
        {
          return true;
        }
      }
      false
    })
    .await
    .unwrap_or(false)
  }

  // 1. Symlinked template root: cache bound through a symlinked directory reloads templates cleanly.
  let dir = TestProject::new("hmr-symlink-late-root");
  let real_tpls = dir.create_dir("real_tpls");
  let link_tpls = dir.join("tpl_link");
  symlink(&real_tpls, &link_tpls).unwrap();
  let page = real_tpls.join("page.cordis");
  wr(&page, "<p>v1</p>");

  let (ctx, loader, (fs, _m)) = (Context::new(), crate::common::allow_unsigned_wasm_loader(), dir.local_fs());
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(20), ..Default::default() });
  let mut rx = hmr.subscribe();
  let reg = cordis_cli::TemplateServiceRegistry::new();
  hmr.bind_template_registry(&reg);

  let svc = Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()));
  let _reg_id = reg.register_with_root(Arc::clone(&svc), Some(link_tpls.clone()));
  let _watcher = hmr.watch_dir_async(&fs, dir.url()).await.unwrap();

  // Modify template under real target and verify cache picks up v2 via the symlinked root.
  wr(&page, "<p>v2</p>");
  assert!(wait_template_reload(&mut rx).await, "expected HMR template reload event for symlinked root");
  assert_eq!(svc.render("page.cordis", &HashMap::new()).unwrap().html, "<p>v2</p>");

  // 2. Later-created root: register service before its root directory exists, then create the dir and write a template.
  let late_root = dir.join("late_tpls");
  let late_svc = Arc::new(cordis_template::TemplateService::with_config(cordis_template::TemplateConfig::default()));
  let _late_id = reg.register_with_root(Arc::clone(&late_svc), Some(late_root.clone()));

  std::fs::create_dir_all(&late_root).unwrap();
  let late_page = late_root.join("hello.cordis");
  wr(&late_page, "<p>late-v1</p>");
  let _late_watcher = hmr.watch_dir_async(&fs, Url::from_directory_path(&late_root).unwrap()).await.unwrap();
  wr(&late_page, "<p>late-v2</p>");
  assert!(wait_template_reload(&mut rx).await, "expected HMR template reload event for later-created root");
  assert_eq!(late_svc.render("hello.cordis", &HashMap::new()).unwrap().html, "<p>late-v2</p>");

  hmr.dispose();
});

#[cfg(feature = "hmr")]
#[test]
fn hmr_reload_response_postcard_wire_roundtrip_all_variants() {
  let resp = HmrReloadResponse {
    results: vec![
      ReloadEvent::Connected { latest_seq: 42 },
      ReloadEvent::FullReload { reason: "config changed".into() },
      ReloadEvent::Reloaded { path: "/app/a.wasm".into(), plugin_name: "alpha".into(), replaced_fibers: 2 },
      ReloadEvent::Failed {
        path: "/app/b.wasm".into(),
        error: ReloadError { phase: ReloadErrorPhase::SettleRollback, plugin_name: "beta".into(), path: "/app/b.wasm".into(), message: "boom".into(), fiber_ids: vec![7, 9] },
      },
      ReloadEvent::Skipped { path: "/app/c.wasm".into(), reason: "unchanged".into() },
      ReloadEvent::Custom { event: "tpl:reload".into(), payload: "/index.cordis".into() },
      ReloadEvent::CssUpdated { path: "/app/main.css".into(), href: "/main.css".into(), timestamp_ms: 9999 },
    ],
  };
  let bytes = encode_postcard(&resp).expect("encode HmrReloadResponse");
  // First byte is Vec length varint (7), second byte is first variant discriminant (0 = Connected).
  assert_eq!(bytes[0], 7);
  assert_eq!(bytes[1], 0);
  let decoded: HmrReloadResponse = decode_postcard(&bytes).expect("decode HmrReloadResponse");
  assert_eq!(decoded, resp);
  assert_eq!(encode_postcard(&decoded).expect("re-encode"), bytes);
}

#[cfg(all(unix, feature = "hmr"))]
crate::common::mt_test!(hmr_with_entry_non_canonical_and_symlink_reloads, async {
  let dir = TestProject::new("hmr-canon-offload");
  let real_dir = dir.create_dir("real");
  let watch_dir = dir.create_dir("watched");

  // 1. with_entry non-canonical lookups (symlink + dot segment + missing path).
  let real_wasm = real_dir.join("alpha.wasm");
  let man_v1 = WasmPluginManifest::new("alpha");
  write_wasm_atomic(&real_wasm, &v_bytes("1.0.0", 1, b"init"));
  let link_wasm = watch_dir.join("alpha.wasm");
  symlink(&real_wasm, &link_wasm).unwrap();

  let (ctx, loader, (fs, _m)) = (Context::new(), test_loader(), dir.local_fs());
  let obs = WasmPluginObserver::new();
  let comp = load_comp(&loader, &real_wasm, &man_v1, Some(obs.clone())).await;
  mount_comp(&ctx, comp.clone()).await;

  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(25), ..Default::default() });
  let canon_key = hmr.register(&real_wasm, comp, man_v1.clone(), Some(obs)).unwrap();

  let dot_wasm = real_dir.join(".").join("alpha.wasm");
  for lookup in [&canon_key, &link_wasm, &dot_wasm] {
    assert!(hmr.get_component(lookup).is_some(), "get_component failed for {}", lookup.display());
    assert_eq!(hmr.component_generation(lookup), Some(1), "generation failed for {}", lookup.display());
    assert_eq!(hmr.manifest(lookup).as_deref(), Some(&man_v1), "manifest failed for {}", lookup.display());
    assert!(hmr.latest_observer(lookup).is_some(), "observer failed for {}", lookup.display());
  }
  assert!(hmr.get_component(real_dir.join("missing.wasm")).is_none());

  // 2. Watch watched/ dir containing symlinked .wasm, .wasm.sig, manifest .postcard, and .css files.
  let mut rx = hmr.subscribe();
  let _w = hmr.watch_dir_async(&fs, Url::from_directory_path(&watch_dir).unwrap()).await.unwrap();

  // 2a. Symlinked .wasm update triggers Reloaded.
  write_wasm_atomic(&real_wasm, &v_bytes("1.0.1", 2, b"init"));
  let tmp_link = watch_dir.join("alpha.wasm.new");
  symlink(&real_wasm, &tmp_link).unwrap();
  std::fs::rename(&tmp_link, &link_wasm).unwrap();
  let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "alpha"), "got: {ev:?}");
  assert_eq!(hmr.component_generation(&link_wasm), Some(2));

  // 2b. Symlinked manifest .postcard update triggers reload (manifest name changes to alpha-v2).
  let real_manifest = real_dir.join("alpha.wasm.postcard");
  let man_v2 = WasmPluginManifest::new("alpha-v2");
  wr(&real_manifest, encode_postcard(&man_v2).unwrap());
  let link_manifest = watch_dir.join("alpha.wasm.postcard");
  symlink(&real_manifest, &link_manifest).unwrap();
  let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { plugin_name, .. } if plugin_name == "alpha-v2")).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { ref plugin_name, .. } if plugin_name == "alpha-v2"), "got: {ev:?}");

  // 2c. Symlinked .wasm.sig update triggers reload attempt (strict loader verifies signature).
  let kp = MlDsa65Keypair::generate().unwrap();
  let strict = strict_wasm_loader(&[kp.public_key()]);
  let signed_real = real_dir.join("signed.wasm");
  let signed_man = WasmPluginManifest::new("signed");
  let _ = write_signed_wasm(&kp, &signed_real, &v_bytes("1.0.0", 1, b"init"), Some("signed"));
  let signed_comp = load_comp(&strict, &signed_real, &signed_man, None).await;
  mount_comp(&ctx, signed_comp.clone()).await;
  let strict_hmr = WasmHmr::new(ctx.clone(), strict, HmrConfig { debounce: Duration::from_millis(25), ..Default::default() });
  strict_hmr.register(&signed_real, signed_comp, signed_man, None).unwrap();
  let mut strict_rx = strict_hmr.subscribe();
  let _sw = strict_hmr.watch_dir_async(&fs, Url::from_directory_path(&watch_dir).unwrap()).await.unwrap();
  let link_signed_wasm = watch_dir.join("signed.wasm");
  symlink(&signed_real, &link_signed_wasm).unwrap();
  let _ = next_hmr_event(&mut strict_rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. })).await;
  // Re-sign v2 and expose updated .wasm.sig via symlink in watched/.
  let _ = write_signed_wasm(&kp, &signed_real, &v_bytes("2.0.0", 2, b"init"), Some("signed"));
  let real_sig = real_dir.join("signed.wasm.sig");
  let link_sig = watch_dir.join("signed.wasm.sig");
  symlink(&real_sig, &link_sig).unwrap();
  let sig_ev = next_hmr_event(&mut strict_rx, |e| matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(sig_ev, ReloadEvent::Reloaded { ref plugin_name, .. } if plugin_name == "signed"), "got: {sig_ev:?}");
  strict_hmr.dispose();

  // 2d. Symlinked .css -> non-CSS is dropped, and symlinked .css -> real .css emits CssUpdated with canonical path.
  let non_css = real_dir.join("note.txt");
  wr(&non_css, "plain text");
  let bad_css_link = watch_dir.join("fake.css");
  symlink(&non_css, &bad_css_link).unwrap();

  let real_css = watch_dir.join("theme.css");
  wr(&real_css, "body { color: red; }");
  let alias_css = watch_dir.join("theme-alias.css");
  symlink(&real_css, &alias_css).unwrap();
  let canon_css = std::fs::canonicalize(&real_css).unwrap().to_string_lossy().into_owned();

  let css_ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::CssUpdated { .. })).await;
  assert!(
    matches!(css_ev, ReloadEvent::CssUpdated { ref path, ref href, .. } if path == &canon_css && href == "/theme.css"),
    "expected canonical theme.css update (and fake.css dropped), got: {css_ev:?}"
  );

  // Ensure no CssUpdated event was emitted for note.txt / fake.css.
  let stray = tokio::time::timeout(Duration::from_millis(120), async {
    while let Ok(env) = rx.recv().await {
      if let ReloadEvent::CssUpdated { path, .. } = env.event
        && (path.ends_with("note.txt") || path.ends_with("fake.css"))
      {
        return Some(path);
      }
    }
    None
  })
  .await
  .unwrap_or(None);
  assert!(stray.is_none(), "symlinked .css pointing to non-CSS must be dropped, got: {stray:?}");

  hmr.dispose();
});

#[cfg(all(feature = "hmr", feature = "template"))]
#[test]
fn hmr_template_cache_registration_sync_fallback_without_tokio_runtime() {
  let dir = TestProject::new("hmr-tpl-sync-fallback");
  let tpl_root = dir.create_dir("tpls");
  wr(tpl_root.join("index.cordis"), "<p>sync-v1</p>");

  let (ctx, loader) = (Context::new(), test_loader());
  let hmr = WasmHmr::new(ctx, loader, HmrConfig::default());
  let reg = TemplateServiceRegistry::new();
  hmr.bind_template_registry(&reg);

  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template("index.cordis", "<p>sync-v1</p>").unwrap();
  let _id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root.clone()));

  // Without an active Tokio runtime, sync fallback completes without panicking and without spawning watchers.
  assert!(hmr.active_watchers().is_empty());

  // Entering a runtime afterwards and rescanning picks up disk edits via the tracked cache.
  wr(tpl_root.join("index.cordis"), "<p>sync-v2</p>");
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let errs = rt.block_on(hmr.rescan_all_template_caches());
  assert!(errs.is_empty(), "unexpected rescan errors: {errs:?}");
  assert_eq!(tpl_html(&svc, "index.cordis"), "<p>sync-v2</p>");
  hmr.dispose();
}

#[cfg(feature = "hmr")]
#[test]
fn hmr_local_fs_watch_dir_async_delivers_events() {
  use cordis_fs::{Fs, LocalFs};
  use url::Url;

  // Real LocalFs with watch_dir_async registers and delivers CSS change events inside Tokio.
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
  rt.block_on(async {
    let dir = TestProject::new("hmr-localfs-watch-async");
    let css_dir = dir.create_dir("styles");
    let css_file = css_dir.join("app.css");
    wr(&css_file, "body { color: red; }");

    let fs = Fs::new();
    let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
    let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(20), max_wait: Duration::from_millis(80), ..HmrConfig::default() });
    let mut rx = hmr.subscribe();
    let url = Url::from_directory_path(&css_dir).unwrap();
    let watcher = hmr.watch_dir_async(&fs, url).await.expect("watch_dir_async on LocalFs must succeed");
    assert!(watcher.is_ready(), "watcher returned by watch_dir_async must be ready");

    wr(&css_file, "body { color: blue; }");
    let ev = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::CssUpdated { .. })).await;
    assert!(matches!(ev, ReloadEvent::CssUpdated { ref href, .. } if href == "/app.css"), "expected CssUpdated for /app.css, got: {ev:?}");
    hmr.dispose();
  });
}

#[cfg(all(feature = "hmr", feature = "template"))]
#[tokio::test]
async fn hmr_concurrent_template_task_drain_and_dispose_while_draining() {
  let dir = TestProject::new("hmr-concurrent-tpl-drain");
  let tpl_root = dir.create_dir("tpls");
  let tpl_path = tpl_root.join("page.cordis");
  wr(&tpl_path, "<p>v1</p>");

  let hmr = WasmHmr::new(Context::new(), test_loader(), HmrConfig { debounce: Duration::from_millis(20), max_wait: Duration::from_millis(80), ..HmrConfig::default() });
  let reg = TemplateServiceRegistry::new();
  hmr.bind_template_registry(&reg);

  let svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc.register_template("page.cordis", "<p>v1</p>").unwrap();
  let _id = reg.register_with_root(Arc::clone(&svc), Some(tpl_root.clone()));

  // Update disk immediately and fire concurrent drainers (wait_watchers_ready, reload_template_paths, rescan_all_template_caches).
  wr(&tpl_path, "<p>v2</p>");
  let evs = vec![(tpl_path.clone(), cordis_fs::WatchEventKind::Modify)];
  let (ready, (_touched, reload_errs), rescan_errs) = tokio::join!(hmr.wait_watchers_ready(), hmr.reload_template_paths(&evs), hmr.rescan_all_template_caches());
  assert!(!ready.is_empty(), "all concurrent callers must observe ready watcher after drain");
  assert!(reload_errs.is_empty(), "unexpected reload_template_paths errors: {reload_errs:?}");
  assert!(rescan_errs.is_empty(), "unexpected rescan_all_template_caches errors: {rescan_errs:?}");
  assert_eq!(tpl_html(&svc, "page.cordis"), "<p>v2</p>");
  hmr.dispose();

  // Dispose while drain is in flight must abort pending template tasks and release waiting drainers cleanly (never hang).
  let hmr2 = WasmHmr::new(Context::new(), test_loader(), HmrConfig::default());
  let reg2 = TemplateServiceRegistry::new();
  hmr2.bind_template_registry(&reg2);
  let svc2 = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  svc2.register_template("page.cordis", "<p>v2</p>").unwrap();
  let _id2 = reg2.register_with_root(Arc::clone(&svc2), Some(tpl_root.clone()));

  let hmr2_drain = hmr2.clone();
  let drain_fut = tokio::spawn(async move { hmr2_drain.wait_watchers_ready().await });
  hmr2.dispose();
  let drained = tokio::time::timeout(Duration::from_secs(5), drain_fut).await.expect("drain must not hang after dispose").expect("drain task must not panic");
  assert!(drained.iter().all(|w| w.is_closed()) || drained.is_empty());
}

#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_reload_resolves_sidecar_first_and_bounds_wasm_read_to_effective_limit, async {
  let dir = TestProject::new("hmr-sidecar-first-limit");
  let wasm_path = dir.path().join("bounded.wasm");
  let wasm_v1 = v_bytes("v1", 1, b"e1");
  wr(&wasm_path, &wasm_v1);

  // Configure a strict max_wasm_module_bytes limit well below MAX_WASM_FILE_BYTES (64 MiB).
  let strict_limit = wasm_v1.len();
  let loader = WasmPluginLoader::new(WasmResourceLimits { max_wasm_module_bytes: strict_limit, ..Default::default() })
    .unwrap()
    .with_trust_policy(cordis_package_wasm::WasmTrustPolicy::AllowUnsigned)
    .with_module_root(dir.path());
  let initial_man = WasmPluginManifest::new("bounded");
  let comp = load_comp(&loader, &wasm_path, &initial_man, None).await;
  let hmr = WasmHmr::new(Context::new(), loader.clone(), HmrConfig::default());
  hmr.register(&wasm_path, comp, initial_man, None).unwrap();

  // 1. Corrupt sidecar manifest must be rejected BEFORE opening/reading an oversized .wasm file.
  let sidecar_path = dir.path().join("bounded.wasm.postcard");
  wr(&sidecar_path, b"not-valid-postcard");
  let f = std::fs::File::create(&wasm_path).unwrap();
  f.set_len(128 * 1024 * 1024).unwrap();
  drop(f);
  let bad_sidecar_ev = hmr.reload_path(&wasm_path).await;
  assert!(
    matches!(
      bad_sidecar_ev,
      ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. }
        if message.contains("sidecar") || message.contains("postcard")
    ),
    "expected sidecar decode error before wasm read, got: {bad_sidecar_ev:?}"
  );

  // 2. With a valid sidecar, oversized sparse .wasm files (both < 64 MiB and > 64 MiB) must be
  // rejected against the strict effective limit without buffering beyond strict_limit.
  let valid_man = WasmPluginManifest::new("bounded");
  wr(&sidecar_path, cordis_package_wasm::encode_postcard(&valid_man).unwrap());
  for oversized_bytes in [16 * 1024 * 1024u64, 128 * 1024 * 1024u64] {
    let f = std::fs::File::create(&wasm_path).unwrap();
    f.set_len(oversized_bytes).unwrap();
    drop(f);
    let ev = hmr.reload_path(&wasm_path).await;
    assert!(
      matches!(
        ev,
        ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. }
          if (message.contains("exceeds maximum") || message.contains("too large")) && message.contains(&strict_limit.to_string())
      ),
      "expected FileTooLarge against strict effective limit {strict_limit} for {oversized_bytes}-byte sparse wasm, got: {ev:?}"
    );
  }
  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(merge_component_inject_preserves_optional_deps_and_metadata_across_declarative_load_and_hmr_reload, async {
  use cordis_core::{Component, EffectOutput, Inject};
  use cordis_fs::{Fs, FsIntercept, FsProvider, LocalFs};
  use std::sync::Mutex;

  // 1. Declarative loading via Include::start: component's optional dependency must NOT be promoted
  // to required, and its Fs metadata must survive merging with declarative `inject`.
  let ws = TestProject::new("merge-inject-decl");
  let allowed_dir = ws.create_dir("allowed");
  ws.write_file("allowed/ok.txt", "ok");
  ws.write_file("cordis.yml", "- id: probe\n  name: meta-probe\n  inject:\n    - decl:req\n");

  let observed = Arc::new(Mutex::new(None::<(bool, bool)>));
  let obs_clone = Arc::clone(&observed);
  let base_url = Url::from_directory_path(&allowed_dir).unwrap();
  let comp_inject = Inject::empty().optional_name("opt:absent").require_meta::<Fs>(FsIntercept::unrestricted().with_base_url(base_url.clone()));
  let probe_comp = Component::with_config::<ConfigValue, _>(move |c, _| {
    let opt_present = c.get_named::<u32>("opt:absent").is_some();
    let fs_scoped = c.get_service::<Fs>().is_some_and(|sfs| sfs.resolve_intercept().base_url() == Some(&base_url));
    *obs_clone.lock().unwrap() = Some((opt_present, fs_scoped));
    Ok(EffectOutput::None)
  })
  .with_inject(comp_inject);

  let comps = ComponentMap::new();
  comps.register("meta-probe", probe_comp);
  let ctx = Context::new();
  let host_fs = Arc::new(Fs::new());
  let _hm = host_fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let (_pfs, _preq) = (ctx.provide(Arc::clone(&host_fs)).unwrap(), ctx.provide_named("decl:req", Arc::new(1u32)).unwrap());
  let (cfg_fs, _m) = ws.local_fs();
  let inc = Include::start(ctx.clone(), cfg_fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, comps).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(*observed.lock().unwrap(), Some((false, true)), "optional dep must stay optional and Fs metadata must be preserved across declarative load");
  inc.dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();

  // 2. HMR reload: optional dependencies on the registered component and reload_context.decl_inject
  // must remain optional after reload, and fiber must settle Active even when optional services are absent.
  let hmr_dir = TestProject::new("merge-inject-hmr");
  let wasm_path = hmr_dir.path().join("opt_plugin.wasm");
  let (wasm_v1, wasm_v2) = (v_bytes("v1", 1, b"e1"), v_bytes("v2", 2, b"e2"));
  wr(&wasm_path, &wasm_v1);
  let loader = test_loader();
  let man = WasmPluginManifest::new("opt_plugin");
  let obs = WasmPluginObserver::new();
  let base_comp = load_comp(&loader, &wasm_path, &man, Some(obs.clone())).await;
  let comp_with_opt = base_comp.with_inject(Inject::empty().optional_name("opt:hmr-absent").with_named_meta("meta:hmr", "preserved".to_owned()));

  let hmr_ctx = Context::new();
  let _pmeta = hmr_ctx.provide_named("meta:hmr", Arc::new(7u32)).unwrap();
  let hmr = WasmHmr::new(hmr_ctx.clone(), loader.clone(), HmrConfig::default());
  hmr.register(&wasm_path, comp_with_opt.clone(), man, Some(obs)).unwrap();
  mount_comp(&hmr_ctx, comp_with_opt).await;

  wr(&wasm_path, &wasm_v2);
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "HMR reload must keep optional deps optional and settle active, got: {ev:?}");
  let reloaded = hmr.get_component(&wasm_path).unwrap();
  assert!(reloaded.inject_deps().iter().any(|(k, req)| k == "opt:hmr-absent" && !req), "opt:hmr-absent must remain optional after HMR reload");
  assert!(reloaded.inject_deps().iter().any(|(k, req)| k == "meta:hmr" && req), "meta:hmr must remain required after HMR reload");
  hmr.dispose();
  hmr_ctx.fiber().dispose().await.unwrap();
});

#[cfg(all(feature = "hmr", feature = "server", feature = "template", feature = "builder"))]
crate::common::mt_test!(dev_server_injects_hmr_client_script_and_streams_template_reload_events, async {
  use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

  async fn raw_http_get(port: u16, path: &str, extra_headers: &str) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{extra_headers}\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    (status, head.to_owned(), body.to_owned())
  }

  let dir = TestProject::new("dev-hmr-script-inject");
  let index_path = dir.write_file("views/index.cordis", "<!doctype html><html><head><title>Dev</title></head><body><h1>v1</h1></body></html>");
  let free_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let app_port = free_listener.local_addr().unwrap().port();
  drop(free_listener);
  let cfg_path = dir.write_file(
    "cordis.yml",
    format!(
      "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: {app_port}\n    workers: 1\n- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    dir: views\n    routes:\n      - path: /\n        template: index.cordis\n"
    ),
  );

  // 1. Production / non-dev NativeRuntime::boot does NOT inject /hmr/client.js.
  {
    let prod_cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
    let prod_rt = crate::common::boot_runtime_with_env(&prod_cfg, &BTreeMap::new()).await;
    let prod_port = prod_rt.ctx().get_named::<cordis_server::Server>("std:server").unwrap().port();
    let (st, _, body) = raw_http_get(prod_port, "/", "").await;
    assert_eq!(st, 200);
    assert!(body.contains("<h1>v1</h1>") && !body.contains("/hmr/client.js"), "production boot must not inject HMR script: {body}");
    prod_rt.shutdown().await;
  }

  // 2. cordis dev injects /hmr/client.js with valid CSP nonce and serves /hmr/client.js & /hmr/events on the same origin.
  let dev_opts = DevOptions {
    config: WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() },
    env: no_env_opts(),
    debounce_ms: 25,
    hmr_port: 0,
    strict_port: false,
    no_hmr: false,
    ..Default::default()
  };
  let env_res = cordis_cli::load_cli_env_for_config(&dev_opts.config.path, &dev_opts.config.env, Some(&BTreeMap::new())).unwrap();
  let ((ready_tx, ready_rx), (stop_tx, stop_rx)) = (tokio::sync::oneshot::channel(), tokio::sync::oneshot::channel());
  let dev_task = tokio::spawn(async move {
    run_dev(
      dev_opts,
      cordis_cli::DevExec { cli_env: Some(&env_res), output: cordis_cli::CliOutputOptions { quiet: true, ..Default::default() }, ready: Some(ready_tx), ..Default::default() },
      async move {
        let _ = stop_rx.await;
      },
    )
    .await
  });
  tokio::time::timeout(Duration::from_secs(10), ready_rx).await.unwrap().unwrap();

  let (st, head, body) = raw_http_get(app_port, "/", "").await;
  assert_eq!(st, 200, "dev GET / failed:\n{head}\n{body}");
  assert!(body.contains("<h1>v1</h1>"), "missing v1 body: {body}");
  assert!(body.contains(r#"src="/hmr/client.js""#), "dev HTML must inject /hmr/client.js: {body}");
  let csp_nonce =
    head.lines().find(|l| l.to_ascii_lowercase().starts_with("content-security-policy:")).and_then(|l| l.split("'nonce-").nth(1)).and_then(|r| r.split('\'').next()).expect("CSP nonce header");
  assert!(body.contains(&format!(r#"nonce="{csp_nonce}" src="/hmr/client.js""#)), "injected script must carry matching CSP nonce `{csp_nonce}`: {body}");

  let (js_st, js_head, js_body) = raw_http_get(app_port, "/hmr/client.js", "").await;
  assert_eq!(js_st, 200, "dev GET /hmr/client.js failed:\n{js_head}");
  assert!(js_body.contains("__CORDIS_HMR_CLIENT__"));
  let cookie_pair = js_head
    .lines()
    .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
    .and_then(|l| l.split_once(':').map(|(_, v)| v.trim()))
    .and_then(|v| v.split(';').next())
    .expect("HMR session cookie")
    .to_owned();

  let mut sse_stream = tokio::net::TcpStream::connect(("127.0.0.1", app_port)).await.unwrap();
  let sse_req = format!("GET /hmr/events HTTP/1.1\r\nHost: 127.0.0.1:{app_port}\r\nAccept: text/event-stream\r\nCookie: {cookie_pair}\r\n\r\n");
  sse_stream.write_all(sse_req.as_bytes()).await.unwrap();
  let mut reader = BufReader::new(sse_stream);
  let mut line = String::new();
  loop {
    line.clear();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await.unwrap().unwrap();
    if line == "\r\n" || line == "\n" || line.is_empty() {
      break;
    }
  }
  let mut saw_connected = false;
  while !saw_connected {
    line.clear();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await.unwrap().unwrap();
    if line.starts_with("event: connected") {
      saw_connected = true;
    }
  }

  wr(&index_path, "<!doctype html><html><head><title>Dev</title></head><body><h1>v2</h1></body></html>");
  let mut saw_full_reload = false;
  while !saw_full_reload {
    line.clear();
    tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await.unwrap().unwrap();
    if line.starts_with("event: full-reload") {
      saw_full_reload = true;
    }
  }

  let (st2, _, body2) = raw_http_get(app_port, "/", "").await;
  assert_eq!(st2, 200);
  assert!(body2.contains("<h1>v2</h1>") && body2.contains(r#"src="/hmr/client.js""#), "updated dev HTML must keep /hmr/client.js: {body2}");

  drop(reader);
  let _ = stop_tx.send(());
  assert_eq!(tokio::time::timeout(Duration::from_secs(10), dev_task).await.unwrap().unwrap().unwrap(), 0);
});

#[cfg(feature = "ssr")]
crate::common::mt_test!(wasm_head_hook_error_reaches_strict_ssr_render_head, async {
  let dir = TestProject::new("wasm-head-hook-strict");
  let cfg_path = dir.write_file("cordis.yml", "- id: ssr\n  name: \"@cordisjs/ssr\"\n");
  let cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&cfg_path), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let rt = crate::common::boot_runtime_with_env(&cfg, &BTreeMap::new()).await;

  let head = rt.ctx().get_named::<cordis_ssr::RenderHead>("std:ssr").expect("std:ssr RenderHead");
  let ssr_svc = rt.ctx().get_named::<cordis_package_wasm::WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_SSR).expect("std:ssr rpc");

  let wasm_path = dir.path().join("bad-head.wasm");
  wr(&wasm_path, build_static_plugin_wasm(&[0xff, 0xff, 0xff], b""));
  let (obs, man) = (WasmPluginObserver::new(), WasmPluginManifest::new("bad-head"));
  let loader = crate::common::allow_unsigned_wasm_loader();
  let compiled = loader.compile(cordis_package_wasm::WasmSource::File(wasm_path), cordis_package_wasm::CompileOptions { manifest: Some(man.clone()), ..Default::default() }).await.unwrap().unwrap();
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man), observer: Some(obs.clone()) }).unwrap();
  let fiber = rt.ctx().use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let slot = WasmPluginHandleSlot::new();
  slot.set(obs.latest_handle().unwrap());
  let caller = cordis_package_wasm::WasmRpcCallerContext::host().with_context(rt.ctx().clone()).with_plugin_handle(slot);
  let req = RegisterHeadHookRequest { event_name: "boom-head".into(), priority: 0 };
  ssr_svc.call_with_context(&caller, "register_head_hook", encode_postcard(&req).unwrap()).await.unwrap();

  let info = cordis_ssr::PageInfo::new("/strict", "Strict");
  let strict_err = head
    .collect_async_with_options(&info, &cordis_ssr::RenderOptions::new().with_error_mode(cordis_ssr::ErrorMode::Strict))
    .await
    .err()
    .expect("failing WASM head hook must fail strict SSR head collection");
  assert!(strict_err.to_string().contains("boom-head"), "expected event name in error, got: {strict_err}");

  let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let seen_cb = Arc::clone(&seen);
  let fb_opts = cordis_ssr::RenderOptions::new().with_error_mode(cordis_ssr::ErrorMode::Fallback).with_on_error(move |e| {
    seen_cb.lock().unwrap().push(e.to_string());
  });
  let nodes = head.collect_async_with_options(&info, &fb_opts).await.expect("fallback mode must not fail");
  assert!(nodes.is_empty());
  assert!(seen.lock().unwrap().iter().any(|m| m.contains("boom-head")));

  fiber.dispose().await.unwrap();
  rt.shutdown().await;
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_loads_verifies_and_watches_slsa_provenance_sidecars, async {
  use cordis_package_wasm::{DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, SlsaProvenancePolicy, sign_wasm_slsa_provenance, wasm_provenance_sidecar_path};

  let kp = MlDsa65Keypair::generate().unwrap();
  let policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_builder("https://ci.example.com/builders/alt@v1").allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let loader = strict_wasm_loader(&[kp.public_key()]).with_provenance_policy(policy);

  let dir = TestProject::new("hmr-slsa-prov");
  let wasm_path = dir.path().join("prov.wasm");
  let prov_path = wasm_provenance_sidecar_path(&wasm_path);
  let (w1, w2) = (v_bytes("v1", 1, b"e1"), v_bytes("v2", 2, b"e2"));

  write_signed_wasm(&kp, &wasm_path, &w1, Some("prov"));
  let dsse1 = sign_wasm_slsa_provenance(kp.secret_key(), &w1, "prov", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  wr(&prov_path, dsse1.to_json().unwrap());

  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });
  let man = WasmPluginManifest::new("prov");
  let obs = WasmPluginObserver::new();
  let comp = load_comp(&loader, &wasm_path, &man, Some(obs.clone())).await;
  hmr.register(&wasm_path, comp.clone(), man, Some(obs)).unwrap();
  mount_comp(&ctx, comp).await;
  let gen1 = hmr.component_generation(&wasm_path).unwrap();
  assert_eq!(gen1, 1);

  // 1. Manual reload succeeds when .wasm, .wasm.sig, and .wasm.intoto.json are updated together.
  write_signed_wasm(&kp, &wasm_path, &w2, Some("prov"));
  let dsse2 = sign_wasm_slsa_provenance(kp.secret_key(), &w2, "prov", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  wr(&prov_path, dsse2.to_json().unwrap());
  let ev_ok = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_ok, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "prov"), "expected Reloaded, got {ev_ok:?}");
  let gen2 = hmr.component_generation(&wasm_path).unwrap();
  assert_eq!(gen2, 2);
  assert_eq!(hmr.latest_observer(&wasm_path).unwrap().latest_handle().unwrap().call_service_typed::<(), PluginVersion>("meta", "version", &()).await.unwrap().build, 2);

  // 2. Missing .wasm.intoto.json fails reload and keeps previous generation.
  std::fs::remove_file(&prov_path).unwrap();
  let ev_missing = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_missing, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "expected Compile failure for missing provenance, got {ev_missing:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);

  // 3. Tampered .wasm.intoto.json (disallowed builder) fails reload and keeps previous generation.
  let bad_dsse = sign_wasm_slsa_provenance(kp.secret_key(), &w2, "prov", "https://untrusted.builder.example/v9", DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  wr(&prov_path, bad_dsse.to_json().unwrap());
  let ev_bad = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev_bad, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, .. }, .. }), "expected Compile failure for disallowed builder, got {ev_bad:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), gen2);

  // 4. Watcher detects .wasm.intoto.json-only update and triggers a reload even when .wasm is unchanged.
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  let alt_dsse = sign_wasm_slsa_provenance(kp.secret_key(), &w2, "prov", "https://ci.example.com/builders/alt@v1", DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  wr(&prov_path, alt_dsse.to_json().unwrap());
  let ev_watch = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_watch, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "prov"), "expected watcher Reloaded on .wasm.intoto.json edit, got {ev_watch:?}");
  assert_eq!(hmr.component_generation(&wasm_path).unwrap(), 3);

  hmr.dispose();
});

#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_composed_wasm_external_manifest_dir_dep_routing_skip_cleanup_and_limits, async {
  use cordis_cli::WasmDeclReloadContext;
  use cordis_package_wasm::{WasmManifestDependency, WasmTrustPolicy};

  let leaf_bytes = |val: u32| -> Vec<u8> {
    wat::parse_str(format!(
      r#"(component
        (core module $m (func (export "base-val") (result i32) (i32.const {val})))
        (core instance $i (instantiate $m))
        (func $f (result u32) (canon lift (core func $i "base-val")))
        (instance $e (export "base-val" (func $f)))
        (export "acme:test/base@0.1.0" (instance $e))
      )"#
    ))
    .unwrap()
  };
  let root_composed_wasm = wat::parse_str(
    r#"(component
      (import "acme:test/base@0.1.0" (instance $base (export "base-val" (func (result u32)))))
      (alias export $base "base-val" (func $base_val_f))
      (core func $c_base_val (canon lower (func $base_val_f)))
      (core module $mem_mod
        (memory (export "memory") 1)
        (global $bump (mut i32) (i32.const 4096))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32)
          (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p)))
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $mem))
      (alias core export $mem_inst "realloc" (core func $realloc))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "b" "base-val" (func $base_val (result i32)))
        (func (export "apply") (param i32 i32) (result i32) (i32.store8 (i32.const 512) (i32.const 0)) (i32.const 512))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store8 (i32.const 512) (i32.const 0)) (i32.const 512))
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (i32.store (i32.const 2048) (call $base_val))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512)))
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance (export "memory" (memory $mem)) (export "realloc" (func $realloc))))
        (with "b" (instance (export "base-val" (func $c_base_val))))))
      (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc)))
      (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc)))
      (func $dispose (canon lift (core func $impl_inst "dispose")))
      (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc)))
      (instance $lifecycle (export "apply" (func $apply)) (export "on-event" (func $on_event)) (export "dispose" (func $dispose)) (export "on-call" (func $on_call)))
      (export "cordis:plugin/guest@1.0.0" (instance $lifecycle))
    )"#,
  )
  .unwrap();

  let dir = TestProject::new("hmr-composed-deps");
  let bin_dir = dir.path().join("bin");
  let manifests_dir = dir.path().join("manifests");
  let deps_dir = manifests_dir.join("deps");
  mkd(&bin_dir);
  mkd(&deps_dir);

  let root_path = bin_dir.join("root.wasm");
  let leaf_path = deps_dir.join("leaf.wasm");
  let leaf_v1 = leaf_bytes(10);
  wr(&root_path, &root_composed_wasm);
  wr(&leaf_path, &leaf_v1);

  let loader = test_loader().with_module_root(dir.path().to_path_buf());
  let ctx = Context::new();
  let hmr = WasmHmr::new(ctx.clone(), loader.clone(), HmrConfig { debounce: Duration::from_millis(30), ..Default::default() });

  let man = WasmPluginManifest::new("composed-hmr").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm"));
  let init_dep = cordis_package_wasm::WasmComponentDependency::new("leaf", leaf_v1.clone());
  let init_loader = loader.clone().with_dependencies(vec![init_dep]);
  let obs = WasmPluginObserver::new();
  let comp = load_comp(&init_loader, &root_path, &man, Some(obs.clone())).await;
  let rc = WasmDeclReloadContext {
    decl: ConfigValue::object(vec![("id".into(), ConfigValue::String("composed-hmr".into())), ("name".into(), ConfigValue::String("./bin/root.wasm".into()))]),
    preloaded_manifest: Some(man.clone()),
    decl_inject: Default::default(),
    base_dir: Some(dir.path().to_path_buf()),
    manifest_dir: Some(manifests_dir.clone()),
    http_routes: Vec::new(),
    messaging_topics: Vec::new(),
    cli_inject: Arc::from([]),
    ignore_decl_id: false,
  };
  hmr.register_with_reload_context(&root_path, comp.clone(), man.clone(), Some(obs), Some(rc.clone())).unwrap();
  mount_comp(&ctx, comp).await;

  // 1. Reload with external manifest_dir resolves relative deps from manifests_dir, not bin_dir.
  let ev1 = hmr.reload_path(&root_path).await;
  assert!(matches!(ev1, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "composed-hmr"), "expected Reloaded, got {ev1:?}");
  assert_eq!(hmr.latest_observer(&root_path).unwrap().latest_handle().unwrap().call_service("test", "val", Vec::new()).await.unwrap(), 10u32.to_le_bytes().to_vec());

  // 2. Watch dir: editing leaf.wasm with identical bytes skips in O(1) via composed digest.
  let mut rx = hmr.subscribe();
  let (_fs, _watcher) = watch_ready(&hmr, dir.path()).await;
  write_wasm_atomic(&leaf_path, &leaf_v1);
  let ev_skip = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { .. } | ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_skip, ReloadEvent::Skipped { ref reason, .. } if reason.contains("digest unchanged")), "expected Skipped on unchanged dep, got {ev_skip:?}");
  assert_eq!(hmr.component_generation(&root_path), Some(2));

  // 3. Editing only leaf.wasm (without touching root.wasm) automatically reloads root.wasm.
  write_wasm_atomic(&leaf_path, &leaf_bytes(99));
  let ev_auto = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Reloaded { .. } | ReloadEvent::Failed { .. })).await;
  assert!(matches!(ev_auto, ReloadEvent::Reloaded { ref plugin_name, replaced_fibers: 1, .. } if plugin_name == "composed-hmr"), "expected auto Reloaded on dep edit, got {ev_auto:?}");
  assert_eq!(hmr.component_generation(&root_path), Some(3));
  assert_eq!(hmr.latest_observer(&root_path).unwrap().latest_handle().unwrap().call_service("test", "val", Vec::new()).await.unwrap(), 99u32.to_le_bytes().to_vec());

  // 4. Reverse-index cleanup on dependency removal: switch root to standalone component with no deps.
  let standalone_wasm = v_bytes("standalone", 1, b"ok");
  let standalone_man = WasmPluginManifest::new("composed-hmr");
  let no_dep_rc = WasmDeclReloadContext { preloaded_manifest: Some(standalone_man.clone()), ..rc.clone() };
  let cur_comp = hmr.get_component(&root_path).unwrap();
  hmr.register_with_reload_context(&root_path, cur_comp, man.clone(), hmr.latest_observer(&root_path), Some(no_dep_rc)).unwrap();
  write_wasm_atomic(&root_path, &standalone_wasm);
  let ev_rm = hmr.reload_path(&root_path).await;
  assert!(matches!(ev_rm, ReloadEvent::Reloaded { .. }), "expected Reloaded after removing dep, got {ev_rm:?}");
  let gen_after_rm = hmr.component_generation(&root_path).unwrap();
  // Re-subscribe after manual reload_path so we only observe events triggered by the upcoming leaf edit.
  let mut rx = hmr.subscribe();
  write_wasm_atomic(&leaf_path, &leaf_bytes(77));
  let ev_stale = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { path, .. } if path.ends_with("leaf.wasm")) || matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev_stale, ReloadEvent::Skipped { ref reason, .. } if reason == "not registered"), "removed dep must not route to root, got {ev_stale:?}");
  assert_eq!(hmr.component_generation(&root_path), Some(gen_after_rm));

  // 5. Reverse-index cleanup on unregister.
  let root2_path = bin_dir.join("root2.wasm");
  wr(&root2_path, &root_composed_wasm);
  let comp2 = load_comp(&init_loader, &root2_path, &man, None).await;
  hmr.register_with_reload_context(&root2_path, comp2, man.clone(), None, Some(rc)).unwrap();
  assert!(hmr.unregister(&root2_path));
  let mut rx = hmr.subscribe();
  write_wasm_atomic(&leaf_path, &leaf_bytes(88));
  let ev_unreg = next_hmr_event(&mut rx, |e| matches!(e, ReloadEvent::Skipped { path, .. } if path.ends_with("leaf.wasm")) || matches!(e, ReloadEvent::Reloaded { .. })).await;
  assert!(matches!(ev_unreg, ReloadEvent::Skipped { ref reason, .. } if reason == "not registered"), "unregistered root must clean reverse index, got {ev_unreg:?}");
  hmr.dispose();

  // 6. max_wasm_module_bytes enforcement in both worker startup (Include) and HMR reload.
  let lim_dir = TestProject::new("composed-dep-max-bytes");
  mkd(lim_dir.path().join("deps"));
  let lim_root = lim_dir.path().join("root.wasm");
  let lim_leaf = lim_dir.path().join("deps/leaf.wasm");
  wr(&lim_root, &root_composed_wasm);
  // Pad leaf.wasm with a trailing custom section so it exceeds a tight 2 KiB cap.
  let mut big_leaf = leaf_bytes(5);
  big_leaf.push(0x00);
  big_leaf.extend_from_slice(&[0x80, 0x20]); // LEB128 4096 bytes
  big_leaf.push(0x01);
  big_leaf.push(b'x');
  big_leaf.resize(big_leaf.len() + 4094, 0);
  wr(&lim_leaf, &big_leaf);
  let lim_man = WasmPluginManifest::new("lim-root").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm"));
  wr(lim_dir.path().join("root.wasm.postcard"), encode_postcard(&lim_man).unwrap());
  wr(lim_dir.path().join("cordis.yml"), "- id: lim-root\n  name: ./root.wasm\n");

  let tight_limits = WasmResourceLimits { max_wasm_module_bytes: 2048, ..Default::default() };
  let tight_loader = WasmPluginLoader::new(tight_limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(lim_dir.path().to_path_buf());

  let fs = Fs::with_base_url(Url::from_directory_path(lim_dir.path()).unwrap()).unwrap();
  let _g = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), tight_loader.clone()).await.unwrap();
  let boot_err = inc.settle().await.expect_err("oversized dependency must fail worker startup");
  assert!(boot_err.to_string().contains("WASM_DEPENDENCY_LOAD_FAILED") || boot_err.to_string().to_ascii_lowercase().contains("exceeds"), "unexpected boot error: {boot_err}");
  let _ = inc.dispose().await;

  let hmr_lim = WasmHmr::with_defaults(Context::new(), tight_loader.clone());
  let stub_comp = load_comp(&test_loader(), &root_path, &standalone_man, None).await;
  hmr_lim.register(&lim_root, stub_comp, lim_man, None).unwrap();
  let reload_err = hmr_lim.reload_path(&lim_root).await;
  assert!(
    matches!(reload_err, ReloadEvent::Failed { error: ReloadError { phase: ReloadErrorPhase::Compile, ref message, .. }, .. } if message.to_ascii_lowercase().contains("exceeds") || message.to_ascii_lowercase().contains("too large")),
    "oversized dependency must fail HMR reload at read limit, got {reload_err:?}"
  );
  hmr_lim.dispose();
});
