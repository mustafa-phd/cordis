use crate::{body_doc, collect_stream_str, no_nonce_opts, run_node_vm, run_node_vm_modules};
use cordis_ssr::{
  ClientDirective, DEFAULT_SERVER_ISLAND_BASE_PATH, ServerIslandKey, ServerIslandKeyRing, ServerIslandRegistry, SsrError, decrypt_server_island_props, encrypt_server_island_props, h,
  is_valid_server_island_name, prerender_with_options, render_to_string, render_to_string_with_options, server_island, try_server_island,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CartProps {
  user_id: u64,
  currency: String,
}

fn test_key(seed: &[u8]) -> ServerIslandKey {
  ServerIslandKey::from_secret(seed)
}

fn extract_attr<'a>(html: &'a str, attr: &str) -> Option<&'a str> {
  let needle = format!("{attr}=\"");
  let start = html.find(&needle)? + needle.len();
  let end = html[start..].find('"')?;
  Some(&html[start..start + end])
}

fn extract_island_runtime_js(html: &str) -> String {
  let marker = "<script>";
  let start = html.rfind(marker).expect("island runtime script open") + marker.len();
  let end = html[start..].find("</script>").expect("island runtime script close");
  html[start..start + end].to_owned()
}

#[test]
fn server_island_name_validation_and_prop_encryption_key_rotation() {
  for ok in ["cart", "user-badge", "rec_v2", "widget.1"] {
    assert!(is_valid_server_island_name(ok), "expected valid: {ok}");
  }
  for bad in ["", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a b", "a%2fb", &"x".repeat(129)] {
    assert!(!is_valid_server_island_name(bad), "expected invalid: {bad}");
  }

  let k1 = test_key(b"key-v1");
  let k2 = test_key(b"key-v2");
  let ring_v1 = ServerIslandKeyRing::new(k1.clone());
  let ring_rotated = ServerIslandKeyRing::new(k2.clone()).with_fallback(k1.clone());
  let ring_v2_only = ServerIslandKeyRing::new(k2);

  let props = CartProps { user_id: 42, currency: "USD".into() };
  let encoded = postcard::to_allocvec(&props).expect("postcard encode");
  let tok = encrypt_server_island_props(&k1, "cart", &encoded).expect("encrypt");
  // Non-deterministic nonce: two encryptions of identical props produce different ciphertexts
  let tok2 = encrypt_server_island_props(&k1, "cart", &encoded).expect("encrypt 2");
  assert_ne!(tok, tok2);

  // Decrypt with primary and rotated fallback key
  let pt1 = decrypt_server_island_props(&ring_v1, "cart", &tok, 1024).expect("decrypt v1");
  let pt2 = decrypt_server_island_props(&ring_rotated, "cart", &tok, 1024).expect("decrypt rotated");
  assert_eq!(pt1, encoded);
  assert_eq!(pt2, encoded);

  // Wrong key ring rejected
  assert!(matches!(decrypt_server_island_props(&ring_v2_only, "cart", &tok, 1024), Err(SsrError::Codec(_))));

  // Wrong island name AAD rejected
  assert!(matches!(decrypt_server_island_props(&ring_v1, "other-island", &tok, 1024), Err(SsrError::Codec(_))));

  // Tampered ciphertext rejected
  let mut tampered = tok.clone().into_bytes();
  let last = tampered.len() - 1;
  tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
  let tampered = String::from_utf8(tampered).expect("ascii");
  assert!(matches!(decrypt_server_island_props(&ring_v1, "cart", &tampered, 1024), Err(SsrError::Codec(_))));

  // Oversized limit rejected
  assert!(matches!(decrypt_server_island_props(&ring_v1, "cart", &tok, 2), Err(SsrError::Limit(_))));
}

#[tokio::test]
async fn server_island_emission_in_render_to_string_stream_and_prerender() {
  let k1 = test_key(b"emit-key-1");
  let props = CartProps { user_id: 99, currency: "EUR".into() };
  let node = try_server_island("cart", &props, h("div").attr("class", "skel").text("Loading cart...")).expect("build").directive(ClientDirective::Visible(Some("200px".into())));

  // Missing key rejects server island with props
  let err = render_to_string_with_options(body_doc([node]), &no_nonce_opts()).await.expect_err("must reject without key");
  assert!(matches!(err, SsrError::Codec(_)), "expected Codec error, got {err:?}");

  // Prop-less server island works without key in render_to_string
  let propless_html = render_to_string(body_doc([server_island("greeting", Vec::new(), h("span").text("Hi..."))])).await;
  assert!(propless_html.contains("data-cordis-island=\"greeting\""));
  assert!(propless_html.contains(&format!("data-cordis-url=\"{DEFAULT_SERVER_ISLAND_BASE_PATH}/greeting\"")));
  assert!(propless_html.contains("data-cordis-server=\"1\""));
  assert!(!propless_html.contains("data-cordis-props="));
  assert!(propless_html.contains("<span>Hi...</span></cordis-island>"));

  // With key configured: render_to_string_with_options, render_stream_with_options, and prerender_with_options all emit encrypted props
  let opts = no_nonce_opts().with_server_island_key(k1.clone()).with_server_island_base_path("/api/islands/");
  let build_tree = || body_doc([try_server_island("cart", &props, h("div").text("fallback")).expect("build").directive(ClientDirective::Visible(Some("100px".into())))]);

  let ssr_html = render_to_string_with_options(build_tree(), &opts).await.expect("render_to_string_with_options");
  let stream_html = collect_stream_str(build_tree(), Some(opts.clone())).await;
  let prerender_state = prerender_with_options(build_tree(), &opts).await.expect("prerender_with_options");

  for (label, html) in [("render_to_string", ssr_html.as_str()), ("render_stream", stream_html.as_str()), ("prerender", prerender_state.prelude())] {
    assert!(html.contains("data-cordis-island=\"cart\""), "{label}: missing island name");
    assert!(html.contains("data-cordis-client=\"visible\""), "{label}: missing directive");
    assert!(html.contains("data-cordis-margin=\"100px\""), "{label}: missing margin");
    assert!(html.contains("data-cordis-url=\"/api/islands/cart\""), "{label}: missing endpoint");
    assert!(html.contains("data-cordis-server=\"1\""), "{label}: missing server marker");
    assert!(html.contains("<div>fallback</div></cordis-island>"), "{label}: missing fallback");
    assert!(!html.contains("EUR"), "{label}: plaintext props must not leak into HTML");
    let tok = extract_attr(html, "data-cordis-props").expect("encrypted props attr");
    let pt = decrypt_server_island_props(&ServerIslandKeyRing::new(k1.clone()), "cart", tok, 1024).expect("decrypt emitted props");
    let decoded: CartProps = postcard::from_bytes(&pt).expect("decode postcard");
    assert_eq!(decoded, props, "{label}: round-trip props mismatch");
  }
  assert!(prerender_state.has_island(), "prerender must mark has_island for server islands");

  // Endpoint override validation: same-origin allowed, cross-origin/protocol-relative/query rejected
  let ok_override = render_to_string_with_options(body_doc([server_island("cart", Vec::new(), "fb").endpoint("/custom/cart-frag")]), &no_nonce_opts()).await.expect("valid override");
  assert!(ok_override.contains("data-cordis-url=\"/custom/cart-frag\""));

  for bad_ep in ["https://evil.example/cart", "//evil.example/cart", "/bad?x=1", "/bad#frag", "relative/path"] {
    let res = render_to_string_with_options(body_doc([server_island("cart", Vec::new(), "fb").endpoint(bad_ep)]), &no_nonce_opts()).await;
    assert!(matches!(res, Err(SsrError::Codec(_))), "expected invalid endpoint rejection for {bad_ep}");
  }
}

#[tokio::test]
async fn server_island_checks_output_budget_before_key_lookup_and_encryption() {
  let k1 = test_key(b"budget-key-1");
  let oversized_props = vec![b'x'; 256];

  // Without server_island_keys: oversized props must fail with Limit before key lookup
  let no_key_opts = no_nonce_opts().with_max_output_bytes(Some(100));
  let err_no_key = render_to_string_with_options(server_island("cart", oversized_props.clone(), "fb"), &no_key_opts).await.expect_err("oversized props without key must hit Limit");
  assert!(matches!(err_no_key, SsrError::Limit(_)), "expected Limit before key lookup, got {err_no_key:?}");

  // With server_island_keys: oversized props must also fail with Limit
  let with_key_opts = no_key_opts.clone().with_server_island_key(k1.clone());
  let err_with_key = render_to_string_with_options(server_island("cart", oversized_props, "fb"), &with_key_opts).await.expect_err("oversized props with key must hit Limit");
  assert!(matches!(err_with_key, SsrError::Limit(_)), "expected Limit with key, got {err_with_key:?}");

  // Invalid island name/endpoint still fails with Codec before budget checks
  let bad_name_err = render_to_string_with_options(server_island("../bad", vec![b'x'; 256], "fb"), &no_key_opts).await.expect_err("invalid name must fail with Codec");
  assert!(matches!(bad_name_err, SsrError::Codec(_)), "expected Codec for invalid name, got {bad_name_err:?}");

  // In-budget server islands across all raw_len % 3 remainders render unchanged and match exact boundary
  for prop_len in [1usize, 2, 3] {
    let props = vec![b'a'; prop_len];
    let ok_opts = no_nonce_opts().with_server_island_key(k1.clone());
    let rendered = render_to_string_with_options(server_island("cart", props.clone(), "fb"), &ok_opts).await.expect("unbounded render");
    let exact_opts = ok_opts.clone().with_max_output_bytes(Some(rendered.len()));
    let exact_rendered = render_to_string_with_options(server_island("cart", props.clone(), "fb"), &exact_opts).await.expect("exact-budget render");
    assert_eq!(exact_rendered.len(), rendered.len());
    let tok = extract_attr(&exact_rendered, "data-cordis-props").expect("encrypted props attr");
    assert_eq!(decrypt_server_island_props(&ServerIslandKeyRing::new(k1.clone()), "cart", tok, 64).expect("decrypt"), props);

    // One byte under opening-tag minimum must fail with Limit even without keys
    let open_end = rendered.find('>').expect("open tag end") + 1;
    let under_open_opts = no_nonce_opts().with_max_output_bytes(Some(open_end - 1));
    let under_err = render_to_string_with_options(server_island("cart", props, "fb"), &under_open_opts).await.expect_err("under open tag budget must fail with Limit");
    assert!(matches!(under_err, SsrError::Limit(_)), "expected Limit for prop_len={prop_len}, got {under_err:?}");
  }

  // Empty-props server island does not add data-cordis-props overhead to budget checks
  let empty_rendered = render_to_string_with_options(server_island("cart", Vec::new(), "fb"), &no_nonce_opts()).await.expect("empty props render");
  let empty_exact_opts = no_nonce_opts().with_max_output_bytes(Some(empty_rendered.len()));
  let empty_exact = render_to_string_with_options(server_island("cart", Vec::new(), "fb"), &empty_exact_opts).await.expect("empty props exact budget");
  assert_eq!(empty_exact, empty_rendered);
}

#[tokio::test]
async fn server_island_registry_o1_dispatch_rotation_meta_and_limits() {
  let k1 = test_key(b"reg-k1");
  let k2 = test_key(b"reg-k2");
  let ring = ServerIslandKeyRing::new(k2.clone()).with_fallback(k1.clone());

  let mut reg = ServerIslandRegistry::new().with_keys(ring).with_max_props_bytes(128);
  reg
    .register("cart", |props: CartProps, meta| async move {
      meta.set_status(200);
      meta.insert_header("cache-control", "private, max-age=30");
      meta.append_header("set-cookie", "cart_seen=1; Path=/; HttpOnly");
      Ok(h("div").attr("data-user", props.user_id.to_string()).text(format!("Cart ({})", props.currency)))
    })
    .expect("register cart");
  reg
    .register("ping", |(): (), meta| async move {
      meta.insert_header("cache-control", "no-store");
      Ok(h("span").text("pong"))
    })
    .expect("register ping");

  assert_eq!(reg.len(), 2);
  assert!(!reg.is_empty());
  assert!(reg.contains("cart"));
  assert!(!reg.contains("missing"));
  assert!(matches!(reg.register("../evil", |(): (), _| async move { Ok(h("span")) }), Err(SsrError::Codec(_))));

  // Encrypted with rotated fallback key k1
  let props = CartProps { user_id: 7, currency: "GBP".into() };
  let tok_old = encrypt_server_island_props(&k1, "cart", &postcard::to_allocvec(&props).expect("encode")).expect("encrypt");
  let resp = reg.render("cart", Some(&tok_old)).await.expect("render with rotated key");
  assert_eq!(resp.html, "<div data-user=\"7\">Cart (GBP)</div>");
  assert_eq!(resp.meta.status(), Some(200));
  assert_eq!(resp.meta.header_values("cache-control"), vec!["private, max-age=30"]);
  assert_eq!(resp.meta.header_values("set-cookie"), vec!["cart_seen=1; Path=/; HttpOnly"]);

  // Prop-less island
  let ping = reg.render("ping", None).await.expect("render ping");
  assert_eq!(ping.html, "<span>pong</span>");
  assert_eq!(ping.meta.header_values("cache-control"), vec!["no-store"]);

  // Error cases: unknown island, wrong AAD, tampered token, oversized payload
  assert!(matches!(reg.render("missing", None).await, Err(SsrError::Codec(_))));
  let wrong_aad = encrypt_server_island_props(&k2, "ping", &postcard::to_allocvec(&props).expect("encode")).expect("encrypt");
  assert!(matches!(reg.render("cart", Some(&wrong_aad)).await, Err(SsrError::Codec(_))));
  let oversized = encrypt_server_island_props(&k2, "cart", &[b'a'; 200]).expect("encrypt oversized");
  assert!(matches!(reg.render("cart", Some(&oversized)).await, Err(SsrError::Limit(_))));
}

#[tokio::test]
async fn island_runtime_server_islands_get_post_triggers_swap_nested_and_errors() {
  let shell_html = render_to_string(body_doc([server_island("cart", Vec::new(), h("span").text("Loading"))])).await;
  let runtime_js = extract_island_runtime_js(&shell_html);

  let js = r#"
const rt = process.env.CORDIS_RUNTIME_JS;
function createServerEnv(fetchImpl) {
  const byTag = new Map(), docEvents = [], ioCalls = [], idleCbs = [], mediaListeners = new Map();
  class EventTarget {
    constructor() { this._l = new Map(); }
    addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }
    removeEventListener(t, fn) { const a = this._l.get(t); if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } }
    dispatchEvent(ev) { for (const fn of [...(this._l.get(ev.type) || [])]) fn(ev); return true; }
  }
  class FakeNode extends EventTarget {
    constructor(attrs = {}, text = '') {
      super();
      this._attrs = { ...attrs };
      this.childNodes = [];
      this.textContent = text;
      this.isConnected = false;
    }
    get firstChild() { return this.childNodes[0] || null; }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this._attrs, k) ? this._attrs[k] : null; }
    removeChild(ch) { const i = this.childNodes.indexOf(ch); if (i >= 0) this.childNodes.splice(i, 1); ch.isConnected = false; return ch; }
    appendChild(ch) {
      this.childNodes.push(ch);
      if (this.isConnected) {
        ch.isConnected = true;
        if (typeof ch.connectedCallback === 'function') ch.connectedCallback();
      }
      return ch;
    }
    replaceChildren(...nodes) {
      for (const old of this.childNodes) old.isConnected = false;
      this.childNodes = [];
      for (const n of nodes) this.appendChild(n);
    }
    dispatchEvent(ev) { if (ev.type.startsWith('cordis:')) docEvents.push(ev); return super.dispatchEvent(ev); }
  }
  class FakeDOMParser {
    parseFromString(html) {
      // Minimal parser supporting <cordis-island ...> and <p>...</p> for VM tests
      const nodes = [];
      const islandMatch = html.match(/<cordis-island\s+data-cordis-island="([^"]+)"(?:\s+data-cordis-props="([^"]*)")?[^>]*>([^<]*)<\/cordis-island>/);
      if (islandMatch) {
        const Ctor = byTag.get('cordis-island');
        const el = new Ctor({ 'data-cordis-island': islandMatch[1], 'data-cordis-props': islandMatch[2] || '' });
        el.textContent = islandMatch[3];
        nodes.push(el);
      } else {
        nodes.push(new FakeNode({}, html));
      }
      return { body: { childNodes: nodes } };
    }
  }
  class FakeIO {
    constructor(cb, opts) { this.cb = cb; this.opts = opts; this.disconnected = false; ioCalls.push(this); }
    observe() {}
    disconnect() { this.disconnected = true; }
    trigger(isIntersecting) { this.cb([{ isIntersecting }]); }
  }
  class FakeAbortController {
    constructor() { this.signal = { aborted: false }; }
    abort() { this.signal.aborted = true; }
  }
  const doc = {
    readyState: 'complete',
    currentScript: { remove() {} },
    addEventListener() {},
    importNode: (n) => n,
  };
  const customElements = { get: (n) => byTag.get(n), define: (n, c) => byTag.set(n, c) };
  const sandbox = {
    console, URL, location: { origin: 'https://shop.example' },
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    encodeURIComponent, Uint8Array, Set, Promise, Object, CustomEvent,
    HTMLElement: FakeNode, DOMParser: FakeDOMParser, AbortController: FakeAbortController,
    IntersectionObserver: FakeIO,
    requestIdleCallback: (cb) => { idleCbs.push(cb); return idleCbs.length; },
    cancelIdleCallback: () => {},
    matchMedia: (q) => {
      const m = { matches: false, ls: [], addEventListener: (_e, fn) => m.ls.push(fn), removeEventListener: () => {}, fire: (v) => { m.matches = v; m.ls.forEach((f) => f({ matches: v })); } };
      mediaListeners.set(q, m);
      return m;
    },
    fetch: fetchImpl,
    document: doc, customElements,
    setTimeout: (fn) => fn(), clearTimeout: () => {},
  };
  sandbox.window = sandbox;
  vm.runInNewContext(rt, sandbox);
  const Ctor = byTag.get('cordis-island');
  return {
    sandbox, docEvents, ioCalls, idleCbs, mediaListeners, FakeNode,
    mount(attrs, fallbackText = 'fallback') {
      const el = new Ctor(attrs);
      el.childNodes.push(new FakeNode({}, fallbackText));
      el.isConnected = true;
      el.connectedCallback();
      return el;
    },
    unmount(el) { el.isConnected = false; el.disconnectedCallback(); },
  };
}
(async () => {
  const calls = [];
  const env = createServerEnv(async (url, init) => {
    calls.push({ url, method: init.method, body: init.body, signal: init.signal });
    if (url.startsWith('/_server-islands/fail')) return { ok: false, status: 503, text: async () => 'err' };
    if (url.startsWith('/_server-islands/neterr')) throw new Error('offline');
    if (url.startsWith('/_server-islands/nested')) {
      return { ok: true, status: 200, text: async () => '<cordis-island data-cordis-island="Counter" data-cordis-props="">0</cordis-island>' };
    }
    return { ok: true, status: 200, text: async () => '<p>fresh</p>' };
  });

  // 1. GET at exact 2048-byte full URL boundary vs POST at 2049 bytes
  // origin = "https://shop.example" (20), path = "/_server-islands/cart" (21), "?p=" (3) => prefix = 44 bytes
  const p2048 = 'a'.repeat(2048 - 44);
  const p2049 = 'a'.repeat(2049 - 44);
  const elGet = env.mount({ 'data-cordis-island': 'cart', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/cart', 'data-cordis-props': p2048 });
  const elPost = env.mount({ 'data-cordis-island': 'cart', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/cart', 'data-cordis-props': p2049 });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls[0].method, 'GET');
  assert.equal(calls[0].url, '/_server-islands/cart?p=' + p2048);
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[1].url, '/_server-islands/cart');
  assert.equal(calls[1].body, p2049);
  assert.equal(elGet.childNodes[0].textContent, '<p>fresh</p>');
  assert.equal(elPost.childNodes[0].textContent, '<p>fresh</p>');
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:server-load').length, 2);

  // 2. Nested client island inside swapped server HTML hydrates automatically
  const nestedHydrated = [];
  env.sandbox.$cordisRegisterIsland('Counter', () => { nestedHydrated.push('Counter'); });
  env.mount({ 'data-cordis-island': 'nested', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/nested' });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(nestedHydrated, ['Counter']);

  // 3. HTTP 503 and network error preserve fallback DOM and emit cordis:server-error
  const el503 = env.mount({ 'data-cordis-island': 'fail', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/fail' }, 'keep-503');
  const elNet = env.mount({ 'data-cordis-island': 'neterr', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/neterr' }, 'keep-net');
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(el503.childNodes[0].textContent, 'keep-503');
  assert.equal(elNet.childNodes[0].textContent, 'keep-net');
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:server-error' && (e.detail.name === 'fail' || e.detail.name === 'neterr')).length, 2);

  // 4. Cross-origin and protocol-relative URLs are blocked without calling fetch
  const beforeBlocked = calls.length;
  const elBad1 = env.mount({ 'data-cordis-island': 'bad1', 'data-cordis-server': '1', 'data-cordis-url': 'https://evil.example/x' }, 'keep-bad1');
  const elBad2 = env.mount({ 'data-cordis-island': 'bad2', 'data-cordis-server': '1', 'data-cordis-url': '//evil.example/x' }, 'keep-bad2');
  assert.equal(calls.length, beforeBlocked);
  assert.equal(elBad1.childNodes[0].textContent, 'keep-bad1');
  assert.equal(elBad2.childNodes[0].textContent, 'keep-bad2');
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:server-error' && (e.detail.name === 'bad1' || e.detail.name === 'bad2')).length, 2);

  // 5. Visible trigger defers fetch until intersection
  const beforeVis = calls.length;
  const elVis = env.mount({ 'data-cordis-island': 'vis', 'data-cordis-server': '1', 'data-cordis-client': 'visible', 'data-cordis-url': '/_server-islands/vis' }, 'vis-fb');
  assert.equal(calls.length, beforeVis);
  env.ioCalls[env.ioCalls.length - 1].trigger(true);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.length, beforeVis + 1);
  assert.equal(elVis.childNodes[0].textContent, '<p>fresh</p>');

  // 6. Disconnect while fetch is in-flight aborts signal and ignores stale response
  let resolveSlow;
  const envSlow = createServerEnv(() => new Promise((r) => { resolveSlow = r; }));
  const elSlow = envSlow.mount({ 'data-cordis-island': 'slow', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/slow' }, 'slow-fb');
  await new Promise((r) => setImmediate(r));
  const acSignal = elSlow._ac.signal;
  envSlow.unmount(elSlow);
  assert.equal(acSignal.aborted, true);
  resolveSlow({ ok: true, status: 200, text: async () => '<p>stale</p>' });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(elSlow.childNodes[0].textContent, 'slow-fb');
  assert.equal(envSlow.docEvents.length, 0);
})().catch((err) => { console.error(err); process.exit(1); });
"#;

  run_node_vm(js, &[("CORDIS_RUNTIME_JS", &runtime_js)]);
}

#[tokio::test]
async fn island_runtime_stale_lazy_import_is_ignored_after_disconnect_reconnect() {
  let shell_html = render_to_string(body_doc([cordis_ssr::island("Lazy", Vec::new(), None, h("div")).module_url("/islands/lazy.js")])).await;
  let runtime_js = extract_island_runtime_js(&shell_html);

  let js = r#"
(async () => {
  let resolveMod;
  const mounts = [];
  const env = createIslandEnv({
    readyState: 'complete',
    moduleLoader: () => new Promise((r) => { resolveMod = r; }),
  });
  const el = env.mount({ 'data-cordis-island': 'Lazy', 'data-cordis-url': '/islands/lazy.js', 'data-cordis-props': '' });
  // Disconnect while import is in flight, then register handler directly and reconnect
  env.unmount(el);
  env.sandbox.$cordisRegisterIsland('Lazy', () => { mounts.push('direct'); });
  el.isConnected = true;
  el.connectedCallback();
  assert.deepEqual(mounts, ['direct']);
  // Stale import resolves with missing export; generation guard must ignore it (no error event or re-hydration)
  resolveMod({});
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(mounts, ['direct']);
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:hydrate-error').length, 0);
})().catch((err) => { console.error(err); process.exit(1); });
"#;

  run_node_vm_modules(js, &[("CORDIS_RUNTIME_JS", &runtime_js)]);
}
