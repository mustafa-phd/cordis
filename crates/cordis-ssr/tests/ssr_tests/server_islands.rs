use crate::{body_doc, collect_stream_str, no_nonce_opts, run_node_vm, run_node_vm_modules};
use cordis_ssr::{
  ClientDirective, DEFAULT_SERVER_ISLAND_BASE_PATH, NoncePolicy, RenderOptions, ServerIslandKey, ServerIslandKeyRing, ServerIslandRegistry, SsrError, decrypt_server_island_props,
  encrypt_server_island_props, h, is_valid_server_island_name, prerender_with_options, render_to_string, render_to_string_with_options, server_island, try_server_island,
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

  // Prop-less island on a keyed registry MUST require a valid capability token
  assert!(matches!(reg.render("ping", None).await, Err(SsrError::Codec(_))));
  assert!(matches!(reg.render("ping", Some("")).await, Err(SsrError::Codec(_))));
  let ping_tok = encrypt_server_island_props(&k2, "ping", &[]).expect("encrypt empty props");
  let ping = reg.render("ping", Some(&ping_tok)).await.expect("render ping with capability token");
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
    calls.push({ url, method: init.method, headers: init.headers, body: init.body, signal: init.signal });
    if (url.startsWith('/_server-islands/fail')) return { ok: false, status: 503, text: async () => 'err' };
    if (url.startsWith('/_server-islands/neterr')) throw new Error('offline');
    if (url.startsWith('/_server-islands/nested')) {
      return { ok: true, status: 200, text: async () => '<cordis-island data-cordis-island="Counter" data-cordis-props="">0</cordis-island>' };
    }
    return { ok: true, status: 200, text: async () => '<p>fresh</p>' };
  });

  // 1. Any non-empty capability token MUST use POST body (never leaked in GET ?p= query string);
  //    only empty-props islands use bare GET URL.
  const pSmall = 'a'.repeat(32);
  const pLarge = 'b'.repeat(2100);
  const elPostSmall = env.mount({ 'data-cordis-island': 'cart', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/cart', 'data-cordis-props': pSmall });
  const elPostLarge = env.mount({ 'data-cordis-island': 'cart', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/cart', 'data-cordis-props': pLarge });
  const elGetEmpty = env.mount({ 'data-cordis-island': 'cart', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/cart' });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].url, '/_server-islands/cart');
  assert.equal(calls[0].headers['Content-Type'], 'application/x-cordis-island');
  assert.equal(calls[0].body, pSmall);
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[1].url, '/_server-islands/cart');
  assert.equal(calls[1].headers['Content-Type'], 'application/x-cordis-island');
  assert.equal(calls[1].body, pLarge);
  assert.equal(calls[2].method, 'GET');
  assert.equal(calls[2].url, '/_server-islands/cart');
  assert.equal(elPostSmall.childNodes[0].textContent, '<p>fresh</p>');
  assert.equal(elPostLarge.childNodes[0].textContent, '<p>fresh</p>');
  assert.equal(elGetEmpty.childNodes[0].textContent, '<p>fresh</p>');
  assert.equal(env.docEvents.filter((e) => e.type === 'cordis:server-load').length, 3);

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

#[tokio::test]
async fn server_island_capability_token_expiry_and_empty_props_auth() {
  use cordis_ssr::{SERVER_ISLAND_PROPS_HEADER, decrypt_server_island_props_at, encrypt_server_island_props_with_expiry};
  use std::time::Duration;

  assert_eq!(SERVER_ISLAND_PROPS_HEADER, "x-cordis-island-props");

  let key = test_key(b"expiry-k1");
  let ring = ServerIslandKeyRing::new(key.clone());

  // 1. Deterministic expiry validation via decrypt_server_island_props_at
  let tok = encrypt_server_island_props_with_expiry(&key, "widget", b"payload", Some(1_000)).expect("encrypt");
  assert_eq!(decrypt_server_island_props_at(&ring, "widget", &tok, 1024, 999).expect("valid before expiry"), b"payload");
  assert!(matches!(decrypt_server_island_props_at(&ring, "widget", &tok, 1024, 1_000), Err(SsrError::Codec(_))));
  assert!(matches!(decrypt_server_island_props_at(&ring, "widget", &tok, 1024, 1_500), Err(SsrError::Codec(_))));

  // 2. Keyed RenderOptions emits a capability token even for empty props, and TTL=0 expires immediately on render
  let opts_live = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key.clone()).with_server_island_ttl(Duration::from_secs(60));
  let shell_live = render_to_string_with_options(server_island("ping", Vec::new(), h("span").text("...")), &opts_live).await.expect("render live shell");
  let live_tok = shell_live.split("data-cordis-props=\"").nth(1).and_then(|s| s.split('"').next()).expect("keyed empty-props island must emit capability token");
  assert!(!live_tok.is_empty());

  let mut reg = ServerIslandRegistry::new().with_keys(ring);
  reg.register("ping", |(): (), _| async move { Ok(h("b").text("ok")) }).expect("register");
  assert!(matches!(reg.render("ping", None).await, Err(SsrError::Codec(_))));
  assert_eq!(reg.render("ping", Some(live_tok)).await.expect("live token succeeds").html, "<b>ok</b>");

  let opts_expired = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key).with_server_island_ttl(Duration::ZERO);
  let shell_exp = render_to_string_with_options(server_island("ping", Vec::new(), h("span").text("...")), &opts_expired).await.expect("render expired shell");
  let exp_tok = shell_exp.split("data-cordis-props=\"").nth(1).and_then(|s| s.split('"').next()).expect("token");
  assert!(matches!(reg.render("ping", Some(exp_tok)).await, Err(SsrError::Codec(_))));
}

#[tokio::test]
async fn server_island_encrypted_slotted_children_round_trip_and_security() {
  let key = test_key(b"slots-k1");
  let opts = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key.clone());

  let props = CartProps { user_id: 99, currency: "EUR".into() };
  let node = try_server_island("card", &props, h("p").text("Loading card")).expect("build island").slot("header", h("h2").text("Order Summary")).slot_default(h("p").text("Static <safe&> body"));

  let shell = render_to_string_with_options(node, &opts).await.expect("render shell");
  assert!(shell.contains("Loading card"));
  assert!(!shell.contains("Order Summary"), "slot HTML must be encrypted inside capability token, not leaked in shell");
  assert!(!shell.contains("Static &lt;safe&amp;&gt; body"));

  let tok = shell.split("data-cordis-props=\"").nth(1).and_then(|s| s.split('"').next()).expect("token");

  let mut reg = ServerIslandRegistry::new().with_keys(key.clone());
  reg
    .register_with_slots("card", |p: CartProps, slots: cordis_ssr::ServerIslandSlots, _| async move {
      assert_eq!(slots.len(), 2);
      assert!(!slots.is_empty());
      Ok(h("article").attr("data-user", p.user_id.to_string()).child(slots.get("header")).child(h("div").attr("class", "currency").text(p.currency)).child(slots.default_slot()))
    })
    .expect("register card");

  let resp = reg.render("card", Some(tok)).await.expect("render slotted island");
  assert_eq!(resp.html, "<article data-user=\"99\"><h2>Order Summary</h2><div class=\"currency\">EUR</div><p>Static &lt;safe&amp;&gt; body</p></article>");

  // Async suspense node inside a slot must be rejected (slots must be static HTML).
  let bad_slot = server_island("card", Vec::new(), h("span")).slot_default(cordis_ssr::suspense(h("span"), async { h("p") }));
  assert!(matches!(render_to_string_with_options(bad_slot, &opts).await, Err(SsrError::Codec(_))));

  // Replaying the token against a different island name fails AAD verification.
  reg.register_with_slots("other", |_: CartProps, _, _| async move { Ok(h("div")) }).expect("register other");
  assert!(matches!(reg.render("other", Some(tok)).await, Err(SsrError::Codec(_))));
}

#[tokio::test]
async fn island_runtime_preserves_style_link_and_table_rows_on_swap() {
  let shell_html = render_to_string(body_doc([server_island("rows", Vec::new(), h("tr").child(h("td").text("...")))])).await;
  let runtime_js = extract_island_runtime_js(&shell_html);

  let js = r#"
const rt = process.env.CORDIS_RUNTIME_JS;
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
const RAW_TEXT_TAGS = new Set(['style', 'script']);

function isSpace(ch) {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f';
}
function isAsciiAlpha(ch) {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}
function isTagChar(ch) {
  const c = ch.charCodeAt(0);
  return isAsciiAlpha(ch) || (c >= 48 && c <= 57) || ch === '-' || ch === ':';
}
function isAttrChar(ch) {
  return !isSpace(ch) && ch !== '=' && ch !== '>' && ch !== '/' && ch !== '"' && ch !== "'";
}
function findClosingRawTag(html, from, tagName) {
  const target = '</' + tagName;
  const len = html.length;
  for (let i = from; i + target.length <= len; i++) {
    if (html[i] !== '<' || html[i + 1] !== '/') continue;
    let matched = true;
    for (let k = 2; k < target.length; k++) {
      if (html[i + k].toLowerCase() !== target[k]) {
        matched = false;
        break;
      }
    }
    if (!matched) continue;
    const afterIdx = i + target.length;
    if (afterIdx >= len || isSpace(html[afterIdx]) || html[afterIdx] === '>' || html[afterIdx] === '/') {
      let gt = afterIdx;
      while (gt < len && html[gt] !== '>') gt++;
      return { start: i, end: gt < len ? gt + 1 : len };
    }
  }
  return null;
}

class MiniEventTarget {
  constructor() { this._l = new Map(); }
  addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }
  removeEventListener() {}
  dispatchEvent(ev) { for (const fn of [...(this._l.get(ev.type) || [])]) fn(ev); return true; }
}

class MiniNode extends MiniEventTarget {
  constructor(nodeType, tagName = '', attrs = null, text = '') {
    super();
    this.nodeType = nodeType;
    this.tagName = tagName ? tagName.toUpperCase() : '';
    this._attrs = Object.create(null);
    if (attrs) {
      for (const k of Object.keys(attrs)) this._attrs[k.toLowerCase()] = String(attrs[k]);
    }
    this.nodeValue = text;
    this.childNodes = [];
    this.parentNode = null;
    this.isConnected = false;
    this.inert = false;
    this._executed = false;
    if (this.tagName === 'TEMPLATE') {
      this.content = new MiniNode(11);
    }
  }
  get firstChild() { return this.childNodes[0] || null; }
  get textContent() {
    if (this.nodeType === 3 || this.nodeType === 8) return this.nodeValue;
    let out = '';
    for (const ch of this.childNodes) out += ch.textContent;
    return out;
  }
  getAttribute(k) {
    const lk = k.toLowerCase();
    return Object.prototype.hasOwnProperty.call(this._attrs, lk) ? this._attrs[lk] : null;
  }
  hasAttribute(k) {
    return Object.prototype.hasOwnProperty.call(this._attrs, k.toLowerCase());
  }
  setAttribute(k, v) {
    this._attrs[k.toLowerCase()] = String(v);
  }
  removeChild(ch) {
    const i = this.childNodes.indexOf(ch);
    if (i >= 0) {
      this.childNodes.splice(i, 1);
      ch.parentNode = null;
    }
    return ch;
  }
  appendChild(ch) {
    if (ch.nodeType === 11) {
      const moved = ch.childNodes.slice();
      ch.childNodes.length = 0;
      for (const m of moved) {
        m.parentNode = this;
        this.childNodes.push(m);
      }
      return ch;
    }
    if (ch.parentNode && ch.parentNode !== this) ch.parentNode.removeChild(ch);
    ch.parentNode = this;
    this.childNodes.push(ch);
    return ch;
  }
  replaceChildren(...nodes) {
    for (const prev of this.childNodes) prev.parentNode = null;
    this.childNodes = [];
    for (const n of nodes) {
      if (n) this.appendChild(n);
    }
  }
  cloneNode(deep = false) {
    const copy = new MiniNode(this.nodeType, this.tagName, this._attrs, this.nodeValue);
    copy.inert = this.inert;
    copy._executed = this._executed;
    if (deep) {
      if (this.tagName === 'TEMPLATE' && this.content) {
        for (const ch of this.content.childNodes) copy.content.appendChild(ch.cloneNode(true));
      }
      for (const ch of this.childNodes) copy.appendChild(ch.cloneNode(true));
    }
    return copy;
  }
  serialize() {
    if (this.nodeType === 3) return this.nodeValue;
    if (this.nodeType === 8) return '<!--' + this.nodeValue + '-->';
    if (this.nodeType === 11) return this.childNodes.map((c) => c.serialize()).join('');
    const tag = this.tagName.toLowerCase();
    let attrs = '';
    for (const k of Object.keys(this._attrs)) {
      attrs += ' ' + k + '="' + this._attrs[k] + '"';
    }
    if (VOID_TAGS.has(tag)) return '<' + tag + attrs + '>';
    const inner = this.tagName === 'TEMPLATE' && this.content
      ? this.content.serialize()
      : this.childNodes.map((c) => c.serialize()).join('');
    return '<' + tag + attrs + '>' + inner + '</' + tag + '>';
  }
}

function parseHtmlFragment(html) {
  const root = new MiniNode(11);
  const stack = [{ tag: '#root', container: root }];
  const len = html.length;
  let i = 0;

  const pushText = (txt) => {
    if (!txt) return;
    stack[stack.length - 1].container.appendChild(new MiniNode(3, '', null, txt));
  };

  while (i < len) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      pushText(html.slice(i));
      break;
    }
    if (lt > i) {
      pushText(html.slice(i, lt));
      i = lt;
    }
    // Comment: <!-- ... -->
    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4);
      if (end === -1) {
        stack[stack.length - 1].container.appendChild(new MiniNode(8, '', null, html.slice(i + 4)));
        break;
      }
      stack[stack.length - 1].container.appendChild(new MiniNode(8, '', null, html.slice(i + 4, end)));
      i = end + 3;
      continue;
    }
    // Closing tag: </name>
    if (i + 1 < len && html[i + 1] === '/') {
      let j = i + 2;
      while (j < len && isTagChar(html[j])) j++;
      const closeName = html.slice(i + 2, j).toLowerCase();
      while (j < len && html[j] !== '>') j++;
      i = j < len ? j + 1 : len;
      if (closeName) {
        for (let s = stack.length - 1; s >= 1; s--) {
          if (stack[s].tag === closeName) {
            stack.length = s;
            break;
          }
        }
      }
      continue;
    }
    // Start tag: <name ...>
    if (i + 1 < len && isAsciiAlpha(html[i + 1])) {
      let j = i + 1;
      while (j < len && isTagChar(html[j])) j++;
      const tagName = html.slice(i + 1, j).toLowerCase();
      const attrs = Object.create(null);
      let selfClosing = false;
      while (j < len) {
        while (j < len && isSpace(html[j])) j++;
        if (j >= len) break;
        if (html[j] === '>') {
          j++;
          break;
        }
        if (html[j] === '/' && j + 1 < len && html[j + 1] === '>') {
          selfClosing = true;
          j += 2;
          break;
        }
        const nameStart = j;
        while (j < len && isAttrChar(html[j])) j++;
        const attrName = html.slice(nameStart, j).toLowerCase();
        if (!attrName) {
          j++;
          continue;
        }
        while (j < len && isSpace(html[j])) j++;
        let attrVal = '';
        if (j < len && html[j] === '=') {
          j++;
          while (j < len && isSpace(html[j])) j++;
          if (j < len && (html[j] === '"' || html[j] === "'")) {
            const quote = html[j++];
            const valStart = j;
            while (j < len && html[j] !== quote) j++;
            attrVal = html.slice(valStart, j);
            if (j < len && html[j] === quote) j++;
          } else {
            const valStart = j;
            while (j < len && !isSpace(html[j]) && html[j] !== '>') j++;
            attrVal = html.slice(valStart, j);
          }
        }
        attrs[attrName] = attrVal;
      }
      i = j;
      const el = new MiniNode(1, tagName, attrs);
      if (tagName === 'script') {
        el.inert = true;
        el._executed = false;
      }
      stack[stack.length - 1].container.appendChild(el);

      if (RAW_TEXT_TAGS.has(tagName) && !selfClosing) {
        const closeMatch = findClosingRawTag(html, i, tagName);
        if (closeMatch) {
          if (closeMatch.start > i) {
            el.appendChild(new MiniNode(3, '', null, html.slice(i, closeMatch.start)));
          }
          i = closeMatch.end;
        } else {
          if (i < len) el.appendChild(new MiniNode(3, '', null, html.slice(i)));
          i = len;
        }
      } else if (!selfClosing && !VOID_TAGS.has(tagName)) {
        const container = tagName === 'template' ? el.content : el;
        stack.push({ tag: tagName, container });
      }
      continue;
    }
    // Stray '<' treated as literal text.
    pushText('<');
    i++;
  }
  return root;
}

function runSwapTest(useTemplate, payload) {
  const byTag = new Map();
  class MiniHTMLElement extends MiniNode {
    constructor(attrs = {}) { super(1, 'cordis-island', attrs); }
  }
  class TokenizerDOMParser {
    parseFromString(html, mime) {
      assert.equal(mime, 'text/html');
      const frag = parseHtmlFragment(html);
      const head = new MiniNode(1, 'head');
      const body = new MiniNode(1, 'body');
      for (const ch of frag.childNodes.slice()) {
        if (ch.nodeType === 1 && (ch.tagName === 'STYLE' || ch.tagName === 'LINK')) {
          head.appendChild(ch);
        } else {
          body.appendChild(ch);
        }
      }
      return { head, body };
    }
  }
  const doc = {
    readyState: 'complete',
    currentScript: { remove() {} },
    addEventListener() {},
    importNode: (n, deep) => n.cloneNode(!!deep),
    createElement: useTemplate
      ? (tag) => {
          const el = new MiniNode(1, tag);
          if (tag === 'template') {
            Object.defineProperty(el, 'innerHTML', {
              set(h) {
                const parsed = parseHtmlFragment(h);
                el.content.replaceChildren(...parsed.childNodes.slice());
              },
            });
          }
          return el;
        }
      : undefined,
  };
  const customElements = { get: (n) => byTag.get(n), define: (n, c) => byTag.set(n, c) };
  const sandbox = {
    console, URL, location: { origin: 'https://shop.example' },
    encodeURIComponent, Uint8Array, Set, Promise, Object, CustomEvent,
    HTMLElement: MiniHTMLElement, DOMParser: TokenizerDOMParser,
    fetch: async () => ({ ok: true, status: 200, text: async () => payload }),
    document: doc, customElements,
    setTimeout: (fn) => fn(), clearTimeout: () => {},
  };
  sandbox.window = sandbox;
  vm.runInNewContext(rt, sandbox);
  const Ctor = byTag.get('cordis-island');
  const el = new Ctor({ 'data-cordis-island': 'rows', 'data-cordis-server': '1', 'data-cordis-url': '/_server-islands/rows' });
  el.isConnected = true;
  el.connectedCallback();
  return { el, sandbox };
}

(async () => {
  const richPayload =
    '<style nonce="n-123">.x{color:red} /* <span>raw-not-tag</span> */</style>' +
    '<link rel="stylesheet" href="/a.css" nonce="n-123">' +
    '<tr><td>Cell 1</td><td>Cell 2</td></tr>' +
    '<template id="nested-tpl"><span data-inner="yes">Inside Template</span><script nonce="n-123">window.__ran = true;</script></template>' +
    '<script nonce="n-123">if (a < b && c > d) { window.__ran = true; }</script>';

  for (const useTemplate of [true, false]) {
    const label = useTemplate ? 'template' : 'DOMParser';
    const { el, sandbox } = runSwapTest(useTemplate, richPayload);
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));

    assert.equal(sandbox.__ran, undefined, label + ': inert <script> must never execute');

    const byTag = (name) => el.childNodes.find((n) => n.nodeType === 1 && n.tagName === name);
    const styleEl = byTag('STYLE');
    assert.ok(styleEl, label + ': must preserve <style>');
    assert.equal(styleEl.getAttribute('nonce'), 'n-123', label + ': <style> nonce must be preserved');
    assert.equal(styleEl.childNodes.length, 1, label + ': <style> raw text must not parse inner tags');
    assert.equal(styleEl.textContent, '.x{color:red} /* <span>raw-not-tag</span> */');

    const linkEl = byTag('LINK');
    assert.ok(linkEl, label + ': must preserve <link>');
    assert.equal(linkEl.getAttribute('rel'), 'stylesheet');
    assert.equal(linkEl.getAttribute('href'), '/a.css');
    assert.equal(linkEl.getAttribute('nonce'), 'n-123', label + ': <link> nonce must be preserved');

    const trEl = byTag('TR');
    assert.ok(trEl, label + ': must preserve <tr>');
    assert.equal(trEl.childNodes.length, 2, label + ': <tr> must preserve both <td> children');
    assert.equal(trEl.childNodes[0].tagName, 'TD');
    assert.equal(trEl.childNodes[0].textContent, 'Cell 1');
    assert.equal(trEl.childNodes[1].tagName, 'TD');
    assert.equal(trEl.childNodes[1].textContent, 'Cell 2');

    const nestedTpl = byTag('TEMPLATE');
    assert.ok(nestedTpl, label + ': must preserve nested <template>');
    assert.equal(nestedTpl.getAttribute('id'), 'nested-tpl');
    assert.equal(nestedTpl.childNodes.length, 0, label + ': nested <template> children live in .content');
    assert.equal(nestedTpl.content.childNodes.length, 2);
    assert.equal(nestedTpl.content.childNodes[0].tagName, 'SPAN');
    assert.equal(nestedTpl.content.childNodes[0].getAttribute('data-inner'), 'yes');
    assert.equal(nestedTpl.content.childNodes[0].textContent, 'Inside Template');
    const nestedScript = nestedTpl.content.childNodes[1];
    assert.equal(nestedScript.tagName, 'SCRIPT');
    assert.equal(nestedScript.inert, true, label + ': script inside nested <template> must be inert');
    assert.equal(nestedScript.getAttribute('nonce'), 'n-123');

    const scriptEl = byTag('SCRIPT');
    assert.ok(scriptEl, label + ': must preserve top-level <script> node as inert');
    assert.equal(scriptEl.inert, true, label + ': top-level <script> must be marked inert');
    assert.equal(scriptEl._executed, false);
    assert.equal(scriptEl.getAttribute('nonce'), 'n-123', label + ': <script> nonce must be preserved');
    assert.equal(scriptEl.textContent, 'if (a < b && c > d) { window.__ran = true; }', label + ': raw <script> boundary must preserve < and >');
  }

  // Malformed / unclosed tags across both <template> and DOMParser paths.
  const malformedPayload = '<div class="wrap"><span data-k="v">Unclosed text</td><p>Sibling OK</p></div><style nonce="n-m">.unclosed{display:block}';
  for (const useTemplate of [true, false]) {
    const label = useTemplate ? 'template-malformed' : 'DOMParser-malformed';
    const { el } = runSwapTest(useTemplate, malformedPayload);
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    const serialized = el.childNodes.map((n) => n.serialize()).join('');
    assert.ok(serialized.includes('<div class="wrap">'), label + ': wrapper div preserved: ' + serialized);
    assert.ok(serialized.includes('<span data-k="v">Unclosed text'), label + ': unclosed span preserved: ' + serialized);
    assert.ok(serialized.includes('<p>Sibling OK</p>'), label + ': sibling paragraph preserved: ' + serialized);
    assert.ok(serialized.includes('<style nonce="n-m">.unclosed{display:block}</style>'), label + ': unclosed raw-text style preserved: ' + serialized);
  }
})().catch((err) => { console.error(err); process.exit(1); });
"#;

  run_node_vm(js, &[("CORDIS_RUNTIME_JS", &runtime_js)]);
}

#[tokio::test]
async fn server_island_per_request_nonce_and_csp_headers() {
  struct VecSink(Vec<(String, String)>);
  impl cordis_ssr::SsrHeaderSink for VecSink {
    fn has_header(&self, name: &str) -> bool {
      self.0.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
    fn set_header(&mut self, name: &str, value: &str) {
      self.0.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
      self.0.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    fn append_header(&mut self, name: &str, value: &str) {
      self.0.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    fn set_status(&mut self, _status: u16) {}
  }

  let mut reg = ServerIslandRegistry::new().with_render_options(RenderOptions::new());
  reg.register("scripted", |(): (), _| async move { Ok(h("div").child(h("script").text("window.__island = 1;")).child(h("p").text("ok"))) }).expect("register");

  let r1 = reg.render("scripted", None).await.expect("default PerRequest render must succeed");
  let n1 = r1.nonce.as_deref().expect("PerRequest must resolve a nonce");
  assert!(!n1.is_empty());
  assert_eq!(r1.nonce_policy, NoncePolicy::PerRequest);
  assert!(r1.html.contains(&format!("<script nonce=\"{n1}\">")), "unexpected html: {}", r1.html);

  let mut sink = VecSink(Vec::new());
  r1.apply_response_headers_to(&mut sink);
  let csp = sink.0.iter().find(|(k, _)| k == "content-security-policy").map(|(_, v)| v.as_str()).expect("CSP header must be emitted");
  assert!(csp.contains(&format!("'nonce-{n1}'")), "unexpected CSP: {csp}");

  let r2 = reg.render("scripted", None).await.expect("second render must succeed");
  let n2 = r2.nonce.as_deref().expect("second render must resolve a nonce");
  assert_ne!(n1, n2, "PerRequest must generate a fresh nonce per request");
}

#[tokio::test]
async fn server_island_subsecond_ttl_and_cumulative_slot_budget() {
  let key = test_key(b"ttl-budget-k1");
  let opts_subsec = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key.clone()).with_server_island_ttl(std::time::Duration::from_millis(500));
  let shell = render_to_string_with_options(server_island("ping", Vec::new(), h("span").text("...")), &opts_subsec).await.expect("render subsecond ttl shell");
  let tok = shell.split("data-cordis-props=\"").nth(1).and_then(|s| s.split('"').next()).expect("token");

  let mut reg = ServerIslandRegistry::new().with_keys(key.clone());
  reg.register("ping", |(): (), _| async move { Ok(h("b").text("alive")) }).expect("register");
  assert_eq!(reg.render("ping", Some(tok)).await.expect("positive sub-second TTL must not expire immediately").html, "<b>alive</b>");

  // Cumulative slot budget: 3 slots of 100 bytes each exceed max_output_bytes(250) even though each slot individually fits.
  let opts_budget = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key).with_max_output_bytes(Some(250));
  let node = server_island("slots", Vec::new(), h("span").text("...")).slot("a", h("p").text("a".repeat(100))).slot("b", h("p").text("b".repeat(100))).slot("c", h("p").text("c".repeat(100)));
  assert!(matches!(render_to_string_with_options(node, &opts_budget).await, Err(SsrError::Limit(_))));
}

#[tokio::test]
async fn server_island_default_ttl_v1_rejection_and_max_token_bytes() {
  use cordis_ssr::{DEFAULT_SERVER_ISLAND_TTL, decrypt_server_island_props_at};

  assert_eq!(RenderOptions::default().server_island_ttl, Some(DEFAULT_SERVER_ISLAND_TTL));
  assert_eq!(DEFAULT_SERVER_ISLAND_TTL, std::time::Duration::from_secs(300));

  let reg_small = ServerIslandRegistry::new().with_max_props_bytes(128);
  let reg_default = ServerIslandRegistry::new();
  assert!(reg_small.max_token_bytes() < reg_default.max_token_bytes());
  assert!(reg_default.max_token_bytes() < 100 * 1024, "default max_token_bytes should be tightly bounded (~86 KiB), got {}", reg_default.max_token_bytes());

  let key = test_key(b"default-ttl-k1");
  let ring = ServerIslandKeyRing::new(key.clone());

  // Default RenderOptions streaming render emits an expiring v2 token (TTL = DEFAULT_SERVER_ISLAND_TTL).
  let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("unix epoch").as_secs();
  let opts = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled).with_server_island_key(key);
  let shell = render_to_string_with_options(server_island("widget", b"hello".to_vec(), h("span").text("...")), &opts).await.expect("render with default TTL");
  let tok = extract_attr(&shell, "data-cordis-props").expect("emitted token");
  assert_eq!(decrypt_server_island_props_at(&ring, "widget", tok, 1024, now).expect("valid before default TTL expiry"), b"hello");
  assert!(
    matches!(decrypt_server_island_props_at(&ring, "widget", tok, 1024, now + DEFAULT_SERVER_ISLAND_TTL.as_secs() + 10), Err(SsrError::Codec(_))),
    "default RenderOptions token must expire after DEFAULT_SERVER_ISLAND_TTL"
  );

  // Oversized token exceeding max_token_bytes() fails with Limit before base64 decoding.
  let over_tok = "A".repeat(reg_small.max_token_bytes() + 1);
  assert!(matches!(decrypt_server_island_props_at(&ring, "widget", &over_tok, 128, now), Err(SsrError::Limit(_))));

  // Legacy v1 envelope (version byte = 1) must be rejected with Codec error.
  let mut legacy_v1 = vec![1u8];
  legacy_v1.extend_from_slice(&[0x55u8; 12 + 16 + 8]);
  let legacy_tok = base64_url_no_pad(&legacy_v1);
  assert!(matches!(decrypt_server_island_props_at(&ring, "widget", &legacy_tok, 1024, now), Err(SsrError::Codec(_))));
}

fn base64_url_no_pad(bytes: &[u8]) -> String {
  const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
  for chunk in bytes.chunks(3) {
    let b0 = chunk[0] as u32;
    let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
    let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
    let n = (b0 << 16) | (b1 << 8) | b2;
    out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
    out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
    if chunk.len() > 1 {
      out.push(TBL[((n >> 6) & 0x3f) as usize] as char);
    }
    if chunk.len() > 2 {
      out.push(TBL[(n & 0x3f) as usize] as char);
    }
  }
  out
}
