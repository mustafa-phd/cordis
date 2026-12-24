use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};

use cordis_template::{
  BinOp, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_JSON_DEPTH, EscapeContext, Expr, HostRegistry, IrOp, PropSchema, RenderContext, SourceSpan, TEMPLATE_HASH_DOMAIN, TemplateCompiler,
  TemplateError, TemplateValue, VmBudget, VmErrorKind, VmLimits, eval_expression, render_stream, render_to_string, render_to_string_async, split_frontmatter,
};

use crate::{collect_stream, compile, ctx_with_components, map, props, render, render_all_modes};

#[test]
fn escapes_interpolations_and_preserves_raw_html_and_literal_braces() {
  let p = props([("title", TemplateValue::from(r#"<script>alert("x" & 'y')</script>"#)), ("trusted", TemplateValue::from("<strong>ok</strong>"))]);
  let html = render("<h1 data-t=\"{title}\">{title}</h1><div>{@html trusted}</div><style>body { color: red; }</style>", &p, &RenderContext::new()).unwrap();
  assert_eq!(
    html,
    "<h1 data-t=\"&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;\">&lt;script&gt;alert(\"x\" &amp; 'y')&lt;/script&gt;</h1><div><strong>ok</strong></div><style>body { color: red; }</style>"
  );
}

#[test]
fn evaluates_prop_paths_conditionals_loops_and_frontmatter() {
  let src = r#"---
// derived greeting
const greeting = "Hi, " + props.user.name;
let hasItems = items.length > 0;
---
<h1>{greeting}</h1>
{#if !hasItems}<p>empty</p>{:else if items.length == 1}<p>one</p>{:else}<ul>{#each items as item, idx}<li>{idx}:{item}</li>{:else}<li>none</li>{/each}</ul>{/if}"#;
  let user = TemplateValue::Map(map([("name", TemplateValue::from("Ada"))]));
  let items = TemplateValue::List(vec![TemplateValue::from("a"), TemplateValue::from("b")]);
  let html = render(src, &props([("user", user), ("items", items)]), &RenderContext::new()).unwrap();
  assert_eq!(html, "<h1>Hi, Ada</h1>\n<ul><li>0:a</li><li>1:b</li></ul>");

  let empty_html = render("{#each items as x}{x}{:else}<em>none</em>{/each}", &props([("items", TemplateValue::List(vec![]))]), &RenderContext::new()).unwrap();
  assert_eq!(empty_html, "<em>none</em>");
}

#[test]
fn evaluates_expressions_host_functions_and_allowlist() {
  let mut hosts = HostRegistry::new();
  hosts.insert(
    "upper".into(),
    Arc::new(|args: &[TemplateValue]| match args {
      [TemplateValue::String(s)] => Ok(TemplateValue::String(s.to_uppercase())),
      _ => Err("expected 1 string".into()),
    }),
  );
  let env = props([("nums", TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20)])), ("flag", TemplateValue::Bool(true))]);
  let mut budget = VmBudget::new(VmLimits::default());
  assert_eq!(eval_expression("upper('cordis')", &env, &hosts, &mut budget).unwrap(), TemplateValue::from("CORDIS"));
  assert_eq!(eval_expression("nums[1] == 20 && flag ? 'yes' : 'no'", &env, &hosts, &mut budget).unwrap(), TemplateValue::from("yes"));
  assert_eq!(eval_expression("missing_var || 'fallback'", &env, &hosts, &mut budget).unwrap(), TemplateValue::from("fallback"));

  let err = eval_expression("evil()", &env, &hosts, &mut budget).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction(name), .. } if name == "evil"));
}

#[test]
fn enforces_fuel_depth_loop_and_allocation_limits() {
  let env = props([("xs", TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
  let hosts = HostRegistry::new();

  let mut low_fuel = VmBudget::new(VmLimits { max_fuel: 2, ..VmLimits::default() });
  assert!(matches!(eval_expression("1 + 2 + 3 + 4", &env, &hosts, &mut low_fuel), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })));

  let mut low_depth = VmBudget::new(VmLimits { max_depth: 2, ..VmLimits::default() });
  assert!(matches!(eval_expression("(((1)))", &env, &hosts, &mut low_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { .. }, .. })));

  let tpl = compile("{#each xs as x}{x}{/each}");
  let mut ctx = RenderContext::new();
  ctx.limits.max_loop_iterations = 3;
  assert!(matches!(render_to_string(&tpl, &env, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { limit: 3 }, .. })));

  let big_tpl = compile("{s}");
  let mut alloc_ctx = RenderContext::new();
  alloc_ctx.limits.max_allocations = 4;
  assert!(matches!(render_to_string(&big_tpl, &props([("s", TemplateValue::from("abcdefghij"))]), &alloc_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4 }, .. })));
}

#[test]
fn composes_components_prop_defaults_and_slots() {
  let card_schema = PropSchema::from([("role".into(), Some(TemplateValue::from("region")))]);
  let card = Arc::new(TemplateCompiler::new().compile_with_props("<section role=\"{role}\"><h2>{title}</h2><slot>default-body</slot></section>", card_schema).unwrap());
  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(ComponentLibrary::from([("Card".into(), card)]));

  let page = compile("<Card title={heading}><p>Hello {user}</p></Card><Card title=\"Empty\" />");
  let p = props([("heading", TemplateValue::from("News")), ("user", TemplateValue::from("Ada"))]);
  let html = render_to_string(&page, &p, &ctx).unwrap();
  assert_eq!(html, "<section role=\"region\"><h2>News</h2><p>Hello Ada</p></section><section role=\"region\"><h2>Empty</h2>default-body</section>");
}

#[test]
fn rejects_unbalanced_braces_and_unclosed_frontmatter() {
  assert!(TemplateCompiler::new().compile("<p>{unclosed</p>").is_err());
  assert!(TemplateCompiler::new().compile("<p>stray}</p>").is_err());
  assert!(split_frontmatter("---\nconst x = 1;\n<p>no close</p>").is_err());
}

#[test]
fn roundtrips_compiled_template_and_value_via_bounded_postcard() {
  let tpl = compile("<p>{props.user.name}</p>");
  let bytes = tpl.to_postcard().unwrap();
  assert_eq!(CompiledTemplate::from_postcard(&bytes).unwrap(), tpl);

  let val = TemplateValue::Map(map([("k", TemplateValue::List(vec![TemplateValue::Int(7), TemplateValue::Bool(true)]))]));
  assert_eq!(TemplateValue::from_postcard(&val.to_postcard().unwrap()).unwrap(), val);
  assert!(TemplateValue::from_postcard_map(&[0xFF; 64]).is_err());
}

#[tokio::test]
async fn sanitizes_url_srcset_unquoted_and_forbidden_attributes_across_render_modes() {
  assert_eq!(TEMPLATE_HASH_DOMAIN, b"cordis-template-ir-v3\0");

  let src = concat!(
    "<a href=\"{u1}\">1</a>", "<a href={u2}>2</a>", "<a href=\"{proto}:{target}\">3</a>", "<a href={proto}:{target}>4</a>", "<form action=\"{u1}\"><button formaction=\"{u3}\">go</button></form>",
    "<video poster=\"{u4}\" src=\"{u5}\"></video>", "<object data=\"{u1}\"></object>", "<blockquote cite=\"{u1}\"></blockquote>", "<a xlink:href=\"{u1}\">x</a>", "<img srcset=\"{ss}\" />",
    "<img srcset=\"{sa} 1x, {sb} 2x\" />", "<div class={cls}></div>", "<span data-null={missing}></span>", "<button id=\"b1\" onclick=\"{cb}\" class=\"btn\">Click</button>",
    "<button onclick={cb}>Click2</button>", "<iframe srcdoc=\"{doc}\"></iframe>", "<a href=\"{safe}\">ok</a>",
  );
  let tpl = compile(src);
  // Round-trip all EscapeContext & SanitizedAttr variants via postcard.
  assert_eq!(CompiledTemplate::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl);
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::UrlAttr, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::SrcsetAttr, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::AttrUnquoted, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::ForbiddenAttr, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::SanitizedAttr { .. })));

  let p = props([
    ("u1", TemplateValue::from("javascript:alert(1)")),
    ("u2", TemplateValue::from(" \t\nJaVaScRiPt:alert(2)")),
    ("u3", TemplateValue::from("vbscript:msgbox(1)")),
    ("u4", TemplateValue::from("data:text/html,<script>alert(1)</script>")),
    ("u5", TemplateValue::from("//evil.test/x.mp4")),
    ("proto", TemplateValue::from("javascript")),
    ("target", TemplateValue::from("alert(3)")),
    ("ss", TemplateValue::from("javascript:alert(1) 1x, https://example.com/a.png 2x")),
    ("sa", TemplateValue::from("javascript:bad")),
    ("sb", TemplateValue::from("https://example.com/b.png")),
    ("cls", TemplateValue::from("foo onmouseover=alert(1)")),
    ("cb", TemplateValue::from("alert(1)")),
    ("doc", TemplateValue::from("<script>alert(1)</script>")),
    ("safe", TemplateValue::from("https://example.com/p?a=1&b=2")),
  ]);

  let html = render_all_modes(&tpl, &p, &RenderContext::new()).await;
  for expected in [
    "<a href=\"about:blank\">1</a>", "<a href=\"about:blank\">2</a>", "<a href=\"about:blank\">3</a>", "<a href=\"about:blank\">4</a>", "action=\"about:blank\"", "formaction=\"about:blank\"",
    "poster=\"about:blank\"", "src=\"about:blank\"", "data=\"about:blank\"", "cite=\"about:blank\"", "xlink:href=\"about:blank\"", "srcset=\"about:blank 1x, https://example.com/a.png 2x\"",
    "srcset=\"about:blank 1x, https://example.com/b.png 2x\"", "<div class=\"foo onmouseover=alert(1)\"></div>", "<span data-null=\"\"></span>", "<button id=\"b1\" class=\"btn\">Click</button>",
    "<button>Click2</button>", "<iframe></iframe>", "<a href=\"https://example.com/p?a=1&amp;b=2\">ok</a>",
  ] {
    assert!(html.contains(expected), "missing `{expected}` in `{html}`");
  }
  assert!(!html.contains("onclick"));
  assert!(!html.contains("srcdoc"));
}

#[test]
fn skips_html_comments_declarations_and_raw_text_elements() {
  let src = concat!(
    "<!DOCTYPE html>", "<!-- {missing()} <MissingComp /> -->", "<![CDATA[{raw}]]>", "<?xml version=\"1.0\"?>", "<style>body { color: red; }</STYLE>", "<script>const x = { a: 1 };</SCRIPT>",
    "<script src=\"app.js\"></script>", "<textarea>{not_expr}</textarea>", "<title>{not_expr}</title>", "<p>{msg}</p>",
  );
  let html = render(src, &props([("msg", TemplateValue::from("ok"))]), &RenderContext::new()).unwrap();
  for expected in [
    "<!-- {missing()} <MissingComp /> -->", "<style>body { color: red; }</STYLE>", "<script>const x = { a: 1 };</SCRIPT>", "<script src=\"app.js\"></script>", "<textarea>{not_expr}</textarea>",
    "<title>{not_expr}</title>",
  ] {
    assert!(html.contains(expected));
  }
  assert!(html.ends_with("<p>ok</p>"));

  // Unclosed comments, CDATA, style, and script return Parse errors with accurate line numbers.
  for bad in ["line1\n<!-- unclosed", "line1\n<![CDATA[unclosed", "line1\n<style>body {}", "line1\n<script>const x = 1;"] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { span, .. } if span.line == 2), "expected Parse on line 2 for `{bad}`, got {err:?}");
  }
}

#[tokio::test]
async fn parses_brace_aware_component_props_named_slots_and_reusable_slots() {
  let mut ctx = ctx_with_components([
    ("Widget", "<div data-sum=\"{sum}\" data-ok=\"{ok}\" data-json=\"{data}\" data-pat=\"{pattern}\" data-flag=\"{flag}\"></div>"),
    ("Card", "<article><header><slot name=\"header\">no-hdr</slot></header><main><slot>fallback-body</slot></main><footer><slot name=\"footer\">no-ftr</slot></footer></article>"),
    ("Dup", "<section><slot />|<slot /></section>"),
    ("DupAsync", "<section><slot name=\"feed\" />|<slot name=\"feed\" /></section>"),
  ]);

  let host_calls = Arc::new(AtomicUsize::new(0));
  let hc = Arc::clone(&host_calls);
  let mut hosts = HostRegistry::new();
  hosts.insert(
    "once".into(),
    Arc::new(move |_| {
      let n = hc.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(TemplateValue::from(format!("call-{n}")))
    }),
  );

  let async_calls = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&async_calls);
  ctx = ctx.with_async_slot("feed", move || {
    let ac = Arc::clone(&ac);
    async move {
      let n = ac.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(format!("async-{n}"))
    }
  });
  ctx.hosts = Arc::new(hosts);

  // Brace-aware component props: spaces, `>`, quoted JSON, quoted braces, boolean shorthand.
  let html1 = render("<Widget sum={a + b} ok={a > b} data='{\"a\":1}' pattern=\"{id}\" flag />", &props([("a", TemplateValue::Int(5)), ("b", TemplateValue::Int(2))]), &ctx).unwrap();
  assert_eq!(html1, "<div data-sum=\"7\" data-ok=\"true\" data-json=\"{&quot;a&quot;:1}\" data-pat=\"{id}\" data-flag=\"true\"></div>");

  // Unclosed brace in component prop returns Parse error with accurate span.
  let err_brace = TemplateCompiler::new().compile("line1\n<Widget sum={a + b />").unwrap_err();
  assert!(matches!(err_brace, TemplateError::Parse { span, .. } if span.line == 2));

  // Named slots + <template slot="..."> + nested same-tag + default slot.
  let html2 = render(
    "<Card><div slot=\"header\" class=\"h\"><span>{title}</span></div><template slot=\"footer\"><em>End</em></template><p>Body</p></Card>",
    &props([("title", TemplateValue::from("Hi"))]),
    &ctx,
  )
  .unwrap();
  assert_eq!(html2, "<article><header><div class=\"h\"><span>Hi</span></div></header><main><p>Body</p></main><footer><em>End</em></footer></article>");

  // Whitespace-only default slot when named slots exist falls back to <slot>fallback-body</slot>.
  let html3 = render("<Card>\n  <h2 slot=\"header\">OnlyHdr</h2>\n</Card>", &HashMap::new(), &ctx).unwrap();
  assert_eq!(html3, "<article><header><h2>OnlyHdr</h2></header><main>fallback-body</main><footer>no-ftr</footer></article>");

  // Repeated <slot /> renders identical content while evaluating slot expression only once.
  let html4 = render("<Dup><b>{once()}</b></Dup>", &HashMap::new(), &ctx).unwrap();
  assert_eq!(html4, "<section><b>call-1</b>|<b>call-1</b></section>");
  assert_eq!(host_calls.load(Ordering::SeqCst), 1);

  // Repeated async <slot name="feed" /> re-invokes AsyncSlotProducer.
  let html5 = render_to_string_async(&compile("<DupAsync />"), &HashMap::new(), &ctx).await.unwrap();
  assert_eq!(html5, "<section>async-1|async-2</section>");
  assert_eq!(async_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn enforces_depth_limits_and_validates_postcard_templates() {
  let hosts = HostRegistry::new();
  let env = HashMap::new();

  // Deep left-associative binary, field, and index chains rejected at compile time.
  let mut low_depth = VmBudget::new(VmLimits { max_depth: 4, ..VmLimits::default() });
  for expr in ["1 + 1 + 1 + 1 + 1 + 1", "x.a.b.c.d.e", "x[0][0][0][0][0]"] {
    assert!(matches!(eval_expression(expr, &env, &hosts, &mut low_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));
  }

  // Deep manually constructed Expr tree rejected at runtime by eval_expr.
  let mut deep_expr = Expr::Literal(TemplateValue::Int(1));
  for _ in 0..10 {
    deep_expr = Expr::Binary { op: BinOp::Add, left: Box::new(deep_expr), right: Box::new(Expr::Literal(TemplateValue::Int(1))) };
  }
  let mut deep_tpl = compile("");
  deep_tpl.ops = vec![IrOp::TextExpr { expr: deep_expr, span: SourceSpan::default(), context: EscapeContext::Text }];
  let mut ctx = RenderContext::new();
  ctx.limits.max_depth = 4;
  assert!(matches!(render_to_string(&deep_tpl, &env, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));

  // Deep manually constructed IrOp::Conditional tree rejected at runtime and by from_postcard_with_limits.
  let mut deep_op = IrOp::StaticHtml("ok".into());
  for _ in 0..10 {
    deep_op = IrOp::Conditional { branches: vec![(Expr::Literal(TemplateValue::Bool(true)), SourceSpan::default(), vec![deep_op])], else_ops: vec![] };
  }
  let mut deep_op_tpl = compile("");
  deep_op_tpl.ops = vec![deep_op];
  assert!(matches!(render_to_string(&deep_op_tpl, &env, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));
  let deep_bytes = deep_op_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&deep_bytes, &ctx.limits), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));

  // Crafted postcard payload with estimated_size = usize::MAX is clamped and renders safely across all entry points.
  let mut huge_est = compile("<p>safe</p>");
  huge_est.estimated_size = usize::MAX;
  let decoded = CompiledTemplate::from_postcard(&huge_est.to_postcard().unwrap()).unwrap();
  assert_eq!(decoded.estimated_size, VmLimits::default().max_allocations);

  // Even a directly mutated struct with estimated_size = usize::MAX renders safely without panicking.
  assert_eq!(render_all_modes(&huge_est, &env, &RenderContext::new()).await, "<p>safe</p>");
}

#[test]
fn enforces_comprehensive_fuel_and_allocation_budgets() {
  // 1. Billion-laughs component DAG fails deterministically with FuelExhausted.
  let mut comps = ComponentLibrary::new();
  comps.insert("L0".into(), Arc::new(compile("x")));
  for i in 1..=20 {
    comps.insert(format!("L{i}"), Arc::new(compile(&format!("<L{p} /><L{p} />", p = i - 1))));
  }
  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(comps);
  ctx.limits.max_fuel = 500;
  assert!(matches!(render_to_string(&compile("<L20 />"), &HashMap::new(), &ctx), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 500 }, .. })));

  // 2. Static-HTML loop charges allocations and fails with AllocationLimitExceeded.
  let mut loop_ctx = RenderContext::new();
  loop_ctx.limits.max_allocations = 50;
  let xs = props([("xs", TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
  assert!(matches!(render("{#each xs as x}<div>0123456789</div>{/each}", &xs, &loop_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 50 }, .. })));

  // 3. Escaped attribute expansion charges exact escaped byte length (6x for `"`).
  let mut esc_ctx = RenderContext::new();
  esc_ctx.limits.max_allocations = 30;
  let quotes = props([("s", TemplateValue::from("\"\"\"\"\"\""))]); // 6 quotes -> 36 bytes
  assert!(matches!(render("<div title=\"{s}\"></div>", &quotes, &esc_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 30 }, .. })));

  // 4. Primitive loop output charges allocations.
  let mut prim_ctx = RenderContext::new();
  prim_ctx.limits.max_allocations = 10;
  let big_ints = props([("xs", TemplateValue::List(vec![TemplateValue::Int(123_456); 5]))]);
  assert!(matches!(render("{#each xs as x}{x}{/each}", &big_ints, &prim_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. })));

  // 5. Repeated <slot /> copies charge allocations on each emit.
  let mut slot_ctx = ctx_with_components([("Repeat", "<slot /><slot /><slot /><slot />")]);
  slot_ctx.limits.max_allocations = 35;
  assert!(matches!(render("<Repeat>0123456789</Repeat>", &HashMap::new(), &slot_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 35 }, .. })));

  // 6. Expr::Var("props") and BinOp::Add pre-charge allocations.
  let hosts = HostRegistry::new();
  let big_map = props([("a", TemplateValue::from("0123456789abcdef")), ("b", TemplateValue::from("0123456789abcdef"))]);
  for expr in ["props", "a + b"] {
    let mut tiny = VmBudget::new(VmLimits { max_allocations: 10, ..VmLimits::default() });
    assert!(matches!(eval_expression(expr, &big_map, &hosts, &mut tiny), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. })));
  }
}

#[test]
fn evaluates_comparison_precedence_prop_defaults_and_frontmatter_edge_cases() {
  // 1. Relational operators bind tighter than equality, and `+` binds tighter than relational.
  let hosts = HostRegistry::new();
  let env = props([("flag", TemplateValue::Bool(true)), ("items", TemplateValue::List(vec![TemplateValue::Int(1)])), ("a", TemplateValue::Int(2)), ("b", TemplateValue::Int(2))]);
  let mut budget = VmBudget::new(VmLimits::default());
  assert_eq!(eval_expression("flag == items.length > 0", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_expression("a + 1 > b == true", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));

  // 2. prop_schema defaults for props["role"], aliased props, explicit Null override, and shadowing.
  let schema = PropSchema::from([("role".into(), Some(TemplateValue::from("region"))), ("opt".into(), Some(TemplateValue::from("default-opt")))]);
  let tpl = TemplateCompiler::new().compile_with_props("---\nconst p = props; // inline comment\n---\n{props[\"role\"]}|{p.role}|{p[\"opt\"]}|{opt}", schema).unwrap();
  // Explicit Null in props is NOT overwritten by prop_schema default.
  assert_eq!(render_to_string(&tpl, &props([("opt", TemplateValue::Null)]), &RenderContext::new()).unwrap(), "region|region||");

  // Local shadowing of `props` is respected.
  assert_eq!(render("---\nconst props = \"shadowed\";\n---\n{props}", &HashMap::new(), &RenderContext::new()).unwrap(), "shadowed");

  // 3. Inline `//` comments (preserving URLs in strings) and tab-separated keywords.
  let fm_tpl = compile("---\nimport\tCard\tfrom\t\"./Card.cordis\"; // import comment\nconst\turl = \"https://example.com//path\"; // trailing\nlet\tlabel = 'a\\' // b'; // ok\n---\n{url}|{label}");
  assert_eq!(fm_tpl.imports.len(), 1);
  assert_eq!(fm_tpl.imports[0].name, "Card");
  assert_eq!(fm_tpl.imports[0].path, "./Card.cordis");
  assert_eq!(render_to_string(&fm_tpl, &HashMap::new(), &RenderContext::new()).unwrap(), "https://example.com//path|a' // b");

  // 4. Accurate 1-based line numbers for frontmatter errors (including BOM and CRLF).
  for src in ["---\nconst ok = 1;\nbad_statement\n---\n<p>hi</p>", "\u{FEFF}---\r\nconst ok = 1;\r\nbad_statement\r\n---\r\n<p>hi</p>"] {
    assert!(matches!(TemplateCompiler::new().compile(src).unwrap_err(), TemplateError::Parse { span, .. } if span.line == 3));
  }

  // Verify BTreeMap deterministic slot order in IrOp::ComponentCall.
  let slot_tpl = compile("<Card><p slot=\"z\">Z</p><p slot=\"a\">A</p></Card>");
  let IrOp::ComponentCall { slots, .. } = &slot_tpl.ops[0] else {
    panic!("expected ComponentCall");
  };
  let keys: Vec<&String> = slots.keys().collect();
  assert_eq!(keys, vec!["a", "z"]);
  let _: &BTreeMap<String, Vec<IrOp>> = slots;
}

#[tokio::test]
async fn rejects_bare_start_tag_braces_and_sanitizes_start_tag_blocks() {
  // Bare expressions, raw HTML, unexpected directives, and tag closers inside start-tag blocks fail at compile time with Parse + SourceSpan.
  for bad in [
    "line1\n<div {attr}></div>", "line1\n<div {@html raw}></div>", "line1\n<div {#if ok}{attr}{/if}></div>", "line1\n<div {#if ok}{@html raw}{/if}></div>",
    "line1\n<div {#each xs as x}{x}{/each}></div>", "line1\n<div {#if ok}class=\"a\">x{/if}></div>", "line1\n<img {#if ok}alt=\"a\" />{/if}>", "line1\n<div {:else}></div>",
    "line1\n<div {/if}></div>", "line1\n<div {/each}></div>", "line1\n<div {:else if ok}></div>", "line1\n<div {#if ok}class=\"a\"", "line1\n<div {#each xs as x}data-x=\"1\"",
  ] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { span, .. } if span.line == 2), "expected Parse on line 2 for `{bad}`, got {err:?}");
  }

  // Nested start-tag blocks respect VmLimits::max_depth.
  let mut shallow = TemplateCompiler::new();
  shallow.limits.max_depth = 2;
  assert!(matches!(shallow.compile("<div {#if a}{#if b}{#if c}hidden{/if}{/if}{/if}></div>"), Err(TemplateError::Parse { .. })));

  // Start-tag {#if}/{:else if}/{:else} and {#each} apply attribute sanitization, quoting, and forbidden-attr stripping across all render modes.
  let src = concat!(
    "<a {#if active}class=\"on\" disabled href={bad_url} data-cls={cls} onclick={cb} srcdoc={doc}{:else if alt}class=\"alt\"{:else}hidden{/if}>link</a>",
    "<img {#each items as it, idx} data-i=\"{idx}\" srcset={it} onmouseover=\"{cb}\"{/each} />", "<div {#if active}data-tight={cls}{/if}></div>",
  );
  let tpl = compile(src);
  assert_eq!(CompiledTemplate::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl);

  let p = props([
    ("active", TemplateValue::Bool(true)),
    ("alt", TemplateValue::Bool(false)),
    ("bad_url", TemplateValue::from("javascript:alert(1)")),
    ("cls", TemplateValue::from("x onmouseover=alert(1)")),
    ("cb", TemplateValue::from("alert(1)")),
    ("doc", TemplateValue::from("<script>alert(1)</script>")),
    ("items", TemplateValue::List(vec![TemplateValue::from("javascript:bad 1x, https://example.com/a.png 2x")])),
  ]);
  let ctx = RenderContext::new();
  let html = render_all_modes(&tpl, &p, &ctx).await;

  assert!(html.contains("<a class=\"on\" disabled href=\"about:blank\" data-cls=\"x onmouseover=alert(1)\">link</a>"));
  assert!(html.contains("<img  data-i=\"0\" srcset=\"about:blank 1x, https://example.com/a.png 2x\" />"));
  assert!(html.contains("<div data-tight=\"x onmouseover=alert(1)\"></div>"));
  assert!(!html.contains("onclick"));
  assert!(!html.contains("srcdoc"));
  assert!(!html.contains("onmouseover=\"alert"));

  // False branch renders {:else} boolean attribute cleanly.
  let false_props = props([("active", TemplateValue::Bool(false)), ("alt", TemplateValue::Bool(false)), ("items", TemplateValue::List(vec![]))]);
  assert!(render_to_string(&tpl, &false_props, &ctx).unwrap().contains("<a hidden>link</a>"));

  // Top-level static named slot is stripped while nested conditional `slot` attributes remain intact.
  let slot_ctx = ctx_with_components([("Card", "<section><slot name=\"hdr\" /></section>")]);
  assert_eq!(render("<Card><div slot=\"hdr\" {#if active}slot=\"dup\" class=\"ok\"{/if}>Hi</div></Card>", &p, &slot_ctx).unwrap(), "<section><div slot=\"dup\" class=\"ok\">Hi</div></section>");
}

#[tokio::test]
async fn scans_dynamic_url_srcset_markup_as_text_and_peeks_brace_aware_slots() {
  // Dynamic href, src, and srcset attributes with `<!--`, `<script>`, and `<Card/>` do not trigger HTML/component scanning.
  let src = concat!(
    "<a href=\"https://example.com/{p}?a=<!--c-->&b=<script>&c=<Card/>\">1</a>",
    "<img src=\"https://example.com/{p}#<!--x-->\" srcset=\"https://example.com/{p}?x=<Card/> 1x, https://example.com/{p}?y=<script> 2x\" />", "<a href=\"{bad}#<!--c-->\">2</a>",
    "<a href=\"https://example.com/{{lit}}\">3</a>",
  );
  let html = render_all_modes(&compile(src), &props([("p", TemplateValue::from("img")), ("bad", TemplateValue::from("javascript:alert(1)"))]), &RenderContext::new()).await;

  assert!(html.contains("<a href=\"https://example.com/img?a=&lt;!--c--&gt;&amp;b=&lt;script&gt;&amp;c=&lt;Card/&gt;\">1</a>"));
  assert!(html.contains("<img src=\"https://example.com/img#&lt;!--x--&gt;\" srcset=\"https://example.com/img?x=&lt;Card/&gt; 1x, https://example.com/img?y=&lt;script&gt; 2x\" />"));
  assert!(html.contains("<a href=\"about:blank\">2</a>"));
  assert!(html.contains("<a href=\"https://example.com/{lit}\">3</a>"));

  // Named slot elements preceded by `>` inside unquoted/quoted brace expressions, embedded braces, and `{{` route properly and strip `slot`.
  let slot_ctx =
    ctx_with_components([("Card", "<article><header><slot name=\"header\">no-hdr</slot></header><main><slot>no-body</slot></main><footer><slot name=\"footer\">no-ftr</slot></footer></article>")]);
  let slot_src = concat!(
    "<Card>", "<div data-gt={a > b} data-q=\"{a > b ? 'yes' : 'no'}\" data-lit=\"{{x}}\" slot=\"header\">Hdr</div>", "<div data-emb=pre-{a > b}-post slot=\"footer\">Ftr</div>", "<p>Body</p>",
    "</Card>",
  );
  let slot_html = render(slot_src, &props([("a", TemplateValue::Int(5)), ("b", TemplateValue::Int(2))]), &slot_ctx).unwrap();
  assert_eq!(
    slot_html,
    "<article><header><div data-gt=\"true\" data-q=\"yes\" data-lit=\"{x}\">Hdr</div></header><main><p>Body</p></main><footer><div data-emb=\"pre-true-post\">Ftr</div></footer></article>"
  );
  assert!(!slot_html.contains("slot="));

  // Unclosed brace or quote in slotted element still reports a compile-time Parse error.
  assert!(matches!(TemplateCompiler::new().compile("<Card><div data-gt={a > b slot=\"header\">x</div></Card>"), Err(TemplateError::Parse { .. })));
  assert!(matches!(TemplateCompiler::new().compile("<Card><div data-q=\"unclosed slot='header'>x</div></Card>"), Err(TemplateError::Parse { .. })));
}

#[tokio::test]
async fn rejects_dynamic_attribute_name_splicing_and_prevents_loop_attr_concat() {
  // Direct, prefixed, conditional, suffixed, and stray-equals attribute-name splices fail at compile time.
  for bad in [
    "line1\n<div data-{x}=\"1\"></div>", "line1\n<div data-{x}></div>", "line1\n<div on{ev}=\"alert(1)\"></div>", "line1\n<div on{#if ok}click{/if}=\"alert(1)\"></div>",
    "line1\n<a hr{#if ok}ef{/if}=\"{#if ok}javascript:alert(1){/if}\">x</a>", "line1\n<div data-{#if ok}x{/if}=\"1\"></div>", "line1\n<a {#if ok}href{/if}=\"javascript:alert(1)\">x</a>",
    "line1\n<div {#if ok}on{/if}click={cb}></div>", "line1\n<a {#if ok}hr{/if}ef={bad_url}>x</a>", "line1\n<iframe {#if ok}src{/if}doc={doc}></iframe>",
    "line1\n<div {#if a}on{/if}{#if b}click={cb}{/if}></div>", "line1\n<div =\"1\"></div>", "line1\n<div }></div>",
  ] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { span, .. } if span.line == 2), "expected Parse on line 2 for `{bad}`, got {err:?}");
  }

  // Start-tag {#each} without explicit whitespace separates iterations so adjacent iterations cannot form `onclick=` or `href=`.
  let ctx = RenderContext::new();
  let p = props([("xs", TemplateValue::List(vec![TemplateValue::from("1"), TemplateValue::from("javascript:alert(1)")]))]);
  let html = render("<div {#each xs as x}click={x} on{/each}></div><a {#each xs as x}ef={x} hr{/each}>x</a>", &p, &ctx).unwrap();
  assert!(!html.contains("onclick="), "loop iterations spliced into onclick=: {html}");
  assert!(!html.contains("href="), "loop iterations spliced into href=: {html}");

  // Raw-text end tags with attributes/slashes and bang-terminated comments in templates are respected by the scanner.
  let out = render("<!-- c --!><script>var a = 1;</script foo=\"bar\"><p>{name}</p>", &props([("name", TemplateValue::from("Ada"))]), &ctx).unwrap();
  assert_eq!(out, "<!-- c --!><script>var a = 1;</script foo=\"bar\"><p>Ada</p>");
}

#[tokio::test]
async fn avoids_double_escaping_static_entities_in_dynamic_url_and_srcset_attrs() {
  let src = concat!(
    "<a href=\"/search?a=1&amp;b={q}\">search</a>", "<img src=\"/img?w=100&amp;id={id}\" srcset=\"/img?w=100&amp;id={id} 1x, /img?w=200&amp;id={id} 2x\" />",
    "<form action=\"/submit?step=1&amp;next={q}\"></form>", "<a href=\"/dyn?v={raw_ent}\">dyn</a>", "<a href=\"java&#x73;cript:{js}\">obf1</a>", "<a href=\"java&#x73;cript&#x3a;{js}\">obf2</a>",
    "<a href=\"javascript&colon;{js}\">obf3</a>", "<a href=\"&#x2f;&#x2f;evil.test/{id}\">obf4</a>", "<a href=\"{dyn_js}\">dyn_js</a>",
  );
  let p = props([
    ("q", TemplateValue::from("rust&web")),
    ("id", TemplateValue::from("42")),
    ("raw_ent", TemplateValue::from("x&y&amp;z")),
    ("js", TemplateValue::from("alert(1)")),
    ("dyn_js", TemplateValue::from("javascript:alert(2)")),
  ]);
  let html = render_all_modes(&compile(src), &p, &RenderContext::new()).await;

  for expected in [
    "<a href=\"/search?a=1&amp;b=rust&amp;web\">search</a>", "<img src=\"/img?w=100&amp;id=42\" srcset=\"/img?w=100&amp;id=42 1x, /img?w=200&amp;id=42 2x\" />",
    "<form action=\"/submit?step=1&amp;next=rust&amp;web\"></form>", "<a href=\"/dyn?v=x&amp;y&amp;amp;z\">dyn</a>", "<a href=\"about:blank\">obf1</a>", "<a href=\"about:blank\">obf2</a>",
    "<a href=\"about:blank\">obf3</a>", "<a href=\"about:blank\">obf4</a>", "<a href=\"about:blank\">dyn_js</a>",
  ] {
    assert!(html.contains(expected), "missing `{expected}` in `{html}`");
  }
}

#[tokio::test]
async fn decodes_entities_safely_with_multibyte_utf8_in_dynamic_url_and_srcset_attrs() {
  let src = concat!(
    "<a href=\"/search?q={q}&ab=日本語&emoji=🚀✨\">i18n</a>", "<img src=\"/img?id={id}&café=日本語&日;12345678\" srcset=\"/img?id={id}&ab=日本語 1x, /img?id={id}&emoji=🚀✨;2x 2x\" />",
    "<a href=\"/tail?q={q}&\">end-amp</a>", "<a href=\"/pre?a=1&{q}&日本語;\">pre-expr</a>", "<a href=\"/num?q={q}&#日本語&#x日本語&amp;ok=&#x41;\">mixed</a>",
  );
  let p = props([("q", TemplateValue::from("café")), ("id", TemplateValue::from("7"))]);
  let html = render_all_modes(&compile(src), &p, &RenderContext::new()).await;

  for expected in [
    "<a href=\"/search?q=café&amp;ab=日本語&amp;emoji=🚀✨\">i18n</a>",
    "<img src=\"/img?id=7&amp;café=日本語&amp;日;12345678\" srcset=\"/img?id=7&amp;ab=日本語 1x, /img?id=7&amp;emoji=🚀✨;2x 2x\" />", "<a href=\"/tail?q=café&amp;\">end-amp</a>",
    "<a href=\"/pre?a=1&amp;café&amp;日本語;\">pre-expr</a>", "<a href=\"/num?q=café&amp;#日本語&amp;#x日本語&amp;ok=A\">mixed</a>",
  ] {
    assert!(html.contains(expected), "missing `{expected}` in `{html}`");
  }
}

#[test]
fn compiles_expression_dense_multiline_template_in_linear_time_with_exact_spans() {
  const LINES: usize = 3_000;
  let mut src = String::from("---\nconst a = 1;\n---\n");
  for i in 0..LINES {
    let _ = writeln!(src, "<p data-i=\"{i}\">{{x}}-{i}-{{y}}</p>");
  }
  src.push_str("<p>caf\u{00E9} {z}</p>\n");

  let tpl = compile(&src);
  assert!(tpl.ops.len() <= LINES * 5 + 8, "expected linear IR op count for {LINES} lines, got {} ops", tpl.ops.len());

  let spans: Vec<SourceSpan> = tpl
    .ops
    .iter()
    .filter_map(|op| match op {
      IrOp::TextExpr { span, .. } => Some(*span),
      _ => None,
    })
    .collect();
  assert_eq!(spans.len(), LINES * 2 + 1);

  for i in 0..LINES {
    let line_num = 4 + i;
    let prefix_len = format!("<p data-i=\"{i}\">").len();
    assert_eq!(spans[i * 2].line, line_num);
    assert_eq!(spans[i * 2].column, prefix_len + 2);
    assert_eq!(spans[i * 2 + 1].line, line_num);
    assert_eq!(spans[i * 2 + 1].column, prefix_len + format!("{{x}}-{i}-").len() + 2);
  }

  for &idx in &[0, 1, LINES, LINES * 2 - 1, LINES * 2] {
    let sp = spans[idx];
    assert_eq!(sp, SourceSpan::from_offset(&src, sp.offset));
  }
  let utf8_sp = *spans.last().unwrap();
  assert_eq!(utf8_sp.line, 4 + LINES);
  assert_eq!(utf8_sp.column, "<p>caf\u{00E9} {".len() + 1);
}

#[test]
fn serializes_template_value_to_json_string_for_all_variants() {
  assert_eq!(TemplateValue::Null.to_json_string(), "null");
  assert_eq!(TemplateValue::Bool(true).to_json_string(), "true");
  assert_eq!(TemplateValue::Bool(false).to_json_string(), "false");
  assert_eq!(TemplateValue::Int(0).to_json_string(), "0");
  assert_eq!(TemplateValue::Int(-42).to_json_string(), "-42");
  assert_eq!(TemplateValue::Float(3.5).to_json_string(), "3.5");
  assert_eq!(TemplateValue::Float(f64::NAN).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::NEG_INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::String("a\"b\\c\nd".into()).to_json_string(), r#""a\"b\\c\nd""#);

  let list =
    TemplateValue::List(vec![TemplateValue::Null, TemplateValue::Bool(true), TemplateValue::Int(7), TemplateValue::Float(1.25), TemplateValue::Float(f64::NAN), TemplateValue::String("hi".into())]);
  assert_eq!(list.to_json_string(), r#"[null,true,7,1.25,null,"hi"]"#);

  let m = TemplateValue::Map(map([("num", TemplateValue::Int(9)), ("nested", TemplateValue::List(vec![TemplateValue::String("ok".into()), TemplateValue::Float(f64::INFINITY)]))]));
  assert_eq!(m.to_json_string(), r#"{"nested":["ok",null],"num":9}"#);
  assert_eq!(TemplateValue::from_postcard(&m.to_postcard().unwrap()).unwrap(), m);
}

#[test]
fn to_json_string_escapes_rfc8259_strings_and_preserves_unicode() {
  assert_eq!(TemplateValue::String(String::new()).to_json_string(), r#""""#);
  assert_eq!(TemplateValue::String("plain ascii 123".into()).to_json_string(), r#""plain ascii 123""#);
  assert_eq!(TemplateValue::String("\"\\\x08\x0c\n\r\t".into()).to_json_string(), r#""\"\\\b\f\n\r\t""#,);

  // Verify every control byte 0x00..=0x1F is escaped according to RFC 8259.
  for byte in 0u8..0x20 {
    let s = String::from(char::from(byte));
    let expected = match byte {
      0x08 => r#""\b""#.to_owned(),
      0x0C => r#""\f""#.to_owned(),
      b'\n' => r#""\n""#.to_owned(),
      b'\r' => r#""\r""#.to_owned(),
      b'\t' => r#""\t""#.to_owned(),
      other => format!(r#""\u{other:04x}""#),
    };
    assert_eq!(TemplateValue::String(s).to_json_string(), expected, "failed for control byte 0x{byte:02x}");
  }

  assert_eq!(TemplateValue::String("a\0b\x01c\x1fd".into()).to_json_string(), r#""a\u0000b\u0001c\u001fd""#);
  assert_eq!(TemplateValue::String("café 🚀 日本語".into()).to_json_string(), r#""café 🚀 日本語""#);

  // Control characters and quotes in object keys must also be escaped.
  let escaped_key_map = TemplateValue::Map(map([("k\"\\\n\0\x1f", TemplateValue::String("v\t\x08\x0c".into()))]));
  assert_eq!(escaped_key_map.to_json_string(), r#"{"k\"\\\n\u0000\u001f":"v\t\b\f"}"#);
}

#[test]
fn to_json_string_handles_numbers_nesting_and_non_finite_floats() {
  assert_eq!(TemplateValue::Int(i64::MIN).to_json_string(), i64::MIN.to_string());
  assert_eq!(TemplateValue::Int(i64::MAX).to_json_string(), i64::MAX.to_string());
  assert_eq!(TemplateValue::Float(0.0).to_json_string(), "0.0");
  assert_eq!(TemplateValue::Float(-0.5).to_json_string(), "-0.5");
  assert_eq!(TemplateValue::Float(1e20).to_json_string(), "1e+20");
  assert_eq!(TemplateValue::Float(f64::NAN).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::INFINITY).to_json_string(), "null");
  assert_eq!(TemplateValue::Float(f64::NEG_INFINITY).to_json_string(), "null");

  assert_eq!(TemplateValue::List(vec![]).to_json_string(), "[]");
  assert_eq!(TemplateValue::Map(BTreeMap::new()).to_json_string(), "{}");

  let nested = TemplateValue::Map(map([
    ("zeta", TemplateValue::Bool(false)),
    ("alpha", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::List(vec![TemplateValue::Null, TemplateValue::Float(2.5)])])),
    ("mid", TemplateValue::Map(map([("b", TemplateValue::String("two".into())), ("a", TemplateValue::String("one".into()))]))),
  ]));
  let expected = r#"{"alpha":[1,[null,2.5]],"mid":{"a":"one","b":"two"},"zeta":false}"#;
  assert_eq!(nested.to_json_string(), expected);
  assert_eq!(nested.to_string(), expected);
}

fn drop_template_value_iteratively(root: TemplateValue) {
  let mut stack = vec![root];
  while let Some(node) = stack.pop() {
    match node {
      TemplateValue::List(xs) => stack.extend(xs),
      TemplateValue::Map(m) => stack.extend(m.into_values()),
      _ => {}
    }
  }
}

fn assert_valid_json(input: &str) -> usize {
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  enum Container {
    Array,
    Object,
  }
  #[derive(Clone, Copy, PartialEq, Eq)]
  enum Expect {
    Value,
    ArrayValueOrEnd,
    ObjectKeyOrEnd,
    ObjectColon,
    AfterValue,
  }
  let bytes = input.as_bytes();
  let mut i = 0usize;
  let skip_ws = |i: &mut usize| {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r' | b'\n') {
      *i += 1;
    }
  };
  let scan_string = |i: &mut usize| {
    assert_eq!(bytes.get(*i), Some(&b'"'), "expected JSON string at {i}");
    *i += 1;
    while *i < bytes.len() {
      match bytes[*i] {
        b'"' => {
          *i += 1;
          return;
        }
        b'\\' => {
          *i += 1;
          assert!(*i < bytes.len(), "unterminated JSON escape");
          match bytes[*i] {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *i += 1,
            b'u' => {
              assert!(*i + 4 < bytes.len() && bytes[*i + 1..*i + 5].iter().all(u8::is_ascii_hexdigit), "invalid \\u escape");
              *i += 5;
            }
            b => panic!("invalid JSON escape `\\{}`", b as char),
          }
        }
        0x00..=0x1F => panic!("unescaped control byte in JSON string"),
        _ => *i += 1,
      }
    }
    panic!("unterminated JSON string");
  };
  let scan_number = |i: &mut usize| {
    let start = *i;
    if bytes.get(*i) == Some(&b'-') {
      *i += 1;
    }
    match bytes.get(*i) {
      Some(&b'0') => *i += 1,
      Some(b'1'..=b'9') => {
        while *i < bytes.len() && bytes[*i].is_ascii_digit() {
          *i += 1;
        }
      }
      _ => panic!("invalid JSON number at {start}"),
    }
    if bytes.get(*i) == Some(&b'.') {
      *i += 1;
      assert!(bytes.get(*i).is_some_and(u8::is_ascii_digit), "invalid JSON fraction at {start}");
      while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        *i += 1;
      }
    }
    if matches!(bytes.get(*i), Some(b'e' | b'E')) {
      *i += 1;
      if matches!(bytes.get(*i), Some(b'+' | b'-')) {
        *i += 1;
      }
      assert!(bytes.get(*i).is_some_and(u8::is_ascii_digit), "invalid JSON exponent at {start}");
      while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        *i += 1;
      }
    }
  };

  let mut stack = Vec::new();
  let mut expect = Expect::Value;
  let mut max_depth = 0usize;
  loop {
    skip_ws(&mut i);
    match expect {
      Expect::Value | Expect::ArrayValueOrEnd => {
        if expect == Expect::ArrayValueOrEnd && bytes.get(i) == Some(&b']') {
          i += 1;
          assert_eq!(stack.pop(), Some(Container::Array));
          expect = Expect::AfterValue;
          continue;
        }
        match bytes.get(i) {
          Some(&b'[') => {
            i += 1;
            stack.push(Container::Array);
            max_depth = max_depth.max(stack.len());
            expect = Expect::ArrayValueOrEnd;
          }
          Some(&b'{') => {
            i += 1;
            stack.push(Container::Object);
            max_depth = max_depth.max(stack.len());
            expect = Expect::ObjectKeyOrEnd;
          }
          Some(&b'"') => {
            scan_string(&mut i);
            expect = Expect::AfterValue;
          }
          Some(b'-' | b'0'..=b'9') => {
            scan_number(&mut i);
            expect = Expect::AfterValue;
          }
          Some(&b't') if bytes[i..].starts_with(b"true") => {
            i += 4;
            expect = Expect::AfterValue;
          }
          Some(&b'f') if bytes[i..].starts_with(b"false") => {
            i += 5;
            expect = Expect::AfterValue;
          }
          Some(&b'n') if bytes[i..].starts_with(b"null") => {
            i += 4;
            expect = Expect::AfterValue;
          }
          _ => panic!("invalid JSON value at byte {i}"),
        }
      }
      Expect::ObjectKeyOrEnd => {
        if bytes.get(i) == Some(&b'}') {
          i += 1;
          assert_eq!(stack.pop(), Some(Container::Object));
          expect = Expect::AfterValue;
        } else {
          scan_string(&mut i);
          expect = Expect::ObjectColon;
        }
      }
      Expect::ObjectColon => {
        assert_eq!(bytes.get(i), Some(&b':'), "expected `:` at byte {i}");
        i += 1;
        expect = Expect::Value;
      }
      Expect::AfterValue => match stack.last().copied() {
        None => {
          assert_eq!(i, bytes.len(), "trailing JSON data at byte {i}");
          return max_depth;
        }
        Some(Container::Array) => match bytes.get(i) {
          Some(&b',') => {
            i += 1;
            expect = Expect::Value;
          }
          Some(&b']') => {
            i += 1;
            stack.pop();
          }
          _ => panic!("expected `,` or `]` at byte {i}"),
        },
        Some(Container::Object) => match bytes.get(i) {
          Some(&b',') => {
            i += 1;
            skip_ws(&mut i);
            scan_string(&mut i);
            expect = Expect::ObjectColon;
          }
          Some(&b'}') => {
            i += 1;
            stack.pop();
          }
          _ => panic!("expected `,` or `}}` at byte {i}"),
        },
      },
    }
  }
}

fn build_nested_list(depth: usize, leaf: TemplateValue) -> TemplateValue {
  let mut cur = leaf;
  for _ in 0..depth {
    cur = TemplateValue::List(vec![cur]);
  }
  cur
}

fn build_nested_map(depth: usize, leaf: TemplateValue) -> TemplateValue {
  let mut cur = leaf;
  for _ in 0..depth {
    let mut m = BTreeMap::new();
    m.insert("k".to_owned(), cur);
    cur = TemplateValue::Map(m);
  }
  cur
}

#[test]
fn to_json_string_respects_exact_depth_limit_for_lists_and_maps() {
  let exact_list = build_nested_list(DEFAULT_MAX_JSON_DEPTH, TemplateValue::Int(42));
  let exact_list_json = exact_list.to_json_string();
  assert_eq!(exact_list_json, format!("{}42{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
  assert_eq!(assert_valid_json(&exact_list_json), DEFAULT_MAX_JSON_DEPTH);
  drop_template_value_iteratively(exact_list);

  let over_list = build_nested_list(DEFAULT_MAX_JSON_DEPTH + 1, TemplateValue::Int(42));
  let over_list_json = over_list.to_json_string();
  assert_eq!(over_list_json, format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
  assert_eq!(assert_valid_json(&over_list_json), DEFAULT_MAX_JSON_DEPTH);
  drop_template_value_iteratively(over_list);

  let exact_map = build_nested_map(DEFAULT_MAX_JSON_DEPTH, TemplateValue::String("ok".into()));
  let exact_map_json = exact_map.to_json_string();
  assert_eq!(exact_map_json, format!(r#"{}"ok"{}"#, r#"{"k":"#.repeat(DEFAULT_MAX_JSON_DEPTH), "}".repeat(DEFAULT_MAX_JSON_DEPTH)));
  assert_eq!(assert_valid_json(&exact_map_json), DEFAULT_MAX_JSON_DEPTH);
  drop_template_value_iteratively(exact_map);

  let over_map = build_nested_map(DEFAULT_MAX_JSON_DEPTH + 1, TemplateValue::String("ok".into()));
  let over_map_json = over_map.to_json_string();
  assert_eq!(over_map_json, format!("{}null{}", r#"{"k":"#.repeat(DEFAULT_MAX_JSON_DEPTH), "}".repeat(DEFAULT_MAX_JSON_DEPTH)));
  assert_eq!(assert_valid_json(&over_map_json), DEFAULT_MAX_JSON_DEPTH);
  drop_template_value_iteratively(over_map);
}

#[test]
fn to_json_string_handles_deeply_nested_dos_trees_without_stack_overflow() {
  let handle = std::thread::Builder::new()
    .name("json-depth-guard-test".to_owned())
    .stack_size(256 * 1024)
    .spawn(|| {
      const DOS_DEPTH: usize = 10_000;

      // 1. Deeply nested List chain.
      let deep_list = build_nested_list(DOS_DEPTH, TemplateValue::Int(1));
      let list_json = deep_list.to_json_string();
      assert_eq!(list_json, format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
      drop_template_value_iteratively(deep_list);

      // 2. Deeply nested Map chain.
      let deep_map = build_nested_map(DOS_DEPTH, TemplateValue::Bool(true));
      let map_json = deep_map.to_json_string();
      assert_eq!(map_json, format!("{}null{}", r#"{"k":"#.repeat(DEFAULT_MAX_JSON_DEPTH), "}".repeat(DEFAULT_MAX_JSON_DEPTH)));
      drop_template_value_iteratively(deep_map);

      // 3. Alternating Map/List chain with sibling entries before and after the deep child.
      let mut mixed = TemplateValue::String("leaf".into());
      for level in 0..5_000usize {
        mixed = if level % 2 == 0 {
          TemplateValue::List(vec![TemplateValue::Int(0), mixed, TemplateValue::Bool(true)])
        } else {
          let mut m = BTreeMap::new();
          m.insert("a".to_owned(), TemplateValue::Int(1));
          m.insert("b".to_owned(), mixed);
          m.insert("c".to_owned(), TemplateValue::String("x".into()));
          TemplateValue::Map(m)
        };
      }
      let mixed_json = mixed.to_json_string();
      assert_eq!(mixed_json, mixed.to_string());
      assert!(mixed_json.contains("null"), "expected depth truncation to emit null");
      drop_template_value_iteratively(mixed);

      // 4. End-to-end template rendering path with deeply nested prop.
      let tpl = compile("{@html data}");
      let mut ctx = RenderContext::new();
      ctx.limits.max_allocations = 1_000_000;
      let mut p = HashMap::with_capacity(1);
      p.insert("data".to_owned(), build_nested_list(DOS_DEPTH, TemplateValue::Int(7)));
      let rendered = render_to_string(&tpl, &p, &ctx).unwrap();
      assert_eq!(rendered, format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
      for v in p.into_values() {
        drop_template_value_iteratively(v);
      }
      (list_json, map_json, mixed_json, rendered)
    })
    .expect("spawn bounded-stack thread");

  let (list_json, map_json, mixed_json, rendered) = handle.join().expect("deep-nesting JSON test thread panicked");
  for json in [&list_json, &map_json, &mixed_json, &rendered] {
    assert_eq!(assert_valid_json(json), DEFAULT_MAX_JSON_DEPTH);
  }
}

#[tokio::test]
async fn streams_nested_component_slots_directly_with_single_charge_budget() {
  let body_16k = "a".repeat(16 * 1024);
  let p = props([("body", TemplateValue::String(body_16k.clone()))]);

  let assert_exact_budget = |tpl: &CompiledTemplate, ctx: &RenderContext, expected: &str| {
    let mut exact = ctx.clone();
    exact.limits.max_allocations = expected.len();
    assert_eq!(render_to_string(tpl, &p, &exact).unwrap(), expected);
    exact.limits.max_allocations = expected.len() - 1;
    assert!(matches!(render_to_string(tpl, &p, &exact), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
  };

  // 1. Nested-call layout: <L1><L2>...<LD>{body}</LD>...</L2></L1> at depth 4 and depth 16.
  for depth in [4usize, 16usize] {
    let mut comps = ComponentLibrary::new();
    let (mut page_src, mut prefix, mut suffix) = (String::new(), String::new(), String::new());
    for i in 1..=depth {
      comps.insert(format!("L{i}"), Arc::new(compile(&format!("<div data-l=\"{i}\"><slot /></div>"))));
      page_src.push_str(&format!("<L{i}>"));
      prefix.push_str(&format!("<div data-l=\"{i}\">"));
    }
    page_src.push_str("{body}");
    for i in (1..=depth).rev() {
      page_src.push_str(&format!("</L{i}>"));
      suffix.push_str("</div>");
    }
    let expected = format!("{prefix}{body_16k}{suffix}");
    let page = compile(&page_src);
    let mut ctx = RenderContext::new();
    ctx.components = Arc::new(comps);

    assert_eq!(render_all_modes(&page, &p, &ctx).await, expected);
    assert_exact_budget(&page, &ctx, &expected);
  }

  // 2. Forwarded-slot layout chain: Page -> F16 -> F15 -> ... -> F1, each wrapping <slot />.
  let mut fwd_comps = ComponentLibrary::from([("F1".into(), Arc::new(compile("<section data-f=\"1\"><slot /></section>")))]);
  let mut fwd_expected = String::from("<section data-f=\"1\">");
  for i in 2..=16 {
    fwd_comps.insert(format!("F{i}"), Arc::new(compile(&format!("<F{prev}><div data-f=\"{i}\"><slot /></div></F{prev}>", prev = i - 1))));
    fwd_expected.push_str(&format!("<div data-f=\"{i}\">"));
  }
  fwd_expected.push_str(&body_16k);
  fwd_expected.push_str(&"</div>".repeat(15));
  fwd_expected.push_str("</section>");
  let fwd_page = compile("<F16>{body}</F16>");
  let mut fwd_ctx = RenderContext::new();
  fwd_ctx.components = Arc::new(fwd_comps);
  assert_eq!(render_to_string(&fwd_page, &p, &fwd_ctx).unwrap(), fwd_expected);
  assert_exact_budget(&fwd_page, &fwd_ctx, &fwd_expected);

  // 3. Zero-copy borrowed prop forwarding across 16 component layers.
  let mut prop_comps = ComponentLibrary::from([("P1".into(), Arc::new(compile("<p>{payload}</p>")))]);
  for i in 2..=16 {
    prop_comps.insert(format!("P{i}"), Arc::new(compile(&format!("<P{prev} payload={{payload}} tag=\"layer-{i}\" />", prev = i - 1))));
  }
  let mut prop_ctx = RenderContext::new();
  prop_ctx.components = Arc::new(prop_comps);
  assert_exact_budget(&compile("<P16 payload={body} />"), &prop_ctx, &format!("<p>{body_16k}</p>"));
}

#[tokio::test]
async fn preserves_forwarded_named_fallback_scoped_and_many_prop_semantics() {
  let mut ctx = ctx_with_components([
    ("Inner", "<article><header><slot name=\"hdr\">inner-hdr</slot></header><main><slot>inner-body</slot></main><footer><slot name=\"ftr\">inner-ftr</slot></footer></article>"),
    ("Outer", "<Inner><template slot=\"hdr\"><slot name=\"hdr\" /></template><slot /><template slot=\"ftr\"><slot name=\"ftr\" /></template></Inner>"),
    ("LoopCard", "---\nconst local = \"card-local\";\n---\n<li data-l=\"{local}\" data-p=\"{label}\"><slot>empty-item</slot></li>"),
    ("ManyProps", "<span>{p0}-{p9}-{p17}-{dup}</span>"),
    ("AsyncReuse", "<div><slot />|<slot name=\"feed\"><slot /></slot></div>"),
  ]);

  let calls = Arc::new(AtomicUsize::new(0));
  let calls_ref = Arc::clone(&calls);
  let mut hosts = HostRegistry::new();
  hosts.insert(
    "tick".into(),
    Arc::new(move |_| {
      let n = calls_ref.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(TemplateValue::from(format!("t{n}")))
    }),
  );

  ctx = ctx.with_options(cordis_ssr::RenderOptions::default().for_request()).with_async_slot("feed", || async { Ok("LIVE".to_owned()) });
  ctx.hosts = Arc::new(hosts);

  // Forwarded named slot populated, default slot dynamically empty -> falls back to inner-body, footer absent -> inner-ftr.
  assert_eq!(
    render("<Outer><h1 slot=\"hdr\">{title}</h1>{#if show}<p>hidden</p>{/if}</Outer>", &props([("title", TemplateValue::from("Hi")), ("show", TemplateValue::Bool(false))]), &ctx).unwrap(),
    "<article><header><h1>Hi</h1></header><main>inner-body</main><footer>inner-ftr</footer></article>"
  );

  // Lexical scoping inside slots: caller's frontmatter local & loop frame remain visible and are not shadowed by child's frontmatter.
  assert_eq!(
    render(
      "---\nconst local = \"page-local\";\n---\n<ul>{#each items as it, idx}<LoopCard label={it}><b>{local}:{idx}:{it}</b></LoopCard>{/each}</ul>",
      &props([("items", TemplateValue::List(vec![TemplateValue::from("x"), TemplateValue::from("y")]))]),
      &ctx,
    )
    .unwrap(),
    "<ul><li data-l=\"card-local\" data-p=\"x\"><b>page-local:0:x</b></li><li data-l=\"card-local\" data-p=\"y\"><b>page-local:1:y</b></li></ul>"
  );

  // >16 props + duplicate prop key (last-wins).
  let mut many_tag = String::from("<ManyProps");
  for i in 0..18 {
    many_tag.push_str(&format!(" p{i}=\"v{i}\""));
  }
  many_tag.push_str(" dup=\"first\" dup={last} />");
  assert_eq!(render(&many_tag, &props([("last", TemplateValue::from("second"))]), &ctx).unwrap(), "<span>v0-v9-v17-second</span>");

  // Repeated <slot /> inside main output and inside an async fallback evaluates the slot expression only once.
  let stream_html = collect_stream(render_stream(&compile("<AsyncReuse>[{tick()}]</AsyncReuse>"), &HashMap::new(), &ctx).unwrap()).await;
  assert!(stream_html.contains("[t1]") && stream_html.contains("LIVE"), "unexpected stream output: {stream_html}");
  assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn quoted_attr_with_thousands_of_unclosed_braces_fails_in_linear_time() {
  // 16,384 unclosed `{ ` pairs (~32 KiB) in a quoted attribute must not trigger O(N^2) rescanning.
  let payload = "{ ".repeat(16_384);
  let src = format!("<div data-x=\"{payload}\">ok</div>");
  let err = TemplateCompiler::new().compile(&src).unwrap_err();
  let first_open = src.find('{').unwrap();
  assert!(matches!(err, TemplateError::Parse { ref message, span } if message.contains("unbalanced `{`") && span == SourceSpan::from_offset(&src, first_open)), "unexpected error: {err:?}");

  // Mixed valid expressions, escaped braces, and trailing unclosed braces also fail fast at the first unclosed `{`.
  let mixed_prefix = "<div data-x=\"{{{{ {{a}} {{{{ ";
  let mixed_bad = format!("{mixed_prefix}{payload}\"></div>");
  let err_mixed = TemplateCompiler::new().compile(&mixed_bad).unwrap_err();
  assert!(
    matches!(err_mixed, TemplateError::Parse { ref message, span } if message.contains("unbalanced `{`") && span == SourceSpan::from_offset(&mixed_bad, mixed_prefix.len())),
    "unexpected mixed error: {err_mixed:?}"
  );

  // Valid quoted attribute combining escaped braces, expressions with quoted braces, and plain text.
  let valid = "<div data-x=\"{{pre}}-{a}-{b == '}' ? 'eq' : 'ne'}-{{post}}\">hi</div>";
  let p = props([("a", TemplateValue::from("ok")), ("b", TemplateValue::from("}"))]);
  assert_eq!(render(valid, &p, &RenderContext::new()).unwrap(), "<div data-x=\"{pre}-ok-eq-{post}\">hi</div>");
}

#[test]
fn bulk_scans_large_static_html_and_multibyte_utf8_accurately() {
  let mut src = String::with_capacity(280 * 1024);
  let mut expected = String::with_capacity(280 * 1024);
  let chunk = "<section class=\"card\" data-lang=\"ja\"><h2>日本語タイトル 🚀 café &amp; naïve</h2><p>1 < 2 &amp; {{escaped}} }}text{{</p><!-- comment --></section>\n";
  let chunk_out = "<section class=\"card\" data-lang=\"ja\"><h2>日本語タイトル 🚀 café &amp; naïve</h2><p>1 < 2 &amp; {escaped} }text{</p><!-- comment --></section>\n";
  for _ in 0..1_800 {
    src.push_str(chunk);
    expected.push_str(chunk_out);
  }
  let _ = write!(src, "<script>const x = {{a: 1}};</script><p>{{#if ok}}🌟 {{name}} 🌟{{/if}}</p>");
  expected.push_str("<script>const x = {a: 1};</script><p>🌟 Ada 🌟</p>");

  let tpl = compile(&src);
  assert!(tpl.ops.len() <= 16, "expected large static HTML prefix to coalesce into compact IR ops, got {}", tpl.ops.len());

  let mut ctx = RenderContext::new();
  ctx.limits.max_allocations = expected.len() + 1024;
  let rendered = render_to_string(&tpl, &props([("ok", TemplateValue::Bool(true)), ("name", TemplateValue::from("Ada"))]), &ctx).unwrap();
  assert_eq!(rendered, expected);
}

#[test]
fn scans_unterminated_markup_decls_in_linear_time_and_preserves_conditional_slot_attrs() {
  for prefix in ["<!", "<?"] {
    let src = prefix.repeat(16_384);
    let tpl = compile(&src);
    assert_eq!(tpl.ops.len(), 1, "unterminated `{prefix}` run should coalesce into a single static IR op");
    let mut ctx = RenderContext::new();
    ctx.limits.max_allocations = src.len() + 64;
    assert_eq!(render_to_string(&tpl, &HashMap::new(), &ctx).unwrap(), src);
  }

  // Unclosed comments and CDATA still return Parse errors even after `<!` sets `eof_no_gt`.
  for bad in ["<!foo<!-- unclosed", "<?pi<![CDATA[unclosed", "<!-- unclosed", "<![CDATA[unclosed"] {
    assert!(matches!(TemplateCompiler::new().compile(bad), Err(TemplateError::Parse { .. })), "expected Parse error for `{bad}`");
  }

  // Conditional `slot="header"` inside `{#if}` / `{#each}` is not statically routed or stripped.
  let slot_ctx = ctx_with_components([("Card", "<article><header><slot name=\"header\">no-hdr</slot></header><main><slot>no-body</slot></main></article>")]);
  let cond_src = "<Card><div {#if ok}slot=\"header\"{/if}>IfBody</div></Card>";
  assert_eq!(render(cond_src, &props([("ok", TemplateValue::Bool(true))]), &slot_ctx).unwrap(), "<article><header>no-hdr</header><main><div slot=\"header\">IfBody</div></main></article>");
  assert_eq!(render(cond_src, &props([("ok", TemplateValue::Bool(false))]), &slot_ctx).unwrap(), "<article><header>no-hdr</header><main><div >IfBody</div></main></article>");

  let each_src = "<Card><div {#each xs as x}slot=\"header\"{/each}>EachBody</div></Card>";
  assert_eq!(
    render(each_src, &props([("xs", TemplateValue::List(vec![TemplateValue::Int(1)]))]), &slot_ctx).unwrap(),
    "<article><header>no-hdr</header><main><div  slot=\"header\">EachBody</div></main></article>"
  );

  // Top-level static `slot="header"` after a control block still routes to the named slot and strips `slot`.
  let top_src = "<Card><div {#if ok}class=\"on\"{/if} slot=\"header\">TopHdr</div></Card>";
  assert_eq!(render(top_src, &props([("ok", TemplateValue::Bool(true))]), &slot_ctx).unwrap(), "<article><header><div class=\"on\">TopHdr</div></header><main>no-body</main></article>");
}

#[tokio::test]
async fn enforces_vm_budget_on_async_pending_segments_and_buffered_slot_snapshots() {
  // 1. Repeated async slots charge VmBudget per pending segment.
  let loop_tpl = compile("{#each xs as x}<slot name=\"feed\" />{/each}");
  let xs = props([("xs", TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
  let mut ctx = RenderContext::new().with_async_slot("feed", || async { Ok("ok".to_owned()) });
  ctx.limits.max_allocations = 5;
  assert!(matches!(render_to_string_async(&loop_tpl, &xs, &ctx).await, Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 5 }, .. })));
  assert!(matches!(render_stream(&loop_tpl, &xs, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 5 }, .. })));

  // 2. Async slot fallback charges `1 + fallback.len()` when pushing Seg::Pending.
  let fb_tpl = compile("<slot name=\"feed\">0123456789</slot>");
  let mut fb_ctx = RenderContext::new().with_async_slot("feed", || async { Ok("live".to_owned()) });
  fb_ctx.limits.max_allocations = 15;
  assert!(matches!(render_to_string_async(&fb_tpl, &HashMap::new(), &fb_ctx).await, Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 15 }, .. })));

  // 3. Buffered slot snapshot inside an async fallback buffer charges VmBudget.
  let mut snap_ctx = ctx_with_components([("Wrap", "<slot name=\"feed\"><slot /></slot>")]).with_async_slot("feed", || async { Ok("live".to_owned()) });
  snap_ctx.limits.max_allocations = 15;
  assert!(matches!(
    render_to_string_async(&compile("<Wrap>0123456789</Wrap>"), &HashMap::new(), &snap_ctx).await,
    Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 15 }, .. })
  ));

  // 4. render_to_string_async skips loading fallback while preserving error fallback; render_stream emits loading fallback.
  let err_ctx = RenderContext::new().with_async_slot("feed", || async { Err(TemplateError::Render("boom".into())) });
  assert_eq!(render_to_string_async(&fb_tpl, &HashMap::new(), &err_ctx).await.unwrap(), "0123456789");
  let ok_ctx = RenderContext::new().with_options(cordis_ssr::RenderOptions::default().for_request()).with_async_slot("feed", || async { Ok("LIVE".to_owned()) });
  let streamed = collect_stream(render_stream(&fb_tpl, &HashMap::new(), &ok_ctx).unwrap()).await;
  assert!(streamed.contains("0123456789") && streamed.contains("LIVE"));
}

#[tokio::test]
async fn scans_script_raw_text_across_html5_escaped_and_double_escaped_comments() {
  let ctx = RenderContext::new();
  let p = props([("payload", TemplateValue::from("INJECTED"))]);

  // 1. Double-escaped `<script><!-- <script></script> ... --></script>` stays a single StaticHtml literal without evaluating `{payload}`.
  let double_escaped = "<script><!-- <script></script> var x = '{payload}'; // --></script>";
  let tpl = compile(double_escaped);
  assert_eq!(tpl.ops, vec![IrOp::StaticHtml(double_escaped.to_owned())]);
  assert_eq!(render_all_modes(&tpl, &p, &ctx).await, double_escaped);

  // Template text after the real outer `</script>` still compiles and renders normally as EscapeContext::Text.
  let with_trailing = format!("{double_escaped}<p>{{payload}}</p>");
  assert_eq!(render_all_modes(&compile(&with_trailing), &p, &ctx).await, format!("{double_escaped}<p>INJECTED</p>"));

  // 2. Valid JS containing `{` and `}` after HTML5 script comment sequences compiles and renders without parse errors.
  for js_case in [
    "<script><!-- comment --> function f() { return 1; }</script>", "<script><!-- <script>var a = 1;</script> function f() { return 1; } // --></script>",
    "<script><!-- <script>var a = 1;</script> --> function f() { return 1; }</script>",
  ] {
    let js_tpl = compile(js_case);
    assert_eq!(js_tpl.ops, vec![IrOp::StaticHtml(js_case.to_owned())], "expected single StaticHtml for `{js_case}`");
    assert_eq!(render_all_modes(&js_tpl, &p, &ctx).await, js_case);
  }

  // Per HTML5 script data escaped state, `</script>` without an inner `<script>` closes the script element.
  let escaped_close = "<script><!-- comment </script> --><p>{payload}</p>";
  assert_eq!(render_all_modes(&compile(escaped_close), &p, &ctx).await, "<script><!-- comment </script> --><p>INJECTED</p>");

  // 3. Uppercase and mixed-case `<SCRIPT>` tags with HTML5 script comments scan to the real outer closing tag.
  for cased_case in ["<SCRIPT><!-- <SCRIPT></SCRIPT> var x = '{payload}'; function f() { return 1; } // --></SCRIPT>", "<ScRiPt><!-- <ScRiPt></sCrIpT> var y = '{payload}'; // --></ScRiPt >"] {
    let cased_tpl = compile(cased_case);
    assert_eq!(cased_tpl.ops, vec![IrOp::StaticHtml(cased_case.to_owned())], "expected single StaticHtml for `{cased_case}`");
    assert_eq!(render_all_modes(&cased_tpl, &p, &ctx).await, cased_case);
  }

  // 4. Unclosed `<script>` / `<SCRIPT>` ending inside escaped or double-escaped comment states returns an unclosed raw-text Parse error.
  for unclosed in [
    "line1\n<script><!-- unclosed escaped comment", "line1\n<script><!-- <script> unclosed double-escaped", "line1\n<script><!-- <script></script> still escaped without close",
    "line1\n<script><!-- <script></script> var x = '{payload}'; // -->", "line1\n<SCRIPT><!-- <SCRIPT> unclosed upper double-escaped", "line1\n<SCRIPT><!-- <SCRIPT></SCRIPT> // -->",
    "line1\n<script><!-- <script></script> // --></script",
  ] {
    let err = TemplateCompiler::new().compile(unclosed).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { ref message, span } if span.line == 2 && message.contains("unclosed") && message.contains("raw-text element")),
      "expected unclosed raw-text Parse error on line 2 for `{unclosed}`, got {err:?}",
    );
  }
}

#[tokio::test]
async fn enforces_html5_raw_text_self_closing_xmp_noembed_noframes_plaintext_and_preserves_iframe_noscript_sanitization() {
  let ctx = RenderContext::new();
  let p = props([("msg", TemplateValue::from("ok")), ("bad", TemplateValue::from("javascript:alert(1)")), ("doc", TemplateValue::from("<script>alert(1)</script>"))]);

  // 1. Self-closing raw-text tags are rejected at compile time because HTML5 forbids self-closing raw-text elements.
  for bad in ["line1\n<script src=\"app.js\" />", "line1\n<style/>", "line1\n<textarea />", "line1\n<title/>", "line1\n<xmp />", "line1\n<noembed />", "line1\n<noframes />", "line1\n<plaintext />"] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { ref message, span } if span.line == 2 && message.contains("HTML5 forbids self-closing") && message.contains("closing tag")),
      "expected self-closing raw-text Parse error for `{bad}`, got {err:?}",
    );
  }

  // 2. Self-closing raw-text start tag is rejected even when a matching close tag appears later; paired tags scan verbatim.
  let self_close_body = "<script/>const x = { msg };</script><p>{msg}</p>";
  assert!(matches!(
    TemplateCompiler::new().compile(self_close_body),
    Err(TemplateError::Parse { ref message, span }) if span.line == 1 && span.column == 1 && message.contains("HTML5 forbids self-closing `<script>`")
  ));
  let paired_script = "<script src=\"app.js\"></script><p>{msg}</p>";
  assert_eq!(render_all_modes(&compile(paired_script), &p, &ctx).await, "<script src=\"app.js\"></script><p>ok</p>");

  // 3. `xmp`, `noembed`, and `noframes` scan verbatim (case-insensitive) until matching close tags.
  let legacy_raw = "<xmp><div {bad}>raw</div></XMP><noembed>{missing()} <!--</noembed><NoFrames><a {bad}></NOFRAMES><p>{msg}</p>";
  assert_eq!(render_all_modes(&compile(legacy_raw), &p, &ctx).await, "<xmp><div {bad}>raw</div></XMP><noembed>{missing()} <!--</noembed><NoFrames><a {bad}></NOFRAMES><p>ok</p>");

  // 4. `plaintext` consumes everything to EOF verbatim without requiring a closing tag.
  let pt = "<p>{msg}</p><PLAINTEXT>{not_expr}</plaintext><div>unclosed";
  assert_eq!(render_all_modes(&compile(pt), &p, &ctx).await, "<p>ok</p><PLAINTEXT>{not_expr}</plaintext><div>unclosed");

  // Outer block opened before `<plaintext>` fails as unclosed because `<plaintext>` consumes to EOF.
  let pt_in_block = "{#if true}<plaintext>{/if}";
  assert!(matches!(TemplateCompiler::new().compile(pt_in_block), Err(TemplateError::Parse { ref message, .. }) if message.contains("unclosed")));

  // 5. `iframe` and `noscript` stay on normal start-tag attribute scanning so `src`/`srcdoc`/`href` are sanitized.
  let safe_html = render_all_modes(&compile("<iframe src={bad} srcdoc={doc}></iframe><noscript><a href={bad}>x</a></noscript>"), &p, &ctx).await;
  assert_eq!(safe_html, "<iframe src=\"about:blank\"></iframe><noscript><a href=\"about:blank\">x</a></noscript>");
}

#[tokio::test]
async fn rejects_self_closing_raw_text_tags_with_accurate_spans() {
  let cases = [
    ("<script />", "script", 1, 1),
    ("<script/>", "script", 1, 1),
    ("<script src=\"https://example.com/app.js\" />", "script", 1, 1),
    ("<SCRIPT/>", "SCRIPT", 1, 1),
    ("<style />", "style", 1, 1),
    ("<STYLE media=\"screen\" />", "STYLE", 1, 1),
    ("<textarea rows=\"2\" />", "textarea", 1, 1),
    ("<TextArea disabled/>", "TextArea", 1, 1),
    ("<title />", "title", 1, 1),
    ("<Title />", "Title", 1, 1),
    ("<div>\n  <script src=\"app.js\" />\n</div>", "script", 2, 3),
    ("line1\nline2\n    <STYLE />", "STYLE", 3, 5),
    ("<p>ok</p>\n\t<textarea rows=\"2\"\n\t  cols=\"10\" />", "textarea", 2, 2),
    ("<!DOCTYPE html>\n<html>\n  <head><Title /></head>\n</html>", "Title", 3, 9),
  ];
  for (src, tag, expected_line, expected_col) in cases {
    let err = TemplateCompiler::new().compile(src).unwrap_err();
    assert!(
      matches!(
        err,
        TemplateError::Parse { ref message, span }
          if span.line == expected_line
            && span.column == expected_col
            && message.contains("HTML5 forbids self-closing")
            && message.contains(&format!("<{tag}>"))
            && message.contains(&format!("</{tag}>"))
      ),
      "expected self-closing Parse error at {expected_line}:{expected_col} for `{src}`, got {err:?}",
    );
  }

  // Paired raw-text elements (including `/` inside quoted attribute values) compile and keep following text escaped.
  let ctx = RenderContext::new();
  let p = props([("msg", TemplateValue::from("<img src=x onerror=alert(1)>"))]);
  let paired = "<script src=\"https://example.com/app.js\"></script><textarea>{not_expr}</textarea><p>{msg}</p>";
  assert_eq!(render_all_modes(&compile(paired), &p, &ctx).await, "<script src=\"https://example.com/app.js\"></script><textarea>{not_expr}</textarea><p>&lt;img src=x onerror=alert(1)&gt;</p>");
}

#[tokio::test]
async fn direct_numeric_formatting_edge_cases_and_budget_rollback() {
  let ctx = RenderContext::new();
  let tpl = compile("{@html n}|<p>{n}</p>|<div a=\"{n}\" b={n} onclick={n}></div>|<a href=\"{n}\"></a>|<img srcset=\"{n}\">");
  let cases: Vec<(TemplateValue, String)> = vec![
    (TemplateValue::Int(i64::MIN), i64::MIN.to_string()),
    (TemplateValue::Int(i64::MAX), i64::MAX.to_string()),
    (TemplateValue::Int(0), "0".to_owned()),
    (TemplateValue::Int(-42), "-42".to_owned()),
    (TemplateValue::Float(f64::NAN), "NaN".to_owned()),
    (TemplateValue::Float(f64::INFINITY), "inf".to_owned()),
    (TemplateValue::Float(f64::NEG_INFINITY), "-inf".to_owned()),
    (TemplateValue::Float(-0.0), (-0.0_f64).to_string()),
    (TemplateValue::Float(12.345), "12.345".to_owned()),
    (TemplateValue::Float(f64::MAX), f64::MAX.to_string()),
    (TemplateValue::Float(f64::MIN_POSITIVE), f64::MIN_POSITIVE.to_string()),
  ];

  for (val, s) in &cases {
    let expected = format!("{s}|<p>{s}</p>|<div a=\"{s}\" b=\"{s}\"></div>|<a href=\"{s}\"></a>|<img srcset=\"{s}\">");
    assert_eq!(render_all_modes(&tpl, &props([("n", val.clone())]), &ctx).await, expected);
  }

  // Exact VmBudget boundary and rollback checks across numeric modes (including partial-fit rollback).
  let budget_cases: &[(&str, TemplateValue, String)] = &[
    ("{@html n}", TemplateValue::Int(i64::MIN), i64::MIN.to_string()),
    ("{n}", TemplateValue::Int(i64::MIN), i64::MIN.to_string()),
    ("<d a=\"{n}\">", TemplateValue::Float(f64::NAN), "<d a=\"NaN\">".to_owned()),
    ("<d a={n}>", TemplateValue::Int(-12345), "<d a=\"-12345\">".to_owned()),
    ("<a href=\"{n}\">", TemplateValue::Float(42.75), "<a href=\"42.75\">".to_owned()),
    ("<img srcset=\"{n}\">", TemplateValue::Float(f64::INFINITY), "<img srcset=\"inf\">".to_owned()),
    ("{n}", TemplateValue::Float(f64::MAX), f64::MAX.to_string()),
  ];
  for (src, val, expected) in budget_cases {
    let t = compile(src);
    let p = props([("n", val.clone())]);
    let mut exact = RenderContext::new();
    exact.limits.max_allocations = expected.len();
    assert_eq!(render_to_string(&t, &p, &exact).unwrap(), *expected, "exact budget failed for `{src}`");
    exact.limits.max_allocations = expected.len() - 1;
    assert!(
      matches!(render_to_string(&t, &p, &exact), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })),
      "expected AllocationLimitExceeded for `{src}` at budget {}",
      expected.len() - 1
    );
  }

  // ForbiddenAttr writes 0 bytes and charges 0 even for large numbers.
  let forb = compile("<div onclick={n}></div>");
  let mut forb_ctx = RenderContext::new();
  forb_ctx.limits.max_allocations = "<div></div>".len();
  assert_eq!(render_to_string(&forb, &props([("n", TemplateValue::Float(f64::MAX))]), &forb_ctx).unwrap(), "<div></div>");
}

#[tokio::test]
async fn borrowed_frontmatter_locals_shadowing_chaining_and_budget() {
  // 1. Local shadowing prop, later local shadowing earlier local, and self-referencing initializer.
  let shadow_src = "---\nconst x = x + 1;\nconst y = props.label;\nconst y = y + '!';\nconst z = 'first';\nconst z = 'second';\n---\n{x}|{y}|{z}";
  assert_eq!(render_all_modes(&compile(shadow_src), &props([("x", TemplateValue::Int(10)), ("label", TemplateValue::from("hi"))]), &RenderContext::new()).await, "11|hi!|second");

  // 2. Nested component calls do not clobber outer locals (neither after child returns nor inside slots).
  let nested_ctx = ctx_with_components([
    ("Leaf", "---\nconst a = 'leaf-a';\nconst b = props.v;\n---\n[{a}:{b}|<slot />]"),
    ("Mid", "---\nconst a = 'mid-a';\nconst b = props.v;\n---\n({a}:{b}|<Leaf v={b}>{a}:{b}</Leaf>|{a}:{b}|<slot />)"),
  ]);
  let outer_tpl = compile("---\nconst a = 'root-a';\nconst b = props.v;\n---\n{a}:{b}|<Mid v=\"mv\">{a}:{b}</Mid>|{a}:{b}");
  assert_eq!(render_all_modes(&outer_tpl, &props([("v", TemplateValue::from("rv"))]), &nested_ctx).await, "root-a:rv|(mid-a:mv|[leaf-a:mv|mid-a:mv]|mid-a:mv|root-a:rv)|root-a:rv");

  // 3. Empty frontmatter, exactly 16 bindings (slice path), and 20 bindings (map path) with shadowing.
  assert_eq!(render_all_modes(&compile("---\n---\n{v}"), &props([("v", TemplateValue::Int(7))]), &RenderContext::new()).await, "7");

  let mut fm16 = String::from("---\n");
  for i in 0..14 {
    fm16.push_str(&format!("const k{i} = {i};\n"));
  }
  fm16.push_str("const k0 = props.override;\nconst k13 = k0;\n---\n{k0}|{k7}|{k13}");
  assert_eq!(render_all_modes(&compile(&fm16), &props([("override", TemplateValue::from("ok16"))]), &RenderContext::new()).await, "ok16|7|ok16");

  let mut fm20 = String::from("---\n");
  for i in 0..18 {
    fm20.push_str(&format!("const m{i} = {i};\n"));
  }
  fm20.push_str("const m0 = props.override;\nconst m17 = m0 + '-end';\n---\n{m0}|{m9}|{m17}");
  assert_eq!(render_all_modes(&compile(&fm20), &props([("override", TemplateValue::from("ok20"))]), &RenderContext::new()).await, "ok20|9|ok20-end");

  // 4. Chained borrowed locals from props, nested prop fields/indices, prop_schema defaults, literals, and earlier borrowed locals do not clone.
  let mut schema = PropSchema::new();
  schema.insert("def".to_owned(), Some(TemplateValue::from("default-val")));
  let mut chained_src = String::from("---\nconst a0 = props.big;\n");
  for i in 1..10 {
    chained_src.push_str(&format!("const a{i} = a{};\n", i - 1));
  }
  chained_src.push_str("const u = props.user.name;\nconst first = props.items[0];\nconst d = props.def;\nconst lit = 'lit';\nconst pick = a9 || lit;\n---\n{pick}");
  let chained_tpl = TemplateCompiler::new().compile_with_props(&chained_src, schema).unwrap();
  let big = "x".repeat(512);
  let mut user = BTreeMap::new();
  user.insert("name".to_owned(), TemplateValue::from("Ada"));
  let chained_props = props([("big", TemplateValue::String(big.clone())), ("user", TemplateValue::Map(user)), ("items", TemplateValue::List(vec![TemplateValue::from("zero")]))]);
  let mut borrow_ctx = RenderContext::new();
  borrow_ctx.limits.max_allocations = 512;
  assert_eq!(render_to_string(&chained_tpl, &chained_props, &borrow_ctx).unwrap(), big);
  borrow_ctx.limits.max_allocations = 511;
  assert!(matches!(render_to_string(&chained_tpl, &chained_props, &borrow_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 511 }, .. })));

  // Verify the borrowed prop_schema default, nested field, index, and literal values as well.
  let mut schema2 = PropSchema::new();
  schema2.insert("def".to_owned(), Some(TemplateValue::from("default-val")));
  let vals_tpl = TemplateCompiler::new()
    .compile_with_props("---\nconst u = props.user.name;\nconst first = props.items[0];\nconst d = props.def;\nconst lit = 'lit';\nconst d2 = d;\n---\n{u}|{first}|{d2}|{lit}", schema2)
    .unwrap();
  assert_eq!(render_all_modes(&vals_tpl, &chained_props, &RenderContext::new()).await, "Ada|zero|default-val|lit");

  // 5. Computed expressions and bindings referencing owned locals preserve exact VmBudget accounting.
  let owned_tpl = compile("---\nconst computed = props.big + '!';\nconst copy = computed;\n---\n{copy}");
  let mut owned_ctx = RenderContext::new();
  let expected_len = big.len() + 1; // 513
  // Charges: computed (513) + copy clone of owned local (513) + output write (513) = 1539.
  owned_ctx.limits.max_allocations = expected_len * 3;
  assert_eq!(render_to_string(&owned_tpl, &chained_props, &owned_ctx).unwrap(), format!("{big}!"));
  owned_ctx.limits.max_allocations = expected_len * 3 - 1;
  assert!(matches!(render_to_string(&owned_tpl, &chained_props, &owned_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
}

#[tokio::test]
async fn evaluates_arithmetic_operators_precedence_associativity_and_unary_negation() {
  let hosts = HostRegistry::new();
  let env = props([
    ("price", TemplateValue::Int(25)),
    ("qty", TemplateValue::Int(4)),
    ("discount", TemplateValue::Int(10)),
    ("offset", TemplateValue::Int(7)),
    ("a", TemplateValue::Int(6)),
    ("b", TemplateValue::Int(3)),
    ("half", TemplateValue::Float(2.5)),
    ("obj", TemplateValue::Map(map([("val", TemplateValue::Int(9))]))),
    ("arr", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(12)])),
  ]);
  let mut budget = VmBudget::new(VmLimits::default());

  // Precedence: *, /, % bind tighter than +, -, which bind tighter than comparisons and logical ops.
  assert_eq!(eval_expression("2 + 3 * 4", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(14));
  assert_eq!(eval_expression("10 - 2 * 3 + 8 / 2", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(8));
  assert_eq!(eval_expression("price * qty - discount", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(90));
  assert_eq!(eval_expression("qty % 2 == 0 && offset % 2 == 1", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_expression("a * b > price - offset", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(false));

  // Left-to-right associativity for -, +, *, /, %.
  assert_eq!(eval_expression("10 - 3 - 2", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(5));
  assert_eq!(eval_expression("10 - 3 + 2", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(9));
  assert_eq!(eval_expression("24 / 6 / 2", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(2));
  assert_eq!(eval_expression("12 / 3 * 2", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(8));
  assert_eq!(eval_expression("17 % 10 % 4", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(3));

  // Mixed Int/Float promotion.
  assert_eq!(eval_expression("a - half", &env, &hosts, &mut budget).unwrap(), TemplateValue::Float(3.5));
  assert_eq!(eval_expression("qty * half", &env, &hosts, &mut budget).unwrap(), TemplateValue::Float(10.0));
  assert_eq!(eval_expression("offset / 2.0", &env, &hosts, &mut budget).unwrap(), TemplateValue::Float(3.5));
  assert_eq!(eval_expression("5.5 % 2", &env, &hosts, &mut budget).unwrap(), TemplateValue::Float(1.5));

  // Unary negation for variables, grouped expressions, fields, indices, double negation, floats, and i64::MIN literal.
  assert_eq!(eval_expression("-offset", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(-7));
  assert_eq!(eval_expression("-(a + b)", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(-9));
  assert_eq!(eval_expression("-obj.val", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(-9));
  assert_eq!(eval_expression("-arr[1]", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(-12));
  assert_eq!(eval_expression("--offset", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(7));
  assert_eq!(eval_expression("-half", &env, &hosts, &mut budget).unwrap(), TemplateValue::Float(-2.5));
  assert_eq!(eval_expression("a - -b", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(9));
  assert_eq!(eval_expression("a * -b", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(-18));
  assert_eq!(eval_expression("-9223372036854775808", &env, &hosts, &mut budget).unwrap(), TemplateValue::Int(i64::MIN));

  // End-to-end template rendering + postcard roundtrip for all new AST variants.
  let tpl_src = "---\nconst net = price * qty - discount;\nconst neg = -offset;\n---\n<p>{net}|{neg}|{-(a + b)}|{#if net % 10 == 0}even{/if}</p>";
  let tpl = compile(tpl_src);
  assert_eq!(CompiledTemplate::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl);
  assert_eq!(render_all_modes(&tpl, &env, &RenderContext::new()).await, "<p>90|-7|-9|even</p>");

  // Depth limit enforcement for Expr::Neg at compile time and during postcard validation.
  let mut shallow = VmBudget::new(VmLimits { max_depth: 3, ..VmLimits::default() });
  assert!(matches!(eval_expression("----offset", &env, &hosts, &mut shallow), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 3 }, .. })));

  let mut deep_neg = Expr::Var("offset".into());
  for _ in 0..8 {
    deep_neg = Expr::Neg(Box::new(deep_neg));
  }
  let mut deep_tpl = compile("");
  deep_tpl.ops = vec![IrOp::TextExpr { expr: deep_neg, span: SourceSpan::default(), context: EscapeContext::Text }];
  let bytes = deep_tpl.to_postcard().unwrap();
  let tight = VmLimits { max_depth: 4, ..VmLimits::default() };
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&bytes, &tight), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));
}

#[test]
fn rejects_arithmetic_overflow_zero_division_and_type_mismatches_with_vm_errors() {
  let hosts = HostRegistry::new();
  let env = props([
    ("min_i", TemplateValue::Int(i64::MIN)),
    ("max_i", TemplateValue::Int(i64::MAX)),
    ("neg_one", TemplateValue::Int(-1)),
    ("zero_i", TemplateValue::Int(0)),
    ("zero_f", TemplateValue::Float(0.0)),
    ("s", TemplateValue::from("text")),
    ("flag", TemplateValue::Bool(true)),
  ]);

  // Checked overflow and division/modulo by zero must return TemplateError::Vm without panicking.
  for expr in [
    "-min_i", "--9223372036854775808", "max_i + 1", "min_i - 1", "max_i * 2", "10 / 0", "10 / zero_i", "10 % 0", "10 % zero_i", "10.0 / 0.0", "10 / zero_f", "10.0 / zero_i", "10.0 % 0.0",
    "10 % zero_f", "10.0 % zero_i", "min_i / -1", "min_i / neg_one", "min_i % -1", "min_i % neg_one",
  ] {
    let mut budget = VmBudget::new(VmLimits::default());
    let err = eval_expression(expr, &env, &hosts, &mut budget).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::ArithmeticError(_), .. }), "expected ArithmeticError for `{expr}`, got {err:?}");
  }

  // Non-numeric operands return TypeMismatch.
  for expr in ["-s", "-flag", "s - 1", "flag * 2", "s / 2", "s % 2"] {
    let mut budget = VmBudget::new(VmLimits::default());
    let err = eval_expression(expr, &env, &hosts, &mut budget).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. }), "expected TypeMismatch for `{expr}`, got {err:?}");
  }
}

#[test]
fn reports_exact_subslice_parse_error_spans_across_frontmatter_directives_props_and_multiline_exprs() {
  let cases: &[(&str, &str)] = &[
    ("frontmatter binding", "---\nconst x = a + $;\n---\n<p>{x}</p>"),
    ("indented frontmatter with BOM and CRLF", "\u{FEFF}---\r\n  let total =   price * $;\r\n---\r\n<p>{total}</p>"),
    ("@html with leading spaces", "<div>\n  {  @html   foo + $ }\n</div>"),
    ("#if condition", "<p>\n  {#if   a + $}ok{/if}\n</p>"),
    (":else if condition", "<p>\n  {#if ok}a\n  {:else if   b * $}b{/if}\n</p>"),
    ("start-tag :else if condition", "<div\n  {#if ok}class=\"a\"{:else if  b + $}class=\"b\"{/if}></div>"),
    ("#each iterable", "<ul>\n  {#each   items + $ as it}<li>{it}</li>{/each}\n</ul>"),
    ("component prop single-line", "<Card\n  count={   a + $ } />"),
    ("component prop multi-line", "<Card\n  count={\n    a +\n      $\n  } />"),
    ("multi-line text expression", "<p>{\n  a +\n    b *\n      $\n}</p>"),
    ("multi-line text expression starting on first line", "<p>{ a +\n  b -\n  $ }</p>"),
  ];

  for &(label, src) in cases {
    let expected_off = src.find('$').expect("test case must contain `$` marker");
    let expected = SourceSpan::from_offset(src, expected_off);
    let err = TemplateCompiler::new().compile(src).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { span, .. } if span == expected),
      "case `{label}`: expected Parse error at {expected:?} (line {}, col {}), got {err:?}",
      expected.line,
      expected.column
    );
  }
}

#[tokio::test]
async fn component_closing_tags_match_exact_case_while_html_and_slot_stay_case_insensitive() {
  let ctx = ctx_with_components([
    ("Header", "<div class=\"hdr-wrap\"><slot name=\"top\" /><slot /></div>"),
    ("HEADER", "<section class=\"upper\"><slot /></section>"),
    ("Card", "<article><slot name=\"head\" /><slot /></article>"),
  ]);

  // Semantic wrapper component around same-name lowercase HTML element
  assert_eq!(render_all_modes(&compile("<Header><header><h1>Title</h1></header></Header>"), &HashMap::new(), &ctx).await, "<div class=\"hdr-wrap\"><header><h1>Title</h1></header></div>");

  // Slotted HTML element with the same lowercase name inside matching component
  assert_eq!(
    render_all_modes(&compile("<Header><header slot=\"top\">Top</header><header>Body</header></Header>"), &HashMap::new(), &ctx).await,
    "<div class=\"hdr-wrap\"><header>Top</header><header>Body</header></div>"
  );

  // Nested same-name components and distinct-case components
  assert_eq!(render_all_modes(&compile("<Card><Card>inner</Card></Card>"), &HashMap::new(), &ctx).await, "<article><article>inner</article></article>");
  assert_eq!(
    render_all_modes(&compile("<Header><HEADER>upper</HEADER><header>lower</header></Header>"), &HashMap::new(), &ctx).await,
    "<div class=\"hdr-wrap\"><section class=\"upper\">upper</section><header>lower</header></div>"
  );

  // Trailing whitespace / slash before `>` in component close tags, and prefix non-matching
  assert_eq!(render_all_modes(&compile("<Header ><header>ok</header></Header \t>"), &HashMap::new(), &ctx).await, "<div class=\"hdr-wrap\"><header>ok</header></div>");
  assert_eq!(render_all_modes(&compile("<Card>ok</Card/>"), &HashMap::new(), &ctx).await, "<article>ok</article>");
  assert!(matches!(
    TemplateCompiler::new().compile("<Header>x</HeaderExtra>"),
    Err(TemplateError::Parse { ref message, .. }) if message.contains("missing `</Header>`")
  ));

  // Mismatched case component closing tags produce parse errors
  for bad in ["<Card>hello</card>", "<Card>hello</CARD>", "<Header>hello</header>"] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { ref message, .. } if message.contains("missing `</")), "expected missing close-tag parse error for `{bad}`, got {err:?}");
  }

  // HTML elements and `<slot>` outlets remain ASCII case-insensitive
  let slot_ctx = ctx_with_components([("SlotCase", "<div><slot>fallback</SLOT></div>")]);
  assert_eq!(render_all_modes(&compile("<SlotCase />"), &HashMap::new(), &slot_ctx).await, "<div>fallback</div>");
  assert_eq!(render_all_modes(&compile("<Card><div slot=\"head\">H</DIV><p>B</P></Card>"), &HashMap::new(), &ctx).await, "<article><div>H</DIV><p>B</P></article>");
}

#[test]
fn scans_repeated_unclosed_close_tags_in_linear_time() {
  for (label, open, repeat_chunk, expected_missing) in
    [("component", "<Card>", "</Card  ", "missing `</Card>`"), ("slot", "<slot>", "</slot  ", "missing `</slot>`"), ("slotted-html", "<Card><div slot=\"a\">", "</div  ", "missing `</div>`")]
  {
    let src = format!("{open}{}", repeat_chunk.repeat(16_384));
    let err = TemplateCompiler::new().compile(&src).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { ref message, span } if message.contains(expected_missing) && span.line == 1), "case `{label}`: expected `{expected_missing}`, got {err:?}");
  }
}

#[test]
fn reports_exact_deferred_error_spans_for_multiline_expressions_and_compiles_large_expr_linearly() {
  use cordis_template::compile_expression;

  let limits = VmLimits::default();
  let base = SourceSpan::new(10, 5, 100);

  // 1. Overflowing integer literal reports token start span, not end of scanned digits.
  let int_src = "[\n  \"café\",\n  999999999999999999999999999999\n]";
  let int_off = int_src.find("999999").unwrap();
  let err = compile_expression(int_src, base, &limits).unwrap_err();
  assert_eq!(err, TemplateError::parse("invalid int", SourceSpan::new(12, 3, 100 + int_off)));

  // 2. Unexpected token on first line (uses base.column) and subsequent line (resets column).
  let tok_first = "a + @";
  let err = compile_expression(tok_first, base, &limits).unwrap_err();
  assert_eq!(err, TemplateError::parse("unexpected token at `@`", SourceSpan::new(10, 9, 104)));

  let tok_multi = "a +\n  \"héllo\" +\n    $";
  let tok_off = tok_multi.find('$').unwrap();
  let err = compile_expression(tok_multi, base, &limits).unwrap_err();
  assert_eq!(err, TemplateError::parse("unexpected token at `$`", SourceSpan::new(12, 5, 100 + tok_off)));

  // 3. Unexpected end of expression reports position after trailing whitespace.
  let eof_src = "a +\n  ";
  let err = compile_expression(eof_src, base, &limits).unwrap_err();
  assert_eq!(err, TemplateError::parse("unexpected end of expression", SourceSpan::new(11, 3, 100 + eof_src.len())));

  // 4. Unterminated string literal and unterminated escape report opening quote span even with multi-byte UTF-8 and embedded newlines.
  let unterm_str = "[\n  'café',\n  \"unterminated\n  🚀 text";
  let str_off = unterm_str.find("\"unterminated").unwrap();
  let err = compile_expression(unterm_str, base, &limits).unwrap_err();
  assert_eq!(err, TemplateError::parse("unterminated string literal", SourceSpan::new(12, 3, 100 + str_off)));

  let unterm_esc = "a +\n  \"café \\";
  let esc_off = unterm_esc.find("\"café").unwrap();
  let err = compile_expression(unterm_esc, base, &limits).unwrap_err();
  assert_eq!(err, TemplateError::parse("unterminated escape", SourceSpan::new(11, 3, 100 + esc_off)));

  // 5. Large expression with 2,000 primary tokens compiles in linear time and preserves exact AST.
  const ITEMS: usize = 2_000;
  let mut big = String::from("[\n");
  for i in 0..ITEMS {
    if i > 0 {
      big.push_str(",\n");
    }
    if i % 2 == 0 {
      let _ = write!(big, "  \"item-{i}-café\"");
    } else {
      let _ = write!(big, "  {i}");
    }
  }
  big.push_str("\n]");

  let expr = compile_expression(&big, SourceSpan::new(1, 1, 0), &limits).unwrap();
  let Expr::List(items) = expr else {
    panic!("expected Expr::List");
  };
  assert_eq!(items.len(), ITEMS);
  assert_eq!(items[0], Expr::Literal(TemplateValue::from("item-0-café")));
  assert_eq!(items[1], Expr::Literal(TemplateValue::Int(1)));
  assert_eq!(items[ITEMS - 1], Expr::Literal(TemplateValue::Int((ITEMS - 1) as i64)));

  let mut budget = VmBudget::new(VmLimits { max_fuel: (ITEMS * 2 + 16) as u64, max_allocations: big.len() * 2, ..VmLimits::default() });
  let evaluated = eval_expression(&big, &HashMap::new(), &HostRegistry::new(), &mut budget).unwrap();
  let TemplateValue::List(values) = evaluated else {
    panic!("expected TemplateValue::List");
  };
  assert_eq!(values.len(), ITEMS);
  assert_eq!(values[0], TemplateValue::from("item-0-café"));
  assert_eq!(values[ITEMS - 1], TemplateValue::Int((ITEMS - 1) as i64));
}

#[tokio::test]
async fn routes_slotted_raw_text_elements_to_named_slots_and_preserves_body_verbatim() {
  let ctx = ctx_with_components([("Layout", "<html><head><slot name=\"head\" /></head><body><main><slot>default-fallback</slot></main><section><slot name=\"editor\" /></section></body></html>")]);

  // 1. `<title>`, `<style>`, `<script>`, and `<textarea>` with static `slot` route to their named slots,
  // strip only `slot`, preserve other attributes, preserve raw text verbatim, and do not leak into default slot.
  let page = concat!(
    "<Layout>", "<title slot=\"head\">A &amp; B < 2 \"quoted\"</title>", "<style type=\"text/css\" slot=\"head\" media=\"screen\">.card > p { content: \"<x>\"; }</style>",
    "<script defer slot='head' data-cfg='{{\"k\":1}}'>if (a < b && c > d) { const s = \"{not_expr}\"; }</script>",
    "<textarea slot=editor rows=\"4\" cols=\"40\"><div class=\"raw\">\"hello\" & {not_expr}</div></textarea>", "<p>Body content</p>", "</Layout>",
  );
  let rendered = render_all_modes(&compile(page), &HashMap::new(), &ctx).await;
  assert_eq!(
    rendered,
    concat!(
      "<html><head>", "<title>A &amp; B < 2 \"quoted\"</title>", "<style type=\"text/css\" media=\"screen\">.card > p { content: \"<x>\"; }</style>",
      "<script defer data-cfg='{\"k\":1}'>if (a < b && c > d) { const s = \"{not_expr}\"; }</script>", "</head><body><main>", "<p>Body content</p>", "</main><section>",
      "<textarea rows=\"4\" cols=\"40\"><div class=\"raw\">\"hello\" & {not_expr}</div></textarea>", "</section></body></html>",
    )
  );

  // 2. When only slotted raw-text elements are passed, default slot receives nothing and renders fallback.
  let head_only = "<Layout>\n  <STYLE SLOT=\"head\">body { margin: 0; }</STYLE>\n  <script slot=\"head\">const ok = 1 < 2;</script>\n</Layout>";
  assert_eq!(
    render_all_modes(&compile(head_only), &HashMap::new(), &ctx).await,
    "<html><head><STYLE>body { margin: 0; }</STYLE><script>const ok = 1 < 2;</script></head><body><main>default-fallback</main><section></section></body></html>"
  );

  // 3. Unslotted raw-text elements inside component bodies stay in the default slot verbatim.
  let unslotted = "<Layout><style>.inline { color: red; }</style><script>const x = 1 < 2;</script></Layout>";
  assert_eq!(
    render_all_modes(&compile(unslotted), &HashMap::new(), &ctx).await,
    "<html><head></head><body><main><style>.inline { color: red; }</style><script>const x = 1 < 2;</script></main><section></section></body></html>"
  );

  // 4. Raw-text elements outside component bodies keep identical behavior (including `slot` attr untouched).
  let top_level = "<style slot=\"head\">.top { color: blue; }</style><script slot=\"head\">const a = 1 < 2;</script>";
  assert_eq!(render_all_modes(&compile(top_level), &HashMap::new(), &ctx).await, top_level);

  // 5. Self-closing slotted raw-text elements inside components still fail with the HTML5 self-closing error.
  for bad in ["<Layout><style slot=\"head\" /></Layout>", "<Layout><script slot=\"head\"/></Layout>", "<Layout><title slot=\"head\" /></Layout>", "<Layout><textarea slot=\"editor\" /></Layout>"] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { ref message, .. } if message.contains("HTML5 forbids self-closing") && message.contains("closing tag")),
      "expected self-closing raw-text Parse error for `{bad}`, got {err:?}",
    );
  }
}

#[tokio::test]
async fn stack_buffered_props_and_slots_match_heap_fallbacks_and_restore_nested_slot_scopes() {
  use std::fmt::Write as _;

  // 1. Props: verify 1, 16 (stack array boundary), and 17 (HashMap fallback) inside loops across all render modes.
  for prop_count in [1usize, 16, 17] {
    let mut comp_body = String::from("<p>");
    let mut call_attrs = String::new();
    let mut expected_one = String::from("<p>");
    for i in 0..prop_count {
      let _ = write!(comp_body, "{{p{i}}}-");
      let _ = write!(call_attrs, " p{i}={{item + \"_{i}\"}}");
      let _ = write!(expected_one, "x_{i}-");
    }
    comp_body.push_str("</p>");
    expected_one.push_str("</p>");

    let ctx = ctx_with_components([("Row", comp_body.as_str())]);
    let page = format!("{{#each items as item}}<Row{call_attrs} />{{/each}}");
    let data = props([("items", TemplateValue::List(vec![TemplateValue::from("x"), TemplateValue::from("x")]))]);
    let rendered = render_all_modes(&compile(&page), &data, &ctx).await;
    assert_eq!(rendered, format!("{expected_one}{expected_one}"), "prop_count={prop_count}");
  }

  // 2. Slots: verify 1 (Single), 2 (Small), 8 (Small boundary), and 9 (Many fallback), including replay of a slot.
  for slot_count in [1usize, 2, 8, 9] {
    let mut comp_body = String::from("<div>");
    let mut call_children = String::new();
    let mut expected = String::from("<div>");
    for i in 0..slot_count {
      if i == 0 {
        comp_body.push_str("<slot />|<slot />|");
        call_children.push_str("<span>s0</span>");
        expected.push_str("<span>s0</span>|<span>s0</span>|");
      } else {
        let _ = write!(comp_body, "<slot name=\"s{i}\" />|");
        let _ = write!(call_children, "<span slot=\"s{i}\">s{i}</span>");
        let _ = write!(expected, "<span>s{i}</span>|");
      }
    }
    comp_body.push_str("</div>");
    expected.push_str("</div>");

    let ctx = ctx_with_components([("Panel", comp_body.as_str())]);
    let page = format!("<Panel>{call_children}</Panel>");
    let rendered = render_all_modes(&compile(&page), &HashMap::new(), &ctx).await;
    assert_eq!(rendered, expected, "slot_count={slot_count}");
  }

  // 3. Per-frame scope lookup + caller scope restoration inside nested component slots in a loop.
  let svc = cordis_template::TemplateService::new();
  svc.register_template("pages/Badge.cordis", "<b class=\"root\">{label}</b>").unwrap();
  svc.register_template("ui/Badge.cordis", "<b class=\"ui\">{label}</b>").unwrap();
  svc.register_template("ui/Wrapper.cordis", "---\nimport Badge from \"./Badge.cordis\";\n---\n<section><Badge label=\"before\" />|<slot />|<Badge label=\"after\" /></section>").unwrap();
  svc
    .register_template(
      "pages/index.cordis", "---\nimport Wrapper from \"../ui/Wrapper.cordis\";\nimport Badge from \"./Badge.cordis\";\n---\n{#each items as item}<Wrapper><Badge label={item} /></Wrapper>{/each}",
    )
    .unwrap();

  let data = props([("items", TemplateValue::List(vec![TemplateValue::from("one"), TemplateValue::from("two")]))]);
  let expected = concat!(
    "<section><b class=\"ui\">before</b>|<b class=\"root\">one</b>|<b class=\"ui\">after</b></section>",
    "<section><b class=\"ui\">before</b>|<b class=\"root\">two</b>|<b class=\"ui\">after</b></section>",
  );
  assert_eq!(svc.render("pages/index.cordis", &data).unwrap().html, expected);
  assert_eq!(collect_stream(svc.render_stream("pages/index.cordis", &data).unwrap()).await, expected);
}

#[test]
fn rejects_dangling_equals_and_unquoted_quotes_in_html_attributes() {
  for bad in [
    "<iframe {#if x}srcdoc={/if} title=\"{payload}\"></iframe>", "<div {#if x}onclick={:else}data-a=1{/if} title=\"{payload}\"></div>",
    "<div {#each xs as x}onclick={/each} title=\"{payload}\"></div>", "<a href=>link</a>", "<img src=/>", "<div data-x=", "<div data-x=a\"{payload}\"></div>", "<div data-x=a'{payload}'></div>",
    "<a href=https://example.com/\"{payload}>link</a>", "<a href=https://example.com/'{payload}>link</a>", "<div data-x=foo\"bar></div>",
  ] {
    let err = TemplateCompiler::new().compile(bad).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error for `{bad}`, got {err:?}");
  }

  // Valid unquoted dynamic attributes (including quotes inside `{...}` expressions) still compile and render safely.
  let p = props([("id", TemplateValue::from("42\" onclick=alert(1)")), ("path", TemplateValue::from("a/b")), ("ok", TemplateValue::Bool(true))]);
  assert_eq!(
    render("<div data-id=item-{id} data-tag=pre-{ok ? \"yes\" : 'no'}><a href=https://example.com/{path}>ok</a></div>", &p, &RenderContext::new()).unwrap(),
    "<div data-id=\"item-42&quot; onclick=alert(1)\" data-tag=\"pre-yes\"><a href=\"https://example.com/a/b\">ok</a></div>"
  );
  assert_eq!(render("<div {#if ok}class=active{/if} title=\"hi\">ok</div>", &p, &RenderContext::new()).unwrap(), "<div class=active title=\"hi\">ok</div>");
}

#[test]
fn routes_direct_slot_outlets_via_static_slot_attributes() {
  let ctx = ctx_with_components([
    ("Inner", "<article><header><slot name=\"hdr\">inner-hdr</slot></header><main><slot>inner-body</slot></main><aside><slot name=\"dst\">inner-dst</slot></aside></article>"),
    ("OuterDirect", "<Inner><slot name=\"hdr\" slot=\"hdr\" /><slot name=\"src\" slot=\"dst\">outer-dst-fb</slot><slot /></Inner>"),
    ("OuterDefaultToNamed", "<Inner><slot slot=\"hdr\">default-hdr-fb</slot></Inner>"),
    ("OuterEdgeAttrs", "<Inner><slot slot=\"\" /><slot slot /><slot slot={dyn_slot} /><slot name=\"hdr\" slot=\"first\" slot=\"hdr\" /></Inner>"),
  ]);

  // Direct `<slot name="hdr" slot="hdr" />` and `<slot name="src" slot="dst" />` route without polluting default slot.
  assert_eq!(
    render("<OuterDirect><h1 slot=\"hdr\">Title</h1><p slot=\"src\">FromSrc</p><span>Body</span></OuterDirect>", &HashMap::new(), &ctx).unwrap(),
    "<article><header><h1>Title</h1></header><main><span>Body</span></main><aside><p>FromSrc</p></aside></article>"
  );

  // Absent forwarded slots fall back cleanly without polluting the default slot.
  assert_eq!(render("<OuterDirect />", &HashMap::new(), &ctx).unwrap(), "<article><header>inner-hdr</header><main>inner-body</main><aside>outer-dst-fb</aside></article>");

  // `<slot slot="hdr" />` routes caller's default slot into `Inner`'s `hdr` slot and leaves `Inner`'s default slot on fallback.
  assert_eq!(
    render("<OuterDefaultToNamed><em>MainAsHdr</em></OuterDefaultToNamed>", &HashMap::new(), &ctx).unwrap(),
    "<article><header><em>MainAsHdr</em></header><main>inner-body</main><aside>inner-dst</aside></article>"
  );
  assert_eq!(render("<OuterDefaultToNamed />", &HashMap::new(), &ctx).unwrap(), "<article><header>default-hdr-fb</header><main>inner-body</main><aside>inner-dst</aside></article>");

  // Empty, boolean, and dynamic `slot` attrs stay unrouted (default slot); repeated static `slot` uses last-wins.
  assert_eq!(
    render("<OuterEdgeAttrs><b slot=\"hdr\">Win</b></OuterEdgeAttrs>", &props([("dyn_slot", TemplateValue::from("dst"))]), &ctx).unwrap(),
    "<article><header><b>Win</b></header><main>inner-body</main><aside>inner-dst</aside></article>"
  );
}

#[test]
fn many_named_slots_o1_lookup_replay_fallback_and_bounded_alloc_weight() {
  // 1. Component with 16 named slots (> SMALL_SLOTS = 8): lookup, replay, and missing-slot fallback.
  let mut comp = String::from("<section>");
  let mut call = String::from("<Many>");
  let mut expected = String::from("<section>");
  for i in 0..16 {
    let _ = write!(comp, "<slot name=\"s{i}\">fb{i}</slot>|");
    if i % 4 != 3 {
      let _ = write!(call, "<span slot=\"s{i}\">v{i}</span>");
      let _ = write!(expected, "<span>v{i}</span>|");
    } else {
      let _ = write!(expected, "fb{i}|");
    }
  }
  comp.push_str("<slot name=\"s0\">fb0</slot>|<slot name=\"missing\">miss</slot></section>");
  call.push_str("</Many>");
  expected.push_str("<span>v0</span>|miss</section>");

  let ctx = ctx_with_components([("Many", comp.as_str())]);
  assert_eq!(render(&call, &HashMap::new(), &ctx).unwrap(), expected);

  // 2. `TemplateValue::alloc_weight_capped` exact parity and O(1) oversized collection rejection.
  assert_eq!(TemplateValue::List(vec![]).alloc_weight_capped(0), 1);
  assert_eq!(TemplateValue::List(vec![]).alloc_weight_capped(10), 1);
  assert_eq!(TemplateValue::Map(BTreeMap::new()).alloc_weight_capped(0), 1);
  assert_eq!(TemplateValue::Map(BTreeMap::new()).alloc_weight_capped(10), 1);

  let big_list = TemplateValue::List(vec![TemplateValue::Int(1); 100_000]);
  assert!(big_list.alloc_weight_capped(0) > 0);
  assert!(big_list.alloc_weight_capped(10) > 10);
  assert_eq!(big_list.alloc_weight_capped(100_001), 100_001);
  assert_eq!(big_list.alloc_weight_capped(usize::MAX), 100_001);

  let mut big_map = BTreeMap::new();
  for i in 0..50_000 {
    big_map.insert(format!("k{i:05}"), TemplateValue::Int(i as i64));
  }
  let big_map_val = TemplateValue::Map(big_map);
  let expected_map_weight = 1 + 50_000 * (6 + 1);
  assert!(big_map_val.alloc_weight_capped(0) > 0);
  assert!(big_map_val.alloc_weight_capped(10) > 10);
  assert!(big_map_val.alloc_weight_capped(expected_map_weight - 1) > expected_map_weight - 1);
  assert_eq!(big_map_val.alloc_weight_capped(expected_map_weight), expected_map_weight);
  assert_eq!(big_map_val.alloc_weight_capped(usize::MAX), expected_map_weight);
}

#[test]
fn bounds_vm_comparisons_by_fuel_and_depth_with_nested_numeric_and_nan_semantics() {
  use cordis_template::{VmBudget, eval_expression};

  // 1. Nested Int/Float equality and IEEE 754 NaN inequality.
  let hosts = HostRegistry::new();
  let env = props([
    ("l_int", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Map(map([("n", TemplateValue::Int(2))]))])),
    ("l_flt", TemplateValue::List(vec![TemplateValue::Float(1.0), TemplateValue::Map(map([("n", TemplateValue::Float(2.0))]))])),
    ("nan_a", TemplateValue::List(vec![TemplateValue::Float(f64::NAN)])),
    ("nan_b", TemplateValue::List(vec![TemplateValue::Float(f64::NAN)])),
    ("s_a", TemplateValue::from("café_a")),
    ("s_b", TemplateValue::from("café_b")),
  ]);
  let mut budget = VmBudget::new(VmLimits::default());
  assert_eq!(eval_expression("l_int == l_flt", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_expression("l_int != l_flt", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(false));
  assert_eq!(eval_expression("nan_a == nan_b", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(false));
  assert_eq!(eval_expression("nan_a != nan_b", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_expression("s_a < s_b", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_expression("s_b > s_a", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));

  // 2. Fuel exhaustion on large string and container comparisons.
  let big_str = "a".repeat(20_000);
  let big_list = TemplateValue::List(vec![TemplateValue::Int(1); 5_000]);
  let big_env = props([("sa", TemplateValue::String(big_str.clone())), ("sb", TemplateValue::String(big_str)), ("la", big_list.clone()), ("lb", big_list)]);
  for expr in ["sa == sb", "sa < sb", "la == lb"] {
    let mut low = VmBudget::new(VmLimits { max_fuel: 50, ..VmLimits::default() });
    let err = eval_expression(expr, &big_env, &hosts, &mut low).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. }), "expected FuelExhausted for `{expr}`, got {err:?}");
  }

  // 3. 10,000-level deep tree equality returns DepthExceeded on a 256 KiB stack without stack overflow.
  let handle = std::thread::Builder::new()
    .name("vm-eq-depth-test".to_owned())
    .stack_size(256 * 1024)
    .spawn(|| {
      let a = build_nested_list(10_000, TemplateValue::Int(1));
      let b = build_nested_list(10_000, TemplateValue::Int(1));
      let mut deep_env = HashMap::new();
      deep_env.insert("a".to_owned(), a);
      deep_env.insert("b".to_owned(), b);
      let mut bgt = VmBudget::new(VmLimits::default());
      let err = eval_expression("a == b", &deep_env, &HostRegistry::new(), &mut bgt).unwrap_err();
      assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { .. }, .. }), "expected DepthExceeded, got {err:?}");
      for v in deep_env.into_values() {
        drop_template_value_iteratively(v);
      }
    })
    .expect("spawn bounded-stack thread");
  handle.join().expect("deep-eq test thread panicked");
}

#[test]
fn stop_keyword_matching_is_linear_and_enforces_exact_boundaries() {
  // 1. Thousands of `{:else if}` branches with large trailing whitespace compile linearly and render accurately.
  let mut src = String::from("{#if flag}hit");
  for i in 0..2_000 {
    let _ = write!(src, "{{:else if x == {i}}}b{i}");
  }
  src.push_str("{:else}none{/if}");
  src.push_str(&" ".repeat(64 * 1024));

  let tpl = compile(&src);
  let mut ctx = RenderContext::new();
  ctx.limits.max_allocations = 128 * 1024;
  let rendered = render_to_string(&tpl, &props([("flag", TemplateValue::Bool(false)), ("x", TemplateValue::Int(1_999))]), &ctx).unwrap();
  assert!(rendered.starts_with("b1999"));

  // 2. Exact keyword boundary acceptance (`{ /if }`, `{:else}`, `{:else if x}`) vs rejection (`{:elseif}`, `{/iffy}`, `{:else_if}`, `{/if2}`).
  assert_eq!(render("{#if a}A{:else if b}B{:else}C{ /if }", &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(true))]), &RenderContext::new()).unwrap(), "B");
  for bad in ["{#if a}ok{:elseif b}no{/if}", "{#if a}ok{/iffy}", "{#if a}ok{:else_if b}no{/if}", "{#if a}ok{/if2}"] {
    assert!(matches!(TemplateCompiler::new().compile(bad), Err(TemplateError::Parse { .. })), "expected Parse error for `{bad}`");
  }
}

#[tokio::test]
async fn rejects_raw_html_directive_inside_all_html_attributes_and_preserves_text_context() {
  // 1. Every HTML attribute category (quoted, unquoted, URL, srcset, event-handler, srcdoc) and
  //    nested `{#if}` / `{:else if}` / `{:else}` / `{#each}` blocks inside attributes must reject `{@html ...}`.
  let attr_cases = [
    ("double-quoted regular attr", "line1\n<div title=\"{@html val}\"></div>", "{@html"),
    ("single-quoted regular attr", "line1\n<div title='{@html val}'></div>", "{@html"),
    ("quoted attr with leading whitespace", "line1\n<div title=\"{  @html val }\"></div>", "{  @html"),
    ("quoted attr mixed static+raw", "line1\n<div title=\"pre-{@html val}-post\"></div>", "{@html"),
    ("unquoted regular attr", "line1\n<div title={@html val}></div>", "{@html"),
    ("unquoted regular attr mixed", "line1\n<div data-x=pre{@html val}></div>", "{@html"),
    ("quoted href url attr", "line1\n<a href=\"{@html url}\">link</a>", "{@html"),
    ("unquoted href url attr", "line1\n<a href={@html url}>link</a>", "{@html"),
    ("quoted src url attr", "line1\n<img src=\"{@html url}\" />", "{@html"),
    ("quoted action url attr", "line1\n<form action=\"{@html url}\"></form>", "{@html"),
    ("quoted xlink:href url attr", "line1\n<a xlink:href=\"{@html url}\">x</a>", "{@html"),
    ("quoted srcset attr", "line1\n<img srcset=\"{@html ss} 1x\" />", "{@html"),
    ("unquoted srcset attr", "line1\n<img srcset={@html ss} />", "{@html"),
    ("quoted onclick event attr", "line1\n<button onclick=\"{@html cb}\">go</button>", "{@html"),
    ("unquoted onmouseover event attr", "line1\n<div onmouseover={@html cb}></div>", "{@html"),
    ("quoted srcdoc attr", "line1\n<iframe srcdoc=\"{@html doc}\"></iframe>", "{@html"),
    ("unquoted srcdoc attr", "line1\n<iframe srcdoc={@html doc}></iframe>", "{@html"),
    ("nested #if inside quoted attr", "line1\n<div title=\"{#if ok}{@html val}{/if}\"></div>", "{@html"),
    ("nested :else if inside quoted attr", "line1\n<div title=\"{#if a}x{:else if b}{@html val}{/if}\"></div>", "{@html"),
    ("nested :else inside quoted attr", "line1\n<div title=\"{#if ok}x{:else}{@html val}{/if}\"></div>", "{@html"),
    ("nested #each inside quoted attr", "line1\n<div title=\"{#each xs as x}{@html x}{/each}\"></div>", "{@html"),
    ("nested #each :else inside quoted attr", "line1\n<div title=\"{#each xs as x}{x}{:else}{@html val}{/each}\"></div>", "{@html"),
    ("nested #if inside unquoted attr", "line1\n<div title={#if ok}{@html val}{/if}></div>", "{@html"),
    ("nested #if inside url attr", "line1\n<a href=\"{#if ok}{@html url}{/if}\">link</a>", "{@html"),
    ("nested #each inside srcset attr", "line1\n<img srcset=\"{#each xs as x}{@html x} 1x{/each}\" />", "{@html"),
    ("nested #if inside onclick attr", "line1\n<button onclick=\"{#if ok}{@html cb}{/if}\">go</button>", "{@html"),
    ("nested #if inside srcdoc attr", "line1\n<iframe srcdoc=\"{#if ok}{@html doc}{/if}\"></iframe>", "{@html"),
    ("attr inside start-tag #if block", "line1\n<div {#if ok}title=\"{@html val}\"{/if}></div>", "{@html"),
    ("attr inside start-tag #each block", "line1\n<div {#each xs as x}data-x=\"{@html x}\"{/each}></div>", "{@html"),
  ];

  let line2_start = "line1\n".len();
  for (label, src, marker) in attr_cases {
    let expected_off = src.find(marker).expect("marker in test case") + 1;
    let expected_col = expected_off - line2_start + 1;
    let err = TemplateCompiler::new().compile(src).unwrap_err();
    match err {
      TemplateError::Parse { message, span } => {
        assert_eq!(span.line, 2, "{label}: expected line 2, got {span:?} ({message})");
        assert_eq!(span.column, expected_col, "{label}: expected column {expected_col}, got {span:?} ({message})");
        assert_eq!(span.offset, expected_off, "{label}: unexpected offset in {span:?}");
        assert!(message.contains("{@html ...}") && message.contains("{expr}"), "{label}: expected actionable error message, got `{message}`");
      }
      other => panic!("{label}: expected TemplateError::Parse, got {other:?}"),
    }
  }

  // 2. Literal escaped braces `{{@html ...}}` in attributes remain valid static text.
  let escaped_braces = compile("<div title=\"{{@html val}}\"></div>");
  assert_eq!(render_all_modes(&escaped_braces, &HashMap::new(), &RenderContext::new()).await, "<div title=\"{@html val}\"></div>");

  // 3. Regression: `{@html ...}` continues to compile and render raw HTML unchanged in `EscapeContext::Text`
  //    (top-level, element body, and inside `{#if}` / `{#each}` blocks in text content).
  let text_src = "{@html lead}<section>{#if show}{@html body}{/if}<ul>{#each items as item}<li>{@html item}</li>{/each}</ul></section>";
  let text_tpl = compile(text_src);
  let p = props([
    ("lead", TemplateValue::from("<em>hi</em>")),
    ("show", TemplateValue::Bool(true)),
    ("body", TemplateValue::from("<p data-x=\"1\">raw &amp; ok</p>")),
    ("items", TemplateValue::List(vec![TemplateValue::from("<b>a</b>"), TemplateValue::from("<i>b</i>")])),
  ]);
  let rendered = render_all_modes(&text_tpl, &p, &RenderContext::new()).await;
  assert_eq!(rendered, "<em>hi</em><section><p data-x=\"1\">raw &amp; ok</p><ul><li><b>a</b></li><li><i>b</i></li></ul></section>");
}

#[test]
fn repeated_quoted_attrs_with_unclosed_braces_fail_fast_in_linear_time() {
  // Thousands of separate quoted attributes each containing an unclosed `{` must fail fast on the first `{`.
  let mut single_attrs = String::with_capacity(64 * 1024);
  for i in 0..4_096 {
    let _ = write!(single_attrs, " a{i}=\"{{\"");
  }
  assert!(single_attrs.contains("a0=\"{\"") && single_attrs.contains("a4095=\"{\""));

  for src in [format!("<div{single_attrs}>x</div>"), format!("<Card><div{single_attrs} slot=\"hdr\">x</div></Card>")] {
    let first_open = src.find('{').unwrap();
    let err = TemplateCompiler::new().compile(&src).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { ref message, span } if message.contains("unbalanced `{`") && span == SourceSpan::from_offset(&src, first_open)),
      "expected fail-fast unbalanced brace Parse error at first `{{`, got {err:?}",
    );
  }
}

#[test]
fn rejects_oversized_template_source_before_scanning() {
  use cordis_template::DEFAULT_MAX_SOURCE_BYTES;

  // Default 1 MiB limit accepts exact boundary and rejects 1 byte over.
  let at_limit = "a".repeat(DEFAULT_MAX_SOURCE_BYTES);
  assert!(TemplateCompiler::new().compile(&at_limit).is_ok());

  let over_default = "a".repeat(DEFAULT_MAX_SOURCE_BYTES + 1);
  let err = TemplateCompiler::new().compile(&over_default).unwrap_err();
  assert!(
    matches!(err, TemplateError::Parse { ref message, span } if message.contains("exceeds maximum limit") && span == SourceSpan::new(1, 1, 0)),
    "expected oversized source Parse error, got {err:?}",
  );

  // Configurable limit via builder rejects even unparsed/malformed oversized inputs immediately.
  let small = TemplateCompiler::new().with_max_source_bytes(32);
  assert!(small.compile("<p>fits within 32 bytes</p>").is_ok());
  let over_small = format!("<div a=\"{}\">", "{ ".repeat(64));
  let err_small = small.compile(&over_small).unwrap_err();
  assert!(
    matches!(err_small, TemplateError::Parse { ref message, span } if message.contains("exceeds maximum limit") && message.contains("32 bytes") && span == SourceSpan::new(1, 1, 0)),
    "expected custom size limit Parse error, got {err_small:?}",
  );
}

#[tokio::test]
async fn single_pass_start_tag_slot_detection_matches_unslotted_and_slotted_ir() {
  let ctx = ctx_with_components([("Card", "<article><header><slot name=\"hdr\">no-hdr</slot></header><main><slot>no-body</slot></main><footer><slot name=\"ftr\">no-ftr</slot></footer></article>")]);

  let src = concat!(
    "<Card>", "<div class=\"h\" data-id={id} slot=\"hdr\"><span>{title}</span></div>", "<p class=\"body\" data-ok={ok}>Hello {title}</p>", "<br class=\"sep\" />",
    "<template slot=\"ftr\"><em data-k={id}>End</em></template>", "</Card>",
  );
  let tpl = compile(src);
  let p = props([("id", TemplateValue::Int(7)), ("title", TemplateValue::from("Ada")), ("ok", TemplateValue::Bool(true))]);
  let html = render_all_modes(&tpl, &p, &ctx).await;
  assert_eq!(
    html,
    "<article><header><div class=\"h\" data-id=\"7\"><span>Ada</span></div></header><main><p class=\"body\" data-ok=\"true\">Hello Ada</p><br class=\"sep\" /></main><footer><em data-k=\"7\">End</em></footer></article>"
  );

  // Dynamic or empty `slot` attributes remain unslotted and are preserved on the element.
  let dyn_slot = compile("<Card><div slot=\"{name}\">Dyn</div><div slot=\"\">Empty</div></Card>");
  let dyn_html = render_all_modes(&dyn_slot, &props([("name", TemplateValue::from("hdr"))]), &ctx).await;
  assert_eq!(dyn_html, "<article><header>no-hdr</header><main><div slot=\"hdr\">Dyn</div><div slot=\"\">Empty</div></main><footer>no-ftr</footer></article>");
}

#[test]
fn vm_exact_large_integer_and_ieee754_nan_comparisons() {
  let ctx = RenderContext::new();
  let eval = |expr: &str, p: &HashMap<String, TemplateValue>| render(&format!("{{{expr}}}"), p, &ctx).unwrap();

  // > 2^53 mixed i64 / f64 comparisons must not lose precision via `i64 as f64`.
  let big_p = props([
    ("i_odd", TemplateValue::Int(9_007_199_254_740_993)),
    ("i_even", TemplateValue::Int(9_007_199_254_740_992)),
    ("f_even", TemplateValue::Float(9_007_199_254_740_992.0)),
    ("i_max", TemplateValue::Int(i64::MAX)),
    ("i_max_m1", TemplateValue::Int(i64::MAX - 1)),
    ("f_2p63", TemplateValue::Float(9_223_372_036_854_775_808.0)),
    ("f_below_max", TemplateValue::Float(9_223_372_036_854_774_784.0)),
    ("i_min", TemplateValue::Int(i64::MIN)),
    ("f_neg_2p63", TemplateValue::Float(-9_223_372_036_854_775_808.0)),
    ("f_inf", TemplateValue::Float(f64::INFINITY)),
    ("f_ninf", TemplateValue::Float(f64::NEG_INFINITY)),
    ("f_nzero", TemplateValue::Float(-0.0)),
    ("f_nhalf", TemplateValue::Float(-0.5)),
  ]);
  assert_eq!(eval("i_odd == f_even", &big_p), "false");
  assert_eq!(eval("i_odd != f_even", &big_p), "true");
  assert_eq!(eval("i_odd > f_even", &big_p), "true");
  assert_eq!(eval("i_odd >= f_even", &big_p), "true");
  assert_eq!(eval("i_odd < f_even", &big_p), "false");
  assert_eq!(eval("i_odd <= f_even", &big_p), "false");
  assert_eq!(eval("f_even < i_odd", &big_p), "true");
  assert_eq!(eval("f_even > i_odd", &big_p), "false");
  assert_eq!(eval("i_even == f_even", &big_p), "true");
  assert_eq!(eval("i_even <= f_even", &big_p), "true");
  assert_eq!(eval("i_even >= f_even", &big_p), "true");
  assert_eq!(eval("i_max == f_2p63", &big_p), "false");
  assert_eq!(eval("i_max < f_2p63", &big_p), "true");
  assert_eq!(eval("i_max > f_below_max", &big_p), "true");
  assert_eq!(eval("i_max > i_max_m1", &big_p), "true");
  assert_eq!(eval("i_min == f_neg_2p63", &big_p), "true");
  assert_eq!(eval("i_min > f_ninf", &big_p), "true");
  assert_eq!(eval("i_max < f_inf", &big_p), "true");
  assert_eq!(eval("0 == f_nzero", &big_p), "true");
  assert_eq!(eval("0 > f_nhalf", &big_p), "true");
  assert_eq!(eval("-1 < f_nhalf", &big_p), "true");

  // IEEE 754 NaN comparisons never abort with TypeMismatch.
  let nan_p = props([("nan", TemplateValue::Float(f64::NAN)), ("n", TemplateValue::Int(1)), ("f", TemplateValue::Float(1.5))]);
  for expr in ["nan < n", "nan <= n", "nan > n", "nan >= n", "nan == n", "n < nan", "n <= nan", "n > nan", "n >= nan", "nan < f", "nan <= f", "nan > f", "nan >= f", "nan == nan", "nan < nan"] {
    assert_eq!(eval(expr, &nan_p), "false", "expected `{expr}` to evaluate to false");
  }
  for expr in ["nan != n", "n != nan", "nan != f", "nan != nan"] {
    assert_eq!(eval(expr, &nan_p), "true", "expected `{expr}` to evaluate to true");
  }

  // Incompatible types still produce a TypeMismatch VM error.
  let err = render("{1 < 'a'}", &HashMap::new(), &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. }), "expected TypeMismatch, got {err:?}");
}

#[test]
fn parser_handles_multiline_loops_and_rejects_malformed_loops_dynamic_slot_and_trailing_equals() {
  let ctx = RenderContext::new();
  let items = props([("items", TemplateValue::List(vec![TemplateValue::from("a"), TemplateValue::from("b")]))]);

  // 1. Multiline `{#each}` headers and string literals containing ` as ` compile and render cleanly.
  assert_eq!(render("{#each items\n  as item}{item}{/each}", &items, &ctx).unwrap(), "ab");
  assert_eq!(render("{#each items\n  as\n  item,\n  idx}{idx}:{item};{/each}", &items, &ctx).unwrap(), "0:a;1:b;");
  assert_eq!(render("{#each ['x as y', 'z']\n  as item, i}{i}={item};{/each}", &HashMap::new(), &ctx).unwrap(), "0=x as y;1=z;");

  // 2. Malformed loop bindings return a parse error instead of miscompiling.
  for bad_loop in [
    "{#each items as item,}{item}{/each}", "{#each items as item, idx, extra}{item}{/each}", "{#each items as 123}{/each}", "{#each items as a b}{/each}", "{#each items as item, 456}{item}{/each}",
    "{#each items as true}{/each}", "{#each items as}{/each}", "{#each as item}{item}{/each}",
  ] {
    let err = TemplateCompiler::new().compile(bad_loop).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error for `{bad_loop}`, got {err:?}");
  }

  // 3. Dynamic `<slot name={...}>` and boolean `<slot name>` return a parse error instead of becoming default slots.
  for bad_slot in ["<slot name={slotName} />", "<slot name={slotName}>fallback</slot>", "<slot name />"] {
    let err = TemplateCompiler::new().compile(bad_slot).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error for `{bad_slot}`, got {err:?}");
  }

  // 4. Trailing `=` with missing attribute value in component/slot tags returns a parse error.
  for bad_attr in ["<Card title= />", "<Card title= >body</Card>", "<Card a=\"ok\" b= />", "<slot name= />"] {
    let err = TemplateCompiler::new().compile(bad_attr).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error for `{bad_attr}`, got {err:?}");
  }
}

#[test]
fn budgeted_streaming_attr_sanitization_enforces_fuel_and_alloc_limits() {
  let mut tight = RenderContext::new();
  tight.limits.max_allocations = 4096;
  tight.limits.max_fuel = 100_000;

  let iters = TemplateValue::List((0..50).map(TemplateValue::Int).collect());

  // 1. Oversized blocked URL (`javascript:` + 2 MiB payload) in a loop and single 7 MiB blocked URL fail fast with FuelExhausted.
  let blocked_url_2m = format!("javascript:{}", "a".repeat(2 * 1024 * 1024));
  let url_loop_tpl = compile("{#each xs as x}<a href={u}>x</a>{/each}");
  let err = render_to_string(&url_loop_tpl, &props([("xs", iters.clone()), ("u", TemplateValue::from(blocked_url_2m))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 100_000 }, .. }), "expected FuelExhausted for looped 2 MiB blocked URL, got {err:?}");

  let blocked_url_7m = format!("javascript:{}", "a".repeat(7 * 1024 * 1024));
  let url_single_tpl = compile("<a href={u}>x</a>");
  let err = render_to_string(&url_single_tpl, &props([("u", TemplateValue::from(blocked_url_7m))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 100_000 }, .. }), "expected FuelExhausted for single 7 MiB blocked URL, got {err:?}");

  let clean_url_2m = format!("https://example.com/{}", "a".repeat(2 * 1024 * 1024));
  let err = render_to_string(&url_single_tpl, &props([("u", TemplateValue::from(clean_url_2m))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4096 }, .. }), "expected AllocationLimitExceeded for 2 MiB clean URL, got {err:?}");

  // 2. Oversized clean and dirty `srcset` props in loops fail fast under tight VmLimits.
  let srcset_loop_tpl = compile("{#each xs as x}<img srcset={s} />{/each}");
  let clean_srcset_2m = "https://cdn.example.com/img.png 1x, ".repeat(60_000);
  let err = render_to_string(&srcset_loop_tpl, &props([("xs", iters.clone()), ("s", TemplateValue::from(clean_srcset_2m))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4096 }, .. }), "expected AllocationLimitExceeded for 2 MiB clean srcset, got {err:?}");

  let blocked_srcset_2m = format!("javascript:{} 1x", "a".repeat(2 * 1024 * 1024));
  let err = render_to_string(&srcset_loop_tpl, &props([("xs", iters.clone()), ("s", TemplateValue::from(blocked_srcset_2m))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 100_000 }, .. }), "expected FuelExhausted for looped 2 MiB blocked srcset, got {err:?}");

  let mixed_srcset_2m = "https://cdn.example.com/ok.png 1x, javascript:alert(1) 2x, ".repeat(36_000);
  let err = render_to_string(&srcset_loop_tpl, &props([("xs", iters), ("s", TemplateValue::from(mixed_srcset_2m))]), &tight).unwrap_err();
  assert!(
    matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4096 } | VmErrorKind::FuelExhausted { limit: 100_000 }, .. }),
    "expected budget error for looped 2 MiB dirty srcset, got {err:?}",
  );

  // 3. `IrOp::SanitizedAttr` interpolation enforces both allocation and input-length fuel limits.
  let interp_url_tpl = compile("<a href=\"{p}{u}\">x</a>");
  assert!(interp_url_tpl.ops.iter().any(|op| matches!(op, IrOp::SanitizedAttr { .. })));
  let interp_srcset_tpl = compile("<img srcset=\"{p} 1x, {u} 2x\" />");
  assert!(interp_srcset_tpl.ops.iter().any(|op| matches!(op, IrOp::SanitizedAttr { .. })));

  let big_payload = "a".repeat(8192);
  let err = render_to_string(&interp_url_tpl, &props([("p", TemplateValue::from("javascript:")), ("u", TemplateValue::from(big_payload.clone()))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4096 }, .. }), "expected AllocationLimitExceeded for oversized SanitizedAttr URL, got {err:?}");

  let err = render_to_string(&interp_srcset_tpl, &props([("p", TemplateValue::from("https://ok.example/a.png")), ("u", TemplateValue::from(big_payload))]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4096 }, .. }), "expected AllocationLimitExceeded for oversized SanitizedAttr srcset, got {err:?}");

  let mut low_fuel = RenderContext::new();
  low_fuel.limits.max_allocations = 4096;
  low_fuel.limits.max_fuel = 20;
  let mid_payload = "a".repeat(2048);
  let err = render_to_string(&interp_url_tpl, &props([("p", TemplateValue::from("javascript:")), ("u", TemplateValue::from(mid_payload.clone()))]), &low_fuel).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 20 }, .. }), "expected FuelExhausted for SanitizedAttr URL under tight fuel, got {err:?}");

  let err = render_to_string(&interp_srcset_tpl, &props([("p", TemplateValue::from("javascript:bad")), ("u", TemplateValue::from(mid_payload))]), &low_fuel).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 20 }, .. }), "expected FuelExhausted for SanitizedAttr srcset under tight fuel, got {err:?}");

  // 4. Clean & dirty streaming sanitization preserves exact HTML escaping and exact allocation boundaries.
  let normal_ctx = RenderContext::new();
  assert_eq!(
    render_to_string(&interp_url_tpl, &props([("p", TemplateValue::from("https://example.com/?a=1&b=\"2\"&c=")), ("u", TemplateValue::from("ok"))]), &normal_ctx).unwrap(),
    "<a href=\"https://example.com/?a=1&amp;b=&quot;2&quot;&amp;c=ok\">x</a>",
  );
  assert_eq!(
    render_to_string(&interp_srcset_tpl, &props([("p", TemplateValue::from("https://a.test/1.png?q=1&x=2")), ("u", TemplateValue::from("javascript:evil()"))]), &normal_ctx).unwrap(),
    "<img srcset=\"https://a.test/1.png?q=1&amp;x=2 1x, about:blank 2x\" />",
  );

  // 5. `TemplateValue::alloc_weight_capped` short-circuits past the cap.
  let big_list = TemplateValue::List(vec![TemplateValue::Int(1); 10_000]);
  assert!(big_list.alloc_weight_capped(64) > 64);
}

#[tokio::test]
async fn cooperative_cancellation_stops_vm_budget_and_render_context_early() {
  use std::sync::atomic::AtomicBool;

  // 1. Direct VmBudget::charge_fuel and charge_loop_iteration honour the cancel flag in O(1).
  let flag = Arc::new(AtomicBool::new(true));
  let mut budget = VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&flag));
  assert!(matches!(budget.charge_fuel(1, SourceSpan::new(1, 1, 0)), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));
  assert!(matches!(budget.charge_loop_iteration(SourceSpan::new(1, 2, 1)), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // Clearing the flag via set_cancel_flag(None) restores normal budget accounting.
  budget.set_cancel_flag(None);
  budget.charge_fuel(1, SourceSpan::default()).unwrap();
  budget.charge_loop_iteration(SourceSpan::default()).unwrap();

  // Re-attaching a false flag succeeds until flipped.
  flag.store(false, Ordering::Relaxed);
  budget.set_cancel_flag(Some(Arc::clone(&flag)));
  let env = props([("x", TemplateValue::Int(41))]);
  let empty_hosts = HostRegistry::new();
  assert_eq!(eval_expression("x + 1", &env, &empty_hosts, &mut budget).unwrap(), TemplateValue::Int(42));
  flag.store(true, Ordering::Relaxed);
  assert!(matches!(eval_expression("x + 1", &env, &empty_hosts, &mut budget), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // 2. Mid-evaluation cancellation from a host function stops remaining expression evaluation.
  let expr_cancel = Arc::new(AtomicBool::new(false));
  let expr_calls = Arc::new(AtomicUsize::new(0));
  let mut expr_hosts = HostRegistry::new();
  let (c_hook, n_hook) = (Arc::clone(&expr_cancel), Arc::clone(&expr_calls));
  expr_hosts.insert(
    "step".into(),
    Arc::new(move |args: &[TemplateValue]| {
      n_hook.fetch_add(1, Ordering::Relaxed);
      c_hook.store(true, Ordering::Relaxed);
      Ok(args.first().cloned().unwrap_or(TemplateValue::Int(1)))
    }),
  );
  let mut expr_budget = VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&expr_cancel));
  let err = eval_expression("step(1) + step(2) + step(3)", &HashMap::new(), &expr_hosts, &mut expr_budget).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled, got {err:?}");
  assert_eq!(expr_calls.load(Ordering::Relaxed), 1, "subsequent host calls must not run after cancel");

  // 3. RenderContext cancellation stops template loop evaluation early across sync, async, and stream modes.
  let tpl = compile("{#each xs as x}{tick(x)}{/each}");
  let loop_props = props([("xs", TemplateValue::List((0..100).map(TemplateValue::Int).collect()))]);
  let loop_cancel = Arc::new(AtomicBool::new(false));
  let loop_calls = Arc::new(AtomicUsize::new(0));
  let mut hosts = HostRegistry::new();
  let (lc, ln) = (Arc::clone(&loop_cancel), Arc::clone(&loop_calls));
  hosts.insert(
    "tick".into(),
    Arc::new(move |args: &[TemplateValue]| {
      let seen = ln.fetch_add(1, Ordering::Relaxed) + 1;
      if seen >= 3 {
        lc.store(true, Ordering::Relaxed);
      }
      Ok(args.first().cloned().unwrap_or(TemplateValue::Null))
    }),
  );

  let mut ctx = RenderContext::new().with_cancel_flag(Arc::clone(&loop_cancel));
  ctx.hosts = Arc::new(hosts);

  let sync_err = render_to_string(&tpl, &loop_props, &ctx).unwrap_err();
  assert!(matches!(sync_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled in sync render, got {sync_err:?}");
  assert_eq!(loop_calls.load(Ordering::Relaxed), 3, "loop must stop right after iteration 3 sets cancel flag");

  // Pre-set cancel flag also aborts render_to_string_async and render_stream before any host call runs.
  loop_calls.store(0, Ordering::Relaxed);
  let async_err = render_to_string_async(&tpl, &loop_props, &ctx).await.unwrap_err();
  assert!(matches!(async_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled in async render, got {async_err:?}");
  assert_eq!(loop_calls.load(Ordering::Relaxed), 0);

  let stream_err = render_stream(&tpl, &loop_props, &ctx).err().expect("render_stream should fail when cancelled");
  assert!(matches!(stream_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled in stream render, got {stream_err:?}");
  assert_eq!(loop_calls.load(Ordering::Relaxed), 0);

  // Clearing cancel flag via set_cancel_flag(None) lets the full 100-item loop complete.
  ctx.set_cancel_flag(None);
  let html = render_to_string(&tpl, &loop_props, &ctx).unwrap();
  assert_eq!(loop_calls.load(Ordering::Relaxed), 100);
  assert!(html.starts_with("0123") && html.ends_with("9899"));
}

#[test]
fn error_redaction_returns_static_labels_without_payload_leakage_while_preserving_display() {
  use cordis_integrity::IntegrityError;
  use std::sync::atomic::AtomicBool;

  // Verify `const fn` usability at compile time.
  const CANCEL_LABEL: &str = VmErrorKind::Cancelled.redacted_label();
  const CANCEL_MSG: &str = TemplateError::Vm { kind: VmErrorKind::Cancelled, span: SourceSpan::new(1, 1, 0) }.redacted_message();
  assert_eq!(CANCEL_LABEL, "template eval error: cancelled");
  assert_eq!(CANCEL_MSG, CANCEL_LABEL);

  let sp = SourceSpan::new(4, 9, 42);
  let vm_cases: &[(VmErrorKind, &str, &str)] = &[
    (VmErrorKind::FuelExhausted { limit: 777 }, "template eval error: fuel exhausted", "777"),
    (VmErrorKind::DepthExceeded { limit: 88 }, "template eval error: depth exceeded", "88"),
    (VmErrorKind::LoopLimitExceeded { limit: 99 }, "template eval error: loop limit exceeded", "99"),
    (VmErrorKind::AllocationLimitExceeded { limit: 4096 }, "template eval error: allocation limit exceeded", "4096"),
    (VmErrorKind::UnknownHostFunction("SECRET_FN_NAME".into()), "template eval error: host function not allowlisted", "SECRET_FN_NAME"),
    (VmErrorKind::HostCallFailed("SECRET_HOST_TOKEN_XYZ".into()), "template eval error: host call failed", "SECRET_HOST_TOKEN_XYZ"),
    (VmErrorKind::TypeMismatch("SECRET_TYPE_INFO".into()), "template eval error: type mismatch", "SECRET_TYPE_INFO"),
    (VmErrorKind::ArithmeticError("SECRET_ARITH_DETAIL".into()), "template eval error: arithmetic error", "SECRET_ARITH_DETAIL"),
    (VmErrorKind::Cancelled, "template eval error: cancelled", "evaluation cancelled"),
  ];

  for (kind, expected_label, display_token) in vm_cases {
    assert_eq!(kind.redacted_label(), *expected_label);
    let err = TemplateError::vm(kind.clone(), sp);
    assert_eq!(err.redacted_message(), *expected_label);
    let display = err.to_string();
    assert!(display.contains(display_token), "Display must preserve diagnostic token `{display_token}`, got `{display}`");
    if display_token.starts_with("SECRET_") {
      assert!(!kind.redacted_label().contains(display_token), "redacted_label leaked `{display_token}`");
      assert!(!err.redacted_message().contains(display_token), "redacted_message leaked `{display_token}`");
    }
  }

  let template_cases: &[(TemplateError, &str, &str)] = &[
    (TemplateError::Cache("SECRET_INTERNAL_PATH_/etc/shadow".into()), "TEMPLATE_NOT_FOUND", "SECRET_INTERNAL_PATH_/etc/shadow"),
    (TemplateError::parse("SECRET_PARSE_DETAIL", sp), "template parse error", "SECRET_PARSE_DETAIL"),
    (TemplateError::Render("SECRET_RENDER_DETAIL".into()), "template render error", "SECRET_RENDER_DETAIL"),
    (TemplateError::Integrity(IntegrityError::InvalidKey("SECRET_INTEGRITY_KEY".into())), "template integrity error", "SECRET_INTEGRITY_KEY"),
    (TemplateError::Codec("SECRET_CODEC_BYTES".into()), "template codec error", "SECRET_CODEC_BYTES"),
  ];

  for (err, expected_msg, display_token) in template_cases {
    assert_eq!(err.redacted_message(), *expected_msg);
    let display = err.to_string();
    assert!(display.contains(display_token), "Display must preserve `{display_token}`, got `{display}`");
    if display_token.starts_with("SECRET_") {
      assert!(!err.redacted_message().contains(display_token), "redacted_message leaked `{display_token}`");
    }
  }

  // End-to-end runtime-produced errors redact sensitive payloads while keeping detailed Display logs.
  let mut hosts = HostRegistry::new();
  hosts.insert("boom".into(), Arc::new(|_| Err("db_password=super_secret_123".into())));
  let mut ctx = RenderContext::new();
  ctx.hosts = Arc::new(hosts);

  let host_err = render("{boom()}", &HashMap::new(), &ctx).unwrap_err();
  assert_eq!(host_err.redacted_message(), "template eval error: host call failed");
  assert!(!host_err.redacted_message().contains("super_secret_123"));
  assert!(host_err.to_string().contains("db_password=super_secret_123"));

  let unknown_fn_err = render("{internal_admin_fn()}", &HashMap::new(), &ctx).unwrap_err();
  assert_eq!(unknown_fn_err.redacted_message(), "template eval error: host function not allowlisted");
  assert!(!unknown_fn_err.redacted_message().contains("internal_admin_fn"));
  assert!(unknown_fn_err.to_string().contains("internal_admin_fn"));

  let codec_err = CompiledTemplate::from_postcard(&[0xFF; 32]).unwrap_err();
  assert_eq!(codec_err.redacted_message(), "template codec error");
  assert!(codec_err.to_string().starts_with("template codec error: "));

  let cancelled_ctx = RenderContext::new().with_cancel_flag(Arc::new(AtomicBool::new(true)));
  let cancelled_err = render("<p>{x}</p>", &props([("x", TemplateValue::Int(1))]), &cancelled_ctx).unwrap_err();
  assert_eq!(cancelled_err.redacted_message(), "template eval error: cancelled");
  assert!(cancelled_err.to_string().contains("evaluation cancelled"));
}

#[tokio::test]
async fn explicit_default_slot_merges_with_unslotted_content_in_document_order() {
  let ctx = ctx_with_components([
    ("Card", "<article><header><slot name=\"hdr\">no-hdr</slot></header><main><slot>fallback</slot></main></article>"),
    ("Badge", "<em>[{label}]</em>"),
    ("Forward", "<Card><slot slot=\"default\">fwd-fb</slot><p>after-fwd</p></Card>"),
  ]);
  let p = props([("name", TemplateValue::from("Ada"))]);

  // 1. Explicit `slot="default"` before, after, and interleaved with unslotted HTML content.
  let before = compile("<Card><p slot=\"default\" class=\"a\">First</p><span>Second</span></Card>");
  assert_eq!(render_all_modes(&before, &p, &ctx).await, "<article><header>no-hdr</header><main><p class=\"a\">First</p><span>Second</span></main></article>");

  let after = compile("<Card><span>First</span><p slot=\"default\" class=\"b\">Second</p></Card>");
  assert_eq!(render_all_modes(&after, &p, &ctx).await, "<article><header>no-hdr</header><main><span>First</span><p class=\"b\">Second</p></main></article>");

  let interleaved = compile(
    "<Card><h1 slot=\"hdr\">Title</h1>Start<p slot=\"default\">Mid1</p>-<template slot=\"default\"><b>{name}</b></template>-<Badge slot=\"default\" label=\"ok\" />-<style slot=\"default\">.x > .y { color: red; }</style>End</Card>",
  );
  assert_eq!(
    render_all_modes(&interleaved, &p, &ctx).await,
    "<article><header><h1>Title</h1></header><main>Start<p>Mid1</p>-<b>Ada</b>-<em>[ok]</em>-<style>.x > .y { color: red; }</style>End</main></article>"
  );

  // 2. `<template slot="default">`, nested component calls, raw-text elements, and HTML elements alone.
  let html_alone = compile("<Card><div slot=\"default\" data-id=\"1\">OnlyHtml</div></Card>");
  assert_eq!(render_all_modes(&html_alone, &p, &ctx).await, "<article><header>no-hdr</header><main><div data-id=\"1\">OnlyHtml</div></main></article>");

  let tpl_alone = compile("<Card><template slot=\"default\"><span>OnlyTpl-{name}</span></template></Card>");
  assert_eq!(render_all_modes(&tpl_alone, &p, &ctx).await, "<article><header>no-hdr</header><main><span>OnlyTpl-Ada</span></main></article>");

  let comp_alone = compile("<Card><Badge slot=\"default\" label=\"solo\" /></Card>");
  assert_eq!(render_all_modes(&comp_alone, &p, &ctx).await, "<article><header>no-hdr</header><main><em>[solo]</em></main></article>");

  let raw_alone = compile("<Card><script slot=\"default\" defer>const ok = 1 < 2;</script><textarea slot=\"default\" rows=\"2\">a < b</textarea></Card>");
  assert_eq!(render_all_modes(&raw_alone, &p, &ctx).await, "<article><header>no-hdr</header><main><script defer>const ok = 1 < 2;</script><textarea rows=\"2\">a < b</textarea></main></article>");

  // 3. `<slot slot="default">` forwarding preserves sibling unslotted content in order.
  let forwarded = compile("<Forward><b>Passed</b></Forward>");
  assert_eq!(render_all_modes(&forwarded, &p, &ctx).await, "<article><header>no-hdr</header><main><b>Passed</b><p>after-fwd</p></main></article>");
}

#[test]
fn map_equality_lockstep_key_fuel_mismatches_and_depth_limits() {
  use std::sync::atomic::AtomicBool;

  let hosts = HostRegistry::new();
  let eval_eq = |expr: &str, a: TemplateValue, b: TemplateValue, limits: VmLimits, cancel: Option<Arc<AtomicBool>>| {
    let env = props([("a", a), ("b", b)]);
    let mut budget = VmBudget::new(limits).with_cancel_flag(cancel);
    eval_expression(expr, &env, &hosts, &mut budget)
  };

  // 1. Equal maps (empty, multi-key, nested) and != consistency.
  let empty_a = TemplateValue::Map(BTreeMap::new());
  let empty_b = TemplateValue::Map(BTreeMap::new());
  assert_eq!(eval_eq("a == b", empty_a.clone(), empty_b.clone(), VmLimits::default(), None).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_eq("a != b", empty_a, empty_b, VmLimits::default(), None).unwrap(), TemplateValue::Bool(false));

  let nested = |v: i64| TemplateValue::Map(map([("a", TemplateValue::Int(1)), ("b", TemplateValue::Map(map([("k", TemplateValue::Int(v))])))]));
  assert_eq!(eval_eq("a == b", nested(7), nested(7), VmLimits::default(), None).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_eq("a != b", nested(7), nested(8), VmLimits::default(), None).unwrap(), TemplateValue::Bool(true));

  // 2. Mismatched keys (different lengths, same length differing bytes, different entry counts).
  let m_short = TemplateValue::Map(map([("aa", TemplateValue::Int(1))]));
  let m_diff_len = TemplateValue::Map(map([("aaa", TemplateValue::Int(1))]));
  let m_diff_char = TemplateValue::Map(map([("ab", TemplateValue::Int(1))]));
  let m_two = TemplateValue::Map(map([("aa", TemplateValue::Int(1)), ("bb", TemplateValue::Int(2))]));
  assert_eq!(eval_eq("a == b", m_short.clone(), m_diff_len, VmLimits::default(), None).unwrap(), TemplateValue::Bool(false));
  assert_eq!(eval_eq("a == b", m_short.clone(), m_diff_char, VmLimits::default(), None).unwrap(), TemplateValue::Bool(false));
  assert_eq!(eval_eq("a == b", m_short, m_two, VmLimits::default(), None).unwrap(), TemplateValue::Bool(false));

  // 3. Long-key fuel exhaustion and cooperative cancellation via eval_str_cmp (64-byte chunks).
  let long_key = "k".repeat(2048);
  let long_map = || TemplateValue::Map(BTreeMap::from([(long_key.clone(), TemplateValue::Int(1))]));
  let tight = VmLimits { max_fuel: 20, ..VmLimits::default() };
  let err = eval_eq("a == b", long_map(), long_map(), tight, None).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. }), "expected FuelExhausted for long keys, got {err:?}");
  let enough = VmLimits { max_fuel: 128, ..VmLimits::default() };
  assert_eq!(eval_eq("a == b", long_map(), long_map(), enough, None).unwrap(), TemplateValue::Bool(true));

  let cancelled = Arc::new(AtomicBool::new(true));
  let cancel_err = eval_eq("a == b", long_map(), long_map(), enough, Some(cancelled)).unwrap_err();
  assert!(matches!(cancel_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled, got {cancel_err:?}");

  // 4. Early mismatches short-circuit on key length or first 64-byte chunk without burning fuel on trailing long keys.
  let tail_key = "z".repeat(4096);
  let early_len_a = TemplateValue::Map(BTreeMap::from([("a".into(), TemplateValue::Int(1)), (tail_key.clone(), TemplateValue::Int(2))]));
  let early_len_b = TemplateValue::Map(BTreeMap::from([("aa".into(), TemplateValue::Int(1)), (tail_key.clone(), TemplateValue::Int(2))]));
  assert_eq!(eval_eq("a == b", early_len_a, early_len_b, tight, None).unwrap(), TemplateValue::Bool(false));

  let early_chunk_a = TemplateValue::Map(BTreeMap::from([(format!("0{}", "x".repeat(4096)), TemplateValue::Int(1)), (tail_key.clone(), TemplateValue::Int(2))]));
  let early_chunk_b = TemplateValue::Map(BTreeMap::from([(format!("1{}", "x".repeat(4096)), TemplateValue::Int(1)), (tail_key, TemplateValue::Int(2))]));
  assert_eq!(eval_eq("a == b", early_chunk_a, early_chunk_b, tight, None).unwrap(), TemplateValue::Bool(false));

  // 5. Depth limits on nested maps.
  let make_nested = |depth: usize| {
    let mut v = TemplateValue::Int(1);
    for _ in 0..depth {
      v = TemplateValue::Map(BTreeMap::from([("n".into(), v)]));
    }
    v
  };
  let depth_lim = VmLimits { max_depth: 4, ..VmLimits::default() };
  assert_eq!(eval_eq("a == b", make_nested(3), make_nested(3), depth_lim, None).unwrap(), TemplateValue::Bool(true));
  let depth_err = eval_eq("a == b", make_nested(5), make_nested(5), depth_lim, None).unwrap_err();
  assert!(matches!(depth_err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. }), "expected DepthExceeded(4), got {depth_err:?}");
}

#[tokio::test]
async fn streaming_mid_stream_cancellation_and_fuel_exhaustion_boundaries() {
  use std::sync::atomic::AtomicBool;
  use std::time::Duration;

  use futures_util::StreamExt;

  struct DropSignal(Arc<AtomicBool>);
  impl Drop for DropSignal {
    fn drop(&mut self) {
      self.0.store(true, Ordering::Release);
    }
  }

  // 1. Mid-stream cancellation by dropping TemplateStream after receiving initial shell chunk.
  let slot_dropped = Arc::new(AtomicBool::new(false));
  let (tx, rx) = tokio::sync::oneshot::channel::<String>();
  let rx_cell = Arc::new(std::sync::Mutex::new(Some(rx)));
  let drop_flag = Arc::clone(&slot_dropped);
  let ctx = RenderContext::new().with_options(cordis_ssr::RenderOptions::default().for_request()).with_async_slot("feed", move || {
    let rx = rx_cell.lock().unwrap().take();
    let guard = DropSignal(Arc::clone(&drop_flag));
    async move {
      let _guard = guard;
      match rx {
        Some(r) => r.await.map_err(|_| TemplateError::Render("channel closed".into())),
        None => Ok(String::new()),
      }
    }
  });
  let tpl = compile("<main><slot name=\"feed\"><p>loading</p></slot></main>");
  let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).unwrap();
  let first = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("initial chunk must not hang").expect("expected initial chunk").unwrap();
  assert!(first.contains("<main>") && first.contains("loading"), "expected initial shell + loading fallback, got `{first}`");
  assert!(futures_util::poll!(stream.next()).is_pending(), "second poll must start deferred slot future and pend");
  drop(stream);
  tokio::time::timeout(Duration::from_secs(2), async {
    while !slot_dropped.load(Ordering::Acquire) {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("dropping TemplateStream mid-stream must cancel pending async slot future");
  drop(tx);

  // 2. Mid-stream cancellation via cancel flag (both during render_stream VM loop and inside a deferred async slot).
  let loop_tpl = compile("{#each xs as x}{tick(x)}{/each}");
  let loop_props = props([("xs", TemplateValue::List((0..100).map(TemplateValue::Int).collect()))]);
  let loop_cancel = Arc::new(AtomicBool::new(false));
  let loop_calls = Arc::new(AtomicUsize::new(0));
  let mut hosts = HostRegistry::new();
  let (lc, ln) = (Arc::clone(&loop_cancel), Arc::clone(&loop_calls));
  hosts.insert(
    "tick".into(),
    Arc::new(move |args: &[TemplateValue]| {
      if ln.fetch_add(1, Ordering::Relaxed) + 1 >= 3 {
        lc.store(true, Ordering::Relaxed);
      }
      Ok(args.first().cloned().unwrap_or(TemplateValue::Null))
    }),
  );
  let mut cancel_ctx = RenderContext::new().with_cancel_flag(Arc::clone(&loop_cancel));
  cancel_ctx.hosts = Arc::new(hosts);
  let stream_cancel_err = render_stream(&loop_tpl, &loop_props, &cancel_ctx).err().expect("render_stream must fail when cancelled mid-loop");
  assert!(matches!(stream_cancel_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled, got {stream_cancel_err:?}");
  assert_eq!(loop_calls.load(Ordering::Relaxed), 3);

  let deferred_cancel = Arc::new(AtomicBool::new(false));
  let (wake_tx, wake_rx) = tokio::sync::oneshot::channel::<()>();
  let wake_cell = Arc::new(std::sync::Mutex::new(Some(wake_rx)));
  let inner_tpl = Arc::new(compile("<section>{#each xs as x}<span>{x}</span>{/each}</section>"));
  let dc = Arc::clone(&deferred_cancel);
  let it = Arc::clone(&inner_tpl);
  let deferred_ctx = RenderContext::new().with_options(cordis_ssr::RenderOptions::default().for_request()).with_async_slot("feed", move || {
    let rx = wake_cell.lock().unwrap().take();
    let flag = Arc::clone(&dc);
    let inner = Arc::clone(&it);
    async move {
      if let Some(r) = rx {
        let _ = r.await;
      }
      let p = props([("xs", TemplateValue::List((0..50).map(TemplateValue::Int).collect()))]);
      let rc = RenderContext::new().with_cancel_flag(flag);
      render_to_string(&inner, &p, &rc)
    }
  });
  let mut cancel_stream = render_stream(&tpl, &HashMap::new(), &deferred_ctx).unwrap();
  let head = tokio::time::timeout(Duration::from_secs(2), cancel_stream.next()).await.expect("head chunk timed out").expect("expected head chunk").unwrap();
  assert!(head.contains("loading"));
  deferred_cancel.store(true, Ordering::Release);
  let _ = wake_tx.send(());
  let mut rest = String::new();
  let mut saw_err = false;
  tokio::time::timeout(Duration::from_secs(2), async {
    while let Some(item) = cancel_stream.next().await {
      match item {
        Ok(chunk) => rest.push_str(&chunk),
        Err(_) => {
          saw_err = true;
          break;
        }
      }
    }
  })
  .await
  .expect("cancelled deferred stream must terminate deterministically");
  assert!(!rest.contains("<span>0</span>"), "cancelled deferred template must not emit live payload");
  assert!(saw_err || rest.contains("loading"), "expected deterministic error or fallback termination");

  // 3. Mid-stream fuel exhaustion boundary (initial render_stream evaluation and deferred nested template rendering).
  let fuel_tpl = compile("<ul>{#each xs as x}<li>{x}</li>{/each}</ul>");
  let fuel_props = props([("xs", TemplateValue::List((0..40).map(TemplateValue::Int).collect()))]);
  let mut tight_ctx = RenderContext::new();
  tight_ctx.limits = VmLimits { max_fuel: 25, ..VmLimits::default() };
  let fuel_err = render_stream(&fuel_tpl, &fuel_props, &tight_ctx).err().expect("render_stream must exhaust fuel");
  assert!(matches!(fuel_err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 25 }, .. }), "expected FuelExhausted(25), got {fuel_err:?}");

  let (fuel_tx, fuel_rx) = tokio::sync::oneshot::channel::<()>();
  let fuel_rx_cell = Arc::new(std::sync::Mutex::new(Some(fuel_rx)));
  let it_fuel = Arc::clone(&inner_tpl);
  let fuel_slot_ctx = RenderContext::new().with_options(cordis_ssr::RenderOptions::default().for_request()).with_async_slot("feed", move || {
    let rx = fuel_rx_cell.lock().unwrap().take();
    let inner = Arc::clone(&it_fuel);
    async move {
      if let Some(r) = rx {
        let _ = r.await;
      }
      let p = props([("xs", TemplateValue::List((0..40).map(TemplateValue::Int).collect()))]);
      let mut rc = RenderContext::new();
      rc.limits = VmLimits { max_fuel: 20, ..VmLimits::default() };
      render_to_string(&inner, &p, &rc)
    }
  });
  let mut fuel_stream = render_stream(&tpl, &HashMap::new(), &fuel_slot_ctx).unwrap();
  let fuel_head = tokio::time::timeout(Duration::from_secs(2), fuel_stream.next()).await.expect("fuel head timed out").expect("expected fuel head").unwrap();
  assert!(fuel_head.contains("loading"));
  let _ = fuel_tx.send(());
  let mut fuel_rest = String::new();
  let mut fuel_saw_err = false;
  tokio::time::timeout(Duration::from_secs(2), async {
    while let Some(item) = fuel_stream.next().await {
      match item {
        Ok(chunk) => fuel_rest.push_str(&chunk),
        Err(_) => {
          fuel_saw_err = true;
          break;
        }
      }
    }
  })
  .await
  .expect("fuel-exhausted deferred stream must terminate deterministically");
  assert!(!fuel_rest.contains("<span>0</span>"), "fuel-exhausted deferred template must not emit live payload");
  assert!(fuel_saw_err || fuel_rest.contains("loading"), "expected deterministic error or fallback termination");
}

#[tokio::test]
async fn mid_stream_cancel_flag_aborts_render_stream_and_render_to_string_async() {
  use std::sync::atomic::AtomicBool;
  use std::time::Duration;

  use cordis_ssr::{RenderOptions, StreamingMode};
  use futures_util::StreamExt;

  struct DropSignal(Arc<AtomicBool>);
  impl Drop for DropSignal {
    fn drop(&mut self) {
      self.0.store(true, Ordering::Release);
    }
  }

  let tpl = compile("<main><slot name=\"first\"><p>loading-1</p></slot><slot name=\"second\"><p>loading-2</p></slot></main>");

  // 1. `render_stream` (OutOfOrder): receive initial shell chunk, flip cancel flag mid-stream,
  //    and verify prompt `VmErrorKind::Cancelled` termination without emitting remaining chunks.
  {
    let cancel = Arc::new(AtomicBool::new(false));
    let slot1_dropped = Arc::new(AtomicBool::new(false));
    let slot2_dropped = Arc::new(AtomicBool::new(false));
    let (tx1, rx1) = tokio::sync::oneshot::channel::<String>();
    let (tx2, rx2) = tokio::sync::oneshot::channel::<String>();
    let rx1_cell = Arc::new(std::sync::Mutex::new(Some(rx1)));
    let rx2_cell = Arc::new(std::sync::Mutex::new(Some(rx2)));
    let d1 = Arc::clone(&slot1_dropped);
    let d2 = Arc::clone(&slot2_dropped);

    let ctx = RenderContext::new()
      .with_options(RenderOptions::default().for_request())
      .with_cancel_flag(Arc::clone(&cancel))
      .with_async_slot("first", move || {
        let rx = rx1_cell.lock().unwrap().take();
        let guard = DropSignal(Arc::clone(&d1));
        async move {
          let _guard = guard;
          match rx {
            Some(r) => r.await.map_err(|_| TemplateError::Render("channel closed".into())),
            None => Ok(String::new()),
          }
        }
      })
      .with_async_slot("second", move || {
        let rx = rx2_cell.lock().unwrap().take();
        let guard = DropSignal(Arc::clone(&d2));
        async move {
          let _guard = guard;
          match rx {
            Some(r) => r.await.map_err(|_| TemplateError::Render("channel closed".into())),
            None => Ok(String::new()),
          }
        }
      });

    let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).unwrap();
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("initial shell chunk timed out").expect("expected initial shell chunk").unwrap();
    assert!(first_chunk.contains("<main>") && first_chunk.contains("loading-1") && first_chunk.contains("loading-2"), "expected initial shell chunk with fallbacks, got `{first_chunk}`");
    assert!(futures_util::poll!(stream.next()).is_pending(), "second poll must start deferred slot futures and pend");

    // Flip cancel flag mid-stream, then resolve both slots; neither live chunk may be emitted.
    cancel.store(true, Ordering::Release);
    let _ = tx1.send("<p>live-1</p>".into());
    let _ = tx2.send("<p>live-2</p>".into());

    let next_item = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("cancelled stream poll timed out").expect("expected cancellation error item");
    let err = next_item.expect_err("expected Cancelled error after mid-stream cancel");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled error, got {err:?}");

    // Stream must terminate cleanly with no remaining chunks after emitting Cancelled.
    let trailing = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("post-cancel stream poll timed out");
    assert!(trailing.is_none(), "expected stream to end after cancellation, got {trailing:?}");
    assert!(slot1_dropped.load(Ordering::Acquire) && slot2_dropped.load(Ordering::Acquire), "mid-stream cancel must drop underlying pending async slot futures");
  }

  // 2. `render_stream` (InOrder): emit live chunk 1, flip cancel flag before chunk 2 resolves,
  //    and verify prompt `VmErrorKind::Cancelled` without emitting chunk 2.
  {
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx2, rx2) = tokio::sync::oneshot::channel::<String>();
    let rx2_cell = Arc::new(std::sync::Mutex::new(Some(rx2)));
    let ctx = RenderContext::new()
      .with_options(RenderOptions { streaming_mode: StreamingMode::InOrder, ..RenderOptions::default() })
      .with_cancel_flag(Arc::clone(&cancel))
      .with_async_slot("first", || async { Ok("<p>chunk-1</p>".to_owned()) })
      .with_async_slot("second", move || {
        let rx = rx2_cell.lock().unwrap().take();
        async move {
          match rx {
            Some(r) => r.await.map_err(|_| TemplateError::Render("channel closed".into())),
            None => Ok(String::new()),
          }
        }
      });

    let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).unwrap();
    let mut emitted = String::new();
    tokio::time::timeout(Duration::from_secs(2), async {
      while !emitted.contains("<p>chunk-1</p>") {
        let chunk = stream.next().await.expect("expected chunk before cancel").unwrap();
        emitted.push_str(&chunk);
      }
    })
    .await
    .expect("timed out waiting for chunk-1 in InOrder stream");
    assert!(!emitted.contains("<p>chunk-2</p>"));

    cancel.store(true, Ordering::Release);
    let _ = tx2.send("<p>chunk-2</p>".into());

    let next_item = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("cancelled InOrder stream poll timed out").expect("expected cancellation error item");
    let err = next_item.expect_err("expected Cancelled error in InOrder stream");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled error, got {err:?}");
    let trailing = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("post-cancel InOrder stream poll timed out");
    assert!(trailing.is_none(), "expected InOrder stream to end after cancellation, got {trailing:?}");
  }

  // 3. `render_to_string_async`: concurrent task flips cancel flag once slot `first` starts rendering
  //    (deterministic oneshot handshake, zero sleeps); verify Cancelled error, neither slot completes
  //    past its await point, and pending slot futures are dropped.
  {
    let cancel = Arc::new(AtomicBool::new(false));
    let first_completed = Arc::new(AtomicUsize::new(0));
    let second_completed = Arc::new(AtomicUsize::new(0));
    let first_dropped = Arc::new(AtomicBool::new(false));
    let second_dropped = Arc::new(AtomicBool::new(false));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel::<()>();
    let (_never_tx, never_rx) = tokio::sync::oneshot::channel::<()>();
    let started_cell = Arc::new(std::sync::Mutex::new(Some(started_tx)));
    let proceed_cell = Arc::new(std::sync::Mutex::new(Some(proceed_rx)));
    let never_cell = Arc::new(std::sync::Mutex::new(Some(never_rx)));
    let fc = Arc::clone(&first_completed);
    let sc = Arc::clone(&second_completed);
    let fd = Arc::clone(&first_dropped);
    let sd = Arc::clone(&second_dropped);

    let ctx = RenderContext::new()
      .with_cancel_flag(Arc::clone(&cancel))
      .with_async_slot("first", move || {
        let stx = started_cell.lock().unwrap().take();
        let prx = proceed_cell.lock().unwrap().take();
        let done = Arc::clone(&fc);
        let guard = DropSignal(Arc::clone(&fd));
        async move {
          let _guard = guard;
          if let Some(tx) = stx {
            let _ = tx.send(());
          }
          if let Some(rx) = prx {
            let _ = rx.await;
          }
          done.fetch_add(1, Ordering::Relaxed);
          Ok("<p>first-live</p>".to_owned())
        }
      })
      .with_async_slot("second", move || {
        let nrx = never_cell.lock().unwrap().take();
        let done = Arc::clone(&sc);
        let guard = DropSignal(Arc::clone(&sd));
        async move {
          let _guard = guard;
          if let Some(rx) = nrx {
            let _ = rx.await;
          }
          done.fetch_add(1, Ordering::Relaxed);
          Ok("<p>second-live</p>".to_owned())
        }
      });

    let cancel_for_task = Arc::clone(&cancel);
    let canceller = tokio::spawn(async move {
      started_rx.await.expect("first slot must signal start");
      cancel_for_task.store(true, Ordering::Release);
      let _ = proceed_tx.send(());
    });

    let err = tokio::time::timeout(Duration::from_secs(2), render_to_string_async(&tpl, &HashMap::new(), &ctx))
      .await
      .expect("render_to_string_async must not hang when cancelled mid-render")
      .expect_err("expected Cancelled error from render_to_string_async");
    canceller.await.expect("canceller task panicked");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "expected Cancelled error, got {err:?}");
    assert_eq!(first_completed.load(Ordering::Relaxed), 0, "cancelled slot `first` must not resume past await boundary");
    assert_eq!(second_completed.load(Ordering::Relaxed), 0, "cancelled slot `second` must not complete");
    assert!(first_dropped.load(Ordering::Acquire) && second_dropped.load(Ordering::Acquire), "mid-render cancel must drop all pending async slot futures");
  }
}

#[test]
fn stripped_html_attrs_preserve_space_separator_without_trailing_space() {
  // Static slot attribute stripped before adjacent attribute with no space.
  let ctx = ctx_with_components([("Card", "<section><slot name=\"header\" /></section>")]);
  assert_eq!(render("<Card><div slot=\"header\"id=\"bar\">hi</div></Card>", &HashMap::new(), &ctx).unwrap(), "<section><div id=\"bar\">hi</div></section>");
  assert_eq!(render("<Card><div slot=\"header\">hi</div></Card>", &HashMap::new(), &ctx).unwrap(), "<section><div>hi</div></section>");
  assert_eq!(render("<Card><img slot=\"header\"src=\"/a.png\"/></Card>", &HashMap::new(), &ctx).unwrap(), "<section><img src=\"/a.png\"/></section>");

  // Dynamic forbidden on* / srcdoc attributes stripped before adjacent attributes with no space.
  let p = props([("evil", TemplateValue::from("alert(1)")), ("v", TemplateValue::from("ok"))]);
  let empty = RenderContext::new();
  assert_eq!(render("<button onclick=\"{evil}\"type=\"submit\">go</button>", &p, &empty).unwrap(), "<button type=\"submit\">go</button>");
  assert_eq!(render("<a href=foo onclick=\"{evil}\"title=\"y\">x</a>", &p, &empty).unwrap(), "<a href=foo title=\"y\">x</a>");
  assert_eq!(render("<div onclick=\"{evil}\"srcdoc=\"{evil}\"id=\"c\">x</div>", &p, &empty).unwrap(), "<div id=\"c\">x</div>");
  assert_eq!(render("<div onclick=\"{evil}\"data-x=\"{v}\">x</div>", &p, &empty).unwrap(), "<div data-x=\"ok\">x</div>");
  assert_eq!(render("<div id=\"a\" onclick=\"{evil}\">x</div>", &p, &empty).unwrap(), "<div id=\"a\">x</div>");
  assert_eq!(render("<br onclick=\"{evil}\"/>", &p, &empty).unwrap(), "<br/>");
}

#[tokio::test]
async fn async_streaming_cancellation_deferred_producers_and_structured_errors() {
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  use cordis_ssr::{ErrorMode, PageInfo, RenderHead, RenderOptions};
  use cordis_template::{SourceSpan, render_via_ssr_document_stream_async};
  use futures_util::StreamExt;

  let tpl = compile("<main><slot name=\"feed\"><p>fallback</p></slot></main>");

  // 1. Deferred producer must NOT be invoked eagerly before polling, and never runs when pre-cancelled.
  {
    let invoked = Arc::new(AtomicUsize::new(0));
    let invoked_cb = Arc::clone(&invoked);
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = RenderContext::new().with_cancel_flag(Arc::clone(&cancel)).with_async_slot("feed", move || {
      invoked_cb.fetch_add(1, Ordering::Relaxed);
      async { Ok("<p>live</p>".to_owned()) }
    });
    let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).unwrap();
    assert_eq!(invoked.load(Ordering::Relaxed), 0, "producer must not run eagerly in render_stream");
    cancel.store(true, Ordering::Release);
    let err = stream.next().await.expect("expected cancel error").expect_err("expected Cancelled error");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }));
    assert_eq!(invoked.load(Ordering::Relaxed), 0, "cancelled render must never invoke deferred producer");
  }

  // 2. Cancelled slot under default ErrorMode::Fallback must abort with Cancelled (not swallow into fallback HTML).
  {
    let ctx = RenderContext::new()
      .with_options(RenderOptions { error_mode: ErrorMode::Fallback, ..RenderOptions::default().for_request() })
      .with_async_slot("feed", || async { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::new(2, 4, 10))) });

    let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).unwrap();
    let _shell = stream.next().await.expect("shell chunk").unwrap();
    let err = stream.next().await.expect("cancel item").expect_err("ErrorMode::Fallback must not swallow Cancelled");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, span } if span == SourceSpan::new(2, 4, 10)), "got {err:?}");

    let async_err = render_to_string_async(&tpl, &HashMap::new(), &ctx).await.expect_err("render_to_string_async must not swallow Cancelled");
    assert!(matches!(async_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }), "got {async_err:?}");
  }

  // 3. Structured TemplateError variants are preserved across cordis-ssr in ErrorMode::Strict.
  {
    let strict_opts = RenderOptions { error_mode: ErrorMode::Strict, ..RenderOptions::default().for_request() };
    let fuel_ctx =
      RenderContext::new().with_options(strict_opts.clone()).with_async_slot("feed", || async { Err(TemplateError::vm(VmErrorKind::FuelExhausted { limit: 42 }, SourceSpan::new(3, 5, 12))) });
    let err = render_to_string_async(&tpl, &HashMap::new(), &fuel_ctx).await.unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 42 }, span } if span == SourceSpan::new(3, 5, 12)), "expected preserved FuelExhausted variant, got {err:?}");
    assert_eq!(err.redacted_message(), "template eval error: fuel exhausted");

    let cache_ctx = RenderContext::new().with_options(strict_opts).with_async_slot("feed", || async { Err(TemplateError::Cache("/secret/path.cordis".into())) });
    let mut stream = render_stream(&tpl, &HashMap::new(), &cache_ctx).unwrap();
    let mut got_err = None;
    while let Some(item) = stream.next().await {
      if let Err(e) = item {
        got_err = Some(e);
        break;
      }
    }
    let err = got_err.expect("expected strict stream error");
    assert!(matches!(err, TemplateError::Cache(_)), "expected preserved Cache variant, got {err:?}");
    assert_eq!(err.redacted_message(), "TEMPLATE_NOT_FOUND");
  }

  // 4. render_via_ssr_document_stream_async respects cancel flag before head assembly and mid-stream.
  {
    let page = PageInfo::new("/", "Home");
    let head = RenderHead::new();

    let pre_cancel = Arc::new(AtomicBool::new(true));
    let pre_ctx = RenderContext::new().with_cancel_flag(pre_cancel);
    let err = render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &pre_ctx, "en", &page, &head).await.err().expect("pre-cancelled document stream must fail");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }));

    let mid_cancel = Arc::new(AtomicBool::new(false));
    let mid_ctx =
      RenderContext::new().with_options(RenderOptions::default().for_request()).with_cancel_flag(Arc::clone(&mid_cancel)).with_async_slot("feed", || async { Ok("<p>delayed</p>".to_owned()) });
    let mut doc_stream = render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &mid_ctx, "en", &page, &head).await.unwrap();
    let head_chunk = doc_stream.next().await.expect("initial document chunk").unwrap();
    assert!(head_chunk.to_ascii_lowercase().contains("<!doctype html>"));
    mid_cancel.store(true, Ordering::Release);
    let cancel_err = doc_stream.next().await.expect("cancel item").expect_err("mid-stream cancel must abort document stream");
    assert!(matches!(cancel_err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }));
  }
}

#[test]
fn data_cordis_and_dom_clobbering_attrs_are_stripped_without_fusing() {
  let empty = RenderContext::new();

  // 1. Static and dynamic `data-cordis-*` / `data-cordis` attributes (case-insensitive, boolean, escaped braces).
  let p = props([("v", TemplateValue::from("0")), ("cls", TemplateValue::from("ok"))]);
  assert_eq!(render("<div data-cordis-s=\"0\" class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div DATA-CORDIS-ISLAND=\"Counter\"data-cordis-c=\"1\"data-cordis=\"x\"data-cordis-s>x</div>", &p, &empty).unwrap(), "<div>x</div>");
  assert_eq!(render("<div data-cordis-s=\"{v}\"class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div data-cordis-island=\"{v}\"data-cordis-client=\"{cls}\"type=\"button\">x</div>", &p, &empty).unwrap(), "<div type=\"button\">x</div>");
  assert_eq!(render("<div DaTa-CoRdIs-PrOpS=\"{v}\">x</div>", &p, &empty).unwrap(), "<div>x</div>");
  assert_eq!(render("<div data-cordis-s=\"{{0}}\"class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<br data-cordis-s=\"{v}\"/>", &p, &empty).unwrap(), "<br/>");
  assert_eq!(render("<div data-other=\"ok\" data-cordis-s=\"{v}\" data-cls=\"{cls}\">x</div>", &p, &empty).unwrap(), "<div data-other=\"ok\" data-cls=\"ok\">x</div>");
  assert!(matches!(TemplateCompiler::new().compile("<div data-cordis-s=\"{@html v}\"></div>"), Err(TemplateError::Parse { .. })));

  // 2. Static `id` and `name` DOM-clobbering & reserved streaming/runtime IDs (case-insensitive, trimmed, entity-decoded).
  for blocked in [
    "cordis-s-0", "CORDIS-S-9", "cordis-c-1", "cordis-head-0", "  cordis-live  ", "$cordisRC", "  $CORDISRC  ", "$cordisIslands", "cordis", "CORDIS", "document", "WINDOW", "location",
    "currentScript", "customElements", "__proto__", "constructor", "toString", "", "   ",
  ] {
    let tpl_id = format!("<div id=\"{blocked}\"class=\"ok\">x</div>");
    assert_eq!(render(&tpl_id, &p, &empty).unwrap(), "<div class=\"ok\">x</div>", "static id `{blocked}` should be stripped");
    let tpl_name = format!("<form name=\"{blocked}\"action=\"/submit\"></form>");
    assert_eq!(render(&tpl_name, &p, &empty).unwrap(), "<form action=\"/submit\"></form>", "static name `{blocked}` should be stripped");
  }
  // Entity-encoded and boolean static `id`/`name`.
  assert_eq!(render("<div id=\"&#36;cordisRC\"class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"&#99;ordis-s-0\"class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id class=\"ok\">x</div>", &p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<input name type=\"text\"/>", &p, &empty).unwrap(), "<input type=\"text\"/>");

  // 3. Dynamic `id` and `name` attributes (quoted, single-quoted, unquoted, mixed static+dynamic, entity-decoded, conditional).
  for blocked in ["cordis-s-0", "CORDIS-C-2", "cordis-head-3", "  $cordisRC  ", "$cordisIslands", "cordis", "window", "Document", "activeElement", "__proto__", "", "  \t "] {
    let bp = props([("x", TemplateValue::from(blocked)), ("n", TemplateValue::from("0"))]);
    assert_eq!(render("<div id=\"{x}\"class=\"ok\">x</div>", &bp, &empty).unwrap(), "<div class=\"ok\">x</div>", "dynamic id `{blocked}` should be stripped");
    assert_eq!(render("<div id='{x}'class=\"ok\">x</div>", &bp, &empty).unwrap(), "<div class=\"ok\">x</div>", "single-quoted dynamic id `{blocked}` should be stripped");
    assert_eq!(render("<div id={x} class=\"ok\">x</div>", &bp, &empty).unwrap(), "<div class=\"ok\">x</div>", "unquoted dynamic id `{blocked}` should be stripped");
    assert_eq!(render("<form name=\"{x}\"action=\"/post\"></form>", &bp, &empty).unwrap(), "<form action=\"/post\"></form>", "dynamic name `{blocked}` should be stripped");
    assert_eq!(render("<div id=\"{x}\">x</div>", &bp, &empty).unwrap(), "<div>x</div>", "trailing dynamic id `{blocked}` should not leave space");
    assert_eq!(render("<br id=\"{x}\"/>", &bp, &empty).unwrap(), "<br/>", "self-closing dynamic id `{blocked}` should not leave space");
  }
  // Mixed static + dynamic prefixes and entity-encoded static prefix.
  let mix_p = props([("n", TemplateValue::from("0")), ("rc", TemplateValue::from("RC")), ("bad", TemplateValue::from("cordis-s-1")), ("bad2", TemplateValue::from("$cordisRC"))]);
  assert_eq!(render("<div id=\"cordis-s-{n}\"class=\"ok\">x</div>", &mix_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"cordis-head-{n}\">x</div>", &mix_p, &empty).unwrap(), "<div>x</div>");
  assert_eq!(render("<div id=\"&#36;cordis{rc}\"class=\"ok\">x</div>", &mix_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{bad}\"name=\"{bad2}\"class=\"ok\">x</div>", &mix_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{bad}\"name=\"{bad2}\">x</div>", &mix_p, &empty).unwrap(), "<div>x</div>");
  assert_eq!(render("<div id=\"{missing}\"class=\"ok\">x</div>", &mix_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"cordis-s-{{0}}\"class=\"ok\">x</div>", &mix_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert!(matches!(TemplateCompiler::new().compile("<div id=\"{@html n}\"></div>"), Err(TemplateError::Parse { .. })));

  // 4. Safe static and dynamic `id` and `name` values continue to render properly with space preservation and escaping.
  let safe_p = props([
    ("id", TemplateValue::from("item-42")),
    ("nm", TemplateValue::from("username")),
    ("quoted", TemplateValue::from("a\"b'c&d")),
    ("bad", TemplateValue::from("$cordisRC")),
    ("flag", TemplateValue::from(true)),
  ]);
  assert_eq!(render("<div id=\"section-1\" name=\"card\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"section-1\" name=\"card\">x</div>");
  assert_eq!(render("<div id=\"{id}\"class=\"ok\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"item-42\" class=\"ok\">x</div>");
  assert_eq!(render("<div id={id} class=\"ok\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"item-42\" class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{bad}\"name=\"{nm}\"class=\"ok\">x</div>", &safe_p, &empty).unwrap(), "<div name=\"username\" class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{id}\"name=\"{bad}\"class=\"ok\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"item-42\" class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{id}\"name=\"{nm}\"class=\"ok\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"item-42\" name=\"username\" class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{quoted}\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"a&quot;b&#39;c&amp;d\">x</div>");
  assert_eq!(render("<div id=\"{#if flag}safe-branch{:else}cordis-s-0{/if}\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"safe-branch\">x</div>");
  assert_eq!(render("<div id=\"safe-{{1}}\">x</div>", &safe_p, &empty).unwrap(), "<div id=\"safe-{1}\">x</div>");
  assert_eq!(render("<div data-id=\"cordis-s-0\">x</div>", &safe_p, &empty).unwrap(), "<div data-id=\"cordis-s-0\">x</div>");

  // 5. Postcard round-trip and VM budget enforcement for GuardedAttr.
  let guarded_tpl = compile("<div id=\"{id}\" class=\"ok\">x</div>");
  let roundtripped = CompiledTemplate::from_postcard(&guarded_tpl.to_postcard().unwrap()).unwrap();
  assert_eq!(roundtripped, guarded_tpl);
  assert_eq!(render_to_string(&roundtripped, &safe_p, &empty).unwrap(), "<div id=\"item-42\" class=\"ok\">x</div>");
  let huge = props([("id", TemplateValue::from("a".repeat(8192)))]);
  let mut tight_alloc = RenderContext::new();
  tight_alloc.limits.max_allocations = 1024;
  assert!(matches!(render_to_string(&guarded_tpl, &huge, &tight_alloc), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));

  // 6. >16-byte DOM clobbering globals and newly added runtime globals are stripped via cordis_ssr single source of truth.
  for blocked in
    ["requestIdleCallback", "IntersectionObserver", "cancelIdleCallback", "getElementById", "createElement", "readyState", "addEventListener", "matchMedia", "atob", "setTimeout", "clearTimeout"]
  {
    let static_tpl = format!("<div id=\"{blocked}\" name=\"{blocked}\" class=\"ok\">x</div>");
    assert_eq!(render(&static_tpl, &safe_p, &empty).unwrap(), "<div class=\"ok\">x</div>", "static {blocked} must be stripped");
    let dyn_p = props([("v", TemplateValue::from(blocked))]);
    assert_eq!(render("<div id=\"{v}\" name=\"{v}\" class=\"ok\">x</div>", &dyn_p, &empty).unwrap(), "<div class=\"ok\">x</div>", "dynamic {blocked} must be stripped");
  }

  // 7. Stripped attributes immediately before start-tag `{#if}`, `{:else if}`, `{:else}`, nested `{#if}`, `{#each}`, and `{{` never fuse.
  let ctl_p = props([
    ("a", TemplateValue::from(true)),
    ("b", TemplateValue::from(false)),
    ("bad", TemplateValue::from("cordis-s-0")),
    ("safe", TemplateValue::from("ok-id")),
    ("cb", TemplateValue::from("alert(1)")),
    ("items", TemplateValue::List(vec![TemplateValue::from("x")])),
    ("none", TemplateValue::List(vec![])),
  ]);
  assert_eq!(render("<div data-cordis-s=\"0\"{#if a}class=\"a\"{:else if b}class=\"b\"{:else}class=\"c\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"a\">x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{#if b}class=\"a\"{:else if a}class=\"b\"{:else}class=\"c\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"b\">x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{#if b}class=\"a\"{:else if b}class=\"b\"{:else}class=\"c\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"c\">x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{#if b}class=\"a\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div>x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{#if a} class=\"a\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"a\">x</div>");
  assert_eq!(render("<div id=\"cordis-s-0\"{#if a}{#if a}class=\"nested\"{/if}{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"nested\">x</div>");
  assert_eq!(render("<div id=\"{bad}\"{#if a}class=\"ok\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div id=\"{safe}\"{#if a}class=\"ok\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div id=\"ok-id\" class=\"ok\">x</div>");
  assert_eq!(render("<div onclick=\"{cb}\"{#if a}class=\"ok\"{/if}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"ok\">x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{#each items as item}data-i=\"{item}\" {/each}>x</div>", &ctl_p, &empty).unwrap(), "<div data-i=\"x\" >x</div>");
  assert_eq!(render("<div name=\"window\"{#each none as item}data-i=\"{item}\"{:else}class=\"empty\"{/each}>x</div>", &ctl_p, &empty).unwrap(), "<div class=\"empty\">x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{#each none as item}data-i=\"{item}\"{/each}>x</div>", &ctl_p, &empty).unwrap(), "<div>x</div>");
  assert_eq!(render("<div data-cordis-s=\"0\"{{x>x</div>", &ctl_p, &empty).unwrap(), "<div {x>x</div>");
  let slot_ctx = ctx_with_components([("Box", "<section><slot name=\"hdr\"/></section>")]);
  assert_eq!(render("<Box><div slot=\"hdr\"{#if a}class=\"slotted\"{/if}>x</div></Box>", &ctl_p, &slot_ctx).unwrap(), "<section><div class=\"slotted\">x</div></section>");
}

#[test]
fn rejects_dynamic_tag_names_and_unclosed_html_start_tags_at_compile_time() {
  // 1. Dynamic start and end tag names fail at compile time with span at the `{` brace.
  for (src, expected_col) in [("<{x}>", 2), ("<h{level}>", 3), ("<a{extra} href=\"{url}\">", 3), ("<Card{x}>", 6), ("</{x}>", 3), ("</div{x}>", 6), ("<script{x}>", 8)] {
    let err = TemplateCompiler::new().compile(src).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { ref message, span } if message.contains("tag name") && span.column == expected_col),
      "expected tag-name Parse error at col {expected_col} for `{src}`, got {err:?}",
    );
  }

  // 2. Unclosed HTML start tags and bare EOF tags fail at compile time anchored at `<`.
  for (src, expected_col) in [("<div class=\"x\"", 1), (" <div  ", 2), ("<div", 1), ("<script", 1), ("<slot", 1), ("<Card", 1)] {
    let err = TemplateCompiler::new().compile(src).unwrap_err();
    assert!(
      matches!(err, TemplateError::Parse { ref message, span } if message.contains("unclosed") && span.column == expected_col),
      "expected unclosed Parse error at col {expected_col} for `{src}`, got {err:?}",
    );
  }

  // 3. Child component ending with an unclosed start tag fails at compile time before composition.
  let comp_err = TemplateCompiler::new().compile("<div class=\"card\"").unwrap_err();
  assert!(matches!(comp_err, TemplateError::Parse { ref message, span } if message.contains("unclosed") && span.offset == 0));

  // 4. Valid `<` text comparisons and `<PLAINTEXT>` continue to compile and render.
  let p = props([("y", TemplateValue::Int(5))]);
  let empty = RenderContext::new();
  assert_eq!(render("<p>a < b</p>", &p, &empty).unwrap(), "<p>a < b</p>");
  assert_eq!(render("<p>x < {y}</p>", &p, &empty).unwrap(), "<p>x < 5</p>");
  assert_eq!(render("<PLAINTEXT><div>", &p, &empty).unwrap(), "<PLAINTEXT><div>");
}

#[test]
fn raw_text_start_tags_filter_reserved_and_dom_clobbering_attrs() {
  let p = props([("bad", TemplateValue::from("cordis-s-1")), ("cls", TemplateValue::from("ed")), ("url", TemplateValue::from("https://example.com/app.js"))]);
  let empty = RenderContext::new();

  // 1. Static and dynamic raw-text opening tags strip `data-cordis-*` and blocked `id`/`name` while keeping raw bodies unparsed.
  assert_eq!(render("<textarea data-cordis-s=\"0\" id=\"cordis-s-0\" name=\"window\" rows=\"3\">{not_expr}</textarea>", &p, &empty).unwrap(), "<textarea rows=\"3\">{not_expr}</textarea>");
  assert_eq!(render("<style data-cordis-c=\"1\" id=\"&#36;cordisRC\" media=\"screen\">body { color: red; }</style>", &p, &empty).unwrap(), "<style media=\"screen\">body { color: red; }</style>");
  assert_eq!(
    render("<script data-cordis-island=\"X\" id=\"{bad}\" src=\"{url}\">const x = { a: 1 };</script>", &p, &empty).unwrap(),
    "<script src=\"https://example.com/app.js\">const x = { a: 1 };</script>",
  );
  assert_eq!(render("<title data-cordis-s=\"{bad}\" id=\"document\" class=\"{cls}\">{not_expr}</title>", &p, &empty).unwrap(), "<title class=\"ed\">{not_expr}</title>");

  // 2. Slotted raw-text elements also route through `scan_html_start_tag` and enforce identical attribute filtering.
  let ctx = ctx_with_components([("Layout", "<head><slot name=\"head\"/></head><main><slot/></main>")]);
  let html = render(
    concat!(
      "<Layout>", "<style slot=\"head\" data-cordis-s=\"0\" id=\"cordis-s-0\" media=\"all\">.a { color: blue; }</style>",
      "<title slot=\"head\" data-cordis-c=\"1\" name=\"location\">{raw_title}</title>", "<script slot=\"head\" id=\"$cordisRC\" src=\"{url}\">const y = { b: 2 };</script>",
      "<textarea slot=\"default\" data-cordis-s=\"0\" id=\"window\" rows=\"2\">{raw_body}</textarea>", "</Layout>",
    ),
    &p,
    &ctx,
  )
  .unwrap();
  assert_eq!(
    html,
    concat!(
      "<head><style media=\"all\">.a { color: blue; }</style>", "<title>{raw_title}</title>", "<script src=\"https://example.com/app.js\">const y = { b: 2 };</script></head>",
      "<main><textarea rows=\"2\">{raw_body}</textarea></main>",
    ),
  );
}

#[tokio::test]
async fn inline_containers_threshold_spill_duplicates_shadowing_and_500_item_parity() {
  use std::fmt::Write as _;

  // 1. Props: inline (<8), exact threshold (8), and transparent spill (>8) across sync/async/stream.
  for prop_count in [1usize, 8, 9, 12] {
    let mut comp_body = String::from("<p>");
    let mut call_attrs = String::new();
    let mut expected = String::from("<p>");
    for i in 0..prop_count {
      let _ = write!(comp_body, "{{p{i}}}:");
      let _ = write!(call_attrs, " p{i}=\"v{i}\"");
      let _ = write!(expected, "v{i}:");
    }
    comp_body.push_str("</p>");
    expected.push_str("</p>");

    let ctx = ctx_with_components([("Row", comp_body.as_str())]);
    let tpl = compile(&format!("<Row{call_attrs} />"));
    assert_eq!(render_all_modes(&tpl, &HashMap::new(), &ctx).await, expected, "prop_count={prop_count}");
  }

  // 2. Duplicate prop override order (last-write-wins) and PropSchema default merging in both inline (<=8) and spilled (>8) modes.
  for unique_count in [8usize, 9] {
    let mut schema = PropSchema::new();
    schema.insert("p0".into(), Some(TemplateValue::from("def0")));
    schema.insert("def_only".into(), Some(TemplateValue::from("schema-default")));
    schema.insert("null_override".into(), Some(TemplateValue::from("should-not-win")));

    let mut comp_body = String::from("<div data-all=\"{props}\">");
    let mut call_attrs = String::new();
    for i in 0..unique_count {
      let _ = write!(comp_body, "{{p{i}}}|");
      let _ = write!(call_attrs, " p{i}=\"first-{i}\"");
    }
    // Duplicate prop keys after the initial set (tests in-place update at 8 and HashMap update at 9), plus explicit Null override.
    call_attrs.push_str(" p0=\"win-0\" p1={override_p1} null_override={nil}");
    comp_body.push_str("{props[\"def_only\"]}|{def_only}|{null_override}</div>");

    let child = TemplateCompiler::new().compile_with_props(&comp_body, schema).unwrap();
    let mut comps = ComponentLibrary::new();
    comps.insert("Box".into(), Arc::new(child));
    let mut ctx = RenderContext::new();
    ctx.components = Arc::new(comps);

    let data = props([("override_p1", TemplateValue::from("win-1")), ("nil", TemplateValue::Null)]);
    let tpl = compile(&format!("<Box{call_attrs} />"));
    let html = render_all_modes(&tpl, &data, &ctx).await;
    assert!(html.contains(">win-0|win-1|first-2|"), "last-write-wins failed for unique_count={unique_count}: {html}");
    assert!(html.ends_with("schema-default|schema-default|</div>"), "PropSchema default / Null override failed for unique_count={unique_count}: {html}");
    // Verify `props` JSON map has no duplicate keys and merges `def_only` once.
    assert_eq!(html.matches("&quot;p0&quot;:").count(), 1, "duplicate p0 key in merged props: {html}");
    assert_eq!(html.matches("&quot;def_only&quot;:").count(), 1, "def_only missing or duplicated in merged props: {html}");
    assert!(html.contains("&quot;p0&quot;:&quot;win-0&quot;"), "merged props missing last-write-wins p0: {html}");
    assert!(html.contains("&quot;null_override&quot;:null"), "merged props lost explicit Null override: {html}");
  }

  // 3. Frontmatter locals: inline (<8), exact threshold (8), transparent spill (>8), and variable shadowing in both modes.
  for (unique_locals, shadow_after) in [(3usize, true), (8, true), (9, true), (11, true)] {
    let mut fm = String::from("---\n");
    let mut body = String::from("<span>");
    let mut expected = String::from("<span>");
    for i in 0..unique_locals {
      let _ = writeln!(fm, "const v{i} = {i};");
    }
    if shadow_after {
      fm.push_str("const v0 = v0 + 100;\n");
      fm.push_str("const v1 = v0 + v1;\n");
    }
    fm.push_str("---\n");
    for i in 0..unique_locals {
      let _ = write!(body, "{{v{i}}},");
      let val = match i {
        0 if shadow_after => 100,
        1 if shadow_after => 101,
        n => n,
      };
      let _ = write!(expected, "{val},");
    }
    body.push_str("</span>");
    expected.push_str("</span>");

    let comp_src = format!("{fm}{body}");
    let ctx = ctx_with_components([("FmComp", comp_src.as_str())]);
    let tpl = compile("<FmComp />");
    assert_eq!(render_all_modes(&tpl, &HashMap::new(), &ctx).await, expected, "unique_locals={unique_locals}");
  }

  // 4. Slots: single-slot fast path (1), inline multi-slot (2, 4), spilled multi-slot (5, 7), fallbacks, replay, and nested component calls.
  for slot_count in [1usize, 2, 4, 5, 7] {
    let mut comp_body = String::from("<section>");
    let mut call_children = String::new();
    let mut expected = String::from("<section>");
    for i in 0..slot_count {
      if i == 0 {
        comp_body.push_str("<slot>fb-def</slot>|<slot>fb-def</slot>|");
        call_children.push_str("<b>{tick()}</b>");
        expected.push_str("<b>hit-1</b>|<b>hit-1</b>|");
      } else {
        let _ = write!(comp_body, "<slot name=\"s{i}\">fb-{i}</slot>|");
        let _ = write!(call_children, "<i slot=\"s{i}\">v{i}</i>");
        let _ = write!(expected, "<i>v{i}</i>|");
      }
    }
    comp_body.push_str("<slot name=\"absent\">fb-absent</slot></section>");
    expected.push_str("fb-absent</section>");

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = Arc::clone(&hits);
    let mut hosts = HostRegistry::new();
    hosts.insert(
      "tick".into(),
      Arc::new(move |_| {
        let n = hits_cb.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(TemplateValue::from(format!("hit-{n}")))
      }),
    );

    let mut ctx = ctx_with_components([("Outer", "<div class=\"o\"><Inner><slot slot=\"default\" /><slot name=\"s1\" slot=\"s1\" /></Inner></div>"), ("Inner", comp_body.as_str())]);
    ctx.hosts = Arc::new(hosts);

    let tpl = compile(&format!("<Inner>{call_children}</Inner>"));
    assert_eq!(render_to_string(&tpl, &HashMap::new(), &ctx).unwrap(), expected, "sync slot_count={slot_count}");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "replayed slot must evaluate once for slot_count={slot_count}");

    hits.store(0, Ordering::SeqCst);
    assert_eq!(render_to_string_async(&tpl, &HashMap::new(), &ctx).await.unwrap(), expected, "async slot_count={slot_count}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    hits.store(0, Ordering::SeqCst);
    assert_eq!(collect_stream(render_stream(&tpl, &HashMap::new(), &ctx).unwrap()).await, expected, "stream slot_count={slot_count}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
  }

  // Nested component calls with inline props, frontmatter, and forwarded default + named slots.
  let nested_ctx = ctx_with_components([
    ("Badge", "---\nconst prefix = \"[\";\nconst suffix = \"]\";\n---\n<span>{prefix}{label}{suffix}</span>"),
    ("Card", "---\nconst cls = \"card-\" + kind;\n---\n<article class=\"{cls}\"><header><slot name=\"hdr\">default-hdr</slot></header><Badge label={tag} /><main><slot>empty</slot></main></article>"),
  ]);
  let nested_tpl = compile("<Card kind=\"info\" tag=\"new\"><h2 slot=\"hdr\">Title</h2><p>Body</p></Card>");
  assert_eq!(render_all_modes(&nested_tpl, &HashMap::new(), &nested_ctx).await, "<article class=\"card-info\"><header><h2>Title</h2></header><span>[new]</span><main><p>Body</p></main></article>");

  // 5. 500-item component list (3 props, default slot, 2 frontmatter locals) matches inline loop byte-for-byte in sync and async modes.
  let card_src = "---\nconst heading = title + \" #\" + id;\nconst cls = active ? \"on\" : \"off\";\n---\n<li class=\"{cls}\"><h3>{heading}</h3><div><slot /></div></li>";
  let comp_ctx = ctx_with_components([("ItemCard", card_src)]);
  let comp_page = compile("<ul>{#each items as item}<ItemCard id={item.id} title={item.title} active={item.active}><p>{item.body}</p></ItemCard>{/each}</ul>");
  let inline_page = compile("<ul>{#each items as item}<li class=\"{item.active ? \"on\" : \"off\"}\"><h3>{item.title + \" #\" + item.id}</h3><div><p>{item.body}</p></div></li>{/each}</ul>");

  let items: Vec<TemplateValue> = (0..500)
    .map(|i| {
      TemplateValue::Map(map([
        ("id", TemplateValue::Int(i)),
        ("title", TemplateValue::from(format!("Card {i}"))),
        ("active", TemplateValue::Bool(i % 2 == 0)),
        ("body", TemplateValue::from(format!("Body for item {i}"))),
      ]))
    })
    .collect();
  let list_props = props([("items", TemplateValue::List(items))]);

  let expected_inline = render_to_string(&inline_page, &list_props, &RenderContext::new()).unwrap();
  let comp_sync = render_to_string(&comp_page, &list_props, &comp_ctx).unwrap();
  let comp_async = render_to_string_async(&comp_page, &list_props, &comp_ctx).await.unwrap();
  assert_eq!(comp_sync, expected_inline);
  assert_eq!(comp_async, expected_inline);
}

#[tokio::test]
async fn streaming_multi_slot_errors_document_drop_alloc_exhaustion_and_post_terminal_poll() {
  use std::sync::atomic::AtomicBool;
  use std::time::Duration;

  use cordis_ssr::{ErrorMode, PageInfo, RenderHead, RenderOptions, StreamingMode};
  use cordis_template::render_via_ssr_document_stream_async;
  use futures_util::StreamExt;

  struct DropSignal(Arc<AtomicBool>);
  impl Drop for DropSignal {
    fn drop(&mut self) {
      self.0.store(true, Ordering::Release);
    }
  }

  let multi_tpl = compile("<main><slot name=\"s1\"><p>fb-1</p></slot><slot name=\"s2\"><p>fb-2</p></slot><slot name=\"s3\"><p>fb-3</p></slot></main>");

  // 1. Multi-slot ErrorMode::Strict in InOrder streaming: s1 emits live HTML, s2 propagates structured AllocationLimitExceeded, s3 does not emit.
  {
    let strict_in_order = RenderOptions { error_mode: ErrorMode::Strict, streaming_mode: StreamingMode::InOrder, ..RenderOptions::default() };
    let ctx = RenderContext::new()
      .with_options(strict_in_order)
      .with_async_slot("s1", || async { Ok("<p>live-1</p>".to_owned()) })
      .with_async_slot("s2", || async { Err(TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: 128 }, SourceSpan::new(1, 5, 4))) })
      .with_async_slot("s3", || async { Ok("<p>live-3</p>".to_owned()) });

    let mut stream = render_stream(&multi_tpl, &HashMap::new(), &ctx).unwrap();
    let mut emitted = String::new();
    let mut got_err = None;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.expect("strict InOrder stream timed out") {
      match item {
        Ok(chunk) => emitted.push_str(&chunk),
        Err(err) => {
          got_err = Some(err);
          break;
        }
      }
    }
    assert!(emitted.contains("<p>live-1</p>"), "expected s1 live chunk before s2 failure, got `{emitted}`");
    assert!(!emitted.contains("<p>live-3</p>"), "s3 must not emit after s2 strict failure: `{emitted}`");
    let err = got_err.expect("expected structured error from s2");
    assert!(
      matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 128 }, span } if span == SourceSpan::new(1, 5, 4)),
      "expected preserved AllocationLimitExceeded(128), got {err:?}",
    );
  }

  // 2. Multi-slot ErrorMode::Fallback in OutOfOrder streaming: s2 fails with HostCallFailed and degrades to fallback while s1 and s3 stream live HTML.
  {
    let fallback_ooo = RenderOptions { error_mode: ErrorMode::Fallback, ..RenderOptions::default().for_request() };
    let ctx = RenderContext::new()
      .with_options(fallback_ooo)
      .with_async_slot("s1", || async { Ok("<p>live-1</p>".to_owned()) })
      .with_async_slot("s2", || async { Err(TemplateError::vm(VmErrorKind::HostCallFailed("secret-db-err".into()), SourceSpan::default())) })
      .with_async_slot("s3", || async { Ok("<p>live-3</p>".to_owned()) });

    let html = collect_stream(render_stream(&multi_tpl, &HashMap::new(), &ctx).unwrap()).await;
    assert!(html.contains("<p>live-1</p>"), "s1 live HTML missing: {html}");
    assert!(html.contains("<p>fb-2</p>"), "s2 fallback HTML missing: {html}");
    assert!(html.contains("<p>live-3</p>"), "s3 live HTML missing: {html}");
    assert!(!html.contains("secret-db-err"), "raw host error must not leak into fallback stream: {html}");
  }

  // 3. Dropping render_via_ssr_document_stream_async mid-stream cancels/drops pending async slot future deterministically.
  {
    let slot_dropped = Arc::new(AtomicBool::new(false));
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let rx_cell = Arc::new(std::sync::Mutex::new(Some(rx)));
    let drop_flag = Arc::clone(&slot_dropped);
    let ctx = RenderContext::new().with_options(RenderOptions::default().for_request()).with_async_slot("feed", move || {
      let rx = rx_cell.lock().unwrap().take();
      let guard = DropSignal(Arc::clone(&drop_flag));
      async move {
        let _guard = guard;
        match rx {
          Some(r) => r.await.map_err(|_| TemplateError::Render("channel closed".into())),
          None => Ok(String::new()),
        }
      }
    });
    let tpl = compile("<main><slot name=\"feed\"><p>loading-doc</p></slot></main>");
    let page = PageInfo::new("/", "DocDrop");
    let head = RenderHead::new();
    let mut doc_stream = render_via_ssr_document_stream_async(&tpl, &HashMap::new(), &ctx, "en", &page, &head).await.unwrap();
    let head_chunk = tokio::time::timeout(Duration::from_secs(2), doc_stream.next()).await.expect("doc head chunk timed out").expect("expected doc head chunk").unwrap();
    assert!(head_chunk.to_ascii_lowercase().contains("<!doctype html>") && head_chunk.contains("loading-doc"), "unexpected doc head chunk: `{head_chunk}`");
    assert!(futures_util::poll!(doc_stream.next()).is_pending(), "second poll must start deferred slot and pend");
    drop(doc_stream);
    tokio::time::timeout(Duration::from_secs(2), async {
      while !slot_dropped.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
      }
    })
    .await
    .expect("dropping document stream mid-stream must drop pending async slot future");
    drop(tx);
  }

  // 4. Allocation budget exhaustion during render_via_ssr_document_stream_async initial eval and inside a deferred strict async slot.
  {
    let alloc_tpl = compile("<ul>{#each xs as x}<li>0123456789</li>{/each}</ul>");
    let alloc_props = props([("xs", TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
    let mut tight_ctx = RenderContext::new();
    tight_ctx.limits.max_allocations = 40;
    let page = PageInfo::new("/", "Alloc");
    let head = RenderHead::new();
    let doc_err = render_via_ssr_document_stream_async(&alloc_tpl, &alloc_props, &tight_ctx, "en", &page, &head).await.err().expect("expected AllocationLimitExceeded");
    assert!(matches!(doc_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 40 }, .. }), "got {doc_err:?}");

    let deferred_tpl = Arc::new(alloc_tpl);
    let inner = Arc::clone(&deferred_tpl);
    let strict_ctx = RenderContext::new().with_options(RenderOptions { error_mode: ErrorMode::Strict, ..RenderOptions::default().for_request() }).with_async_slot("feed", move || {
      let inner = Arc::clone(&inner);
      async move {
        let p = props([("xs", TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
        let mut rc = RenderContext::new();
        rc.limits.max_allocations = 40;
        render_to_string(&inner, &p, &rc)
      }
    });
    let mut stream = render_stream(&compile("<main><slot name=\"feed\"><p>load</p></slot></main>"), &HashMap::new(), &strict_ctx).unwrap();
    let mut got_err = None;
    while let Some(item) = stream.next().await {
      if let Err(e) = item {
        got_err = Some(e);
        break;
      }
    }
    let err = got_err.expect("expected AllocationLimitExceeded from deferred slot");
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 40 }, .. }), "got {err:?}");
  }

  // 5. Post-terminal polling of TemplateStream after normal completion and after cancellation returns None cleanly.
  {
    let mut done_stream = render_stream(&compile("<p>done</p>"), &HashMap::new(), &RenderContext::new()).unwrap();
    assert_eq!(done_stream.next().await.unwrap().unwrap(), "<p>done</p>");
    assert!(done_stream.next().await.is_none());
    assert!(done_stream.next().await.is_none(), "polling completed TemplateStream again must return None");

    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = RenderContext::new().with_options(RenderOptions::default().for_request()).with_cancel_flag(Arc::clone(&cancel)).with_async_slot("feed", || async { Ok("<p>ok</p>".to_owned()) });
    let mut cancelled_stream = render_stream(&compile("<slot name=\"feed\">fb</slot>"), &HashMap::new(), &ctx).unwrap();
    cancel.store(true, Ordering::Release);
    assert!(matches!(cancelled_stream.next().await, Some(Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }))));
    assert!(cancelled_stream.next().await.is_none());
    assert!(cancelled_stream.next().await.is_none(), "polling cancelled TemplateStream again must return None");
  }
}

#[tokio::test]
async fn unified_data_cordis_and_dom_clobbering_parity_with_ssr() {
  use cordis_ssr::{h, is_blocked_fragment_id, is_dom_id_attr, is_reserved_cordis_attr, render_to_string as ssr_render};
  let empty = RenderContext::new();
  let p = props([("v", TemplateValue::from("1"))]);

  // Both crates enforce identical `data-cordis` prefix blocking (including `data-cordisfoo` / `DATA-CORDISX`).
  for attr in ["data-cordis", "data-cordis-s", "data-cordis-island", "data-cordisfoo", "DATA-CORDISX"] {
    assert!(is_reserved_cordis_attr(attr), "cordis-ssr must block {attr}");
    let tpl_out = render(&format!("<div {attr}=\"1\" class=\"ok\">x</div>"), &p, &empty).unwrap();
    let dyn_out = render(&format!("<div {attr}=\"{{v}}\" class=\"ok\">x</div>"), &p, &empty).unwrap();
    let ssr_out = ssr_render(h("div").attr(attr, "1").attr("class", "ok").text("x")).await;
    assert_eq!(tpl_out, "<div class=\"ok\">x</div>", "static template must strip {attr}");
    assert_eq!(dyn_out, "<div class=\"ok\">x</div>", "dynamic template must strip {attr}");
    assert_eq!(ssr_out, "<div class=\"ok\">x</div>", "cordis-ssr must strip {attr}");
  }

  // Non-reserved attributes remain allowed in both crates.
  for attr in ["data-cordi", "data-safe"] {
    assert!(!is_reserved_cordis_attr(attr));
    let tpl_out = render(&format!("<div {attr}=\"1\">x</div>"), &p, &empty).unwrap();
    let ssr_out = ssr_render(h("div").attr(attr, "1").text("x")).await;
    assert_eq!(tpl_out, format!("<div {attr}=\"1\">x</div>"));
    assert_eq!(ssr_out, tpl_out);
  }

  // DOM-clobbering `id`/`name` parity across both crates.
  for id_attr in ["id", "name", "ID", "Name"] {
    assert!(is_dom_id_attr(id_attr));
    for bad in ["window", "document", "cordis-s-0", "$cordisRC", "__proto__"] {
      assert!(is_blocked_fragment_id(bad));
      let tpl_out = render(&format!("<div {id_attr}=\"{bad}\" class=\"ok\">x</div>"), &p, &empty).unwrap();
      let ssr_out = ssr_render(h("div").attr(id_attr, bad).attr("class", "ok").text("x")).await;
      assert_eq!(tpl_out, "<div class=\"ok\">x</div>");
      assert_eq!(ssr_out, tpl_out);
    }
  }
}
