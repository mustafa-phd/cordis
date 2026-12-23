use std::collections::{BTreeMap, HashMap};
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};

use cordis_template::{
  BinOp, CompiledTemplate, ComponentLibrary, EscapeContext, Expr, HostRegistry, IrOp, PropSchema, RenderContext, SourceSpan, TEMPLATE_HASH_DOMAIN, TemplateCompiler, TemplateError, TemplateValue,
  VmBudget, VmErrorKind, VmLimits, eval_expression, render_stream, render_to_string, render_to_string_async, split_frontmatter,
};
use futures_util::StreamExt;

fn render(src: &str, props: HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let tpl = TemplateCompiler::new().compile(src)?;
  render_to_string(&tpl, &props, ctx)
}

#[test]
fn escapes_interpolations_and_preserves_raw_html_and_literal_braces() {
  let props = HashMap::from([("title".into(), TemplateValue::from(r#"<script>alert("x" & 'y')</script>"#)), ("trusted".into(), TemplateValue::from("<strong>ok</strong>"))]);
  let html = render("<h1 data-t=\"{title}\">{title}</h1><div>{@html trusted}</div><style>body { color: red; }</style>", props, &RenderContext::new()).unwrap();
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
  let user = TemplateValue::Map(HashMap::from([("name".into(), TemplateValue::from("Ada"))]));
  let items = TemplateValue::List(vec![TemplateValue::from("a"), TemplateValue::from("b")]);
  let html = render(src, HashMap::from([("user".into(), user), ("items".into(), items)]), &RenderContext::new()).unwrap();
  assert_eq!(html, "<h1>Hi, Ada</h1>\n<ul><li>0:a</li><li>1:b</li></ul>");

  let empty_html = render("{#each items as x}{x}{:else}<em>none</em>{/each}", HashMap::from([("items".into(), TemplateValue::List(vec![]))]), &RenderContext::new()).unwrap();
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
  let env = HashMap::from([("nums".into(), TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20)])), ("flag".into(), TemplateValue::Bool(true))]);
  let mut budget = VmBudget::new(VmLimits::default());
  assert_eq!(eval_expression("upper('cordis')", &env, &hosts, &mut budget).unwrap(), TemplateValue::from("CORDIS"));
  assert_eq!(eval_expression("nums[1] == 20 && flag ? 'yes' : 'no'", &env, &hosts, &mut budget).unwrap(), TemplateValue::from("yes"));
  assert_eq!(eval_expression("missing_var || 'fallback'", &env, &hosts, &mut budget).unwrap(), TemplateValue::from("fallback"));

  let err = eval_expression("evil()", &env, &hosts, &mut budget).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction(name), .. } if name == "evil"));
}

#[test]
fn enforces_fuel_depth_loop_and_allocation_limits() {
  let env = HashMap::from([("xs".into(), TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
  let hosts = HostRegistry::new();

  let mut low_fuel = VmBudget::new(VmLimits { max_fuel: 2, ..VmLimits::default() });
  assert!(matches!(eval_expression("1 + 2 + 3 + 4", &env, &hosts, &mut low_fuel), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })));

  let mut low_depth = VmBudget::new(VmLimits { max_depth: 2, ..VmLimits::default() });
  assert!(matches!(eval_expression("(((1)))", &env, &hosts, &mut low_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { .. }, .. })));

  let tpl = TemplateCompiler::new().compile("{#each xs as x}{x}{/each}").unwrap();
  let mut ctx = RenderContext::new();
  ctx.limits.max_loop_iterations = 3;
  assert!(matches!(render_to_string(&tpl, &env, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { limit: 3 }, .. })));

  let big_tpl = TemplateCompiler::new().compile("{s}").unwrap();
  let mut alloc_ctx = RenderContext::new();
  alloc_ctx.limits.max_allocations = 4;
  assert!(matches!(
    render_to_string(&big_tpl, &HashMap::from([("s".into(), TemplateValue::from("abcdefghij"))]), &alloc_ctx),
    Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 4 }, .. })
  ));
}

#[test]
fn composes_components_prop_defaults_and_slots() {
  let mut card_schema = PropSchema::new();
  card_schema.insert("role".into(), Some(TemplateValue::from("region")));
  let card = Arc::new(TemplateCompiler::new().compile_with_props("<section role=\"{role}\"><h2>{title}</h2><slot>default-body</slot></section>", card_schema).unwrap());
  let mut comps = ComponentLibrary::new();
  comps.insert("Card".into(), card);

  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(comps);

  let page = TemplateCompiler::new().compile("<Card title={heading}><p>Hello {user}</p></Card><Card title=\"Empty\" />").unwrap();
  let props = HashMap::from([("heading".into(), TemplateValue::from("News")), ("user".into(), TemplateValue::from("Ada"))]);
  let html = render_to_string(&page, &props, &ctx).unwrap();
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
  let tpl = TemplateCompiler::new().compile("<p>{props.user.name}</p>").unwrap();
  let bytes = tpl.to_postcard().unwrap();
  assert_eq!(cordis_template::CompiledTemplate::from_postcard(&bytes).unwrap(), tpl);

  let val = TemplateValue::Map(HashMap::from([("k".into(), TemplateValue::List(vec![TemplateValue::Int(7), TemplateValue::Bool(true)]))]));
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
  let tpl = TemplateCompiler::new().compile(src).unwrap();
  // Round-trip all EscapeContext & SanitizedAttr variants via postcard.
  let bytes = tpl.to_postcard().unwrap();
  let decoded = CompiledTemplate::from_postcard(&bytes).unwrap();
  assert_eq!(decoded, tpl);
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::UrlAttr, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::SrcsetAttr, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::AttrUnquoted, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::TextExpr { context: EscapeContext::ForbiddenAttr, .. })));
  assert!(tpl.ops.iter().any(|op| matches!(op, IrOp::SanitizedAttr { .. })));

  let props = HashMap::from([
    ("u1".into(), TemplateValue::from("javascript:alert(1)")),
    ("u2".into(), TemplateValue::from(" \t\nJaVaScRiPt:alert(2)")),
    ("u3".into(), TemplateValue::from("vbscript:msgbox(1)")),
    ("u4".into(), TemplateValue::from("data:text/html,<script>alert(1)</script>")),
    ("u5".into(), TemplateValue::from("//evil.test/x.mp4")),
    ("proto".into(), TemplateValue::from("javascript")),
    ("target".into(), TemplateValue::from("alert(3)")),
    ("ss".into(), TemplateValue::from("javascript:alert(1) 1x, https://example.com/a.png 2x")),
    ("sa".into(), TemplateValue::from("javascript:bad")),
    ("sb".into(), TemplateValue::from("https://example.com/b.png")),
    ("cls".into(), TemplateValue::from("foo onmouseover=alert(1)")),
    ("cb".into(), TemplateValue::from("alert(1)")),
    ("doc".into(), TemplateValue::from("<script>alert(1)</script>")),
    ("safe".into(), TemplateValue::from("https://example.com/p?a=1&b=2")),
  ]);

  let ctx = RenderContext::new();
  let sync_html = render_to_string(&tpl, &props, &ctx).unwrap();
  let async_html = render_to_string_async(&tpl, &props, &ctx).await.unwrap();
  let stream_html = render_stream(&tpl, &props, &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert_eq!(sync_html, async_html);
  assert_eq!(sync_html, stream_html);

  assert!(sync_html.contains("<a href=\"about:blank\">1</a>"));
  assert!(sync_html.contains("<a href=\"about:blank\">2</a>"));
  assert!(sync_html.contains("<a href=\"about:blank\">3</a>"));
  assert!(sync_html.contains("<a href=\"about:blank\">4</a>"));
  assert!(sync_html.contains("action=\"about:blank\""));
  assert!(sync_html.contains("formaction=\"about:blank\""));
  assert!(sync_html.contains("poster=\"about:blank\""));
  assert!(sync_html.contains("src=\"about:blank\""));
  assert!(sync_html.contains("data=\"about:blank\""));
  assert!(sync_html.contains("cite=\"about:blank\""));
  assert!(sync_html.contains("xlink:href=\"about:blank\""));
  assert!(sync_html.contains("srcset=\"about:blank 1x, https://example.com/a.png 2x\""));
  assert!(sync_html.contains("srcset=\"about:blank 1x, https://example.com/b.png 2x\""));
  assert!(sync_html.contains("<div class=\"foo onmouseover=alert(1)\"></div>"));
  assert!(sync_html.contains("<span data-null=\"\"></span>"));
  assert!(sync_html.contains("<button id=\"b1\" class=\"btn\">Click</button>"));
  assert!(sync_html.contains("<button>Click2</button>"));
  assert!(sync_html.contains("<iframe></iframe>"));
  assert!(!sync_html.contains("onclick"));
  assert!(!sync_html.contains("srcdoc"));
  assert!(sync_html.contains("<a href=\"https://example.com/p?a=1&amp;b=2\">ok</a>"));
}

#[test]
fn skips_html_comments_declarations_and_raw_text_elements() {
  let src = concat!(
    "<!DOCTYPE html>", "<!-- {missing()} <MissingComp /> -->", "<![CDATA[{raw}]]>", "<?xml version=\"1.0\"?>", "<style>body { color: red; }</STYLE>", "<script>const x = { a: 1 };</SCRIPT>",
    "<script src=\"app.js\" />", "<textarea>{not_expr}</textarea>", "<title>{not_expr}</title>", "<p>{msg}</p>",
  );
  let html = render(src, HashMap::from([("msg".into(), TemplateValue::from("ok"))]), &RenderContext::new()).unwrap();
  assert!(html.contains("<!-- {missing()} <MissingComp /> -->"));
  assert!(html.contains("<style>body { color: red; }</STYLE>"));
  assert!(html.contains("<script>const x = { a: 1 };</SCRIPT>"));
  assert!(html.contains("<script src=\"app.js\" />"));
  assert!(html.contains("<textarea>{not_expr}</textarea>"));
  assert!(html.contains("<title>{not_expr}</title>"));
  assert!(html.ends_with("<p>ok</p>"));

  // Unclosed comments, CDATA, style, and script return Parse errors with accurate line numbers.
  let err_comment = TemplateCompiler::new().compile("line1\n<!-- unclosed").unwrap_err();
  assert!(matches!(err_comment, TemplateError::Parse { span, .. } if span.line == 2));
  let err_cdata = TemplateCompiler::new().compile("line1\n<![CDATA[unclosed").unwrap_err();
  assert!(matches!(err_cdata, TemplateError::Parse { span, .. } if span.line == 2));
  let err_style = TemplateCompiler::new().compile("line1\n<style>body {}").unwrap_err();
  assert!(matches!(err_style, TemplateError::Parse { span, .. } if span.line == 2));
  let err_script = TemplateCompiler::new().compile("line1\n<script>const x = 1;").unwrap_err();
  assert!(matches!(err_script, TemplateError::Parse { span, .. } if span.line == 2));
}

#[tokio::test]
async fn parses_brace_aware_component_props_named_slots_and_reusable_slots() {
  let widget = Arc::new(TemplateCompiler::new().compile("<div data-sum=\"{sum}\" data-ok=\"{ok}\" data-json=\"{data}\" data-pat=\"{pattern}\" data-flag=\"{flag}\"></div>").unwrap());
  let card = Arc::new(
    TemplateCompiler::new()
      .compile("<article><header><slot name=\"header\">no-hdr</slot></header><main><slot>fallback-body</slot></main><footer><slot name=\"footer\">no-ftr</slot></footer></article>")
      .unwrap(),
  );
  let dup = Arc::new(TemplateCompiler::new().compile("<section><slot />|<slot /></section>").unwrap());
  let dup_async = Arc::new(TemplateCompiler::new().compile("<section><slot name=\"feed\" />|<slot name=\"feed\" /></section>").unwrap());

  let mut comps = ComponentLibrary::new();
  comps.insert("Widget".into(), widget);
  comps.insert("Card".into(), card);
  comps.insert("Dup".into(), dup);
  comps.insert("DupAsync".into(), dup_async);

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
  let mut ctx = RenderContext::new().with_async_slot("feed", move || {
    let ac = Arc::clone(&ac);
    async move {
      let n = ac.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(format!("async-{n}"))
    }
  });
  ctx.components = Arc::new(comps);
  ctx.hosts = Arc::new(hosts);

  // Brace-aware component props: spaces, `>`, quoted JSON, quoted braces, boolean shorthand.
  let page1 = TemplateCompiler::new().compile("<Widget sum={a + b} ok={a > b} data='{\"a\":1}' pattern=\"{id}\" flag />").unwrap();
  let html1 = render_to_string(&page1, &HashMap::from([("a".into(), TemplateValue::Int(5)), ("b".into(), TemplateValue::Int(2))]), &ctx).unwrap();
  assert_eq!(html1, "<div data-sum=\"7\" data-ok=\"true\" data-json=\"{&quot;a&quot;:1}\" data-pat=\"{id}\" data-flag=\"true\"></div>");

  // Unclosed brace in component prop returns Parse error with accurate span.
  let err_brace = TemplateCompiler::new().compile("line1\n<Widget sum={a + b />").unwrap_err();
  assert!(matches!(err_brace, TemplateError::Parse { span, .. } if span.line == 2));

  // Named slots + <template slot="..."> + nested same-tag + default slot.
  let page2 = TemplateCompiler::new().compile("<Card><div slot=\"header\" class=\"h\"><span>{title}</span></div><template slot=\"footer\"><em>End</em></template><p>Body</p></Card>").unwrap();
  let html2 = render_to_string(&page2, &HashMap::from([("title".into(), TemplateValue::from("Hi"))]), &ctx).unwrap();
  assert_eq!(html2, "<article><header><div class=\"h\"><span>Hi</span></div></header><main><p>Body</p></main><footer><em>End</em></footer></article>");

  // Whitespace-only default slot when named slots exist falls back to <slot>fallback-body</slot>.
  let page3 = TemplateCompiler::new().compile("<Card>\n  <h2 slot=\"header\">OnlyHdr</h2>\n</Card>").unwrap();
  let html3 = render_to_string(&page3, &HashMap::new(), &ctx).unwrap();
  assert_eq!(html3, "<article><header><h2>OnlyHdr</h2></header><main>fallback-body</main><footer>no-ftr</footer></article>");

  // Repeated <slot /> renders identical content while evaluating slot expression only once.
  let page4 = TemplateCompiler::new().compile("<Dup><b>{once()}</b></Dup>").unwrap();
  let html4 = render_to_string(&page4, &HashMap::new(), &ctx).unwrap();
  assert_eq!(html4, "<section><b>call-1</b>|<b>call-1</b></section>");
  assert_eq!(host_calls.load(Ordering::SeqCst), 1);

  // Repeated async <slot name="feed" /> re-invokes AsyncSlotProducer.
  let page5 = TemplateCompiler::new().compile("<DupAsync />").unwrap();
  let html5 = render_to_string_async(&page5, &HashMap::new(), &ctx).await.unwrap();
  assert_eq!(html5, "<section>async-1|async-2</section>");
  assert_eq!(async_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn enforces_depth_limits_and_validates_postcard_templates() {
  let hosts = HostRegistry::new();
  let env = HashMap::new();

  // Deep left-associative binary chain rejected at compile time.
  let mut low_depth = VmBudget::new(VmLimits { max_depth: 4, ..VmLimits::default() });
  assert!(matches!(eval_expression("1 + 1 + 1 + 1 + 1 + 1", &env, &hosts, &mut low_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));

  // Deep field and index chains rejected at compile time.
  assert!(matches!(eval_expression("x.a.b.c.d.e", &env, &hosts, &mut low_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));
  assert!(matches!(eval_expression("x[0][0][0][0][0]", &env, &hosts, &mut low_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));

  // Deep manually constructed Expr tree rejected at runtime by eval_expr.
  let mut deep_expr = Expr::Literal(TemplateValue::Int(1));
  for _ in 0..10 {
    deep_expr = Expr::Binary { op: BinOp::Add, left: Box::new(deep_expr), right: Box::new(Expr::Literal(TemplateValue::Int(1))) };
  }
  let mut deep_tpl = TemplateCompiler::new().compile("").unwrap();
  deep_tpl.ops = vec![IrOp::TextExpr { expr: deep_expr, span: SourceSpan::default(), context: EscapeContext::Text }];
  let mut ctx = RenderContext::new();
  ctx.limits.max_depth = 4;
  assert!(matches!(render_to_string(&deep_tpl, &env, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));

  // Deep manually constructed IrOp::Conditional tree rejected at runtime and by from_postcard_with_limits.
  let mut deep_op = IrOp::StaticHtml("ok".into());
  for _ in 0..10 {
    deep_op = IrOp::Conditional { branches: vec![(Expr::Literal(TemplateValue::Bool(true)), SourceSpan::default(), vec![deep_op])], else_ops: vec![] };
  }
  let mut deep_op_tpl = TemplateCompiler::new().compile("").unwrap();
  deep_op_tpl.ops = vec![deep_op];
  assert!(matches!(render_to_string(&deep_op_tpl, &env, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));
  let deep_bytes = deep_op_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&deep_bytes, &ctx.limits), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));

  // Crafted postcard payload with estimated_size = usize::MAX is clamped and renders safely across all entry points.
  let mut huge_est = TemplateCompiler::new().compile("<p>safe</p>").unwrap();
  huge_est.estimated_size = usize::MAX;
  let bytes = huge_est.to_postcard().unwrap();
  let decoded = CompiledTemplate::from_postcard(&bytes).unwrap();
  assert_eq!(decoded.estimated_size, VmLimits::default().max_allocations);

  // Even a directly mutated struct with estimated_size = usize::MAX renders safely without panicking.
  let default_ctx = RenderContext::new();
  assert_eq!(render_to_string(&huge_est, &env, &default_ctx).unwrap(), "<p>safe</p>");
  assert_eq!(render_to_string_async(&huge_est, &env, &default_ctx).await.unwrap(), "<p>safe</p>");
  let streamed = render_stream(&huge_est, &env, &default_ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert_eq!(streamed, "<p>safe</p>");
}

#[test]
fn enforces_comprehensive_fuel_and_allocation_budgets() {
  // 1. Billion-laughs component DAG fails deterministically with FuelExhausted.
  let mut comps = ComponentLibrary::new();
  comps.insert("L0".into(), Arc::new(TemplateCompiler::new().compile("x").unwrap()));
  for i in 1..=20 {
    let src = format!("<L{p} /><L{p} />", p = i - 1);
    comps.insert(format!("L{i}"), Arc::new(TemplateCompiler::new().compile(&src).unwrap()));
  }
  let root = TemplateCompiler::new().compile("<L20 />").unwrap();
  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(comps);
  ctx.limits.max_fuel = 500;
  assert!(matches!(render_to_string(&root, &HashMap::new(), &ctx), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 500 }, .. })));

  // 2. Static-HTML loop charges allocations and fails with AllocationLimitExceeded.
  let loop_tpl = TemplateCompiler::new().compile("{#each xs as x}<div>0123456789</div>{/each}").unwrap();
  let mut loop_ctx = RenderContext::new();
  loop_ctx.limits.max_allocations = 50;
  let xs = HashMap::from([("xs".into(), TemplateValue::List(vec![TemplateValue::Int(1); 10]))]);
  assert!(matches!(render_to_string(&loop_tpl, &xs, &loop_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 50 }, .. })));

  // 3. Escaped attribute expansion charges exact escaped byte length (6x for `"`).
  let esc_tpl = TemplateCompiler::new().compile("<div title=\"{s}\"></div>").unwrap();
  let mut esc_ctx = RenderContext::new();
  esc_ctx.limits.max_allocations = 30;
  let quotes = HashMap::from([("s".into(), TemplateValue::from("\"\"\"\"\"\""))]); // 6 quotes -> 36 bytes
  assert!(matches!(render_to_string(&esc_tpl, &quotes, &esc_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 30 }, .. })));

  // 4. Primitive loop output charges allocations.
  let prim_tpl = TemplateCompiler::new().compile("{#each xs as x}{x}{/each}").unwrap();
  let mut prim_ctx = RenderContext::new();
  prim_ctx.limits.max_allocations = 10;
  let big_ints = HashMap::from([("xs".into(), TemplateValue::List(vec![TemplateValue::Int(123_456); 5]))]);
  assert!(matches!(render_to_string(&prim_tpl, &big_ints, &prim_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. })));

  // 5. Repeated <slot /> copies charge allocations on each emit.
  let mut slot_comps = ComponentLibrary::new();
  slot_comps.insert("Repeat".into(), Arc::new(TemplateCompiler::new().compile("<slot /><slot /><slot /><slot />").unwrap()));
  let slot_root = TemplateCompiler::new().compile("<Repeat>0123456789</Repeat>").unwrap();
  let mut slot_ctx = RenderContext::new();
  slot_ctx.components = Arc::new(slot_comps);
  slot_ctx.limits.max_allocations = 35;
  assert!(matches!(render_to_string(&slot_root, &HashMap::new(), &slot_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 35 }, .. })));

  // 6. Expr::Var("props") and BinOp::Add pre-charge allocations.
  let hosts = HostRegistry::new();
  let big_map = HashMap::from([("a".into(), TemplateValue::from("0123456789abcdef")), ("b".into(), TemplateValue::from("0123456789abcdef"))]);
  let mut tiny_alloc = VmBudget::new(VmLimits { max_allocations: 10, ..VmLimits::default() });
  assert!(matches!(eval_expression("props", &big_map, &hosts, &mut tiny_alloc), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. })));
  let mut tiny_alloc2 = VmBudget::new(VmLimits { max_allocations: 10, ..VmLimits::default() });
  assert!(matches!(eval_expression("a + b", &big_map, &hosts, &mut tiny_alloc2), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. })));
}

#[test]
fn evaluates_comparison_precedence_prop_defaults_and_frontmatter_edge_cases() {
  // 1. Relational operators bind tighter than equality, and `+` binds tighter than relational.
  let hosts = HostRegistry::new();
  let env = HashMap::from([
    ("flag".into(), TemplateValue::Bool(true)),
    ("items".into(), TemplateValue::List(vec![TemplateValue::Int(1)])),
    ("a".into(), TemplateValue::Int(2)),
    ("b".into(), TemplateValue::Int(2)),
  ]);
  let mut budget = VmBudget::new(VmLimits::default());
  assert_eq!(eval_expression("flag == items.length > 0", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));
  assert_eq!(eval_expression("a + 1 > b == true", &env, &hosts, &mut budget).unwrap(), TemplateValue::Bool(true));

  // 2. prop_schema defaults for props["role"], aliased props, explicit Null override, and shadowing.
  let mut schema = PropSchema::new();
  schema.insert("role".into(), Some(TemplateValue::from("region")));
  schema.insert("opt".into(), Some(TemplateValue::from("default-opt")));
  let src = "---\nconst p = props; // inline comment\n---\n{props[\"role\"]}|{p.role}|{p[\"opt\"]}|{opt}";
  let tpl = TemplateCompiler::new().compile_with_props(src, schema).unwrap();
  let html = render_to_string(&tpl, &HashMap::from([("opt".into(), TemplateValue::Null)]), &RenderContext::new()).unwrap();
  // Explicit Null in props is NOT overwritten by prop_schema default.
  assert_eq!(html, "region|region||");

  // Local shadowing of `props` is respected.
  let shadow_src = "---\nconst props = \"shadowed\";\n---\n{props}";
  let shadow_tpl = TemplateCompiler::new().compile(shadow_src).unwrap();
  assert_eq!(render_to_string(&shadow_tpl, &HashMap::new(), &RenderContext::new()).unwrap(), "shadowed");

  // 3. Inline `//` comments (preserving URLs in strings) and tab-separated keywords.
  let fm_src = "---\nimport\tCard\tfrom\t\"./Card.cordis\"; // import comment\nconst\turl = \"https://example.com//path\"; // trailing\nlet\tlabel = 'a\\' // b'; // ok\n---\n{url}|{label}";
  let fm_tpl = TemplateCompiler::new().compile(fm_src).unwrap();
  assert_eq!(fm_tpl.imports.len(), 1);
  assert_eq!(fm_tpl.imports[0].name, "Card");
  assert_eq!(fm_tpl.imports[0].path, "./Card.cordis");
  assert_eq!(render_to_string(&fm_tpl, &HashMap::new(), &RenderContext::new()).unwrap(), "https://example.com//path|a' // b");

  // 4. Accurate 1-based line numbers for frontmatter errors (including BOM and CRLF).
  let err_lf = TemplateCompiler::new().compile("---\nconst ok = 1;\nbad_statement\n---\n<p>hi</p>").unwrap_err();
  assert!(matches!(err_lf, TemplateError::Parse { span, .. } if span.line == 3));
  let err_bom_crlf = TemplateCompiler::new().compile("\u{FEFF}---\r\nconst ok = 1;\r\nbad_statement\r\n---\r\n<p>hi</p>").unwrap_err();
  assert!(matches!(err_bom_crlf, TemplateError::Parse { span, .. } if span.line == 3));

  // Verify BTreeMap deterministic slot order in IrOp::ComponentCall.
  let slot_tpl = TemplateCompiler::new().compile("<Card><p slot=\"z\">Z</p><p slot=\"a\">A</p></Card>").unwrap();
  if let IrOp::ComponentCall { slots, .. } = &slot_tpl.ops[0] {
    let keys: Vec<&String> = slots.keys().collect();
    assert_eq!(keys, vec!["a", "z"]);
    let _: &BTreeMap<String, Vec<IrOp>> = slots;
  } else {
    panic!("expected ComponentCall");
  }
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
  let tpl = TemplateCompiler::new().compile(src).unwrap();
  assert_eq!(CompiledTemplate::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl);

  let props = HashMap::from([
    ("active".into(), TemplateValue::Bool(true)),
    ("alt".into(), TemplateValue::Bool(false)),
    ("bad_url".into(), TemplateValue::from("javascript:alert(1)")),
    ("cls".into(), TemplateValue::from("x onmouseover=alert(1)")),
    ("cb".into(), TemplateValue::from("alert(1)")),
    ("doc".into(), TemplateValue::from("<script>alert(1)</script>")),
    ("items".into(), TemplateValue::List(vec![TemplateValue::from("javascript:bad 1x, https://example.com/a.png 2x")])),
  ]);
  let ctx = RenderContext::new();
  let sync_html = render_to_string(&tpl, &props, &ctx).unwrap();
  let async_html = render_to_string_async(&tpl, &props, &ctx).await.unwrap();
  let stream_html = render_stream(&tpl, &props, &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert_eq!(sync_html, async_html);
  assert_eq!(sync_html, stream_html);

  assert!(sync_html.contains("<a class=\"on\" disabled href=\"about:blank\" data-cls=\"x onmouseover=alert(1)\">link</a>"));
  assert!(sync_html.contains("<img  data-i=\"0\" srcset=\"about:blank 1x, https://example.com/a.png 2x\" />"));
  assert!(sync_html.contains("<div data-tight=\"x onmouseover=alert(1)\"></div>"));
  assert!(!sync_html.contains("onclick"));
  assert!(!sync_html.contains("srcdoc"));
  assert!(!sync_html.contains("onmouseover=\"alert"));

  // False branch renders {:else} boolean attribute cleanly.
  let false_props = HashMap::from([("active".into(), TemplateValue::Bool(false)), ("alt".into(), TemplateValue::Bool(false)), ("items".into(), TemplateValue::List(vec![]))]);
  let false_html = render_to_string(&tpl, &false_props, &ctx).unwrap();
  assert!(false_html.contains("<a hidden>link</a>"));

  // strip_slot_attr propagates through start-tag control blocks.
  let card = Arc::new(TemplateCompiler::new().compile("<section><slot name=\"hdr\" /></section>").unwrap());
  let mut slot_ctx = RenderContext::new();
  slot_ctx.components = Arc::new(ComponentLibrary::from([("Card".into(), card)]));
  let slot_page = TemplateCompiler::new().compile("<Card><div slot=\"hdr\" {#if active}slot=\"dup\" class=\"ok\"{/if}>Hi</div></Card>").unwrap();
  assert_eq!(render_to_string(&slot_page, &props, &slot_ctx).unwrap(), "<section><div  class=\"ok\">Hi</div></section>");
}

#[tokio::test]
async fn scans_dynamic_url_srcset_markup_as_text_and_peeks_brace_aware_slots() {
  // Dynamic href, src, and srcset attributes with `<!--`, `<script>`, and `<Card/>` do not trigger HTML/component scanning.
  let src = concat!(
    "<a href=\"https://example.com/{p}?a=<!--c-->&b=<script>&c=<Card/>\">1</a>",
    "<img src=\"https://example.com/{p}#<!--x-->\" srcset=\"https://example.com/{p}?x=<Card/> 1x, https://example.com/{p}?y=<script> 2x\" />", "<a href=\"{bad}#<!--c-->\">2</a>",
    "<a href=\"https://example.com/{{lit}}\">3</a>",
  );
  let tpl = TemplateCompiler::new().compile(src).unwrap();
  let props = HashMap::from([("p".into(), TemplateValue::from("img")), ("bad".into(), TemplateValue::from("javascript:alert(1)"))]);
  let ctx = RenderContext::new();
  let sync_html = render_to_string(&tpl, &props, &ctx).unwrap();
  let async_html = render_to_string_async(&tpl, &props, &ctx).await.unwrap();
  let stream_html = render_stream(&tpl, &props, &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert_eq!(sync_html, async_html);
  assert_eq!(sync_html, stream_html);

  assert!(sync_html.contains("<a href=\"https://example.com/img?a=&lt;!--c--&gt;&amp;b=&lt;script&gt;&amp;c=&lt;Card/&gt;\">1</a>"));
  assert!(sync_html.contains("<img src=\"https://example.com/img#&lt;!--x--&gt;\" srcset=\"https://example.com/img?x=&lt;Card/&gt; 1x, https://example.com/img?y=&lt;script&gt; 2x\" />"));
  assert!(sync_html.contains("<a href=\"about:blank\">2</a>"));
  assert!(sync_html.contains("<a href=\"https://example.com/{lit}\">3</a>"));

  // Named slot elements preceded by `>` inside unquoted/quoted brace expressions, embedded braces, and `{{` route properly and strip `slot`.
  let card = Arc::new(
    TemplateCompiler::new()
      .compile("<article><header><slot name=\"header\">no-hdr</slot></header><main><slot>no-body</slot></main><footer><slot name=\"footer\">no-ftr</slot></footer></article>")
      .unwrap(),
  );
  let mut slot_ctx = RenderContext::new();
  slot_ctx.components = Arc::new(ComponentLibrary::from([("Card".into(), card)]));

  let slot_src = concat!(
    "<Card>", "<div data-gt={a > b} data-q=\"{a > b ? 'yes' : 'no'}\" data-lit=\"{{x}}\" slot=\"header\">Hdr</div>", "<div data-emb=pre-{a > b}-post slot=\"footer\">Ftr</div>", "<p>Body</p>",
    "</Card>",
  );
  let slot_tpl = TemplateCompiler::new().compile(slot_src).unwrap();
  let slot_props = HashMap::from([("a".into(), TemplateValue::Int(5)), ("b".into(), TemplateValue::Int(2))]);
  let slot_html = render_to_string(&slot_tpl, &slot_props, &slot_ctx).unwrap();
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
  let loop_src = "<div {#each xs as x}click={x} on{/each}></div><a {#each xs as x}ef={x} hr{/each}>x</a>";
  let tpl = TemplateCompiler::new().compile(loop_src).unwrap();
  let props = HashMap::from([("xs".into(), TemplateValue::List(vec![TemplateValue::from("1"), TemplateValue::from("javascript:alert(1)")]))]);
  let ctx = RenderContext::new();
  let html = render_to_string(&tpl, &props, &ctx).unwrap();
  assert!(!html.contains("onclick="), "loop iterations spliced into onclick=: {html}");
  assert!(!html.contains("href="), "loop iterations spliced into href=: {html}");

  // Raw-text end tags with attributes/slashes and bang-terminated comments in templates are respected by the scanner.
  let html5_tpl = TemplateCompiler::new().compile("<!-- c --!><script>var a = 1;</script foo=\"bar\"><p>{name}</p>").unwrap();
  let out = render_to_string(&html5_tpl, &HashMap::from([("name".into(), TemplateValue::from("Ada"))]), &ctx).unwrap();
  assert_eq!(out, "<!-- c --!><script>var a = 1;</script foo=\"bar\"><p>Ada</p>");
}

#[tokio::test]
async fn avoids_double_escaping_static_entities_in_dynamic_url_and_srcset_attrs() {
  let src = concat!(
    "<a href=\"/search?a=1&amp;b={q}\">search</a>", "<img src=\"/img?w=100&amp;id={id}\" srcset=\"/img?w=100&amp;id={id} 1x, /img?w=200&amp;id={id} 2x\" />",
    "<form action=\"/submit?step=1&amp;next={q}\"></form>", "<a href=\"/dyn?v={raw_ent}\">dyn</a>", "<a href=\"java&#x73;cript:{js}\">obf1</a>", "<a href=\"java&#x73;cript&#x3a;{js}\">obf2</a>",
    "<a href=\"javascript&colon;{js}\">obf3</a>", "<a href=\"&#x2f;&#x2f;evil.test/{id}\">obf4</a>", "<a href=\"{dyn_js}\">dyn_js</a>",
  );
  let tpl = TemplateCompiler::new().compile(src).unwrap();
  let props = HashMap::from([
    ("q".into(), TemplateValue::from("rust&web")),
    ("id".into(), TemplateValue::from("42")),
    ("raw_ent".into(), TemplateValue::from("x&y&amp;z")),
    ("js".into(), TemplateValue::from("alert(1)")),
    ("dyn_js".into(), TemplateValue::from("javascript:alert(2)")),
  ]);
  let ctx = RenderContext::new();
  let sync_html = render_to_string(&tpl, &props, &ctx).unwrap();
  let async_html = render_to_string_async(&tpl, &props, &ctx).await.unwrap();
  let stream_html = render_stream(&tpl, &props, &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert_eq!(sync_html, async_html);
  assert_eq!(sync_html, stream_html);

  // Static `&amp;` is emitted once (not `&amp;amp;`), while dynamic `&` is escaped once.
  assert!(sync_html.contains("<a href=\"/search?a=1&amp;b=rust&amp;web\">search</a>"), "got: {sync_html}");
  assert!(sync_html.contains("<img src=\"/img?w=100&amp;id=42\" srcset=\"/img?w=100&amp;id=42 1x, /img?w=200&amp;id=42 2x\" />"), "got: {sync_html}");
  assert!(sync_html.contains("<form action=\"/submit?step=1&amp;next=rust&amp;web\"></form>"), "got: {sync_html}");

  // Dynamic values containing `&` or `&amp;` are escaped once and never decoded.
  assert!(sync_html.contains("<a href=\"/dyn?v=x&amp;y&amp;amp;z\">dyn</a>"), "got: {sync_html}");

  // Dangerous schemes (entity-obfuscated static prefixes and dynamic javascript:) are blocked.
  assert!(sync_html.contains("<a href=\"about:blank\">obf1</a>"), "got: {sync_html}");
  assert!(sync_html.contains("<a href=\"about:blank\">obf2</a>"), "got: {sync_html}");
  assert!(sync_html.contains("<a href=\"about:blank\">obf3</a>"), "got: {sync_html}");
  assert!(sync_html.contains("<a href=\"about:blank\">obf4</a>"), "got: {sync_html}");
  assert!(sync_html.contains("<a href=\"about:blank\">dyn_js</a>"), "got: {sync_html}");
}

#[test]
fn compiles_expression_dense_multiline_template_in_linear_time_with_exact_spans() {
  use std::fmt::Write as _;
  use std::time::Instant;

  const LINES: usize = 3_000;
  let mut src = String::from("---\nconst a = 1;\n---\n");
  for i in 0..LINES {
    let _ = writeln!(src, "<p data-i=\"{i}\">{{x}}-{i}-{{y}}</p>");
  }
  src.push_str("<p>caf\u{00E9} {z}</p>\n");

  let start = Instant::now();
  let tpl = TemplateCompiler::new().compile(&src).unwrap();
  let elapsed = start.elapsed();
  assert!(elapsed.as_secs() < 5, "expression-dense compilation took too long ({elapsed:?}), expected O(N)");

  let spans: Vec<SourceSpan> = tpl
    .ops
    .iter()
    .filter_map(|op| match op {
      IrOp::TextExpr { span, .. } => Some(*span),
      _ => None,
    })
    .collect();
  // Two `{x}`/`{y}` expressions per line + trailing `{z}`.
  assert_eq!(spans.len(), LINES * 2 + 1);

  // Verify exact line and column for every expression across all lines.
  for i in 0..LINES {
    let line_num = 4 + i; // 3 frontmatter lines precede body
    let prefix_len = format!("<p data-i=\"{i}\">").len();
    let x_sp = spans[i * 2];
    assert_eq!(x_sp.line, line_num);
    assert_eq!(x_sp.column, prefix_len + 2); // after `{`
    let y_sp = spans[i * 2 + 1];
    assert_eq!(y_sp.line, line_num);
    assert_eq!(y_sp.column, prefix_len + format!("{{x}}-{i}-").len() + 2);
  }

  // Cross-check sampled spans (start, middle, end, and multi-byte UTF-8 line) against SourceSpan::from_offset.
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

  let map =
    TemplateValue::Map(HashMap::from([("num".into(), TemplateValue::Int(9)), ("nested".into(), TemplateValue::List(vec![TemplateValue::String("ok".into()), TemplateValue::Float(f64::INFINITY)]))]));
  #[cfg(feature = "json")]
  {
    let parsed: serde_json::Value = serde_json::from_str(&map.to_json_string()).unwrap();
    assert_eq!(parsed, serde_json::json!({ "num": 9, "nested": ["ok", null] }));
  }
  #[cfg(not(feature = "json"))]
  {
    let json = map.to_json_string();
    assert!(json == r#"{"num":9,"nested":["ok",null]}"# || json == r#"{"nested":["ok",null],"num":9}"#, "unexpected json: {json}");
  }

  // Verify TemplateValue postcard wire format round-trip remains intact.
  let roundtrip = TemplateValue::from_postcard(&map.to_postcard().unwrap()).unwrap();
  assert_eq!(roundtrip, map);
}

#[tokio::test]
async fn streams_nested_component_slots_directly_with_single_charge_budget() {
  let compiler = TemplateCompiler::new();
  let body_16k = "a".repeat(16 * 1024);

  // 1. Nested-call layout: <L1><L2>...<LD>{body}</LD>...</L2></L1> at depth 4 and depth 16.
  for depth in [4usize, 16usize] {
    let mut comps = ComponentLibrary::new();
    for i in 1..=depth {
      comps.insert(format!("L{i}"), Arc::new(compiler.compile(&format!("<div data-l=\"{i}\"><slot /></div>")).unwrap()));
    }
    let mut page_src = String::new();
    let mut expected_prefix = String::new();
    let mut expected_suffix = String::new();
    for i in 1..=depth {
      page_src.push_str(&format!("<L{i}>"));
      expected_prefix.push_str(&format!("<div data-l=\"{i}\">"));
    }
    page_src.push_str("{body}");
    for i in (1..=depth).rev() {
      page_src.push_str(&format!("</L{i}>"));
      expected_suffix.push_str("</div>");
    }
    let expected = format!("{expected_prefix}{body_16k}{expected_suffix}");
    let page = compiler.compile(&page_src).unwrap();
    let props = HashMap::from([("body".into(), TemplateValue::String(body_16k.clone()))]);

    // Succeeds within the default 64 KiB VmBudget across buffered, async, and streaming APIs.
    let mut ctx = RenderContext::new();
    ctx.components = Arc::new(comps);
    let sync_html = render_to_string(&page, &props, &ctx).unwrap();
    let async_html = render_to_string_async(&page, &props, &ctx).await.unwrap();
    let stream_html = render_stream(&page, &props, &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
    assert_eq!(sync_html, expected);
    assert_eq!(async_html, expected);
    assert_eq!(stream_html, expected);

    // Exact single-charge accounting: succeeds at max_allocations == expected.len(), fails at expected.len() - 1.
    let mut exact_ctx = ctx.clone();
    exact_ctx.limits.max_allocations = expected.len();
    assert_eq!(render_to_string(&page, &props, &exact_ctx).unwrap(), expected);

    let mut tight_ctx = ctx;
    tight_ctx.limits.max_allocations = expected.len() - 1;
    assert!(matches!(render_to_string(&page, &props, &tight_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
  }

  // 2. Forwarded-slot layout chain: Page -> F16 -> F15 -> ... -> F1, each wrapping <slot />.
  let mut fwd_comps = ComponentLibrary::new();
  fwd_comps.insert("F1".into(), Arc::new(compiler.compile("<section data-f=\"1\"><slot /></section>").unwrap()));
  for i in 2..=16 {
    let prev = i - 1;
    fwd_comps.insert(format!("F{i}"), Arc::new(compiler.compile(&format!("<F{prev}><div data-f=\"{i}\"><slot /></div></F{prev}>")).unwrap()));
  }
  let fwd_page = compiler.compile("<F16>{body}</F16>").unwrap();
  let mut fwd_expected = String::from("<section data-f=\"1\">");
  for i in 2..=16 {
    fwd_expected.push_str(&format!("<div data-f=\"{i}\">"));
  }
  fwd_expected.push_str(&body_16k);
  for _ in 2..=16 {
    fwd_expected.push_str("</div>");
  }
  fwd_expected.push_str("</section>");

  let props = HashMap::from([("body".into(), TemplateValue::String(body_16k.clone()))]);
  let mut fwd_ctx = RenderContext::new();
  fwd_ctx.components = Arc::new(fwd_comps);
  assert_eq!(render_to_string(&fwd_page, &props, &fwd_ctx).unwrap(), fwd_expected);

  // Single-charge budget verification on the 16-layer forwarded-slot chain.
  fwd_ctx.limits.max_allocations = fwd_expected.len();
  assert_eq!(render_to_string(&fwd_page, &props, &fwd_ctx).unwrap(), fwd_expected);
  fwd_ctx.limits.max_allocations = fwd_expected.len() - 1;
  assert!(matches!(render_to_string(&fwd_page, &props, &fwd_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));

  // 3. Zero-copy borrowed prop forwarding across 16 component layers.
  let mut prop_comps = ComponentLibrary::new();
  prop_comps.insert("P1".into(), Arc::new(compiler.compile("<p>{payload}</p>").unwrap()));
  for i in 2..=16 {
    let prev = i - 1;
    prop_comps.insert(format!("P{i}"), Arc::new(compiler.compile(&format!("<P{prev} payload={{payload}} tag=\"layer-{i}\" />")).unwrap()));
  }
  let prop_page = compiler.compile("<P16 payload={body} />").unwrap();
  let prop_expected = format!("<p>{body_16k}</p>");
  let mut prop_ctx = RenderContext::new();
  prop_ctx.components = Arc::new(prop_comps);
  prop_ctx.limits.max_allocations = prop_expected.len();
  assert_eq!(render_to_string(&prop_page, &props, &prop_ctx).unwrap(), prop_expected);
  prop_ctx.limits.max_allocations = prop_expected.len() - 1;
  assert!(matches!(render_to_string(&prop_page, &props, &prop_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
}

#[tokio::test]
async fn preserves_forwarded_named_fallback_scoped_and_many_prop_semantics() {
  let compiler = TemplateCompiler::new();

  // Named & default slots forwarded across Outer -> Inner with fallbacks for absent and dynamically empty slots.
  let inner = Arc::new(
    compiler.compile("<article><header><slot name=\"hdr\">inner-hdr</slot></header><main><slot>inner-body</slot></main><footer><slot name=\"ftr\">inner-ftr</slot></footer></article>").unwrap(),
  );
  let outer = Arc::new(compiler.compile("<Inner><template slot=\"hdr\"><slot name=\"hdr\" /></template><slot /><template slot=\"ftr\"><slot name=\"ftr\" /></template></Inner>").unwrap());
  let loop_card = Arc::new(compiler.compile("---\nconst local = \"card-local\";\n---\n<li data-l=\"{local}\" data-p=\"{label}\"><slot>empty-item</slot></li>").unwrap());
  // Component with >16 props to exercise the borrowed HashMap prop path alongside Slice.
  let many_props = Arc::new(compiler.compile("<span>{p0}-{p9}-{p17}-{dup}</span>").unwrap());
  // Component combining repeated <slot /> with an async slot fallback referencing <slot />.
  let async_reuse = Arc::new(compiler.compile("<div><slot />|<slot name=\"feed\"><slot /></slot></div>").unwrap());

  let mut comps = ComponentLibrary::new();
  comps.insert("Inner".into(), inner);
  comps.insert("Outer".into(), outer);
  comps.insert("LoopCard".into(), loop_card);
  comps.insert("ManyProps".into(), many_props);
  comps.insert("AsyncReuse".into(), async_reuse);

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

  let mut ctx = RenderContext::new().with_async_slot("feed", || async { Ok("LIVE".to_owned()) });
  ctx.components = Arc::new(comps);
  ctx.hosts = Arc::new(hosts);

  // Forwarded named slot populated, default slot dynamically empty -> falls back to inner-body, footer absent -> inner-ftr.
  let page1 = compiler.compile("<Outer><h1 slot=\"hdr\">{title}</h1>{#if show}<p>hidden</p>{/if}</Outer>").unwrap();
  let props1 = HashMap::from([("title".into(), TemplateValue::from("Hi")), ("show".into(), TemplateValue::Bool(false))]);
  assert_eq!(render_to_string(&page1, &props1, &ctx).unwrap(), "<article><header><h1>Hi</h1></header><main>inner-body</main><footer>inner-ftr</footer></article>");

  // Lexical scoping inside slots: caller's frontmatter local & loop frame remain visible and are not shadowed by child's frontmatter.
  let page2 = compiler.compile("---\nconst local = \"page-local\";\n---\n<ul>{#each items as it, idx}<LoopCard label={it}><b>{local}:{idx}:{it}</b></LoopCard>{/each}</ul>").unwrap();
  let props2 = HashMap::from([("items".into(), TemplateValue::List(vec![TemplateValue::from("x"), TemplateValue::from("y")]))]);
  assert_eq!(
    render_to_string(&page2, &props2, &ctx).unwrap(),
    "<ul><li data-l=\"card-local\" data-p=\"x\"><b>page-local:0:x</b></li><li data-l=\"card-local\" data-p=\"y\"><b>page-local:1:y</b></li></ul>"
  );

  // >16 props + duplicate prop key (last-wins).
  let mut many_tag = String::from("<ManyProps");
  for i in 0..18 {
    many_tag.push_str(&format!(" p{i}=\"v{i}\""));
  }
  many_tag.push_str(" dup=\"first\" dup={last} />");
  let page3 = compiler.compile(&many_tag).unwrap();
  let props3 = HashMap::from([("last".into(), TemplateValue::from("second"))]);
  assert_eq!(render_to_string(&page3, &props3, &ctx).unwrap(), "<span>v0-v9-v17-second</span>");

  // Repeated <slot /> inside main output and inside an async fallback evaluates the slot expression only once.
  let page4 = compiler.compile("<AsyncReuse>[{tick()}]</AsyncReuse>").unwrap();
  let stream_html = render_stream(&page4, &HashMap::new(), &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await.concat();
  assert!(stream_html.contains("[t1]") && stream_html.contains("LIVE"), "unexpected stream output: {stream_html}");
  assert_eq!(calls.load(Ordering::SeqCst), 1);
}
