use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use cordis_template::{
  BinOp, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_SOURCE_BYTES, ExprId, ExprNode, Frontmatter, HostEntry, HostRegistry, IrOp, MAX_EXPR_ARITY, MAX_EXPR_NODES,
  MAX_EXPR_STACK, PropSchema, RenderContext, SourceSpan, TemplateCompiler, TemplateError, TemplateService, TemplateValue, VmBudget, VmErrorKind, VmLimits, render_stream, render_to_string,
  render_to_string_async,
};
use futures_util::{Stream, StreamExt};
use tokio::sync::{Notify, oneshot};

use crate::{DropSignal, assert_parse_err, collect_stream, compile, ctx_with_components, map, no_nonce_opts, props, render, render_all_modes, render_empty, render_ok};

fn drop_value_iteratively(root: TemplateValue) {
  let mut stack = vec![root];
  while let Some(v) = stack.pop() {
    match v {
      TemplateValue::List(xs) => stack.extend(xs),
      TemplateValue::Map(m) => stack.extend(m.into_values()),
      _ => {}
    }
  }
}

fn nested_list(depth: usize, leaf: TemplateValue) -> TemplateValue {
  (0..depth).fold(leaf, |acc, _| TemplateValue::List(vec![acc]))
}

fn nested_map(depth: usize, leaf: TemplateValue) -> TemplateValue {
  (0..depth).fold(leaf, |acc, _| TemplateValue::Map(BTreeMap::from([("a".into(), acc)])))
}

fn eval_expr_val(expr: &str, p: &HashMap<String, TemplateValue>) -> Result<String, TemplateError> {
  render(&format!("{{{expr}}}"), p, &RenderContext::new())
}

#[test]
fn core_escaping_control_flow_frontmatter_hosts_components_and_postcard() {
  let ctx = RenderContext::new();
  // Escaping, raw HTML, literal braces
  let p = props([("x", "<script>\"&'</script>".into()), ("raw", "<b>ok</b>".into())]);
  assert_eq!(render_ok("<p>{x}</p>{@html raw}{{{{literal}}}}", &p, &ctx), "<p>&lt;script&gt;\"&amp;'&lt;/script&gt;</p><b>ok</b>{{literal}}");

  // Prop paths, conditionals, loops, frontmatter
  let tpl = "---\nconst greeting = \"Hi \" + user.name;\nconst show = true;\n---\n{#if show}<h1>{greeting}</h1>{:else}nope{/if}{#each items as it, idx}[{idx}:{it}]{:else}empty{/each}";
  let p = props([("user", TemplateValue::Map(map([("name", "Ada".into())]))), ("items", TemplateValue::List(vec!["a".into(), "b".into()]))]);
  assert_eq!(render_ok(tpl, &p, &ctx), "<h1>Hi Ada</h1>[0:a][1:b]");
  let empty_p = props([("user", TemplateValue::Map(map([("name", "Ada".into())]))), ("items", TemplateValue::List(vec![]))]);
  assert_eq!(render_ok(tpl, &empty_p, &ctx), "<h1>Hi Ada</h1>empty");

  // Expressions, host functions, and allowlist
  let mut hosts = HostRegistry::new();
  hosts.insert("upper".into(), HostEntry::Slice(Arc::new(|args: &[TemplateValue]| Ok(TemplateValue::String(args.first().map(ToString::to_string).unwrap_or_default().to_uppercase())))));
  let mut hctx = RenderContext::new();
  hctx.hosts = Arc::new(hosts);
  assert_eq!(render_ok("{upper(name)}", &props([("name", "cordis".into())]), &hctx), "CORDIS");
  assert!(matches!(render("{missing_fn(1)}", &HashMap::new(), &hctx), Err(TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction(_), .. })));

  // Components, prop defaults, slots
  let card = Arc::new(TemplateCompiler::new().compile_with_props("<section><h2>{title}</h2><slot>fallback</slot></section>", PropSchema::from([("title".into(), Some("Default".into()))])).unwrap());
  let mut cctx = RenderContext::new();
  cctx.components = Arc::new(ComponentLibrary::from([("Card".into(), card)]));
  assert_eq!(render_ok("<Card />", &HashMap::new(), &cctx), "<section><h2>Default</h2>fallback</section>");
  assert_eq!(render_ok("<Card title=\"Hi\"><p>body</p></Card>", &HashMap::new(), &cctx), "<section><h2>Hi</h2><p>body</p></section>");

  // Unbalanced braces & unclosed frontmatter
  for (src, msg) in [("{a", "unbalanced"), ("a}", "unbalanced"), ("---\nconst x = 1;\n", "frontmatter")] {
    assert_parse_err(src, msg);
  }

  // Bounded postcard roundtrip & validation
  let compiled = compile("---\nconst a = 1 + 2;\n---\n<p>{a}</p>");
  let bytes = compiled.to_postcard().unwrap();
  assert_eq!(CompiledTemplate::from_postcard(&bytes).unwrap(), compiled);
  let val = TemplateValue::Map(map([("n", TemplateValue::Int(42)), ("xs", TemplateValue::List(vec![TemplateValue::Bool(true), TemplateValue::Null]))]));
  assert_eq!(TemplateValue::from_postcard(&val.to_postcard().unwrap()).unwrap(), val);
  assert!(matches!(CompiledTemplate::from_postcard(&vec![0u8; 2_000_000]), Err(TemplateError::Codec(_))));
}

#[tokio::test]
async fn sanitizes_urls_srcset_unquoted_forbidden_cordis_and_dom_clobbering_across_modes() {
  let ctx = RenderContext::new();
  let p = props([
    ("js", "javascript:alert(1)".into()),
    ("ok_url", "https://example.com/a?x=1&y=2".into()),
    ("srcset_mix", "javascript:evil 1x, https://cdn.test/img.png 2x, data:text/html,x 3x".into()),
    ("unq", "a\" onclick=x".into()),
    ("ev", "alert(1)".into()),
    ("bad_id", "cordis-s-1".into()),
    ("clobber", "location".into()),
    ("safe_id", "section-1".into()),
    ("rel", "a/b&c=1".into()),
    ("utf8", "caf\u{00e9}/\u{4e2d}\u{6587}".into()),
  ]);

  let cases = [
    ("<a href={js}>x</a>", "<a href=\"about:blank\">x</a>"),
    ("<body background={js}>x</body>", "<body background=\"about:blank\">x</body>"),
    ("<a href={ok_url}>x</a>", "<a href=\"https://example.com/a?x=1&amp;y=2\">x</a>"),
    ("<img srcset={srcset_mix} />", "<img srcset=\"about:blank 1x, https://cdn.test/img.png 2x, about:blank 3x\" />"),
    ("<link rel=\"preload\" as=\"image\" imagesrcset={srcset_mix} />", "<link rel=\"preload\" as=\"image\" imagesrcset=\"about:blank 1x, https://cdn.test/img.png 2x, about:blank 3x\" />"),
    ("<div title={unq}></div>", "<div title=\"a&quot; onclick=x\"></div>"),
    ("<button onclick={ev}>x</button>", "<button>x</button>"),
    ("<iframe srcdoc={ev}></iframe>", "<iframe></iframe>"),
    ("<div data-cordis-id=\"1\" data-cordis-slot={ev} class=\"a\"></div>", "<div class=\"a\"></div>"),
    ("<div id=\"cordis-s-0\" name=\"__proto__\" class=\"b\"></div>", "<div class=\"b\"></div>"),
    ("<div id={bad_id} name={clobber} class=\"c\"></div>", "<div class=\"c\"></div>"),
    ("<div id={safe_id} name=\"ok\"></div>", "<div id=\"section-1\" name=\"ok\"></div>"),
    // Static entities in dynamic URL/srcset are not double-escaped, multibyte UTF-8 preserved
    ("<a href=\"https://ex.test/?a=1&amp;b={rel}\">x</a>", "<a href=\"https://ex.test/?a=1&amp;b=a/b&amp;c=1\">x</a>"),
    ("<a href=\"https://ex.test/{utf8}?q=1&amp;k=2\">x</a>", "<a href=\"https://ex.test/caf\u{00e9}/\u{4e2d}\u{6587}?q=1&amp;k=2\">x</a>"),
    ("<img srcset=\"https://ex.test/{utf8}?a=1&amp;b=2 1x, javascript:x 2x\" />", "<img srcset=\"https://ex.test/caf\u{00e9}/\u{4e2d}\u{6587}?a=1&amp;b=2 1x, about:blank 2x\" />"),
    // Stripped attrs preserve space separator without trailing space
    ("<div data-cordis-x=\"1\"class=\"k\"></div>", "<div class=\"k\"></div>"),
    ("<div class=\"k\" data-cordis-x=\"1\"></div>", "<div class=\"k\"></div>"),
    ("<div id=\"location\"class=\"k\"></div>", "<div class=\"k\"></div>"),
    ("<div data-cordis-x=\"1\"{#if true}class=\"k\"{/if}></div>", "<div class=\"k\"></div>"),
    // Raw-text start tags also filter reserved & DOM-clobbering attrs
    ("<script data-cordis-x=\"1\" id=\"location\" type=\"text/plain\">x</script>", "<script type=\"text/plain\">x</script>"),
    ("<style id=\"cordis-s-2\" media=\"all\">a{color:red}</style>", "<style media=\"all\">a{color:red}</style>"),
  ];

  for (src, expected) in cases {
    let tpl = compile(src);
    assert_eq!(render_all_modes(&tpl, &p, &ctx).await, expected, "mismatch for `{src}`");
  }

  // Unified parity with cordis-ssr for data-cordis-* and DOM-clobbering ids
  let ssr_cases = ["<div data-cordis-stream=\"1\" id=\"constructor\" name=\"toString\" class=\"ok\">hi</div>", "<span id=\"cordis-t-9\" name=\"valueOf\">ok</span>"];
  for src in ssr_cases {
    let html = render_all_modes(&compile(src), &HashMap::new(), &ctx).await;
    assert!(!html.contains("data-cordis-"), "leaked data-cordis- in `{html}`");
    assert!(!html.contains("constructor") && !html.contains("toString") && !html.contains("cordis-t-9") && !html.contains("valueOf"), "leaked clobbering id/name in `{html}`");
  }
}

#[tokio::test]
async fn html_comments_raw_text_self_closing_and_start_tag_syntax_guards() {
  let ctx = RenderContext::new();
  // Comments, declarations, raw text elements & HTML5 script comment states
  let verbatim = [
    "<!-- {not_an_expr} --><!DOCTYPE html><![CDATA[{raw}]]><?xml version=\"1.0\"?><p>ok</p>", "<script>const a = \"</script\" + '>'; <!-- <script> '</script>' </script> --> const b = 1;</script>",
    "<style>.a { content: '{x}'; }</style>", "<textarea>{not_expr}</textarea>", "<title>{not_expr}</title>", "<xmp>{not_expr}</xmp><noembed>{a}</noembed><noframes>{b}</noframes>",
    "<plaintext>{not_expr}</div>",
  ];
  for src in verbatim {
    assert_eq!(render_all_modes(&compile(src), &HashMap::new(), &ctx).await, src, "verbatim mismatch for `{src}`");
  }

  // iframe & noscript are raw-text tags: start-tag attributes are still sanitized, while inner bodies are verbatim
  assert_eq!(render_all_modes(&compile("<iframe src={u}></iframe>"), &props([("u", "javascript:x".into())]), &ctx).await, "<iframe src=\"about:blank\"></iframe>");
  assert_eq!(render_all_modes(&compile("<iframe><script>{x}</script></iframe>"), &props([("x", "1".into())]), &ctx).await, "<iframe><script>{x}</script></iframe>");
  assert_eq!(render_all_modes(&compile("<noscript><p>{x}</p></noscript>"), &props([("x", "<b>1</b>".into())]), &ctx).await, "<noscript><p>{x}</p></noscript>");

  // Self-closing raw-text tags (including iframe & noscript, case-insensitively) are forbidden with accurate spans
  for tag in ["script", "style", "textarea", "title", "xmp", "noembed", "noframes", "plaintext", "iframe", "noscript", "iFrAmE", "nOsCrIpT"] {
    let src = format!("<div>\n  <{tag} /></div>");
    let err = TemplateCompiler::new().compile(&src).unwrap_err();
    match err {
      TemplateError::Parse { message, span } => {
        assert!(message.contains("forbids self-closing"), "unexpected msg for {tag}: {message}");
        assert_eq!((span.line, span.column), (2, 3), "wrong span for {tag}");
      }
      other => panic!("expected parse error for {tag}, got {other:?}"),
    }
  }
  for unclosed in ["<iframe>fallback", "<noscript><p>no js</p>"] {
    assert_parse_err(unclosed, "unclosed");
  }

  // Reject bare `{...}`, `{@html ...}` inside attrs, dynamic tag/attr names, dangling `=`, unquoted quotes, unclosed tags
  let bad = [
    ("<div {x}></div>", "bare `{...}`"),
    ("<div title=\"{@html x}\"></div>", "@html"),
    ("<div title={@html x}></div>", "@html"),
    ("<div {@html x}></div>", "@html"),
    ("<{tag}>hi</{tag}>", "HTML tag names"),
    ("<div data-{k}=\"1\"></div>", "HTML attribute names"),
    ("<div =\"1\"></div>", "unexpected `=`"),
    ("<div \"foo\"></div>", "unexpected quote"),
    ("<div class=\"a\"", "unclosed"),
    ("<div {#if true}class=\"a\"{/if}id=\"b\"></div>", "whitespace or tag end"),
    ("{#each xs as}{/each}", "expected `{#each iterable as item[, index]}`"),
    ("{#each xs as 1bad}{/each}", "invalid loop item"),
    ("<slot name={dyn} />", "static"),
  ];
  for (src, sub) in bad {
    assert_parse_err(src, sub);
  }

  // Start-tag control blocks sanitize inner attrs and prevent loop attr concatenation
  let p = props([("ok", TemplateValue::Bool(true)), ("xs", TemplateValue::List(vec!["a".into(), "b".into()])), ("js", "javascript:1".into())]);
  assert_eq!(render_all_modes(&compile("<a {#if ok}href={js} class=\"x\"{/if}>k</a>"), &p, &ctx).await, "<a href=\"about:blank\" class=\"x\">k</a>");
  assert_eq!(render_all_modes(&compile("<div {#each xs as x}data-x={x}{/each}></div>"), &p, &ctx).await, "<div  data-x=\"a\" data-x=\"b\"></div>");
}

#[tokio::test]
async fn expressions_arithmetic_comparisons_frontmatter_and_numeric_formatting() {
  let ctx = RenderContext::new();
  let p = props([
    ("a", TemplateValue::Int(10)),
    ("b", TemplateValue::Int(3)),
    ("f", TemplateValue::Float(2.5)),
    ("nan", TemplateValue::Float(f64::NAN)),
    ("big1", TemplateValue::Int((1i64 << 53) + 1)),
    ("big2", TemplateValue::Int((1i64 << 53) + 2)),
    ("bigf", TemplateValue::Float((1i64 << 53) as f64)),
  ]);

  let expr_cases = [
    ("1 + 2 * 3", "7"),
    ("(1 + 2) * 3", "9"),
    ("10 - 3 - 2", "5"),
    ("20 / 4 / 2", "2"),
    ("a % b", "1"),
    ("-a + 4", "-6"),
    ("a + f", "12.5"),
    ("big1 == big2", "false"),
    ("big1 < big2", "true"),
    ("big1 == bigf", "false"),
    ("big1 > bigf", "true"),
    ("nan == nan", "false"),
    ("nan != nan", "true"),
    ("nan < 1", "false"),
    ("nan <= 1", "false"),
    ("nan > 1", "false"),
    ("nan >= 1", "false"),
    ("1 < 2 == true", "true"),
    ("1 + 2 == 3 && 4 > 2", "true"),
  ];
  for (expr, expected) in expr_cases {
    assert_eq!(eval_expr_val(expr, &p).unwrap(), expected, "expr `{expr}`");
  }

  // Arithmetic overflow, zero division, type mismatches
  let err_exprs = ["9223372036854775807 + 1", "-9223372036854775807 - 2", "1 / 0", "1 % 0", "1 - \"a\"", "\"a\" * 2", "-\"x\""];
  for expr in err_exprs {
    assert!(matches!(eval_expr_val(expr, &p), Err(TemplateError::Vm { .. })), "expected VM error for `{expr}`");
  }

  // Borrowed frontmatter locals, shadowing, chaining, prop defaults
  let fm_tpl = TemplateCompiler::new().compile_with_props("---\nconst y = x + 1;\nconst z = y * 2;\n---\n{x}:{y}:{z}", PropSchema::from([("x".into(), Some(TemplateValue::Int(5)))])).unwrap();
  assert_eq!(render_all_modes(&fm_tpl, &HashMap::new(), &ctx).await, "5:6:12");
  assert_eq!(render_all_modes(&fm_tpl, &props([("x", TemplateValue::Int(10))]), &ctx).await, "10:11:22");

  // Direct numeric formatting & budget rollback on tight allocation limit (including i64::MIN / i64::MAX / 0)
  let mut tight = RenderContext::new();
  tight.limits.max_allocations = 4;
  assert_eq!(render_to_string(&compile("{n}"), &props([("n", TemplateValue::Int(1234))]), &tight).unwrap(), "1234");
  assert!(matches!(render_to_string(&compile("{n}"), &props([("n", TemplateValue::Int(12345))]), &tight), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
  for (n, expected) in [(i64::MIN, "-9223372036854775808"), (i64::MIN + 1, "-9223372036854775807"), (-1, "-1"), (0, "0"), (1, "1"), (i64::MAX, "9223372036854775807")] {
    assert_eq!(render_all_modes(&compile("{n}"), &props([("n", TemplateValue::Int(n))]), &ctx).await, expected);
    assert_eq!(render_all_modes(&compile("<i data-n={n}></i>"), &props([("n", TemplateValue::Int(n))]), &ctx).await, format!("<i data-n=\"{expected}\"></i>"));
    assert_eq!(TemplateValue::Int(n).to_json_string(), expected);
  }
  let mut tight_min = RenderContext::new();
  tight_min.limits.max_allocations = 20;
  assert_eq!(render_to_string(&compile("{n}"), &props([("n", TemplateValue::Int(i64::MIN))]), &tight_min).unwrap(), "-9223372036854775808");
  tight_min.limits.max_allocations = 19;
  assert!(matches!(render_to_string(&compile("{n}"), &props([("n", TemplateValue::Int(i64::MIN))]), &tight_min), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
}

#[test]
fn to_json_string_rfc8259_depth_limit_and_dos_stack_safety() {
  // All variants, RFC 8259 escaping, unicode, non-finite floats
  let cases = [
    (TemplateValue::Null, "null"),
    (TemplateValue::Bool(true), "true"),
    (TemplateValue::Int(-42), "-42"),
    (TemplateValue::Float(1.5), "1.5"),
    (TemplateValue::Float(f64::NAN), "null"),
    (TemplateValue::Float(f64::INFINITY), "null"),
    (TemplateValue::String("a\"b\\c\n\r\t\u{0008}\u{000c}\u{0001}caf\u{00e9}\u{1f600}".into()), "\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001caf\u{00e9}\u{1f600}\""),
    (TemplateValue::List(vec![1.into(), "x".into()]), "[1,\"x\"]"),
    (TemplateValue::Map(map([("a", 1.into()), ("b", TemplateValue::Null)])), "{\"a\":1,\"b\":null}"),
  ];
  for (v, expected) in cases {
    let s = v.to_json_string();
    assert_eq!(s, expected);
    serde_json::from_str::<serde_json::Value>(&s).expect("valid RFC 8259 JSON");
  }

  // Exact depth limit for lists and maps
  let deep_list = nested_list(DEFAULT_MAX_JSON_DEPTH + 4, TemplateValue::Int(1));
  let list_json = deep_list.to_json_string();
  assert_eq!(list_json, format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
  drop_value_iteratively(deep_list);

  let deep_map = nested_map(DEFAULT_MAX_JSON_DEPTH + 4, TemplateValue::Int(1));
  let map_json = deep_map.to_json_string();
  assert_eq!(map_json, format!("{}null{}", "{\"a\":".repeat(DEFAULT_MAX_JSON_DEPTH), "}".repeat(DEFAULT_MAX_JSON_DEPTH)));
  drop_value_iteratively(deep_map);

  // Deep DoS tree (10_000 levels) on a small 256 KiB stack must not stack-overflow
  let handle = std::thread::Builder::new()
    .stack_size(256 * 1024)
    .spawn(|| {
      let dos = nested_list(10_000, TemplateValue::String("x".into()));
      let out = dos.to_json_string();
      assert_eq!(out, format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH)));
      drop_value_iteratively(dos);
    })
    .unwrap();
  handle.join().unwrap();
}

#[tokio::test]
async fn components_slots_case_sensitivity_inline_spill_and_500_item_parity() {
  // Brace-aware props, named/reusable slots, explicit default slot merging, direct slot routing, slotted raw text
  let ctx = ctx_with_components([
    ("Box", "<header><slot name=\"head\">H</slot></header><main><slot /><slot /></main><footer><slot name=\"foot\">F</slot></footer>"),
    ("Inner", "<span><slot name=\"s\">inner-fb</slot></span>"),
    ("Outer", "<Inner><slot name=\"x\" slot=\"s\" /></Inner>"),
  ]);
  let html = render_all_modes(&compile("<Box><h1 slot=\"head\">T</h1>A<span slot=\"default\">B</span>C<script slot=\"foot\">var x = '{y}';</script></Box>"), &HashMap::new(), &ctx).await;
  assert_eq!(html, "<header><h1>T</h1></header><main>A<span>B</span>CA<span>B</span>C</main><footer><script>var x = '{y}';</script></footer>");
  assert_eq!(render_all_modes(&compile("<Outer><b slot=\"x\">fwd</b></Outer>"), &HashMap::new(), &ctx).await, "<span><b>fwd</b></span>");
  assert_eq!(render_all_modes(&compile("<Outer />"), &HashMap::new(), &ctx).await, "<span>inner-fb</span>");

  // Component closing tag exact case vs HTML/slot case-insensitivity
  let case_ctx = ctx_with_components([("Card", "<div><slot /></div>")]);
  assert_eq!(render_all_modes(&compile("<Card><div>ok</DIV></Card>"), &HashMap::new(), &case_ctx).await, "<div><div>ok</DIV></div>");
  assert_parse_err("<Card>hi</card>", "missing `</Card>`");

  // Inline container threshold spill (0, 1, 4, 5, 12, 500 props & slots), duplicates, shadowing, nested slot restoration
  for count in [0usize, 1, 4, 5, 12, 64] {
    let prop_decls: String = (0..count).map(|i| format!("{{p{i}}}")).collect();
    let slot_outlets: String = (0..count).map(|i| format!("<slot name=\"s{i}\">fb{i}</slot>")).collect();
    let comp_src = format!("{prop_decls}|{slot_outlets}");
    let prop_args: String = (0..count).map(|i| format!(" p{i}=\"v{i}\"")).collect();
    let slot_args: String = (0..count).map(|i| format!("<i slot=\"s{i}\">{i}</i>")).collect();
    let call_src = format!("<Many{prop_args}>{slot_args}</Many>");
    let expected_props: String = (0..count).map(|i| format!("v{i}")).collect();
    let expected_slots: String = (0..count).map(|i| format!("<i>{i}</i>")).collect();
    let mctx = ctx_with_components([("Many", comp_src.as_str())]);
    assert_eq!(render_all_modes(&compile(&call_src), &HashMap::new(), &mctx).await, format!("{expected_props}|{expected_slots}"));
  }

  // Duplicate prop last-wins & 500-item loop parity
  let dctx = ctx_with_components([("Dup", "{a}")]);
  assert_eq!(render_all_modes(&compile("<Dup a=\"1\" a=\"2\" />"), &HashMap::new(), &dctx).await, "2");
  let list500 = TemplateValue::List((0..500).map(TemplateValue::Int).collect());
  let out500 = render_all_modes(&compile("{#each xs as x}{x},{/each}"), &props([("xs", list500)]), &RenderContext::new()).await;
  assert!(out500.starts_with("0,1,2,") && out500.ends_with(",498,499,"));
}

#[test]
fn budgets_fuel_depth_loops_alloc_comparisons_and_linear_scanning() {
  // Fuel, depth, loop, allocation limits
  let mut low_fuel = RenderContext::new();
  low_fuel.limits.max_fuel = 3;
  assert!(matches!(render("{1 + 2 + 3 + 4}", &HashMap::new(), &low_fuel), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })));

  let mut low_loop = RenderContext::new();
  low_loop.limits.max_loop_iterations = 2;
  assert!(matches!(
    render("{#each xs as x}{x}{/each}", &props([("xs", TemplateValue::List(vec![1.into(), 2.into(), 3.into()]))]), &low_loop),
    Err(TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { .. }, .. })
  ));

  let mut low_depth = RenderContext::new();
  low_depth.max_component_depth = 2;
  low_depth.components = Arc::new(HashMap::from([("Rec".into(), Arc::new(compile("<Rec />")))]));
  assert!(matches!(render("<Rec />", &HashMap::new(), &low_depth), Err(TemplateError::Render(_))));

  // Map equality lockstep fuel & depth bounds
  let deep_a = nested_map(40, TemplateValue::Int(1));
  let deep_b = nested_map(40, TemplateValue::Int(1));
  let mut low_cmp_depth = RenderContext::new();
  low_cmp_depth.limits.max_depth = 8;
  assert!(matches!(render("{a == b}", &props([("a", deep_a.clone()), ("b", deep_b.clone())]), &low_cmp_depth), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { .. }, .. })));
  drop_value_iteratively(deep_a);
  drop_value_iteratively(deep_b);

  // Budgeted streaming attr sanitization (fuel & alloc)
  let big_url = format!("https://example.com/{}", "a".repeat(2048));
  let mut low_alloc = RenderContext::new();
  low_alloc.limits.max_allocations = 128;
  assert!(matches!(render("<a href={u}>x</a>", &props([("u", TemplateValue::String(big_url))]), &low_alloc), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));

  // Oversized source rejected before scanning
  let huge = "a".repeat(DEFAULT_MAX_SOURCE_BYTES + 1);
  assert!(matches!(TemplateCompiler::new().compile(&huge), Err(TemplateError::Parse { .. })));

  // Linear-time scanning on adversarial inputs (unclosed braces, unterminated decls, repeated close tags, large static HTML + UTF-8)
  let unclosed_braces = format!("<div title=\"{}\"></div>", "{a".repeat(4000));
  assert!(matches!(TemplateCompiler::new().compile(&unclosed_braces), Err(TemplateError::Parse { .. })));
  let unterminated_decls = format!("{}<p>ok</p>", "<!x".repeat(4000));
  assert!(render_empty(&unterminated_decls).ends_with("<p>ok</p>"));
  let repeated_close = format!("<div>{}</div>", "</span".repeat(4000));
  assert_eq!(render_empty(&repeated_close), repeated_close);
  let large_utf8 = format!("<p>{}</p>", "caf\u{00e9}\u{1f600}".repeat(2000));
  assert_eq!(render_empty(&large_utf8), large_utf8);

  // Exact multiline deferred/parse error spans
  let multi = "line1\n{#if true}\n  {1 + }\n{/if}";
  match TemplateCompiler::new().compile(multi).unwrap_err() {
    TemplateError::Parse { span, .. } => assert_eq!(span.line, 3),
    other => panic!("expected parse error on line 3, got {other:?}"),
  }
}

#[test]
fn error_redaction_strips_payloads_while_preserving_display() {
  let secret = "SUPER_SECRET_TOKEN_987654";
  let cases = [
    TemplateError::Parse { message: format!("bad `{secret}`"), span: SourceSpan { offset: 1, line: 2, column: 3 } },
    TemplateError::Vm { kind: VmErrorKind::TypeMismatch(secret.into()), span: SourceSpan::default() },
    TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction(secret.into()), span: SourceSpan::default() },
    TemplateError::Vm { kind: VmErrorKind::HostCallFailed(secret.into()), span: SourceSpan::default() },
    TemplateError::Vm { kind: VmErrorKind::Cancelled, span: SourceSpan::default() },
    TemplateError::Render(format!("render failed: {secret}")),
    TemplateError::Cache(format!("missing: {secret}")),
  ];
  for err in cases {
    let redacted = err.redacted_message();
    assert!(!redacted.contains(secret), "redacted message leaked secret: {redacted}");
    if !matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) {
      assert!(err.to_string().contains(secret), "Display lost detail: {err}");
    }
  }
}

#[tokio::test]
async fn streaming_async_slots_cancellation_drop_signals_and_structured_errors() {
  // Cooperative cancellation on VmBudget & sync render
  let flag = Arc::new(AtomicBool::new(true));
  let mut budget = VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&flag));
  assert!(matches!(budget.charge_fuel(1, SourceSpan::default()), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));
  let cctx = RenderContext::new().with_cancel_flag(Arc::clone(&flag));
  assert!(matches!(render("<p>{1 + 1}</p>", &HashMap::new(), &cctx), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // Mid-stream cancellation aborts render_stream & drops deferred producer + post-terminal poll returns None
  let cancel = Arc::new(AtomicBool::new(false));
  let dropped = Arc::new(AtomicBool::new(false));
  let started = Arc::new(Notify::new());
  let (_tx, rx) = oneshot::channel::<String>();
  let rx_cell = Arc::new(Mutex::new(Some(rx)));
  let (d_clone, s_clone) = (Arc::clone(&dropped), Arc::clone(&started));
  let stream_opts = cordis_ssr::RenderOptions::default().with_nonce("test-nonce");
  let ctx = RenderContext::new().with_options(stream_opts.clone()).with_cancel_flag(Arc::clone(&cancel)).with_async_slot("slow", move || {
    let rx = rx_cell.lock().unwrap().take();
    let _drop = DropSignal(Arc::clone(&d_clone));
    let s = Arc::clone(&s_clone);
    async move {
      let _keep = _drop;
      s.notify_one();
      match rx {
        Some(r) => Ok(r.await.unwrap_or_default()),
        None => Ok(String::new()),
      }
    }
  });
  let tpl = compile("<div>head</div><slot name=\"slow\">loading</slot>");
  let mut stream = render_stream(&tpl, &HashMap::new(), &ctx).unwrap();
  // First chunk arrives before slow slot resolves; poll once to start the deferred producer, then cancel
  let first = stream.next().await.unwrap().unwrap();
  assert!(first.contains("<div>head</div>") && first.contains("loading"));
  let mut poll_cx = Context::from_waker(Waker::noop());
  assert!(matches!(std::pin::Pin::new(&mut stream).poll_next(&mut poll_cx), Poll::Pending));
  tokio::time::timeout(std::time::Duration::from_secs(5), started.notified()).await.expect("slow slot producer should start");
  cancel.store(true, Ordering::Release);
  let err = stream.next().await.unwrap().unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }));
  // Post-terminal poll yields None
  assert!(stream.next().await.is_none());
  assert!(dropped.load(Ordering::Acquire), "deferred producer should be dropped on cancel");

  // Mid-stream cancellation on render_to_string_async
  let cancel2 = Arc::new(AtomicBool::new(false));
  let c2 = Arc::clone(&cancel2);
  let ctx2 = RenderContext::new().with_options(stream_opts.clone()).with_cancel_flag(Arc::clone(&cancel2)).with_async_slot("s", move || {
    let c = Arc::clone(&c2);
    async move {
      c.store(true, Ordering::Release);
      Ok("late".to_owned())
    }
  });
  let res = render_to_string_async(&compile("<slot name=\"s\" />"), &HashMap::new(), &ctx2).await;
  assert!(matches!(res, Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // Structured VM error preserved through async slot & multi-slot error handling (ErrorMode::Strict)
  let strict_opts = cordis_ssr::RenderOptions { error_mode: cordis_ssr::ErrorMode::Strict, ..stream_opts.clone() };
  let err_ctx = RenderContext::new()
    .with_options(strict_opts)
    .with_async_slot("a", || async { Err(TemplateError::vm(VmErrorKind::HostCallFailed("boom-a".into()), SourceSpan::default())) })
    .with_async_slot("b", || async { Ok("ok-b".to_owned()) });
  let mut estream = render_stream(&compile("<slot name=\"a\">fa</slot><slot name=\"b\">fb</slot>"), &HashMap::new(), &err_ctx).unwrap();
  let mut saw_host_err = false;
  while let Some(item) = estream.next().await {
    if let Err(TemplateError::Vm { kind: VmErrorKind::HostCallFailed(msg), .. }) = item {
      assert_eq!(msg, "boom-a");
      saw_host_err = true;
    }
  }
  assert!(saw_host_err);

  // Sync render rejects async slots; budget enforced on pending segments
  let pending_ctx = RenderContext::new().with_async_slot("x", || async { Ok("ok".into()) });
  assert!(matches!(render("<slot name=\"x\" />", &HashMap::new(), &pending_ctx), Err(TemplateError::Render(_))));

  let mut tiny_alloc = RenderContext::new().with_async_slot("x", || async { Ok("ok".into()) });
  tiny_alloc.limits.max_allocations = 4;
  assert!(matches!(
    render_stream(&compile("<slot name=\"x\">long fallback text</slot>"), &HashMap::new(), &tiny_alloc),
    Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })
  ));

  // Manual poll check on dropped stream drops pending producer
  let dropped2 = Arc::new(AtomicBool::new(false));
  let d2 = Arc::clone(&dropped2);
  let count = Arc::new(AtomicUsize::new(0));
  let cnt = Arc::clone(&count);
  let pctx = RenderContext::new().with_options(stream_opts.clone()).with_async_slot("p", move || {
    cnt.fetch_add(1, Ordering::Relaxed);
    let _g = DropSignal(Arc::clone(&d2));
    async move {
      let _keep = _g;
      std::future::pending::<Result<String, TemplateError>>().await
    }
  });
  let mut pstream = render_stream(&compile("<slot name=\"p\">fb</slot>"), &HashMap::new(), &pctx).unwrap();
  let mut cx = Context::from_waker(Waker::noop());
  let _ = std::pin::Pin::new(&mut pstream).poll_next(&mut cx);
  let second_poll = std::pin::Pin::new(&mut pstream).poll_next(&mut cx);
  assert!(matches!(second_poll, Poll::Pending));
  drop(pstream);
  assert_eq!(count.load(Ordering::Relaxed), 1);
  assert!(dropped2.load(Ordering::Acquire));

  // Multi-slot streaming collects all resolved slots
  let ok_ctx = RenderContext::new().with_options(stream_opts).with_async_slot("a", || async { Ok("<em>A</em>".into()) }).with_async_slot("b", || async { Ok("<em>B</em>".into()) });
  let full = collect_stream(render_stream(&compile("<slot name=\"a\">1</slot><slot name=\"b\">2</slot>"), &HashMap::new(), &ok_ctx).unwrap()).await;
  assert!(full.contains("<em>A</em>") && full.contains("<em>B</em>"));
}

#[test]
fn html5_punctuation_tag_names_and_linear_component_scanning() {
  let ctx = RenderContext::new();
  let p = props([("x", "\" onmouseover=\"alert(1)".into()), ("url", "javascript:alert(1)".into())]);

  // Punctuation-bearing HTML5 start tags (lowercase and uppercase non-component) must NOT downgrade to text mode:
  // attribute escaping, event handler blocking, URL sanitization, and reserved Cordis attribute stripping must apply.
  for tag in ["a.b", "x:y", "foo_bar", "my!tag", "A!B", "A:B"] {
    let tpl = format!("<{tag} title={{x}} onclick={{x}} href={{url}} data-cordis-s=\"1\">ok</{tag}>");
    let out = render(&tpl, &p, &ctx).unwrap();
    assert!(out.contains("title=\"&quot; onmouseover=&quot;alert(1)\""), "attr escaping bypassed on <{tag}>: {out}");
    assert!(!out.contains("onclick"), "event handler not blocked on <{tag}>: {out}");
    assert!(out.contains("href=\"about:blank\""), "URL sanitization bypassed on <{tag}>: {out}");
    assert!(!out.contains("data-cordis-s"), "reserved Cordis attr not stripped on <{tag}>: {out}");
  }

  // Dynamic tag-name interpolation must still be rejected on punctuation-bearing tag names
  for bad in ["<a.b{x}>ok</a.b>", "<my!{x}>ok</my!>", "<A:B{x}>ok</A:B>"] {
    assert!(matches!(TemplateCompiler::new().compile(bad), Err(TemplateError::Parse { .. })), "dynamic tag name must be rejected: {bad}");
  }

  // Linear-time component tag scanning with trailing `{` and deterministic unquoted/self-closing parsing
  let cctx = ctx_with_components([("Card", "<b data-v={v}>c</b>")]);
  let mut src = "<Card v=ok />".repeat(1500);
  src.push_str("{tail}");
  let cprops = props([("tail", "end".into())]);
  let out = render(&src, &cprops, &cctx).unwrap();
  assert!(out.starts_with("<b data-v=\"ok\">c</b>") && out.ends_with("end"));

  // Unquoted attribute containing `/` before `>` is NOT self-closing even when `{` appears later
  let non_sc = render("<Card v=https://a.b/>inner</Card>{tail}", &cprops, &cctx).unwrap();
  assert_eq!(non_sc, "<b data-v=\"https://a.b/\">c</b>end");
}

#[tokio::test]
async fn unified_sanitization_strips_static_escaped_brace_and_dynamic_attrs() {
  let ctx = RenderContext::new();
  let p = props([("ev", "alert(1)".into()), ("vbs", "vbscript:msgbox(1)".into()), ("data_url", "data:text/html,<script>x</script>".into())]);

  let cases = [
    // Static event handlers, srcdoc, and unsafe URL/srcset schemes (including entity-obfuscated, mixed-case, boolean, unquoted)
    ("<button onclick=\"alert(1)\" ONMOUSEOVER=evil() onload class=\"ok\">x</button>", "<button class=\"ok\">x</button>"),
    ("<button onclick=\"x\"class=\"k\">x</button>", "<button class=\"k\">x</button>"),
    ("<iframe srcdoc=\"<script>alert(1)</script>\" SRCDOC title=\"safe\"></iframe>", "<iframe title=\"safe\"></iframe>"),
    ("<a href=\"javascript:alert(1)\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<a href=\"vbscript:msgbox(1)\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<a href=\"data:text/html,<script>x</script>\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<a href=\"java&#x09;script:alert(1)\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<a href=\"&#106;avascript:alert(1)\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<img src=javascript:alert(1) />", "<img src=\"about:blank\" />"),
    ("<img src=\"data:text/html,evil\" />", "<img src=\"about:blank\" />"),
    (
      "<img srcset=\"javascript:evil 1x, vbscript:bad 2x, data:text/html,x 3x, https://cdn.test/ok.png 4x\" />",
      "<img srcset=\"about:blank 1x, about:blank 2x, about:blank 3x, https://cdn.test/ok.png 4x\" />",
    ),
    ("<a href=\"https://example.com/a?x=1&amp;y=2\">ok</a>", "<a href=\"https://example.com/a?x=1&amp;y=2\">ok</a>"),
    ("<a href=\"/relative/path\">ok</a>", "<a href=\"/relative/path\">ok</a>"),
    ("<script onload=\"evil()\" src=\"javascript:alert(1)\"></script>", "<script src=\"about:blank\"></script>"),
    // Escaped-brace (is_all_static == true) event handlers, srcdoc, and unsafe URL/srcset schemes
    ("<button onclick=\"{{alert(1)}}\" class=\"ok\">x</button>", "<button class=\"ok\">x</button>"),
    ("<iframe srcdoc=\"{{<script>alert(1)</script>}}\"></iframe>", "<iframe></iframe>"),
    ("<a href=\"javascript:alert({{1}})\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<a href=\"{{javascript:alert(1)}}\">x</a>", "<a href=\"about:blank\">x</a>"),
    ("<img src=\"data:text/html,{{x}}\" />", "<img src=\"about:blank\" />"),
    ("<img srcset=\"javascript:x{{1}} 1x, https://cdn.test/ok.png?v={{2}} 2x\" />", "<img srcset=\"about:blank 1x, https://cdn.test/ok.png?v={2} 2x\" />"),
    ("<a href=\"https://ex.test/?a=1&amp;b={{x}}\">ok</a>", "<a href=\"https://ex.test/?a=1&amp;b={x}\">ok</a>"),
    // Dynamic event handlers, srcdoc, and unsafe URL schemes
    ("<button onclick=\"x{ev}\">x</button>", "<button>x</button>"),
    ("<iframe srcdoc=\"a{ev}\"></iframe>", "<iframe></iframe>"),
    ("<a href={vbs}>x</a>", "<a href=\"about:blank\">x</a>"),
    ("<img src={data_url} />", "<img src=\"about:blank\" />"),
    ("<a href=\"javascript:{ev}\">x</a>", "<a href=\"about:blank\">x</a>"),
  ];

  for (src, expected) in cases {
    let tpl = compile(src);
    assert_eq!(render_all_modes(&tpl, &p, &ctx).await, expected, "mismatch for `{src}`");
  }
}

#[tokio::test]
async fn stripped_dynamic_attrs_emit_no_dead_ir_and_coalesce_static_html() {
  let ctx = RenderContext::new();
  let empty = HashMap::new();

  for (src, expected) in [
    ("<div onclick={handler} data-cordis-x={foo} srcdoc={bar}>hi</div>", "<div>hi</div>"),
    ("<div class=\"a\" onclick=\"x{handler}\" data-cordis-s=\"{#if ok}{foo}{/if}\"class=\"b\">hi</div>", "<div class=\"a\" class=\"b\">hi</div>"),
  ] {
    let tpl = compile(src);
    assert_eq!(tpl.ops, vec![IrOp::StaticHtml(expected.into())]);
    assert_eq!(render_all_modes(&tpl, &empty, &ctx).await, expected);
  }

  // Invalid brace/expression syntax inside stripped attributes is still rejected at compile time
  for (src, msg) in
    [("<div onclick={1 +}>hi</div>", ""), ("<div onclick={@html x}>hi</div>", "not allowed inside HTML attribute values"), ("<div data-cordis-x={unclosed>hi</div>", "unbalanced `{` brace")]
  {
    assert_parse_err(src, msg);
  }
}

#[test]
fn host_fn_zero_clone_fast_paths_and_ref_api_under_default_limits() {
  let svc = TemplateService::new();
  svc.register_host_fn("zero", |args| Ok(TemplateValue::Int(args.len() as i64)));
  svc.register_host_fn("str_len", |args| match args {
    [TemplateValue::String(s)] => Ok(TemplateValue::Int(s.len() as i64)),
    _ => Err("expected 1 string".into()),
  });
  svc.register_host_fn("list_len", |args| match args {
    [TemplateValue::List(xs)] => Ok(TemplateValue::Int(xs.len() as i64)),
    _ => Err("expected 1 list".into()),
  });
  svc.register_host_fn_ref("pair_len", |args| match args {
    [TemplateValue::String(s), TemplateValue::List(xs)] => Ok(TemplateValue::Int((s.len() + xs.len()) as i64)),
    _ => Err("expected (string, list)".into()),
  });
  svc.register_host_fn_ref("many_sum", |args| {
    let mut sum = 0i64;
    for a in args {
      if let TemplateValue::Int(n) = a {
        sum += *n;
      }
    }
    Ok(TemplateValue::Int(sum))
  });

  // 1,000 iterations calling 0-arg & 1-arg legacy register_host_fn AND multi-arg register_host_fn_ref
  // on a 4 KiB string and 256-item list must succeed under default VmLimits (max_allocations = 65_536).
  svc.register_template("hot.cordis", "{#each iters as _}{zero()}:{str_len(big)}:{list_len(items)}:{pair_len(big, items)};{/each}{many_sum(1,2,3,4,5,6,7,8,9,10)}").unwrap();
  let p = props([
    ("iters", TemplateValue::List((0..1_000).map(TemplateValue::Int).collect())),
    ("big", TemplateValue::String("x".repeat(4096))),
    ("items", TemplateValue::List((0..256).map(TemplateValue::Int).collect())),
  ]);
  let res = svc.render("hot.cordis", &p).expect("zero-clone host calls must stay within default VmLimits");
  let expected_unit = "0:4096:256:4352;";
  assert!(res.html.starts_with(expected_unit));
  assert!(res.html.ends_with("55"));
  assert_eq!(res.html.len(), expected_unit.len() * 1_000 + 2);
}

#[tokio::test]
async fn vm_budget_checkpoint_cancellation_and_slot_reuse_shared_segments() {
  // 1. Pre-cancelled charge_fuel(1, ...) fails immediately
  let pre_flag = Arc::new(AtomicBool::new(true));
  let mut pre_budget = VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&pre_flag));
  assert!(matches!(pre_budget.charge_fuel(1, SourceSpan::default()), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // 2. Mid-loop checkpoint cancellation returns Cancelled
  let loop_flag = Arc::new(AtomicBool::new(false));
  let mut loop_budget = VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&loop_flag));
  for i in 0..16 {
    loop_budget.charge_loop_iteration(SourceSpan::default()).unwrap();
    if i == 5 {
      loop_flag.store(true, Ordering::Release);
    }
  }
  assert!(matches!(loop_budget.charge_loop_iteration(SourceSpan::default()), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  // 3. 20x <slot /> reuse across render_to_string and render_stream produces exact HTML and enforces max_allocations
  let payload = "A".repeat(4 * 1024);
  let repeat20 = "<slot />".repeat(20);
  let repeater = Arc::new(compile(&format!("<div>{repeat20}</div>")));
  let mut ctx = RenderContext::new();
  ctx.components = Arc::new(ComponentLibrary::from([("Rep".into(), repeater)]));
  ctx.limits.max_allocations = 256 * 1024;
  ctx.options = no_nonce_opts();

  let page = compile("<Rep>{body}</Rep>");
  let p = props([("body", TemplateValue::String(payload.clone()))]);
  let expected = format!("<div>{}</div>", payload.repeat(20));
  let sync_out = render_to_string(&page, &p, &ctx).unwrap();
  assert_eq!(sync_out, expected);

  let mut stream = render_stream(&page, &p, &ctx).unwrap();
  let mut chunks = Vec::new();
  while let Some(c) = stream.next().await {
    chunks.push(c.unwrap());
  }
  assert_eq!(chunks.len(), 1, "coalesced sync slot reuse stream should emit a single chunk");
  assert_eq!(chunks[0], expected);

  // Enforce max_allocations on repeated slot reuse
  let mut tight_ctx = ctx.clone();
  tight_ctx.limits.max_allocations = 16 * 1024;
  assert!(matches!(render_to_string(&page, &p, &tight_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));

  // Slot reuse inside buffered async slot fallback with Seg::Shared
  let fb_comp = Arc::new(compile("<div><slot /><slot name=\"slow\"><slot />-<slot /></slot></div>"));
  let mut fb_ctx = RenderContext::new().with_options(no_nonce_opts()).with_async_slot("slow", || async { Ok("<span>ready</span>".into()) });
  fb_ctx.components = Arc::new(ComponentLibrary::from([("Fb".into(), fb_comp)]));
  let fb_page = compile("<Fb>{slug}</Fb>");
  let mut fb_stream = render_stream(&fb_page, &props([("slug", "hi".into())]), &fb_ctx).unwrap();
  let first_chunk = fb_stream.next().await.unwrap().unwrap();
  assert!(first_chunk.contains("<div>hi") && first_chunk.contains("hi-hi"), "expected shared slot in fallback: {first_chunk}");
}

#[test]
fn component_attr_rejects_unexpected_tokens_and_mixed_unquoted_braces() {
  // Shorthand / unexpected tokens in component and <slot> tags must fail fast instead of dropping trailing attrs
  assert_parse_err(r#"<Card {foo} title="Hi" slot="header"></Card>"#, "shorthand");
  assert_parse_err(r#"<slot {x} name="header" />"#, "shorthand");
  assert_parse_err(r#"<Card =bad title="Hi" />"#, "unexpected `=`");
  assert_parse_err(r#"<Card "quoted" title="Hi" />"#, "unexpected quote");
  assert_parse_err(r#"<Card 'quoted' title="Hi" />"#, "unexpected quote");
  assert_parse_err(r#"<Card } title="Hi" />"#, "unbalanced `}`");

  // Mixed unquoted braced values must fail instead of falling through to literal strings
  assert_parse_err(r#"<Card a={x}suffix />"#, "trailing characters");
  assert_parse_err(r#"<Card a={x}{y} />"#, "trailing characters");

  // Valid boolean, quoted (including braces), self-closing, and single unquoted {expr} attributes still work
  let ctx = ctx_with_components([("Card", "<div data-a=\"{a}\" data-b=\"{b}\" data-flag=\"{flag}\"><slot /></div>")]);
  let html = render_ok(r#"<Card flag a="{x}suffix" b={val} />"#, &props([("val", "ok".into())]), &ctx);
  assert_eq!(html, r#"<div data-a="{x}suffix" data-b="ok" data-flag="true"></div>"#);
  let html2 = render_ok(r#"<Card a={val} />"#, &props([("val", "expr".into())]), &ctx);
  assert_eq!(html2, r#"<div data-a="expr" data-b="" data-flag=""></div>"#);
}

#[test]
fn sanitized_and_guarded_attrs_charge_allocations_once_and_lexical_slots_preserve_shadowing() {
  // SanitizedAttr & GuardedAttr must not double-charge VmLimits::max_allocations
  let payload = "a".repeat(200);
  let tpl = compile(r#"<div id="sec-{p}"><a href="https://example.com/{p}">ok</a></div>"#);
  let p = props([("p", TemplateValue::String(payload.clone()))]);
  let expected = format!(r#"<div id="sec-{payload}"><a href="https://example.com/{payload}">ok</a></div>"#);
  let mut ctx = RenderContext::new();
  // Budget fits ~1x rendered output (expected.len() + small margin) and is strictly less than 2x payload
  ctx.limits.max_allocations = expected.len() + 32;
  assert_eq!(render_to_string(&tpl, &p, &ctx).unwrap(), expected);

  // Lexical slot shadowing: frontmatter re-binding, loop shadowing frontmatter, inner loop shadowing outer, item shadowing index, props shadowing
  let shadow_tpl = compile("---\nconst x = x + 1;\nconst x = x + 10;\nconst k = props.x;\n---\n{x}:{k}|{#each xs as x, i}[{x}/{i}:{#each ys as x, x}({x}){/each}]{/each}|{props.x}");
  let sp = props([("x", TemplateValue::Int(5)), ("xs", TemplateValue::List(vec![TemplateValue::Int(100)])), ("ys", TemplateValue::List(vec![TemplateValue::String("v".into())]))]);
  assert_eq!(render_to_string(&shadow_tpl, &sp, &RenderContext::new()).unwrap(), "16:5|[100/0:(v)]|5");

  // Prop literally named "props" shadows synthetic props map
  let props_prop_tpl = compile("{props.inner}|{props['inner']}");
  let mut inner = BTreeMap::new();
  inner.insert("inner".into(), TemplateValue::String("hit".into()));
  assert_eq!(render_to_string(&props_prop_tpl, &props([("props", TemplateValue::Map(inner))]), &RenderContext::new()).unwrap(), "hit|hit");

  // Postcard arena depth & bounds validation
  let deep_src = format!("{{{}}}", "(".repeat(10) + "1" + &")".repeat(10));
  let nested_add = format!("{{{}}}", "1 + ".repeat(12) + "1");
  let deep_tpl = compile(&nested_add);
  let encoded = deep_tpl.to_postcard().unwrap();
  let tight_limits = VmLimits { max_depth: 4, ..VmLimits::default() };
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&encoded, &tight_limits), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })));
  assert!(CompiledTemplate::from_postcard_with_limits(&encoded, &VmLimits::default()).is_ok());
  assert_eq!(render_empty(&deep_src), "1");

  // Crafted cyclic & out-of-bounds ExprNode arena must be rejected on postcard decode
  let mut cyclic = compile("{a}");
  cyclic.exprs = vec![cordis_template::ExprNode::Not(cordis_template::ExprId(0))];
  let cyclic_bytes = cyclic.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard(&cyclic_bytes), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { .. }, .. })));

  let mut oob = compile("{a}");
  oob.exprs = vec![cordis_template::ExprNode::Not(cordis_template::ExprId(99))];
  let oob_bytes = oob.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard(&oob_bytes), Err(TemplateError::Codec(_))));
}

#[test]
fn vm_budget_fuel_stride_cancellation_and_mid_render_abort() {
  let sp = SourceSpan::default();

  // 1. Mid-budget charge_fuel(1, ...) detects cancellation on the next 64-fuel stride crossing, well before max_fuel exhaustion
  let unit_flag = Arc::new(AtomicBool::new(false));
  let mut unit_budget = VmBudget::new(VmLimits { max_fuel: 1_000, ..VmLimits::default() }).with_cancel_flag(Arc::clone(&unit_flag));
  unit_budget.charge_fuel(1, sp).unwrap(); // 1000 -> 999
  unit_flag.store(true, Ordering::Release);
  let mut ok_after_cancel = 0u64;
  let mut err = None;
  for _ in 0..1_000 {
    match unit_budget.charge_fuel(1, sp) {
      Ok(()) => ok_after_cancel += 1,
      Err(e) => {
        err = Some(e);
        break;
      }
    }
  }
  assert!(matches!(err, Some(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));
  assert_eq!(ok_after_cancel, 39, "expected cancellation on crossing 960 -> 959 (within 64 fuel units)");

  // 2. Multi-unit bulk charge_fuel(units, ...) catches stride crossings even when neither endpoint is a multiple of 64
  let bulk_flag = Arc::new(AtomicBool::new(false));
  let mut bulk_budget = VmBudget::new(VmLimits { max_fuel: 1_000, ..VmLimits::default() }).with_cancel_flag(Arc::clone(&bulk_flag));
  bulk_budget.charge_fuel(35, sp).unwrap(); // 1000 -> 965
  bulk_flag.store(true, Ordering::Release);
  assert!(matches!(bulk_budget.charge_fuel(10, sp), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }))); // 965 -> 955 crosses 960

  for units in [64u64, 100u64] {
    let f = Arc::new(AtomicBool::new(false));
    let mut b = VmBudget::new(VmLimits { max_fuel: 1_000, ..VmLimits::default() }).with_cancel_flag(Arc::clone(&f));
    b.charge_fuel(1, sp).unwrap();
    f.store(true, Ordering::Release);
    assert!(matches!(b.charge_fuel(units, sp), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));
  }

  // 3. Exhaustion checks cancellation before reporting FuelExhausted; non-cancelled exhaustion reports FuelExhausted
  let exh_flag = Arc::new(AtomicBool::new(false));
  let mut exh_budget = VmBudget::new(VmLimits { max_fuel: 10, ..VmLimits::default() }).with_cancel_flag(Arc::clone(&exh_flag));
  exh_budget.charge_fuel(1, sp).unwrap();
  exh_flag.store(true, Ordering::Release);
  assert!(matches!(exh_budget.charge_fuel(20, sp), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));

  let mut no_cancel_budget = VmBudget::new(VmLimits { max_fuel: 200, ..VmLimits::default() });
  for _ in 0..200 {
    no_cancel_budget.charge_fuel(1, sp).unwrap();
  }
  assert!(matches!(no_cancel_budget.charge_fuel(1, sp), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 200 }, .. })));

  // 4. Mid-render cancellation during a straight-line template block and a large expression tree (zero sleeps, zero loops)
  let render_flag = Arc::new(AtomicBool::new(false));
  let tail_calls = Arc::new(AtomicUsize::new(0));
  let mut hosts = HostRegistry::new();
  let flag_cl = Arc::clone(&render_flag);
  hosts.insert(
    "trip".into(),
    HostEntry::Ref(Arc::new(move |_| {
      flag_cl.store(true, Ordering::Release);
      Ok(TemplateValue::Null)
    })),
  );
  let tail_cl = Arc::clone(&tail_calls);
  hosts.insert(
    "tail".into(),
    HostEntry::Ref(Arc::new(move |_| {
      tail_cl.fetch_add(1, Ordering::Relaxed);
      Ok(TemplateValue::Int(1))
    })),
  );
  let mut ctx = RenderContext::new().with_cancel_flag(Arc::clone(&render_flag));
  ctx.hosts = Arc::new(hosts);
  let p = props([("v", TemplateValue::Int(1))]);

  let straight_tpl = compile(&format!("{{trip()}}{}{{tail()}}", "{v}".repeat(200)));
  assert!(matches!(render_to_string(&straight_tpl, &p, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));
  assert_eq!(tail_calls.load(Ordering::Relaxed), 0);

  render_flag.store(false, Ordering::Release);
  let expr_items = std::iter::once("trip()").chain(std::iter::repeat_n("v", 200)).chain(std::iter::once("tail()")).collect::<Vec<_>>().join(", ");
  let expr_tpl = compile(&format!("{{[{expr_items}].length}}"));
  assert!(matches!(render_to_string(&expr_tpl, &p, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })));
  assert_eq!(tail_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn compound_list_and_map_render_compactly_and_enforce_budgets() {
  let tpl = compile(r#"<div data-v="{v}">{v}</div>"#);
  let nested = TemplateValue::Map(map([
    ("a", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Bool(true), TemplateValue::Null, TemplateValue::String("x<y>".into())])),
    ("b", TemplateValue::Map(map([("k", TemplateValue::Float(1.5))]))),
  ]));
  let html = render_to_string(&tpl, &props([("v", nested.clone())]), &RenderContext::new()).unwrap();
  assert_eq!(html, r#"<div data-v="{a: [1, true, null, x&lt;y&gt;], b: {k: 1.5}}">{a: [1, true, null, x&lt;y&gt;], b: {k: 1.5}}</div>"#);

  // Allocation budget enforcement during compound formatting
  let mut tight_alloc = RenderContext::new();
  tight_alloc.limits = VmLimits { max_allocations: 32, ..VmLimits::default() };
  let err = render_to_string(&tpl, &props([("v", nested)]), &tight_alloc).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 32 }, .. }));

  // Depth limit enforcement during deeply nested compound formatting
  let mut deep = TemplateValue::Int(1);
  for _ in 0..10 {
    deep = TemplateValue::List(vec![deep]);
  }
  let mut tight_depth = RenderContext::new();
  tight_depth.limits = VmLimits { max_depth: 4, ..VmLimits::default() };
  let err = render_to_string(&compile("{v}"), &props([("v", deep)]), &tight_depth).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. }));
}

#[test]
fn loop_slot_validation_rejects_crafted_postcard_and_budgets_heap_slots() {
  let base = compile("{#each items as it}<span>{it}</span>{/each}");
  // Crafted postcard payloads with out-of-bounds item_slot / index_slot must be rejected with Codec error
  for (item_slot, index_slot) in [(u32::MAX - 1, None), (u32::MAX, None), (0, Some(u32::MAX - 1)), (0, Some(u32::MAX)), (2, None), (0, Some(2))] {
    let mut crafted = base.clone();
    if let Some(IrOp::Loop { item_slot: is, index_slot: idxs, .. }) = crafted.ops.first_mut() {
      *is = item_slot;
      *idxs = index_slot;
    }
    let bytes = crafted.to_postcard().unwrap();
    let err = CompiledTemplate::from_postcard(&bytes).unwrap_err();
    assert!(matches!(err, TemplateError::Codec(_)), "expected Codec error for item_slot={item_slot}, index_slot={index_slot:?}, got {err:?}");
  }

  // Valid nested loops round-trip through postcard and render accurately
  let nested_src = "{#each rows as row, r}{#each row as cell, c}[{r},{c}:{cell}]{/each}{/each}";
  let nested = compile(nested_src);
  let decoded = CompiledTemplate::from_postcard(&nested.to_postcard().unwrap()).unwrap();
  let p = props([("rows", TemplateValue::List(vec![TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20)]), TemplateValue::List(vec![TemplateValue::Int(30)])]))]);
  assert_eq!(render_to_string(&decoded, &p, &RenderContext::new()).unwrap(), "[0,0:10][0,1:20][1,0:30]");

  // Heap SlotTable (> 16 slots) charges VmLimits::max_allocations before allocating
  let mut fm_src = String::from("---\n");
  for i in 0..20 {
    fm_src.push_str(&format!("const v{i} = {i};\n"));
  }
  fm_src.push_str("---\n{#each items as it}{v19}:{it}{/each}");
  let heap_tpl = compile(&fm_src);
  let items_p = props([("items", TemplateValue::List(vec![TemplateValue::Int(1)]))]);
  assert_eq!(render_to_string(&heap_tpl, &items_p, &RenderContext::new()).unwrap(), "19:1");
  let mut tight = RenderContext::new();
  tight.limits = VmLimits { max_allocations: 128, ..VmLimits::default() };
  let err = render_to_string(&heap_tpl, &items_p, &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 128 }, .. }), "expected AllocationLimitExceeded for heap SlotTable, got {err:?}");
}

#[test]
fn frontmatter_linear_scaling_and_zero_slot_table_cloning() {
  // 80 frontmatter bindings referencing previous bindings: O(N) evaluation with zero per-binding SlotTable allocations
  let mut src = String::from("---\nconst v0 = 1;\n");
  for i in 1..80 {
    src.push_str(&format!("const v{i} = v{} + 1;\n", i - 1));
  }
  src.push_str("---\n<p>{v79}</p>");
  let tpl = compile(&src);
  // With 80 slots (~1280 bytes for one SlotTable), a tight budget of 2048 bytes succeeds in O(N)
  // whereas O(N^2) per-binding SlotTable allocation would require > 100 KiB.
  let mut ctx = RenderContext::new();
  ctx.limits = VmLimits { max_allocations: 2048, ..VmLimits::default() };
  let html = render_to_string(&tpl, &HashMap::new(), &ctx).unwrap();
  assert_eq!(html, "<p>80</p>");
}

#[test]
fn single_expr_guarded_attr_fast_path_parity_and_budgets() {
  let ctx = RenderContext::new();
  let cases: Vec<TemplateValue> = vec![
    TemplateValue::String("card-1".into()),
    TemplateValue::String("a&b\"c<d>".into()),
    TemplateValue::String("location".into()),
    TemplateValue::String("window".into()),
    TemplateValue::String("cordis-root".into()),
    TemplateValue::String(String::new()),
    TemplateValue::String("   ".into()),
    TemplateValue::Int(42),
    TemplateValue::Int(-7),
    TemplateValue::Int(0),
    TemplateValue::Bool(true),
    TemplateValue::Bool(false),
    TemplateValue::Null,
    TemplateValue::Float(1.5),
    TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::String("x".into())]),
  ];

  // Compare single-expr fast path vs multi-part buffered path across PropField, Local, LocalField, and general Expr
  let fast_prop = compile(r#"<div id={v} name={props.v}></div>"#);
  let buf_prop = compile(r#"<div id="{""}{v}" name="{""}{props.v}"></div>"#);
  let fast_local = compile(
    r#"---
const lv = v;
---
<div id={lv} name={lv}></div>"#,
  );
  let buf_local = compile(
    r#"---
const lv = v;
---
<div id="{""}{lv}" name="{""}{lv}"></div>"#,
  );
  let fast_local_field = compile(r#"{#each items as it}<div id={it.v} name={it.v}></div>{/each}"#);
  let buf_local_field = compile(r#"{#each items as it}<div id="{""}{it.v}" name="{""}{it.v}"></div>{/each}"#);
  let fast_expr = compile(r#"<div id={v || ""}></div>"#);
  let buf_expr = compile(r#"<div id="{""}{v || ""}"></div>"#);

  for val in &cases {
    let p = props([("v", val.clone())]);
    assert_eq!(render_to_string(&fast_prop, &p, &ctx).unwrap(), render_to_string(&buf_prop, &p, &ctx).unwrap(), "PropField parity failed for {val:?}");
    assert_eq!(render_to_string(&fast_local, &p, &ctx).unwrap(), render_to_string(&buf_local, &p, &ctx).unwrap(), "Local parity failed for {val:?}");
    assert_eq!(render_to_string(&fast_expr, &p, &ctx).unwrap(), render_to_string(&buf_expr, &p, &ctx).unwrap(), "Expr parity failed for {val:?}");
    let lp = props([("items", TemplateValue::List(vec![TemplateValue::Map(map([("v", val.clone())]))]))]);
    assert_eq!(render_to_string(&fast_local_field, &lp, &ctx).unwrap(), render_to_string(&buf_local_field, &lp, &ctx).unwrap(), "LocalField parity failed for {val:?}");
  }

  // Loop index (SlotVal::Int) directly in id={idx}
  let idx_fast = compile(r#"{#each items as it, idx}<li id={idx}>{it}</li>{/each}"#);
  let idx_buf = compile(r#"{#each items as it, idx}<li id="{""}{idx}">{it}</li>{/each}"#);
  let ip = props([("items", TemplateValue::List(vec!["a".into(), "b".into()]))]);
  assert_eq!(render_to_string(&idx_fast, &ip, &ctx).unwrap(), render_to_string(&idx_buf, &ip, &ctx).unwrap());

  // Allocation budget enforcement: blocked DOM global does not charge output allocation, safe value does
  let id_tpl = compile(r#"<div id={v}></div>"#);
  let mut tight = RenderContext::new();
  tight.limits = VmLimits { max_allocations: 16, ..VmLimits::default() };
  assert_eq!(render_to_string(&id_tpl, &props([("v", "location".into())]), &tight).unwrap(), "<div></div>");
  let err = render_to_string(&id_tpl, &props([("v", "very-long-safe-dom-id-value".into())]), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 16 }, .. }));
}

#[test]
fn guarded_attr_single_expr_and_multipart_parity_for_null_missing_empty_and_values() {
  let ctx = RenderContext::new();

  let pairs = [
    // Unquoted single-expr vs multi-part
    (compile(r#"<input id={v} name={v} />"#), compile(r#"<input id="{""}{v}" name="{""}{v}" />"#)),
    // Quoted single-expr vs multi-part
    (compile(r#"<input id="{v}" name="{v}" />"#), compile(r#"<input id="{""}{v}" name="{""}{v}" />"#)),
    // Single-quoted vs multi-part single-quoted
    (compile(r#"<input id='{v}' name='{v}' />"#), compile(r#"<input id='{""}{v}' name='{""}{v}' />"#)),
    // props.v single-expr vs multi-part
    (compile(r#"<input id={props.v} name={props.v} />"#), compile(r#"<input id="{""}{props.v}" name="{""}{props.v}" />"#)),
    // Local binding single-expr vs multi-part
    (compile("---\nconst lv = v;\n---\n<input id={lv} name={lv} />"), compile("---\nconst lv = v;\n---\n<input id=\"{''}{lv}\" name=\"{''}{lv}\" />")),
    // Loop map field single-expr vs multi-part
    (compile(r#"{#each items as it}<input id={it.v} name={it.v} />{/each}"#), compile(r#"{#each items as it}<input id="{""}{it.v}" name="{""}{it.v}" />{/each}"#)),
  ];

  // Missing prop / missing map key
  let empty_props = HashMap::new();
  let missing_field_props = props([("items", TemplateValue::List(vec![TemplateValue::Map(BTreeMap::new())]))]);
  for (i, (single, multi)) in pairs.iter().enumerate() {
    let p = if i == 5 { &missing_field_props } else { &empty_props };
    let s_out = render_to_string(single, p, &ctx).unwrap();
    let m_out = render_to_string(multi, p, &ctx).unwrap();
    assert_eq!(s_out, m_out, "missing value parity failed for pair {i}");
    assert_eq!(s_out, "<input />", "missing id/name must be omitted consistently for pair {i}");
  }

  // Null, empty, whitespace, blocked, and non-empty values
  let value_cases = [
    (TemplateValue::Null, "<input />"),
    (TemplateValue::String(String::new()), "<input />"),
    (TemplateValue::String("   ".into()), "<input />"),
    (TemplateValue::String("location".into()), "<input />"),
    (TemplateValue::String("cordis-s-0".into()), "<input />"),
    (TemplateValue::String("field-1".into()), ""),
  ];
  for (val, expected_omitted) in &value_cases {
    let p_direct = props([("v", val.clone())]);
    let p_loop = props([("items", TemplateValue::List(vec![TemplateValue::Map(map([("v", val.clone())]))]))]);
    for (i, (single, multi)) in pairs.iter().enumerate() {
      let p = if i == 5 { &p_loop } else { &p_direct };
      let s_out = render_to_string(single, p, &ctx).unwrap();
      let m_out = render_to_string(multi, p, &ctx).unwrap();
      assert_eq!(s_out, m_out, "parity failed for pair {i} with {val:?}");
      if !expected_omitted.is_empty() {
        assert_eq!(s_out, *expected_omitted, "unexpected output for pair {i} with {val:?}");
      } else {
        assert!(s_out.contains("field-1"), "expected non-empty id/name for pair {i}: {s_out}");
      }
    }
  }
}

#[tokio::test]
async fn unicode_whitespace_guarded_fragment_id_parity_across_sync_async_and_stream() {
  use futures_util::TryStreamExt as _;
  let ctx = RenderContext::new();
  let tpls = [
    compile(r#"<div id={v} name={v}>ok</div>"#),
    compile(r#"<div id="{v}" name="{v}">ok</div>"#),
    compile(r#"<div id="{""}{v}" name="{""}{v}">ok</div>"#),
    compile(r#"{#each items as it}<div id={it.v} name={it.v}>ok</div>{/each}"#),
  ];

  let blocked_cases = ["\u{00A0}location\u{00A0}", "\u{2003}window", "document\u{3000}", "\u{3000}", "\u{00A0}cordis-x\u{2003}", "\u{2003}$cordis_rt"];
  for val in blocked_cases {
    let p_direct = props([("v", TemplateValue::String(val.into()))]);
    let p_loop = props([("items", TemplateValue::List(vec![TemplateValue::Map(map([("v", TemplateValue::String(val.into()))]))]))]);
    for (idx, tpl) in tpls.iter().enumerate() {
      let p = if idx == 3 { &p_loop } else { &p_direct };
      let sync_out = render_to_string(tpl, p, &ctx).unwrap();
      let async_out = render_to_string_async(tpl, p, &ctx).await.unwrap();
      let stream_out: String = render_stream(tpl, p, &ctx).unwrap().try_collect().await.unwrap();
      assert_eq!(sync_out, "<div>ok</div>", "sync leaked Unicode-padded blocked id {val:?} in tpl {idx}");
      assert_eq!(async_out, sync_out, "async mismatch for {val:?} in tpl {idx}");
      assert_eq!(stream_out, sync_out, "stream mismatch for {val:?} in tpl {idx}");
    }
  }

  let safe_p = props([("v", TemplateValue::String("card-1".into()))]);
  let safe_sync = render_to_string(&tpls[0], &safe_p, &ctx).unwrap();
  let safe_async = render_to_string_async(&tpls[0], &safe_p, &ctx).await.unwrap();
  let safe_stream: String = render_stream(&tpls[0], &safe_p, &ctx).unwrap().try_collect().await.unwrap();
  assert_eq!(safe_sync, r#"<div id="card-1" name="card-1">ok</div>"#);
  assert_eq!(safe_async, safe_sync);
  assert_eq!(safe_stream, safe_sync);
}

#[tokio::test]
async fn bytecode_vm_full_expr_parity_apostrophe_props_index_call_list_and_budgets() {
  use futures_util::TryStreamExt as _;
  // 1. Apostrophe escaping (`&#39;`) parity in quoted & unquoted attributes across sync, async, streaming
  let ctx = RenderContext::new();
  let apos_tpl = compile(r#"<a title="{v}" data-u={v} data-p="{""}{v}">{v}</a>"#);
  let apos_props = props([("v", TemplateValue::String("it's <ok> & \"fine\"".into()))]);
  let apos_sync = render_to_string(&apos_tpl, &apos_props, &ctx).unwrap();
  let apos_async = render_to_string_async(&apos_tpl, &apos_props, &ctx).await.unwrap();
  let apos_stream: String = render_stream(&apos_tpl, &apos_props, &ctx).unwrap().try_collect().await.unwrap();
  assert_eq!(
    apos_sync,
    r#"<a title="it&#39;s &lt;ok&gt; &amp; &quot;fine&quot;" data-u="it&#39;s &lt;ok&gt; &amp; &quot;fine&quot;" data-p="it&#39;s &lt;ok&gt; &amp; &quot;fine&quot;">it's &lt;ok&gt; &amp; "fine"</a>"#
  );
  assert_eq!(apos_async, apos_sync);
  assert_eq!(apos_stream, apos_sync);

  // 2. PropsMap, PropIndex, Index (list & map, negative/OOB), List (inline & >32 spill)
  let expr_tpl = compile(
    r#"---
const pmap = props;
const big = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34];
---
<p>{pmap["k"]}|{props["k"]}|{props[dynKey]}|{arr[1]}|{arr[99]}|{arr[-1]}|{big.length}|{big[34]}|{#each [10, 20, 30] as n}{n},{/each}</p>"#,
  );
  let expr_props = props([
    ("k", TemplateValue::String("val".into())),
    ("dynKey", TemplateValue::String("k".into())),
    ("arr", TemplateValue::List(vec![TemplateValue::String("a".into()), TemplateValue::String("b".into())])),
  ]);
  assert_eq!(render_to_string(&expr_tpl, &expr_props, &ctx).unwrap(), "<p>val|val|val|b|||35|34|10,20,30,</p>");

  // 3. Call (Slice & Ref host functions, >8 args spill, unknown host error, cancellation)
  let mut hosts = HostRegistry::new();
  hosts.insert(
    "sum_slice".into(),
    HostEntry::Slice(Arc::new(|args| {
      let total: i64 = args
        .iter()
        .filter_map(|v| match v {
          TemplateValue::Int(n) => Some(*n),
          _ => None,
        })
        .sum();
      Ok(TemplateValue::Int(total))
    })),
  );
  hosts.insert(
    "sum_ref".into(),
    HostEntry::Ref(Arc::new(|args| {
      let total: i64 = args
        .iter()
        .filter_map(|v| match v {
          TemplateValue::Int(n) => Some(*n),
          _ => None,
        })
        .sum();
      Ok(TemplateValue::Int(total))
    })),
  );
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts = Arc::new(hosts);
  let call_tpl = compile("<p>{sum_slice(1,2,3,4,5,6,7,8,9,10)}|{sum_ref(1,2,3,4,5,6,7,8,9,10)}</p>");
  assert_eq!(render_to_string(&call_tpl, &HashMap::new(), &host_ctx).unwrap(), "<p>55|55</p>");

  let unknown_tpl = compile("<p>{no_such_host(1)}</p>");
  assert!(matches!(render_to_string(&unknown_tpl, &HashMap::new(), &host_ctx), Err(TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction { .. }, .. })));

  // 4. Guarded fragment IDs and List/PropsMap under tight fuel & allocation budgets
  let mut tight_fuel_ctx = RenderContext::new();
  tight_fuel_ctx.limits.max_fuel = 3;
  let guarded_tpl = compile(r#"<div id={v}>x</div>"#);
  let long_id = props([("v", TemplateValue::String("a".repeat(256)))]);
  assert!(matches!(render_to_string(&guarded_tpl, &long_id, &tight_fuel_ctx), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })));

  let mut tight_alloc_ctx = RenderContext::new();
  tight_alloc_ctx.limits.max_allocations = 32;
  assert!(matches!(render_to_string(&guarded_tpl, &long_id, &tight_alloc_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
  assert!(matches!(render_to_string(&expr_tpl, &expr_props, &tight_alloc_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })));
}

#[test]
fn batched_single_prop_loops_and_consistent_apos_attr_escaping() {
  // 1. Component called with a single prop (Props::Single) running a batched straight-line #each loop
  //    that reads matching prop, missing prop, and `props` key via WritePropField.
  let ctx = ctx_with_components([
    ("SingleList", r#"<ul>{#each props.items as it}<li>{it}:{items.length}:{missing}</li>{/each}</ul>"#),
    ("SingleRepeat", r#"<p>{#each [1, 2, 3] as n}[{n}:{label}:{missing}]{/each}</p>"#),
    ("SinglePropsObj", r#"<p>{#each [1, 2] as n}[{n}:{props.tag}:{missing}]{/each}</p>"#),
  ]);
  let items = TemplateValue::List(vec![TemplateValue::from("a"), TemplateValue::from("b")]);
  let html = render_ok(
    r#"<SingleList items={items} /><SingleRepeat label="ok" /><SinglePropsObj props={obj} />"#,
    &props([("items", items), ("obj", TemplateValue::Map(map([("tag", TemplateValue::from("v1"))])))]),
    &ctx,
  );
  assert_eq!(html, "<ul><li>a:2:</li><li>b:2:</li></ul><p>[1:ok:][2:ok:][3:ok:]</p><p>[1:v1:][2:v1:]</p>");

  // 2. Consistent `&#39;` single-quote escaping across quoted, unquoted, short/long URL, srcset, and sanitized attrs,
  //    while preserving empty unquoted attr `""` rendering.
  let long_url = format!("https://example.com/{}/it's?a=1&b=2", "p".repeat(32));
  let p = props([
    ("q", TemplateValue::from("a'b\"c&<d>")),
    ("empty", TemplateValue::from("")),
    ("short_url", TemplateValue::from("/it's?x=1&y=2")),
    ("long_url", TemplateValue::from(long_url.as_str())),
    ("srcset", TemplateValue::from("/img/it's.png 1x, /img/a'b.png 2x")),
  ]);
  let rendered =
    render_ok(r#"<a data-q="pre-{q}" data-u={q} data-empty={empty} href={short_url} data-href="{long_url}" ping="/pre/{short_url}" srcset={srcset} title="x'{q}">{q}</a>"#, &p, &RenderContext::new());
  assert!(!rendered.contains("&#x27;"), "must emit &#39; rather than &#x27;: {rendered}");
  assert_eq!(
    rendered,
    format!(
      r#"<a data-q="pre-a&#39;b&quot;c&amp;&lt;d&gt;" data-u="a&#39;b&quot;c&amp;&lt;d&gt;" data-empty="" href="/it&#39;s?x=1&amp;y=2" data-href="https://example.com/{}/it&#39;s?a=1&amp;b=2" ping="/pre//it&#39;s?x=1&amp;y=2" srcset="/img/it&#39;s.png 1x, /img/a&#39;b.png 2x" title="x'a&#39;b&quot;c&amp;&lt;d&gt;">a'b"c&amp;&lt;d&gt;</a>"#,
      "p".repeat(32),
    ),
  );
}

#[test]
fn bound_vm_stack_depth_and_expression_arity_regressions() {
  let csv_zeros = |n: usize| std::iter::repeat_n("0", n).collect::<Vec<_>>().join(",");

  // 1. 65,536-item list literal parsing rejection, MAX_EXPR_ARITY boundary, and over-arity call rejection.
  let huge_list = format!("{{[{}]}}", csv_zeros(65_536));
  assert!(huge_list.len() < DEFAULT_MAX_SOURCE_BYTES);
  assert_parse_err(&huge_list, "arity");

  let over_arity_list = format!("{{[{}]}}", csv_zeros(MAX_EXPR_ARITY + 1));
  assert_parse_err(&over_arity_list, "arity");

  let exact_arity_list = format!("{{[{}].length}}", csv_zeros(MAX_EXPR_ARITY));
  assert_eq!(render_empty(&exact_arity_list), MAX_EXPR_ARITY.to_string());

  let over_arity_call = format!("{{f({})}}", csv_zeros(MAX_EXPR_ARITY + 1));
  assert_parse_err(&over_arity_call, "arity");

  let exact_arity_call = format!("{{f({})}}", csv_zeros(MAX_EXPR_ARITY));
  assert!(TemplateCompiler::new().compile(&exact_arity_call).is_ok());

  // 2. Oversized decoded postcard IR rejection (over-arity List/Call, nested stack overflow, non-topological DAG).
  let make_tpl = |exprs: Vec<ExprNode>, root: ExprId| {
    let mut tpl = compile("{0}");
    tpl.exprs = exprs;
    tpl.ops = vec![IrOp::TextExpr { expr: root, span: SourceSpan::default(), context: cordis_template::EscapeContext::Text }];
    tpl
  };

  let over_list_tpl = make_tpl(vec![ExprNode::Literal(TemplateValue::Int(0)), ExprNode::List(vec![ExprId(0); MAX_EXPR_ARITY + 1])], ExprId(1));
  assert!(matches!(CompiledTemplate::from_postcard(&over_list_tpl.to_postcard().unwrap()), Err(TemplateError::Codec(_))));

  let over_call_tpl = make_tpl(vec![ExprNode::Literal(TemplateValue::Int(0)), ExprNode::Call { name: "f".into(), args: vec![ExprId(0); MAX_EXPR_ARITY + 1] }], ExprId(1));
  assert!(matches!(CompiledTemplate::from_postcard(&over_call_tpl.to_postcard().unwrap()), Err(TemplateError::Codec(_))));

  // Nested lists with each node <= MAX_EXPR_ARITY, accumulating peak stack > MAX_EXPR_STACK.
  let chunk = (MAX_EXPR_ARITY / 2).max(1);
  let mut nested_exprs = vec![ExprNode::Literal(TemplateValue::Int(1))];
  let mut cur = ExprId(0);
  let mut acc_peak = 1usize;
  while acc_peak <= MAX_EXPR_STACK {
    let mut items = vec![ExprId(0); chunk - 1];
    items.push(cur);
    let next_id = ExprId(nested_exprs.len() as u32);
    nested_exprs.push(ExprNode::List(items));
    cur = next_id;
    acc_peak += chunk - 1;
  }
  let nested_overflow_tpl = make_tpl(nested_exprs.clone(), cur);
  assert!(matches!(CompiledTemplate::from_postcard(&nested_overflow_tpl.to_postcard().unwrap()), Err(TemplateError::Codec(_))));

  // Out-of-order (non-topological) DAG exercising fallback 3-color DFS peak stack validation.
  let n = nested_exprs.len();
  let remap = |id: ExprId| ExprId((n - 1 - id.0 as usize) as u32);
  let rev_exprs: Vec<ExprNode> = nested_exprs
    .iter()
    .rev()
    .map(|node| match node {
      ExprNode::List(xs) => ExprNode::List(xs.iter().copied().map(remap).collect()),
      other => other.clone(),
    })
    .collect();
  let rev_overflow_tpl = make_tpl(rev_exprs, remap(cur));
  assert!(matches!(CompiledTemplate::from_postcard(&rev_overflow_tpl.to_postcard().unwrap()), Err(TemplateError::Codec(_))));

  // 3. Manually constructed CompiledTemplate overflowing MAX_EXPR_STACK during lazy ExecProgram::build returns TemplateError::Vm.
  let manual_65536 = make_tpl(vec![ExprNode::Literal(TemplateValue::Int(0)), ExprNode::List(vec![ExprId(0); 65_536])], ExprId(1));
  assert!(matches!(
    render_to_string(&manual_65536, &HashMap::new(), &RenderContext::new()),
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) if limit == MAX_EXPR_STACK
  ));
  assert!(matches!(
    render_to_string(&nested_overflow_tpl, &HashMap::new(), &RenderContext::new()),
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) if limit == MAX_EXPR_STACK
  ));

  // 4. Tight VmLimits::max_allocations rejects heap stack allocation when max_stack > 32, while normal expressions stay on 32-slot fast path.
  let mut hosts = HostRegistry::new();
  hosts.insert("zero_slice".into(), HostEntry::Slice(Arc::new(|args| Ok(TemplateValue::Int(if args.is_empty() { 7 } else { -1 })))));
  hosts.insert("zero_ref".into(), HostEntry::Ref(Arc::new(|args| Ok(TemplateValue::Int(if args.is_empty() { 9 } else { -1 })))));
  hosts.insert(
    "sum_slice".into(),
    HostEntry::Slice(Arc::new(|args| {
      let sum: i64 = args
        .iter()
        .filter_map(|v| match v {
          TemplateValue::Int(n) => Some(*n),
          _ => None,
        })
        .sum();
      Ok(TemplateValue::Int(sum))
    })),
  );
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts = Arc::new(hosts);

  let spill_list_tpl = compile(&format!("{{[{}].length}}", csv_zeros(40)));
  let spill_call_tpl = compile(&format!("{{sum_slice({})}}", csv_zeros(40)));
  let mut tight_ctx = host_ctx.clone();
  tight_ctx.limits.max_allocations = 39;
  assert!(matches!(render_to_string(&spill_list_tpl, &HashMap::new(), &tight_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 39 }, .. })));
  assert!(matches!(render_to_string(&spill_call_tpl, &HashMap::new(), &tight_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 39 }, .. })));

  // Normal expressions with max_stack <= 32 stay on the zero-allocation 32-slot fast path.
  let fast_tpl = compile("{1 + 2 * 3}");
  let mut tiny_alloc_ctx = RenderContext::new();
  tiny_alloc_ctx.limits.max_allocations = 1;
  assert_eq!(render_to_string(&fast_tpl, &HashMap::new(), &tiny_alloc_ctx).unwrap(), "7");

  let small_list_tpl = compile("{[1, 2, 3].length}");
  let mut small_alloc_ctx = RenderContext::new();
  small_alloc_ctx.limits.max_allocations = 10;
  assert_eq!(render_to_string(&small_list_tpl, &HashMap::new(), &small_alloc_ctx).unwrap(), "3");

  // 5. Empty lists [], zero-arg calls f(), and nested lists/calls accumulating stack depth.
  let nested_ok_tpl =
    compile("{[].length}|{zero_slice()}|{zero_ref()}|{[1, [2, 3, 4], []].length}|{[1, [2, 3, 4], []][1][2]}|{1 + [10, 20, 30][2]}|{sum_slice([1, 2].length, [3, 4, 5].length, zero_slice())}");
  assert_eq!(render_to_string(&nested_ok_tpl, &HashMap::new(), &host_ctx).unwrap(), "0|7|9|3|4|31|12");
}

#[test]
fn bound_expanded_expr_dag_and_bytecode_count() {
  let make_tpl = |exprs: Vec<ExprNode>, ops: Vec<IrOp>| {
    let mut tpl = compile("{0}");
    tpl.exprs = exprs;
    tpl.ops = ops;
    tpl
  };
  let text_op = |expr: ExprId| IrOp::TextExpr { expr, span: SourceSpan::default(), context: cordis_template::EscapeContext::Text };
  let build_binary_dag = |nodes: usize| -> Vec<ExprNode> {
    let mut exprs = Vec::with_capacity(nodes);
    exprs.push(ExprNode::Literal(TemplateValue::Int(1)));
    for i in 1..nodes {
      let prev = ExprId((i - 1) as u32);
      exprs.push(ExprNode::Binary { op: BinOp::Add, left: prev, right: prev });
    }
    exprs
  };

  // 1. 32-node shared binary DAG (topological order): depth=32, peak_stack=33, expanded weight=2^32-1.
  let dag32 = build_binary_dag(32);
  let dag32_tpl = make_tpl(dag32.clone(), vec![text_op(ExprId(31))]);
  let dag32_bytes = dag32_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&dag32_bytes, &VmLimits::default()), Err(TemplateError::Codec(_))));

  // 2. Out-of-order (non-topological) 32-node shared binary DAG exercising the 3-color DFS fallback.
  let remap = |id: ExprId| ExprId((31 - id.0 as usize) as u32);
  let rev_dag32: Vec<ExprNode> = dag32
    .iter()
    .rev()
    .map(|node| match node {
      ExprNode::Binary { op, left, right } => ExprNode::Binary { op: *op, left: remap(*left), right: remap(*right) },
      other => other.clone(),
    })
    .collect();
  let rev_dag32_tpl = make_tpl(rev_dag32, vec![text_op(ExprId(0))]);
  let rev_dag32_bytes = rev_dag32_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&rev_dag32_bytes, &VmLimits::default()), Err(TemplateError::Codec(_))));

  // 3. Unreferenced dead exponential DAG nodes in self.exprs are also rejected.
  let dead_dag_tpl = make_tpl(dag32.clone(), vec![text_op(ExprId(0))]);
  let dead_dag_bytes = dead_dag_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&dead_dag_bytes, &VmLimits::default()), Err(TemplateError::Codec(_))));

  // 4. Repeated ExprId references across ops whose combined expanded weight exceeds MAX_EXPR_NODES.
  // A 10-node binary DAG has expanded weight 2^10 - 1 = 1023 (valid on its own).
  let dag10 = build_binary_dag(10);
  let reps = MAX_EXPR_NODES / 1023 + 1;
  let repeated_ops_tpl = make_tpl(dag10.clone(), vec![text_op(ExprId(9)); reps]);
  let repeated_ops_bytes = repeated_ops_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&repeated_ops_bytes, &VmLimits::default()), Err(TemplateError::Codec(_))));

  // Repeated ExprId references in frontmatter bindings whose combined weight exceeds MAX_EXPR_NODES.
  let mut repeated_fm_tpl = make_tpl(dag10, vec![text_op(ExprId(0))]);
  repeated_fm_tpl.fm_slots = reps as u32;
  repeated_fm_tpl.frontmatter = Some(Frontmatter { imports: Vec::new(), bindings: (0..reps).map(|i| (i as u32, ExprId(9), SourceSpan::default())).collect() });
  let repeated_fm_bytes = repeated_fm_tpl.to_postcard().unwrap();
  assert!(matches!(CompiledTemplate::from_postcard_with_limits(&repeated_fm_bytes, &VmLimits::default()), Err(TemplateError::Codec(_))));

  // 5. Manually constructed 32-node shared binary DAG bypassing from_postcard fails cleanly in ExecProgram::build.
  assert!(matches!(render_to_string(&dag32_tpl, &HashMap::new(), &RenderContext::new()), Err(TemplateError::Codec(_))));

  // 6. Legitimate compiled templates deserialize via from_postcard_with_limits and render identically.
  let src = "---\nconst doubled = count * 2;\nconst label = active ? \"on\" : \"off\";\n---\n<section data-state={label}><h1>{title}</h1><p>{doubled + 1}</p>{#each items as item, idx}<span>{idx}:{item}</span>{/each}</section>";
  let compiled = compile(src);
  let encoded = compiled.to_postcard().unwrap();
  let decoded = CompiledTemplate::from_postcard_with_limits(&encoded, &VmLimits::default()).unwrap();
  let p = props([
    ("title", TemplateValue::String("Cordis".into())),
    ("count", TemplateValue::Int(21)),
    ("active", TemplateValue::Bool(true)),
    ("items", TemplateValue::List(vec![TemplateValue::String("a".into()), TemplateValue::String("b".into())])),
  ]);
  let expected = render_to_string(&compiled, &p, &RenderContext::new()).unwrap();
  let actual = render_to_string(&decoded, &p, &RenderContext::new()).unwrap();
  assert_eq!(actual, expected);
  assert_eq!(actual, "<section data-state=\"on\"><h1>Cordis</h1><p>43</p><span>0:a</span><span>1:b</span></section>");
}

#[test]
fn exec_program_build_enforces_bounded_recursion_depth() {
  use cordis_template::MAX_EXEC_BUILD_DEPTH;

  let make_tpl = |exprs: Vec<ExprNode>, ops: Vec<IrOp>| {
    let mut tpl = compile("{0}");
    tpl.exprs = exprs;
    tpl.ops = ops;
    tpl
  };
  let text_op = |expr: ExprId| IrOp::TextExpr { expr, span: SourceSpan::default(), context: cordis_template::EscapeContext::Text };

  // 1. Exact boundary: MAX_EXEC_BUILD_DEPTH - 1 unary Not nodes over Literal (total depth == MAX_EXEC_BUILD_DEPTH) succeeds
  let mut exprs_ok = Vec::with_capacity(MAX_EXEC_BUILD_DEPTH);
  exprs_ok.push(ExprNode::Literal(TemplateValue::Bool(true)));
  for i in 0..MAX_EXEC_BUILD_DEPTH - 1 {
    exprs_ok.push(ExprNode::Not(ExprId(i as u32)));
  }
  let tpl_ok = make_tpl(exprs_ok, vec![text_op(ExprId((MAX_EXEC_BUILD_DEPTH - 1) as u32))]);
  let mut ok_ctx = RenderContext::new();
  ok_ctx.limits.max_depth = MAX_EXEC_BUILD_DEPTH;
  let expected_bool = if (MAX_EXEC_BUILD_DEPTH - 1).is_multiple_of(2) { "true" } else { "false" };
  assert_eq!(render_to_string(&tpl_ok, &HashMap::new(), &ok_ctx).unwrap(), expected_bool);

  // 2. Exceeding boundary by 1 (MAX_EXEC_BUILD_DEPTH unary Not nodes over Literal -> depth MAX_EXEC_BUILD_DEPTH + 1) returns DepthExceeded
  let mut exprs_deep = Vec::with_capacity(MAX_EXEC_BUILD_DEPTH + 1);
  exprs_deep.push(ExprNode::Literal(TemplateValue::Bool(true)));
  for i in 0..MAX_EXEC_BUILD_DEPTH {
    exprs_deep.push(ExprNode::Not(ExprId(i as u32)));
  }
  let tpl_deep = make_tpl(exprs_deep, vec![text_op(ExprId(MAX_EXEC_BUILD_DEPTH as u32))]);
  match render_to_string(&tpl_deep, &HashMap::new(), &ok_ctx) {
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) => assert_eq!(limit, MAX_EXEC_BUILD_DEPTH),
    other => panic!("expected DepthExceeded({MAX_EXEC_BUILD_DEPTH}), got {other:?}"),
  }

  // 3. Cyclic ExprNode graph returns DepthExceeded cleanly without stack overflow
  let tpl_cycle = make_tpl(vec![ExprNode::Not(ExprId(0))], vec![text_op(ExprId(0))]);
  match render_to_string(&tpl_cycle, &HashMap::new(), &RenderContext::new()) {
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) => assert_eq!(limit, MAX_EXEC_BUILD_DEPTH),
    other => panic!("expected DepthExceeded({MAX_EXEC_BUILD_DEPTH}) for cycle, got {other:?}"),
  }

  // 4. Deeply nested IrOp::Conditional blocks exceeding MAX_EXEC_BUILD_DEPTH return DepthExceeded
  let mut ops = vec![IrOp::StaticHtml("ok".into())];
  for _ in 0..=MAX_EXEC_BUILD_DEPTH {
    ops = vec![IrOp::Conditional { branches: vec![(ExprId(0), SourceSpan::default(), ops)], else_ops: Vec::new() }];
  }
  let tpl_nested_ops = make_tpl(vec![ExprNode::Literal(TemplateValue::Bool(true))], ops);
  match render_to_string(&tpl_nested_ops, &HashMap::new(), &RenderContext::new()) {
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) => assert_eq!(limit, MAX_EXEC_BUILD_DEPTH),
    other => panic!("expected DepthExceeded({MAX_EXEC_BUILD_DEPTH}) for nested blocks, got {other:?}"),
  }
}

#[tokio::test]
async fn inline_style_attr_strict_css_sanitization_blocks_xss_exfil_and_bypasses() {
  let ctx = RenderContext::new();

  // Safe static inline styles are preserved
  for (tpl, expected) in [
    (r#"<div style="color: red; font-size: 14px; background-color: #fff"></div>"#, r#"<div style="color: red; font-size: 14px; background-color: #fff"></div>"#),
    (r#"<div style="font-family: 'Inter', sans-serif; margin: 0 auto"></div>"#, r#"<div style="font-family: &#39;Inter&#39;, sans-serif; margin: 0 auto"></div>"#),
    (r#"<div style="background: linear-gradient(90deg, red, blue); --gap: 8px"></div>"#, r#"<div style="background: linear-gradient(90deg, red, blue); --gap: 8px"></div>"#),
    (r#"<div style=""></div>"#, r#"<div style=""></div>"#),
  ] {
    assert_eq!(render_all_modes(&compile(tpl), &HashMap::new(), &ctx).await, expected, "safe static style mismatch for {tpl}");
  }

  // Safe dynamic single-expr and multipart inline styles are preserved; null renders empty style=""
  let safe_dyn = "display: flex; gap: 8px; color: rgb(10, 20, 30)";
  assert_eq!(render_all_modes(&compile("<div style={s}></div>"), &props([("s", safe_dyn.into())]), &ctx).await, format!(r#"<div style="{safe_dyn}"></div>"#));
  assert_eq!(render_all_modes(&compile("<div style={s}></div>"), &props([("s", TemplateValue::Null)]), &ctx).await, r#"<div style=""></div>"#);
  assert_eq!(render_all_modes(&compile(r#"<div style="color: {c}; margin: 0"></div>"#), &props([("c", "rebeccapurple".into())]), &ctx).await, r#"<div style="color: rebeccapurple; margin: 0"></div>"#);

  // Dangerous CSS payloads (XSS, data exfiltration, obfuscation, tag breakout) must be neutralized to empty style=""
  let dangerous_payloads = [
    "width: expression(alert(1))", "behavior: url(evil.htc)", "-moz-binding: url(evil.xml#xss)", "color: javascript:alert(1)", "color: vbscript:msgbox(1)",
    "background: url(https://evil.com/leak?c=1)", "BACKGROUND: URL(https://evil.com/leak)", "background-image: image-set(url(x.png) 1x)", "background-image: -webkit-image-set('x.png' 1x)",
    "@import 'https://evil.com/a.css'", "@charset 'utf-7';", "background: data:image/svg+xml,<svg/>", r"background: \75 rl(https://evil.com)", r"width: \65 xpression(1)",
    "background: u/**/rl(https://evil.com)", "width: ex/*x*/pression(1)", "color: red; /* unclosed comment", "color: red\0", "color: red</style><script>alert(1)</script>",
  ];

  let dyn_tpl = compile("<div style={s}></div>");
  let upper_dyn_tpl = compile("<div STYLE={s}></div>");
  for payload in dangerous_payloads {
    assert_eq!(render_all_modes(&dyn_tpl, &props([("s", payload.into())]), &ctx).await, r#"<div style=""></div>"#, "dynamic style should neutralize `{payload}`");
    assert_eq!(render_all_modes(&upper_dyn_tpl, &props([("s", payload.into())]), &ctx).await, r#"<div STYLE=""></div>"#, "uppercase STYLE should neutralize `{payload}`");
    let static_src = format!(r#"<div style="{payload}"></div>"#);
    assert_eq!(render_all_modes(&compile(&static_src), &HashMap::new(), &ctx).await, r#"<div style=""></div>"#, "static style should neutralize `{payload}`");
  }

  // HTML entity obfuscation in static style attribute and unquoted style attribute
  assert_eq!(render_all_modes(&compile(r#"<div style="background: &#117;rl(https://evil.com)"></div>"#), &HashMap::new(), &ctx).await, r#"<div style=""></div>"#);
  assert_eq!(render_all_modes(&compile("<div style=background:url(https://evil.com)></div>"), &HashMap::new(), &ctx).await, r#"<div style=""></div>"#);

  // Split dynamic interpolation smuggling `url(...)` or `expression(...)` across static+dynamic segments
  assert_eq!(render_all_modes(&compile(r#"<div style="background: u{x}l(https://evil.com)"></div>"#), &props([("x", "r".into())]), &ctx).await, r#"<div style=""></div>"#);
  assert_eq!(render_all_modes(&compile(r#"<div style="color: {c}"></div>"#), &props([("c", "red; background: url(https://evil.com)".into())]), &ctx).await, r#"<div style=""></div>"#);
}

#[tokio::test]
async fn iso29119_inline_map_and_slot_spill_boundary_values() {
  use std::fmt::Write;

  // 1. Component props InlineMap<_, _, 8> boundaries: 7, 8, 9
  for n in [7usize, 8, 9] {
    let mut comp_src = String::new();
    let mut call_attrs = String::new();
    let mut expected = String::new();
    for i in 0..n {
      let _ = write!(comp_src, "{{p{i}}}-");
      let _ = write!(call_attrs, " p{i}=\"v{i}\"");
      let _ = write!(expected, "v{i}-");
    }
    let name = format!("Props{n}");
    let cctx = ctx_with_components([(name.as_str(), comp_src.as_str())]);
    let page = compile(&format!("<{name}{call_attrs} />"));
    assert_eq!(render_all_modes(&page, &HashMap::new(), &cctx).await, expected, "props boundary N={n}");
  }

  // 2. Component named slots InlineMap<_, _, 4> boundaries: 3, 4, 5
  for n in [3usize, 4, 5] {
    let mut comp_src = String::new();
    let mut call_children = String::new();
    let mut expected = String::new();
    for i in 0..n {
      let _ = write!(comp_src, "<slot name=\"s{i}\" />|");
      let _ = write!(call_children, "<span slot=\"s{i}\">c{i}</span>");
      let _ = write!(expected, "<span>c{i}</span>|");
    }
    let name = format!("Slots{n}");
    let cctx = ctx_with_components([(name.as_str(), comp_src.as_str())]);
    let page = compile(&format!("<{name}>{call_children}</{name}>"));
    assert_eq!(render_all_modes(&page, &HashMap::new(), &cctx).await, expected, "named slots boundary N={n}");
  }

  // 3. LocalSlots (frontmatter bindings, inline cap 4) & SlotTable (inline caps 4 and 16) boundaries: 3, 4, 5, 15, 16, 17
  let base_ctx = RenderContext::new();
  for n in [3usize, 4, 5, 15, 16, 17] {
    let mut fm = String::from("---\n");
    let mut body = String::new();
    let mut expected = String::new();
    for i in 0..n {
      let _ = writeln!(fm, "const v{i} = {i};");
      let _ = write!(body, "{{v{i}}},");
      let _ = write!(expected, "{i},");
    }
    fm.push_str("---\n");
    let tpl = compile(&format!("{fm}{body}{{#each xs as item}}[{{item}}]{{/each}}"));
    let p = props([("xs", TemplateValue::List(vec!["a".into(), "b".into()]))]);
    assert_eq!(render_all_modes(&tpl, &p, &base_ctx).await, format!("{expected}[a][b]"), "slot table boundary N={n}");
  }

  // 4. HostEntry::Ref args (inline cap 8) boundaries: 7, 8, 9
  let mut hosts = HostRegistry::new();
  hosts.insert(
    "sum_all".into(),
    HostEntry::Ref(Arc::new(|args| {
      let mut total = 0i64;
      for a in args {
        if let TemplateValue::Int(n) = a {
          total += *n;
        }
      }
      Ok(TemplateValue::Int(total))
    })),
  );
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts = Arc::new(hosts);
  for n in [7usize, 8, 9] {
    let args_str = (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    let tpl = compile(&format!("{{sum_all({args_str})}}"));
    let expected = (n * (n + 1) / 2).to_string();
    assert_eq!(render_all_modes(&tpl, &HashMap::new(), &host_ctx).await, expected, "host ref args boundary N={n}");
  }

  // 5. eval_expr_prog stack spill (inline cap 32) boundaries: 31, 32, 33
  for n in [31usize, 32, 33] {
    let items_str = (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    let tpl = compile(&format!("{{[{items_str}].length}}"));
    assert_eq!(render_all_modes(&tpl, &HashMap::new(), &base_ctx).await, n.to_string(), "expr stack spill boundary N={n}");
  }
}

#[test]
fn compile_time_enforces_expr_nodes_stack_and_exec_depth_limits() {
  use cordis_template::{MAX_EXEC_BUILD_DEPTH, MAX_EXPR_NODES, MAX_EXPR_STACK};

  // 1. Template exceeding MAX_EXPR_NODES (65,536) under 1 MiB source limit is rejected at compile time
  let many_interps = "{1}".repeat(MAX_EXPR_NODES + 1);
  let err = TemplateCompiler::new().compile(&many_interps).expect_err("expected MAX_EXPR_NODES compile error");
  assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error, got {err:?}");
  assert!(err.to_string().contains("maximum"), "unexpected error message: {err}");

  // Single expression exceeding MAX_EXPR_NODES with shallow depth (4) & low stack (< 130)
  let leaf = format!("[{}]", (0..32).map(|_| "1").collect::<Vec<_>>().join(","));
  let mid = format!("[{}]", (0..32).map(|_| leaf.as_str()).collect::<Vec<_>>().join(","));
  let big_expr = format!("[{}]", (0..65).map(|_| mid.as_str()).collect::<Vec<_>>().join(","));
  let expr_err = cordis_template::compile_expression(&big_expr, SourceSpan::default(), &VmLimits::default()).expect_err("compile_expression must enforce MAX_EXPR_NODES");
  assert!(matches!(expr_err, TemplateError::Parse { .. }), "expected Parse error, got {expr_err:?}");

  // 2. Expression exceeding MAX_EXPR_STACK (2,048) with shallow depth (18 < 64) & low node count (~2,200) is rejected at compile time
  let prefix = format!("[{},", (0..127).map(|_| "1").collect::<Vec<_>>().join(","));
  let mut deep_stack = String::from("1");
  for _ in 0..17 {
    deep_stack = format!("{prefix}{deep_stack}]");
  }
  let err = TemplateCompiler::new().compile(&format!("{{{deep_stack}}}")).expect_err("expected MAX_EXPR_STACK compile error");
  assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error, got {err:?}");
  assert!(err.to_string().contains(&MAX_EXPR_STACK.to_string()), "unexpected error message: {err}");

  let expr_stack_err = cordis_template::compile_expression(&deep_stack, SourceSpan::default(), &VmLimits::default()).expect_err("compile_expression must enforce MAX_EXPR_STACK");
  assert!(matches!(expr_stack_err, TemplateError::Parse { .. }), "expected Parse error, got {expr_stack_err:?}");

  // 3. Expression depth exceeding MAX_EXEC_BUILD_DEPTH (64) is rejected even when VmLimits::max_depth is higher
  let mut high_depth = TemplateCompiler::new();
  high_depth.limits.max_depth = 500;
  let deep_parens = format!("{}1{}", "(".repeat(MAX_EXEC_BUILD_DEPTH + 10), ")".repeat(MAX_EXEC_BUILD_DEPTH + 10));
  let err = high_depth.compile(&format!("{{{deep_parens}}}")).expect_err("expected MAX_EXEC_BUILD_DEPTH compile error");
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. } if limit == MAX_EXEC_BUILD_DEPTH), "expected DepthExceeded({MAX_EXEC_BUILD_DEPTH}), got {err:?}");

  // 4. Valid template near the limits compiles, round-trips through postcard, and renders cleanly
  let ok_list = (0..120).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
  let ok_tpl = TemplateCompiler::new().compile(&format!("{{[{ok_list}].length}}")).expect("120-element list should compile");
  let bytes = ok_tpl.to_postcard().expect("postcard encode");
  let decoded = CompiledTemplate::from_postcard(&bytes).expect("postcard decode must succeed for any compiled template");
  assert_eq!(render_to_string(&decoded, &HashMap::new(), &RenderContext::new()).unwrap(), "120");
}

#[test]
fn loop_components_multi_slot_nested_recursive_dup_props_and_service_parity() {
  use cordis_template::TemplateService;

  let items: Vec<TemplateValue> = (0..12)
    .map(|i| {
      TemplateValue::Map(map([
        ("title", TemplateValue::String(format!("T{i}"))),
        ("tier", TemplateValue::String(if i % 2 == 0 { "pro" } else { "std" }.into())),
        ("body", TemplateValue::String(format!("B{i}"))),
      ]))
    })
    .collect();
  let p = props([("items", TemplateValue::List(items))]);

  // 1. 6-slot component (>4 heap spill) + nested child + prop_schema default + duplicate prop + "props"-key shadowing
  let badge_src = "<em>{props.label}:{props.extra}</em>";
  let card_src = concat!(
    "<article data-t={props.tier}><h3>{props.title}</h3>", "<Badge label={props.tier} />", "<i data-s1><slot name=\"s1\" /></i><i data-s2><slot name=\"s2\" /></i>",
    "<i data-s3><slot name=\"s3\" /></i><i data-s4><slot name=\"s4\" /></i>", "<i data-s5><slot name=\"s5\" /></i><main><slot /></main></article>",
  );
  let dup_src = "<span>{props.k}:{props.x}</span>";
  let shadow_src = "<b>{props.title}</b>";
  let page_body = concat!(
    "{#each items as it, idx}", "<Card title={it.title} tier={it.tier}>", "<u slot=\"s1\">1:{idx}</u><u slot=\"s2\">2</u><u slot=\"s3\">3</u><u slot=\"s4\">4</u><u slot=\"s5\">5</u>",
    "<p>{it.body}</p>", "</Card>", "<Dup k=\"first\" x=\"1\" k=\"last\" />", "<Shadow props={it} />", "{/each}",
  );

  // Render via RenderContext (comp_cache path)
  let mut ctx = ctx_with_components([("Card", card_src), ("Dup", dup_src), ("Shadow", shadow_src)]);
  let mut badge_schema = cordis_template::PropSchema::new();
  badge_schema.insert("label".into(), Some(TemplateValue::String("def".into())));
  badge_schema.insert("extra".into(), Some(TemplateValue::String("ok".into())));
  let badge_tpl = TemplateCompiler::new().compile_with_props(badge_src, badge_schema).unwrap();
  Arc::make_mut(&mut ctx.components).insert("Badge".into(), Arc::new(badge_tpl));
  ctx.limits = VmLimits { max_fuel: 500_000, max_depth: 64, max_loop_iterations: 1_000, max_allocations: 2 * 1024 * 1024 };
  let tpl = compile(page_body);
  let direct_html = render_to_string(&tpl, &p, &ctx).unwrap();
  assert!(direct_html.contains("<em>pro:ok</em>"));
  assert!(direct_html.contains("<span>last:1</span>"));
  assert!(direct_html.contains("<b>T0</b>"));
  assert!(direct_html.contains("<i data-s5><u>5</u></i>"));

  // Render via TemplateService (recursive ResolvedPlan path, with explicit extra prop)
  let svc_badge_src = "---\nconst extra = props.extra || \"ok\";\n---\n<em>{props.label}:{extra}</em>";
  let cfg = cordis_template::TemplateConfig { limits: ctx.limits, ..Default::default() };
  let svc = TemplateService::with_config(cfg);
  svc.register_template("components/badge.cordis", svc_badge_src).unwrap();
  svc.register_template("components/card.cordis", &format!("---\nimport Badge from \"./badge.cordis\"\n---\n{card_src}")).unwrap();
  svc.register_template("components/dup.cordis", dup_src).unwrap();
  svc.register_template("components/shadow.cordis", shadow_src).unwrap();
  svc
    .register_template(
      "pages/index.cordis",
      &format!("---\nimport Card from \"../components/card.cordis\"\nimport Dup from \"../components/dup.cordis\"\nimport Shadow from \"../components/shadow.cordis\"\n---\n{page_body}"),
    )
    .unwrap();
  let svc_html = svc.render("pages/index.cordis", &p).unwrap().html;
  assert_eq!(direct_html, svc_html);

  // 2. Recursive component with base case inside loop (plan cycle safety)
  let rec_src = "{#if props.n > 0}({props.n}<Rec n={props.n - 1} />){:else}0{/if}";
  let rec_page = "{#each xs as x}<Rec n={x} />{/each}";
  let rec_props = props([("xs", TemplateValue::List(vec![TemplateValue::Int(2), TemplateValue::Int(1)]))]);
  let rec_ctx = ctx_with_components([("Rec", rec_src)]);
  let rec_direct = render_to_string(&compile(rec_page), &rec_props, &rec_ctx).unwrap();
  assert_eq!(rec_direct, "(2(10))(10)");

  let rec_svc = TemplateService::new();
  rec_svc.register_template("components/rec.cordis", &format!("---\nimport Rec from \"./rec.cordis\"\n---\n{rec_src}")).unwrap();
  rec_svc.register_template("pages/rec.cordis", &format!("---\nimport Rec from \"../components/rec.cordis\"\n---\n{rec_page}")).unwrap();
  assert_eq!(rec_svc.render("pages/rec.cordis", &rec_props).unwrap().html, rec_direct);
}

#[test]
fn vm_allocation_budget_enforced_for_fastval_str_and_makelist() {
  // 1. FastVal::Str materialization in frontmatter charges allocation budget
  let long_str = "x".repeat(512);
  let tpl = compile(&format!("---\nconst s = \"{long_str}\";\n---\n{{s}}"));
  let mut ctx = RenderContext::new();
  ctx.limits = VmLimits { max_allocations: 128, ..VmLimits::default() };
  let err = render_to_string(&tpl, &HashMap::new(), &ctx).expect_err("frontmatter string should exceed tight alloc budget");
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. }), "expected AllocationLimitExceeded, got {err:?}");

  // 2. MakeList charges allocation budget before allocating Vec
  let list_src = format!("{{[{}].length}}", (0..40).map(|i| i.to_string()).collect::<Vec<_>>().join(", "));
  let list_tpl = compile(&list_src);
  let mut list_ctx = RenderContext::new();
  list_ctx.limits = VmLimits { max_allocations: 16, ..VmLimits::default() };
  let err = render_to_string(&list_tpl, &HashMap::new(), &list_ctx).expect_err("MakeList should exceed tight alloc budget");
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. }), "expected AllocationLimitExceeded, got {err:?}");
}

#[test]
fn vm_value_conversions_and_preallocations_enforce_allocation_budget() {
  // 1. Frontmatter string literal conversion (FastVal::Str -> into_long_cow) charges allocation budget
  let big_lit = "x".repeat(256);
  let fm_tpl = compile(&format!("---\nconst s = \"{big_lit}\";\n---\n{{s}}"));
  let mut tight = RenderContext::new();
  tight.limits = VmLimits { max_allocations: 100, ..VmLimits::default() };
  let err = render_to_string(&fm_tpl, &HashMap::new(), &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 100 }, .. }), "frontmatter str literal must charge budget, got {err:?}");

  // 2. Component prop string literal conversion (into_cow_budgeted) charges allocation budget
  let mut comp_ctx = ctx_with_components([("Echo", "{props.msg}")]);
  comp_ctx.limits = VmLimits { max_allocations: 100, ..VmLimits::default() };
  let prop_tpl = compile(&format!(r#"<Echo msg={{true ? "{big_lit}" : ""}} />"#));
  let err = render_to_string(&prop_tpl, &HashMap::new(), &comp_ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 100 }, .. }), "component prop str conversion must charge budget, got {err:?}");

  // 3. MakeList pre-allocation budget check before Vec::with_capacity
  let list_items = (0..64).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
  let list_tpl = compile(&format!("{{[{list_items}].length}}"));
  let mut list_ctx = RenderContext::new();
  list_ctx.limits = VmLimits { max_allocations: 32, ..VmLimits::default() };
  let err = render_to_string(&list_tpl, &HashMap::new(), &list_ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 32 }, .. }), "MakeList must charge pre-allocation budget, got {err:?}");

  // 4. Host call Slice/Ref multi-arg pre-allocation check
  let mut hosts = HostRegistry::new();
  hosts.insert("cnt_slice".into(), HostEntry::Slice(Arc::new(|args| Ok(TemplateValue::Int(args.len() as i64)))));
  hosts.insert("cnt_ref".into(), HostEntry::Ref(Arc::new(|args| Ok(TemplateValue::Int(args.len() as i64)))));
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts = Arc::new(hosts);
  host_ctx.limits = VmLimits { max_allocations: 16, ..VmLimits::default() };
  let args_20 = (0..20).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
  for fn_name in ["cnt_slice", "cnt_ref"] {
    let tpl = compile(&format!("{{{fn_name}({args_20})}}"));
    let err = render_to_string(&tpl, &HashMap::new(), &host_ctx).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 16 }, .. }), "{fn_name} must charge arg buffer budget, got {err:?}");
  }

  // 5. Multi-slot SlotScope heap allocation charges budget
  let mut slot_ctx = ctx_with_components([("Box", r#"<slot name="a"/><slot name="b"/>"#)]);
  slot_ctx.limits = VmLimits { max_allocations: 16, ..VmLimits::default() };
  let slot_tpl = compile(r#"<Box><span slot="a">1</span><span slot="b">2</span></Box>"#);
  let err = render_to_string(&slot_tpl, &HashMap::new(), &slot_ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 16 }, .. }), "multi-slot SlotScope must charge budget, got {err:?}");
}

#[test]
fn compiler_enforces_expr_node_and_stack_limits_and_linear_scopes() {
  use std::fmt::Write as _;
  let compiler = TemplateCompiler::new();

  // 1. MAX_EXPR_STACK (2,048) rejected at compile time on small (< 1 MiB) input
  let wide_list = format!("{{[{}]}}", (0..2050).map(|_| "0").collect::<Vec<_>>().join(","));
  assert!(wide_list.len() < 16 * 1024);
  let err = compiler.compile(&wide_list).unwrap_err();
  assert!(matches!(err, TemplateError::Parse { .. }), "expected parse error for > MAX_EXPR_STACK list, got {err:?}");

  // 2. MAX_EXPR_NODES (65,536) rejected at compile time on < 1 MiB input
  let mut many_exprs = String::with_capacity(200_000);
  for _ in 0..65_540 {
    many_exprs.push_str("{0}");
  }
  assert!(many_exprs.len() < 512 * 1024);
  let err = compiler.compile(&many_exprs).unwrap_err();
  assert!(matches!(err, TemplateError::Parse { .. }), "expected parse error for > MAX_EXPR_NODES template, got {err:?}");

  // 3. Large frontmatter scope (500 bindings) compiles in O(N), round-trips postcard, and evaluates accurately
  let mut fm = String::from("---\nconst v0 = 1;\n");
  for i in 1..500 {
    let _ = writeln!(fm, "const v{i} = v{} + 1;", i - 1);
  }
  fm.push_str("---\n{v499}");
  let tpl = compiler.compile(&fm).unwrap();
  let decoded = CompiledTemplate::from_postcard(&tpl.to_postcard().unwrap()).unwrap();
  assert_eq!(render_to_string(&decoded, &HashMap::new(), &RenderContext::new()).unwrap(), "500");
}

#[test]
fn buffered_render_to_string_enforces_max_output_bytes() {
  let tpl = compile("<p>{msg}</p>");
  let mut ctx = RenderContext::new();
  ctx.options.max_output_bytes = Some(16);

  let ok = render_to_string(&tpl, &props([("msg", "hello".into())]), &ctx).unwrap();
  assert_eq!(ok, "<p>hello</p>");

  let err = render_to_string(&tpl, &props([("msg", "0123456789abcdef".into())]), &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected max_output_bytes error, got {err:?}");
}

#[test]
fn render_to_string_async_single_slot_timeout_outside_tokio_runtime_does_not_panic() {
  struct YieldOnce(bool);
  impl std::future::Future for YieldOnce {
    type Output = Result<String, TemplateError>;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      if !self.0 {
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
      } else {
        Poll::Ready(Ok("<span>resolved</span>".to_owned()))
      }
    }
  }

  assert!(tokio::runtime::Handle::try_current().is_err(), "test must execute outside a Tokio runtime");
  let opts =
    cordis_ssr::RenderOptions { boundary_timeout: Some(std::time::Duration::from_millis(50)), render_timeout: Some(std::time::Duration::from_millis(100)), ..cordis_ssr::RenderOptions::default() };
  let ctx = RenderContext::new().with_options(opts).with_async_slot("s", || YieldOnce(false));
  let tpl = compile("<div><slot name=\"s\" /></div>");
  let empty_props = HashMap::new();

  let mut fut = std::pin::pin!(render_to_string_async(&tpl, &empty_props, &ctx));
  let mut cx = Context::from_waker(Waker::noop());
  let mut result = None;
  for _ in 0..16 {
    if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
      result = Some(out);
      break;
    }
  }
  assert_eq!(result.expect("future should complete without a Tokio runtime").unwrap(), "<div><span>resolved</span></div>");
}

#[tokio::test(start_paused = true)]
async fn render_to_string_async_single_slot_failure_and_timeout_emit_default_fallback() {
  let no_fb_tpl = compile("<main><slot name=\"s\" /></main>");
  let empty_fb_tpl = compile("<main><slot name=\"s\"></slot></main>");
  let inline_fb_tpl = compile("<main><slot name=\"s\"><em>local</em></slot></main>");
  let expected_default = format!("<main>{}</main>", cordis_ssr::FALLBACK);

  // 1. Single-slot error without inline fallback emits cordis_ssr::FALLBACK
  let fail_ctx = RenderContext::new().with_async_slot("s", || async { Err(TemplateError::Render("slot failed".into())) });
  assert_eq!(render_to_string_async(&no_fb_tpl, &HashMap::new(), &fail_ctx).await.unwrap(), expected_default);
  assert_eq!(render_to_string_async(&empty_fb_tpl, &HashMap::new(), &fail_ctx).await.unwrap(), expected_default);
  assert_eq!(render_to_string_async(&inline_fb_tpl, &HashMap::new(), &fail_ctx).await.unwrap(), "<main><em>local</em></main>");

  // 2. Single-slot timeout without inline fallback emits cordis_ssr::FALLBACK
  let timeout_opts = cordis_ssr::RenderOptions { boundary_timeout: Some(std::time::Duration::from_millis(50)), ..cordis_ssr::RenderOptions::default() };
  let timeout_ctx = RenderContext::new().with_options(timeout_opts).with_async_slot("s", std::future::pending::<Result<String, TemplateError>>);
  assert_eq!(render_to_string_async(&no_fb_tpl, &HashMap::new(), &timeout_ctx).await.unwrap(), expected_default);
  assert_eq!(render_to_string_async(&empty_fb_tpl, &HashMap::new(), &timeout_ctx).await.unwrap(), expected_default);
  assert_eq!(render_to_string_async(&inline_fb_tpl, &HashMap::new(), &timeout_ctx).await.unwrap(), "<main><em>local</em></main>");
}

#[test]
fn srcset_and_url_fast_path_fallback_matches_visit_sanitized() {
  let srcset_tpl = compile("<img srcset={s} />");
  let url_tpl = compile("<a href={u}>x</a>");
  let ctx = RenderContext::new();

  let ref_srcset = |val: &str| {
    let mut out = String::new();
    let _ = cordis_ssr::visit_sanitized_srcset_attr::<std::convert::Infallible>(val, |seg| {
      cordis_ssr::write_escaped_attr(seg, &mut out);
      Ok(())
    });
    format!(r#"<img srcset="{out}" />"#)
  };
  let ref_url = |val: &str| {
    let mut out = String::new();
    let _ = cordis_ssr::visit_sanitized_url_attr::<std::convert::Infallible>(val, |seg| {
      cordis_ssr::write_escaped_attr(seg, &mut out);
      Ok(())
    });
    format!(r#"<a href="{out}">x</a>"#)
  };

  // Comma immediately after an https:// URL must fall back to visit_sanitized so subsequent unsafe candidates are sanitized.
  for payload in [
    "https://a.com/1.png, javascript:evil", "https://a.com/1.png, javascript:alert(1)", "https://a.com/1.png, //evil.com/x.png", "https://a.com/1.png, data:text/html,x",
    "https://a.com/1.png,,, javascript:evil", "https://a.com/1.png\x7f 1x, javascript:evil 2x", "https://a.com/1.png\x00 1x, javascript:evil 2x",
    "https://res.cloudinary.com/demo/w_300,c_scale/a.jpg 300w, data:text/html,<svg/> 600w",
  ] {
    let rendered = render_to_string(&srcset_tpl, &props([("s", payload.into())]), &ctx).unwrap();
    assert!(!rendered.contains("javascript:"), "srcset leaked javascript: for {payload:?}: {rendered}");
    assert!(!rendered.contains("data:text/html"), "srcset leaked data: for {payload:?}: {rendered}");
    assert!(!rendered.contains("//evil.com"), "srcset leaked protocol-relative URL for {payload:?}: {rendered}");
    assert_eq!(rendered, ref_srcset(payload), "srcset mismatch vs visit_sanitized for {payload:?}");
  }

  // Comma-containing URLs without whitespace (WHATWG single-URL candidate) and control-char URLs must match visit_sanitized identically.
  for payload in ["https://a.com/1.png,javascript:alert(1)", "https://a.com/1.png 1x, https://a.com/2.png 2x", "http://a.com/1.png?a=1&b=2 1x, https://a.com/2.png'x 2x"] {
    let rendered = render_to_string(&srcset_tpl, &props([("s", payload.into())]), &ctx).unwrap();
    assert_eq!(rendered, ref_srcset(payload), "srcset parity mismatch for {payload:?}");
  }

  for url in ["https://a.com/ok", "http://a.com/ok?a=1&b='2'", "https://a.com/trail ", "https://a.com/ctrl\x00\x0b\x7f", " \x00https://a.com/lead", " \x00javascript:alert(1)", "javascript:alert(1)"] {
    let rendered = render_to_string(&url_tpl, &props([("u", url.into())]), &ctx).unwrap();
    assert_eq!(rendered, ref_url(url), "url parity mismatch for {url:?}");
  }
}

#[tokio::test]
async fn sanitized_attr_fast_path_parity_and_srcset_bypass_regression() {
  let ctx = RenderContext::new();
  let ref_srcset = |val: &str| {
    let mut out = String::new();
    let _ = cordis_ssr::visit_sanitized_srcset_attr::<std::convert::Infallible>(val, |seg| {
      cordis_ssr::write_escaped_attr(seg, &mut out);
      Ok(())
    });
    out
  };
  let ref_url = |val: &str| {
    let mut out = String::new();
    let _ = cordis_ssr::visit_sanitized_url_attr::<std::convert::Infallible>(val, |seg| {
      cordis_ssr::write_escaped_attr(seg, &mut out);
      Ok(())
    });
    out
  };

  let srcset_tpl = compile("<img srcset={v} />");
  let imagesrcset_tpl = compile("<link rel=\"preload\" as=\"image\" imagesrcset={v} />");

  // Cases where a second candidate is javascript: (no whitespace before comma, no whitespace after comma, or control chars)
  // must never emit `javascript:` and must match visit_sanitized_srcset_attr identically.
  let blocked_js_srcsets = [
    "https://a.com/1.png, javascript:alert(1)", "https://a.com/1.png, javascript:evil", "http://a.com/1.png, javascript:evil", "https://a.com/1.png 1x,javascript:alert(1)",
    "https://a.com/1.png 1x,javascript:evil", "https://a.com/1.png\x00, javascript:evil", "https://a.com/1.png\x1f, javascript:evil", "https://a.com/1.png\x7f, javascript:evil",
    "https://a.com/1.png 1x\x00, javascript:evil", "https://a.com/1.png 1x\x1f, javascript:evil", "https://a.com/1.png 1x\x7f, javascript:evil", "https://a.com/1.png 1x, \x00javascript:alert(1)",
    "https://a.com/1.png 1x, \x1fjavascript:evil",
  ];
  for val in blocked_js_srcsets {
    let expected = ref_srcset(val);
    assert!(!expected.contains("javascript:"), "reference sanitizer unexpectedly kept javascript: for {val:?}: {expected:?}");
    let p = props([("v", val.into())]);
    let img = render_all_modes(&srcset_tpl, &p, &ctx).await;
    assert_eq!(img, format!("<img srcset=\"{expected}\" />"), "srcset mismatch for {val:?}");
    assert!(!img.contains("javascript:"), "srcset leaked javascript: for {val:?}: {img}");
    let link = render_all_modes(&imagesrcset_tpl, &p, &ctx).await;
    assert_eq!(link, format!("<link rel=\"preload\" as=\"image\" imagesrcset=\"{expected}\" />"), "imagesrcset mismatch for {val:?}");
    assert!(!link.contains("javascript:"), "imagesrcset leaked javascript: for {val:?}: {link}");
  }

  // Parity with visit_sanitized_srcset_attr on comma-in-URL without whitespace, control chars, and normal http/https srcsets.
  let parity_srcsets = [
    "https://a.com/1.png,javascript:alert(1)", "https://a.com/1.png,2.png 1x, https://b.com/3.png 2x", "https://a.com/1.png\x00 1x", "https://a.com/1.png\x1f 1x", "https://a.com/1.png\x7f 1x",
    "https://a.com/1.png 1x\x00", "https://a.com/1.png 1x\x1f", "https://a.com/1.png 1x\x7f", "https://a.com/1.png 1x, \x00 2x", "https://a.com/1.png?a=1&b=2 1x, http://b.com/2.png?c=3&d=4 2x",
    "https://a.com/1.png 1x, https://b.com/2.png 2x",
  ];
  for val in parity_srcsets {
    let expected = ref_srcset(val);
    let p = props([("v", val.into())]);
    assert_eq!(render_all_modes(&srcset_tpl, &p, &ctx).await, format!("<img srcset=\"{expected}\" />"), "srcset parity mismatch for {val:?}");
  }

  // SanitizedAttrKind::Url (href & src) parity with visit_sanitized_url_attr across control chars, whitespace, and special chars.
  let href_tpl = compile("<a href={v}>x</a>");
  let src_tpl = compile("<img src={v} />");
  let url_cases = [
    "https://example.com/a\x00b", "http://example.com/a\x1fb", "https://example.com/a\x7fb", "https://example.com/a\tb\nc\rd", "http://example.com/path with spaces", "https://example.com/trailing ",
    "https://example.com/trailing\t", "http://example.com/?a=1&b=\"<'>\"", "https://example.com/ok?x=1&y=2", " \x00https://example.com/leading", " \x1fjavascript:alert(1)",
  ];
  for val in url_cases {
    let expected = ref_url(val);
    let p = props([("v", val.into())]);
    assert_eq!(render_all_modes(&href_tpl, &p, &ctx).await, format!("<a href=\"{expected}\">x</a>"), "href parity mismatch for {val:?}");
    assert_eq!(render_all_modes(&src_tpl, &p, &ctx).await, format!("<img src=\"{expected}\" />"), "src parity mismatch for {val:?}");
  }
}
