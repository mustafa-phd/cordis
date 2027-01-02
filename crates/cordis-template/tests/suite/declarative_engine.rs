use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use cordis_template::{
  BinOp, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_SOURCE_BYTES, EscapeContext, HostEntry, HostRegistry, MAX_EXEC_BUILD_DEPTH, MAX_EXPR_ARITY, MAX_EXPR_NODES,
  MAX_EXPR_STACK, PropSchema, RenderContext, SanitizedAttrKind, SourceSpan, TemplateCompiler, TemplateError, TemplateImport, TemplateService, TemplateValue, VmBudget, VmErrorKind, VmLimits,
  render_stream, render_to_string, render_to_string_async,
};
use futures_util::{Stream, StreamExt};
use tokio::sync::{Notify, oneshot};

use crate::{
  DropSignal, assert_cancelled, assert_parse_err, collect_stream, compile, ctx_with_components, ctx_with_limits, map, no_nonce_opts, props, render, render_all_modes, render_empty, render_ok,
};

fn drop_value_iteratively(root: TemplateValue) {
  let mut stack = vec![root];
  while let Some(mut v) = stack.pop() {
    match &mut v {
      TemplateValue::List(xs) => stack.extend(core::mem::take(xs)),
      TemplateValue::Map(m) => stack.extend(core::mem::take(m).into_values()),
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
#[derive(serde::Serialize, Default)]
struct WireBlockBatch {
  static_fuel: u32,
  static_bytes: u32,
  max_depth: u16,
  straight_line: bool,
}
#[derive(serde::Serialize)]
#[allow(dead_code)]
enum WireSimpleRef {
  Local(u32),
  LocalField(u32, (u32, u32)),
  PropField(u32, bool),
}
#[derive(serde::Serialize)]
#[allow(dead_code)]
enum WireExprInstr {
  PushInt(i64),
  PushFloat(f64),
  PushBool(bool),
  PushNull,
  PushStr((u32, u32)),
  PushConst(u32),
  LoadLocal(u32),
  LoadLocalField(u32, (u32, u32)),
  LoadPropField(u32, bool),
  LoadPropsMap,
  Field((u32, u32)),
  Index,
  PropIndex,
  Not,
  Neg,
  Bin(BinOp),
  BinIntImm(BinOp, i32),
  CheckHost((u32, u32)),
  Call((u32, u32), u32),
  MakeList(u32),
  JumpIfFalse(u32),
  ShortCircuit(bool, u32),
  Jump(u32),
  BranchGuard(u32, u16),
  OobErr(u32),
  StackOverflowErr,
}
#[derive(serde::Serialize)]
#[allow(dead_code)]
enum WireExecOp {
  StaticHtml((u32, u32)),
  WriteLocalField { slot: u32, field: (u32, u32), ctx: Option<EscapeContext>, span: u32 },
  WriteRef { target: WireSimpleRef, ctx: Option<EscapeContext>, span: u32 },
  WriteLocalAddInt { slot: u32, imm: i32, fallback_prog: u32, ctx: Option<EscapeContext>, span: u32 },
  WriteLocalFieldTernary(u32),
  WriteExpr { prog_idx: u32, ctx: Option<EscapeContext>, span: u32 },
  BatchRun(u32),
  Cond(u32),
  Loop(u32),
  SanitizedAttr(u32),
  GuardedAttr(u32),
  SlotOutlet(u32),
  ComponentCall(u32),
}
#[derive(serde::Serialize)]
#[allow(dead_code)]
enum WireGuardedTarget {
  Ref(WireSimpleRef),
  Parts((u32, u32)),
}
#[derive(serde::Serialize)]
#[allow(dead_code)]
enum WireFastPropArg {
  Static(TemplateValue),
  Ref { target: WireSimpleRef, span: u32 },
  Expr { prog_idx: u32, span: u32 },
}
type WireCompSlot = ((u32, u32), (u32, u32), WireBlockBatch);
#[derive(serde::Serialize, Default)]
struct WireComponentExec {
  name: (u32, u32),
  props: Vec<((u32, u32), WireFastPropArg)>,
  slots: Vec<WireCompSlot>,
}
type WireTernary = (u32, (u32, u32), u32, u32, (u32, u32), (u32, u32), bool, Option<EscapeContext>, u32);
type WireCond = (Vec<(u32, u32, (u32, u32))>, (u32, u32), u32);
type WireLoop = (u32, u32, Option<u32>, u32, (u32, u32), (u32, u32), u32, WireBlockBatch);
type WireSlotExec = (Option<(u32, u32)>, (u32, u32));
#[derive(serde::Serialize, Default)]
struct WireExecProgram {
  pool: String,
  prop_names: Vec<(u32, u32)>,
  consts: Vec<TemplateValue>,
  spans: Vec<SourceSpan>,
  ops: Vec<WireExecOp>,
  expr_instrs: Vec<WireExprInstr>,
  expr_progs: Vec<((u32, u32), u32, u16, u16)>,
  fm_bindings: Vec<(u32, u32, u32)>,
  root_range: (u32, u32),
  root_batch: WireBlockBatch,
  max_slots: u32,
  single_use_slots: bool,
  ternaries: Vec<WireTernary>,
  batches: Vec<((u32, u32), WireBlockBatch)>,
  conds: Vec<WireCond>,
  loops: Vec<WireLoop>,
  sanitized: Vec<(SanitizedAttrKind, (u32, u32), u32)>,
  guarded: Vec<((u32, u32), char, WireGuardedTarget, u32)>,
  slots: Vec<WireSlotExec>,
  components: Vec<WireComponentExec>,
}
#[derive(serde::Serialize)]
struct WireCompiledTemplate {
  hash: cordis_integrity::Blake3Hash,
  prop_schema: PropSchema,
  imports: Vec<TemplateImport>,
  fm_slots: u32,
  estimated_size: usize,
  exec: WireExecProgram,
}
fn wire_tpl(fm_slots: u32, exec: WireExecProgram) -> Vec<u8> {
  cordis_integrity::codec::encode_postcard(&WireCompiledTemplate { hash: cordis_integrity::Blake3Hash::ZERO, prop_schema: PropSchema::new(), imports: Vec::new(), fm_slots, estimated_size: 64, exec })
    .unwrap()
}
fn assert_wire_codec_err(bytes: &[u8]) {
  assert!(matches!(CompiledTemplate::from_postcard(bytes), Err(TemplateError::Codec(_))), "expected Codec error, got {:?}", CompiledTemplate::from_postcard(bytes));
}
fn csv_zeros(n: usize) -> String {
  std::iter::repeat_n("0", n).collect::<Vec<_>>().join(",")
}
fn str_props(pairs: &[&str]) -> HashMap<String, TemplateValue> {
  pairs.as_chunks::<2>().0.iter().map(|p| (p[0].to_owned(), TemplateValue::from(p[1]))).collect()
}
fn int_list(r: std::ops::Range<i64>) -> TemplateValue {
  TemplateValue::List(r.map(TemplateValue::Int).collect())
}
fn sum_ints<'a>(iter: impl Iterator<Item = &'a TemplateValue>) -> Result<TemplateValue, String> {
  Ok(TemplateValue::Int(iter.filter_map(|v| if let TemplateValue::Int(n) = v { Some(*n) } else { None }).sum()))
}
fn assert_depth_err(res: &Result<String, TemplateError>, expected: Option<usize>) {
  assert!(matches!(res, Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) if expected.is_none_or(|e| *limit == e)), "got {res:?}");
}
fn assert_alloc_err(res: &Result<String, TemplateError>, expected: Option<usize>) {
  assert!(matches!(res, Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit }, .. }) if expected.is_none_or(|e| *limit == e)), "got {res:?}");
}
async fn assert_all_modes_pairs(pairs: &[&str], p: &HashMap<String, TemplateValue>, ctx: &RenderContext) {
  for pair in pairs.as_chunks::<2>().0 {
    assert_eq!(render_all_modes(&compile(pair[0]), p, ctx).await, pair[1], "mismatch for `{}`", pair[0]);
  }
}
fn assert_parse_errs(pairs: &[&str]) {
  for pair in pairs.as_chunks::<2>().0 {
    assert_parse_err(pair[0], pair[1]);
  }
}

#[test]
fn core_escaping_control_flow_frontmatter_hosts_components_and_postcard() {
  let ctx = RenderContext::new();
  assert_eq!(
    render_ok("<p>{x}</p>{@html raw}{{{{literal}}}}", &str_props(&["x", "<script>\"&'</script>", "raw", "<b>ok</b>"]), &ctx),
    "<p>&lt;script&gt;\"&amp;'&lt;/script&gt;</p><b>ok</b>{{literal}}"
  );
  let tpl = "---\nconst greeting = \"Hi \" + user.name;\nconst show = true;\n---\n{#if show}<h1>{greeting}</h1>{:else}nope{/if}{#each items as it, idx}[{idx}:{it}]{:else}empty{/each}";
  let user = TemplateValue::Map(map([("name", "Ada".into())]));
  assert_eq!(render_ok(tpl, &props([("user", user.clone()), ("items", TemplateValue::List(vec!["a".into(), "b".into()]))]), &ctx), "<h1>Hi Ada</h1>[0:a][1:b]");
  assert_eq!(render_ok(tpl, &props([("user", user), ("items", TemplateValue::List(vec![]))]), &ctx), "<h1>Hi Ada</h1>empty");
  let mut hctx = RenderContext::new();
  hctx.hosts = Arc::new(HostRegistry::from([("upper".into(), HostEntry::Slice(Arc::new(|args| Ok(TemplateValue::String(args.first().map_or_default(ToString::to_string).to_uppercase())))))]));
  assert_eq!(render_ok("{upper(name)}", &str_props(&["name", "cordis"]), &hctx), "CORDIS");
  assert!(matches!(render("{missing_fn(1)}", &HashMap::new(), &hctx), Err(TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction(_), .. })));
  let card = Arc::new(TemplateCompiler::new().compile_with_props("<section><h2>{title}</h2><slot>fallback</slot></section>", PropSchema::from([("title".into(), Some("Default".into()))])).unwrap());
  let mut cctx = RenderContext::new();
  cctx.components = Arc::new(ComponentLibrary::from([("Card".into(), card)]));
  assert_eq!(
    (render_ok("<Card />", &HashMap::new(), &cctx), render_ok("<Card title=\"Hi\"><p>body</p></Card>", &HashMap::new(), &cctx)),
    ("<section><h2>Default</h2>fallback</section>".into(), "<section><h2>Hi</h2><p>body</p></section>".into())
  );
  assert_parse_errs(&["{a", "unbalanced", "a}", "unbalanced", "---\nconst x = 1;\n", "frontmatter"]);
  let compiled = compile("---\nconst a = 1 + 2;\n---\n<p>{a}</p>");
  let val = TemplateValue::Map(map([("n", TemplateValue::Int(42)), ("xs", TemplateValue::List(vec![TemplateValue::Bool(true), TemplateValue::Null]))]));
  assert_eq!((CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).unwrap(), TemplateValue::from_postcard(&val.to_postcard().unwrap()).unwrap()), (compiled, val));
  assert!(matches!(CompiledTemplate::from_postcard(&vec![0u8; 2_000_000]), Err(TemplateError::Codec(_))));
}

#[tokio::test]
async fn sanitizes_urls_srcset_unquoted_forbidden_cordis_and_dom_clobbering_across_modes() {
  let ctx = RenderContext::new();
  let p = str_props(&[
    "js", "javascript:alert(1)", "ok_url", "https://example.com/a?x=1&y=2", "srcset_mix", "javascript:evil 1x, https://cdn.test/img.png 2x, data:text/html,x 3x", "unq", "a\" onclick=x", "ev",
    "alert(1)", "bad_id", "cordis-s-1", "clobber", "location", "safe_id", "section-1", "rel", "a/b&c=1", "utf8", "caf\u{00e9}/\u{4e2d}\u{6587}",
  ]);
  assert_all_modes_pairs(
    &[
      "<a href={js}>x</a>", "<a href=\"about:blank\">x</a>", "<body background={js}>x</body>", "<body background=\"about:blank\">x</body>", "<a href={ok_url}>x</a>",
      "<a href=\"https://example.com/a?x=1&amp;y=2\">x</a>", "<img srcset={srcset_mix} />", "<img srcset=\"about:blank 1x, https://cdn.test/img.png 2x, about:blank 3x\" />",
      "<link rel=\"preload\" as=\"image\" imagesrcset={srcset_mix} />", "<link rel=\"preload\" as=\"image\" imagesrcset=\"about:blank 1x, https://cdn.test/img.png 2x, about:blank 3x\" />",
      "<div title={unq}></div>", "<div title=\"a&quot; onclick=x\"></div>", "<button onclick={ev}>x</button>", "<button>x</button>", "<iframe srcdoc={ev}></iframe>", "<iframe></iframe>",
      "<div data-cordis-id=\"1\" data-cordis-slot={ev} class=\"a\"></div>", "<div class=\"a\"></div>", "<div id=\"cordis-s-0\" name=\"__proto__\" class=\"b\"></div>", "<div class=\"b\"></div>",
      "<div id={bad_id} name={clobber} class=\"c\"></div>", "<div class=\"c\"></div>", "<div id={safe_id} name=\"ok\"></div>", "<div id=\"section-1\" name=\"ok\"></div>",
      "<a href=\"https://ex.test/?a=1&amp;b={rel}\">x</a>", "<a href=\"https://ex.test/?a=1&amp;b=a/b&amp;c=1\">x</a>", "<a href=\"https://ex.test/{utf8}?q=1&amp;k=2\">x</a>",
      "<a href=\"https://ex.test/caf\u{00e9}/\u{4e2d}\u{6587}?q=1&amp;k=2\">x</a>", "<img srcset=\"https://ex.test/{utf8}?a=1&amp;b=2 1x, javascript:x 2x\" />",
      "<img srcset=\"https://ex.test/caf\u{00e9}/\u{4e2d}\u{6587}?a=1&amp;b=2 1x, about:blank 2x\" />", "<div data-cordis-x=\"1\"class=\"k\"></div>", "<div class=\"k\"></div>",
      "<div class=\"k\" data-cordis-x=\"1\"></div>", "<div class=\"k\"></div>", "<div id=\"location\"class=\"k\"></div>", "<div class=\"k\"></div>",
      "<div data-cordis-x=\"1\"{#if true}class=\"k\"{/if}></div>", "<div class=\"k\"></div>", "<script data-cordis-x=\"1\" id=\"location\" type=\"text/plain\">x</script>",
      "<script type=\"text/plain\">x</script>", "<style id=\"cordis-s-2\" media=\"all\">a{color:red}</style>", "<style media=\"all\">a{color:red}</style>",
    ],
    &p,
    &ctx,
  )
  .await;
  for src in ["<div data-cordis-stream=\"1\" id=\"constructor\" name=\"toString\" class=\"ok\">hi</div>", "<span id=\"cordis-t-9\" name=\"valueOf\">ok</span>"] {
    let html = render_all_modes(&compile(src), &HashMap::new(), &ctx).await;
    assert!(["data-cordis-", "constructor", "toString", "cordis-t-9", "valueOf"].iter().all(|b| !html.contains(b)), "leaked blocked attr in `{html}`");
  }
}

#[tokio::test]
async fn html_comments_raw_text_self_closing_and_start_tag_syntax_guards() {
  let ctx = RenderContext::new();
  for src in [
    "<!-- {not_an_expr} --><!DOCTYPE html><![CDATA[{raw}]]><?xml version=\"1.0\"?><p>ok</p>", "<script>const a = \"</script\" + '>'; <!-- <script> '</script>' </script> --> const b = 1;</script>",
    "<style>.a { content: '{x}'; }</style>", "<textarea>{not_expr}</textarea>", "<title>{not_expr}</title>", "<xmp>{not_expr}</xmp><noembed>{a}</noembed><noframes>{b}</noframes>",
    "<plaintext>{not_expr}</div>",
  ] {
    assert_eq!(render_all_modes(&compile(src), &HashMap::new(), &ctx).await, src, "verbatim mismatch for `{src}`");
  }
  assert_all_modes_pairs(
    &[
      "<iframe src={u}></iframe>", "<iframe src=\"about:blank\"></iframe>", "<iframe><script>{x}</script></iframe>", "<iframe><script>{x}</script></iframe>", "<noscript><p>{x}</p></noscript>",
      "<noscript><p>{x}</p></noscript>",
    ],
    &str_props(&["u", "javascript:x", "x", "<b>1</b>"]),
    &ctx,
  )
  .await;
  for tag in ["script", "style", "textarea", "title", "xmp", "noembed", "noframes", "plaintext", "iframe", "noscript", "iFrAmE", "nOsCrIpT"] {
    let err = TemplateCompiler::new().compile(&format!("<div>\n  <{tag} /></div>")).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { ref message, span } if message.contains("forbids self-closing") && (span.line, span.column) == (2, 3)), "bad err for {tag}: {err:?}");
  }
  assert_parse_errs(&[
    "<div {x}></div>", "bare `{...}`", "<div title=\"{@html x}\"></div>", "@html", "<div title={@html x}></div>", "@html", "<div {@html x}></div>", "@html", "<{tag}>hi</{tag}>", "HTML tag names",
    "<div data-{k}=\"1\"></div>", "HTML attribute names", "<div =\"1\"></div>", "unexpected `=`", "<div \"foo\"></div>", "unexpected quote", "<div class=\"a\"", "unclosed",
    "<div {#if true}class=\"a\"{/if}id=\"b\"></div>", "whitespace or tag end", "{#each xs as}{/each}", "expected `{#each iterable as item[, index]}`", "{#each xs as 1bad}{/each}",
    "invalid loop item", "<slot name={dyn} />", "static", "<iframe>fallback", "unclosed", "<noscript><p>no js</p>", "unclosed",
  ]);
  let p = props([("ok", TemplateValue::Bool(true)), ("xs", TemplateValue::List(vec!["a".into(), "b".into()])), ("js", "javascript:1".into())]);
  assert_all_modes_pairs(
    &["<a {#if ok}href={js} class=\"x\"{/if}>k</a>", "<a href=\"about:blank\" class=\"x\">k</a>", "<div {#each xs as x}data-x={x}{/each}></div>", "<div  data-x=\"a\" data-x=\"b\"></div>"],
    &p,
    &ctx,
  )
  .await;
}

#[tokio::test]
async fn expressions_arithmetic_comparisons_frontmatter_and_numeric_formatting() {
  let ctx = RenderContext::new();
  let p = props([
    ("a", 10.into()),
    ("b", 3.into()),
    ("f", TemplateValue::Float(2.5)),
    ("nan", TemplateValue::Float(f64::NAN)),
    ("big1", TemplateValue::Int((1i64 << 53) + 1)),
    ("big2", TemplateValue::Int((1i64 << 53) + 2)),
    ("bigf", TemplateValue::Float((1i64 << 53) as f64)),
  ]);
  for pair in [
    "1 + 2 * 3", "7", "(1 + 2) * 3", "9", "10 - 3 - 2", "5", "20 / 4 / 2", "2", "a % b", "1", "-a + 4", "-6", "a + f", "12.5", "big1 == big2", "false", "big1 < big2", "true", "big1 == bigf", "false",
    "big1 > bigf", "true", "nan == nan", "false", "nan != nan", "true", "nan < 1", "false", "nan <= 1", "false", "nan > 1", "false", "nan >= 1", "false", "1 < 2 == true", "true",
    "1 + 2 == 3 && 4 > 2", "true",
  ]
  .as_chunks::<2>()
  .0
  {
    assert_eq!(eval_expr_val(pair[0], &p).unwrap(), pair[1], "expr `{}`", pair[0]);
  }
  for expr in ["9223372036854775807 + 1", "-9223372036854775807 - 2", "1 / 0", "1 % 0", "1 - \"a\"", "\"a\" * 2", "-\"x\""] {
    assert!(matches!(eval_expr_val(expr, &p), Err(TemplateError::Vm { .. })), "expected VM error for `{expr}`");
  }
  let fm_tpl = TemplateCompiler::new().compile_with_props("---\nconst y = x + 1;\nconst z = y * 2;\n---\n{x}:{y}:{z}", PropSchema::from([("x".into(), Some(TemplateValue::Int(5)))])).unwrap();
  assert_eq!(render_all_modes(&fm_tpl, &HashMap::new(), &ctx).await, "5:6:12");
  assert_eq!(render_all_modes(&fm_tpl, &props([("x", TemplateValue::Int(10))]), &ctx).await, "10:11:22");
  let tight = ctx_with_limits(|l| l.max_allocations = 4);
  assert_eq!(render_to_string(&compile("{n}"), &props([("n", 1234.into())]), &tight).unwrap(), "1234");
  assert_alloc_err(&render_to_string(&compile("{n}"), &props([("n", 12345.into())]), &tight), None);
  for (n, expected) in [(i64::MIN, "-9223372036854775808"), (i64::MIN + 1, "-9223372036854775807"), (-1, "-1"), (0, "0"), (1, "1"), (i64::MAX, "9223372036854775807")] {
    let np = props([("n", n.into())]);
    assert_eq!(
      (render_all_modes(&compile("{n}"), &np, &ctx).await, render_all_modes(&compile("<i data-n={n}></i>"), &np, &ctx).await, TemplateValue::Int(n).to_json_string()),
      (expected.into(), format!("<i data-n=\"{expected}\"></i>"), expected.into())
    );
  }
  assert_eq!(render_to_string(&compile("{n}"), &props([("n", i64::MIN.into())]), &ctx_with_limits(|l| l.max_allocations = 20)).unwrap(), "-9223372036854775808");
  assert_alloc_err(&render_to_string(&compile("{n}"), &props([("n", i64::MIN.into())]), &ctx_with_limits(|l| l.max_allocations = 19)), None);
}

#[test]
fn to_json_string_rfc8259_depth_limit_and_dos_stack_safety() {
  for (v, exp) in [
    (TemplateValue::Null, "null"),
    (TemplateValue::Bool(true), "true"),
    (TemplateValue::Int(-42), "-42"),
    (TemplateValue::Float(1.5), "1.5"),
    (TemplateValue::Float(f64::NAN), "null"),
    (TemplateValue::Float(f64::INFINITY), "null"),
    (TemplateValue::String("a\"b\\c\n\r\t\u{0008}\u{000c}\u{0001}caf\u{00e9}\u{1f600}".into()), "\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001caf\u{00e9}\u{1f600}\""),
    (TemplateValue::List(vec![1.into(), "x".into()]), "[1,\"x\"]"),
    (TemplateValue::Map(map([("a", 1.into()), ("b", TemplateValue::Null)])), "{\"a\":1,\"b\":null}"),
  ] {
    let s = v.to_json_string();
    assert_eq!(s, exp);
    serde_json::from_str::<serde_json::Value>(&s).unwrap();
  }
  let deep_list_exp = format!("{}null{}", "[".repeat(DEFAULT_MAX_JSON_DEPTH), "]".repeat(DEFAULT_MAX_JSON_DEPTH));
  for (deep, exp) in [
    (nested_list(DEFAULT_MAX_JSON_DEPTH + 4, 1.into()), deep_list_exp.as_str()),
    (nested_map(DEFAULT_MAX_JSON_DEPTH + 4, 1.into()), &format!("{}null{}", "{\"a\":".repeat(DEFAULT_MAX_JSON_DEPTH), "}".repeat(DEFAULT_MAX_JSON_DEPTH))),
  ] {
    assert_eq!(deep.to_json_string(), exp);
    drop_value_iteratively(deep);
  }
  std::thread::Builder::new()
    .stack_size(256 * 1024)
    .spawn(move || {
      let dos = nested_list(10_000, "x".into());
      assert_eq!(dos.to_json_string(), deep_list_exp);
      drop_value_iteratively(dos);
    })
    .unwrap()
    .join()
    .unwrap();
}

#[tokio::test]
async fn components_slots_case_sensitivity_inline_spill_and_500_item_parity() {
  let ctx = ctx_with_components([
    ("Box", "<header><slot name=\"head\">H</slot></header><main><slot /><slot /></main><footer><slot name=\"foot\">F</slot></footer>"),
    ("Inner", "<span><slot name=\"s\">inner-fb</slot></span>"),
    ("Outer", "<Inner><slot name=\"x\" slot=\"s\" /></Inner>"),
  ]);
  assert_all_modes_pairs(
    &[
      "<Box><h1 slot=\"head\">T</h1>A<span slot=\"default\">B</span>C<script slot=\"foot\">var x = '{y}';</script></Box>",
      "<header><h1>T</h1></header><main>A<span>B</span>CA<span>B</span>C</main><footer><script>var x = '{y}';</script></footer>", "<Outer><b slot=\"x\">fwd</b></Outer>", "<span><b>fwd</b></span>",
      "<Outer />", "<span>inner-fb</span>",
    ],
    &HashMap::new(),
    &ctx,
  )
  .await;
  assert_eq!(render_all_modes(&compile("<Card><div>ok</DIV></Card>"), &HashMap::new(), &ctx_with_components([("Card", "<div><slot /></div>")])).await, "<div><div>ok</DIV></div>");
  assert_parse_err("<Card>hi</card>", "missing `</Card>`");
  for count in [0usize, 1, 4, 5, 12, 64] {
    let comp_src = format!("{}|{}", (0..count).map(|i| format!("{{p{i}}}")).collect::<String>(), (0..count).map(|i| format!("<slot name=\"s{i}\">fb{i}</slot>")).collect::<String>());
    let call_src = format!("<Many{}>{}</Many>", (0..count).map(|i| format!(" p{i}=\"v{i}\"")).collect::<String>(), (0..count).map(|i| format!("<i slot=\"s{i}\">{i}</i>")).collect::<String>());
    let expected = format!("{}|{}", (0..count).map(|i| format!("v{i}")).collect::<String>(), (0..count).map(|i| format!("<i>{i}</i>")).collect::<String>());
    assert_eq!(render_all_modes(&compile(&call_src), &HashMap::new(), &ctx_with_components([("Many", comp_src.as_str())])).await, expected);
  }
  assert_eq!(render_all_modes(&compile("<Dup a=\"1\" a=\"2\" />"), &HashMap::new(), &ctx_with_components([("Dup", "{a}")])).await, "2");
  let out500 = render_all_modes(&compile("{#each xs as x}{x},{/each}"), &props([("xs", int_list(0..500))]), &RenderContext::new()).await;
  assert!(out500.starts_with("0,1,2,") && out500.ends_with(",498,499,"));
}

#[test]
fn budgets_fuel_depth_loops_alloc_comparisons_and_linear_scanning() {
  assert!(matches!(render("{1 + 2 + 3 + 4}", &HashMap::new(), &ctx_with_limits(|l| l.max_fuel = 3)), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })));
  assert!(matches!(
    render("{#each xs as x}{x}{/each}", &props([("xs", int_list(1..4))]), &ctx_with_limits(|l| l.max_loop_iterations = 2)),
    Err(TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { .. }, .. })
  ));
  let mut low_depth = ctx_with_components([("Rec", "<Rec />")]);
  low_depth.max_component_depth = 2;
  assert!(matches!(render("<Rec />", &HashMap::new(), &low_depth), Err(TemplateError::Render(_))));
  let (deep_a, deep_b) = (nested_map(40, 1.into()), nested_map(40, 1.into()));
  assert_depth_err(&render("{a == b}", &props([("a", deep_a.clone()), ("b", deep_b.clone())]), &ctx_with_limits(|l| l.max_depth = 8)), Some(8));
  drop_value_iteratively(deep_a);
  drop_value_iteratively(deep_b);
  assert_alloc_err(&render("<a href={u}>x</a>", &props([("u", format!("https://example.com/{}", "a".repeat(2048)).into())]), &ctx_with_limits(|l| l.max_allocations = 128)), None);
  for bad in ["a".repeat(DEFAULT_MAX_SOURCE_BYTES + 1), format!("<div title=\"{}\"></div>", "{a".repeat(4000))] {
    assert!(matches!(TemplateCompiler::new().compile(&bad), Err(TemplateError::Parse { .. })));
  }
  assert!(render_empty(&format!("{}<p>ok</p>", "<!x".repeat(4000))).ends_with("<p>ok</p>"));
  for s in [format!("<div>{}</div>", "</span".repeat(4000)), format!("<p>{}</p>", "caf\u{00e9}\u{1f600}".repeat(2000))] {
    assert_eq!(render_empty(&s), s);
  }
  assert!(matches!(TemplateCompiler::new().compile("line1\n{#if true}\n  {1 + }\n{/if}"), Err(TemplateError::Parse { span, .. }) if span.line == 3));
  let secret = "SUPER_SECRET_TOKEN_987654";
  for err in [
    TemplateError::Parse { message: format!("bad `{secret}`"), span: SourceSpan { offset: 1, line: 2, column: 3 } },
    TemplateError::Vm { kind: VmErrorKind::TypeMismatch(secret.into()), span: SourceSpan::default() },
    TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction(secret.into()), span: SourceSpan::default() },
    TemplateError::Vm { kind: VmErrorKind::HostCallFailed(secret.into()), span: SourceSpan::default() },
    TemplateError::Vm { kind: VmErrorKind::Cancelled, span: SourceSpan::default() },
    TemplateError::Render(format!("render failed: {secret}")),
    TemplateError::Cache(format!("missing: {secret}")),
  ] {
    assert!(!err.redacted_message().contains(secret) && (matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) || err.to_string().contains(secret)));
  }
}

#[tokio::test]
async fn streaming_async_slots_cancellation_drop_signals_and_structured_errors() {
  let flag = Arc::new(AtomicBool::new(true));
  assert_cancelled(VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&flag)).charge_fuel(1, SourceSpan::default()));
  assert_cancelled(render("<p>{1 + 1}</p>", &HashMap::new(), &RenderContext::new().with_cancel_flag(flag)));
  let (cancel, dropped, started, (_tx, rx)) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()), oneshot::channel::<String>());
  let (rx_cell, d_clone, s_clone, stream_opts) = (Arc::new(Mutex::new(Some(rx))), Arc::clone(&dropped), Arc::clone(&started), cordis_ssr::RenderOptions::default().with_nonce("test-nonce"));
  let ctx = RenderContext::new().with_options(stream_opts.clone()).with_cancel_flag(Arc::clone(&cancel)).with_async_slot("slow", move || {
    let (rx, _drop, s) = (rx_cell.lock().unwrap().take(), DropSignal(Arc::clone(&d_clone)), Arc::clone(&s_clone));
    async move {
      let _keep = _drop;
      s.notify_one();
      Ok(if let Some(r) = rx { r.await.unwrap_or_default() } else { String::new() })
    }
  });
  let (mut stream, mut poll_cx) = (render_stream(&compile("<div>head</div><slot name=\"slow\">loading</slot>"), &HashMap::new(), &ctx).unwrap(), Context::from_waker(Waker::noop()));
  let first = stream.next().await.unwrap().unwrap();
  assert!(first.contains("<div>head</div>") && first.contains("loading") && matches!(std::pin::Pin::new(&mut stream).poll_next(&mut poll_cx), Poll::Pending));
  tokio::time::timeout(std::time::Duration::from_secs(5), started.notified()).await.unwrap();
  cancel.store(true, Ordering::Release);
  assert_cancelled(stream.next().await.unwrap());
  assert!(stream.next().await.is_none() && dropped.load(Ordering::Acquire));
  let (cancel2, c2) = {
    let c = Arc::new(AtomicBool::new(false));
    (Arc::clone(&c), c)
  };
  let ctx2 = RenderContext::new().with_options(stream_opts.clone()).with_cancel_flag(cancel2).with_async_slot("s", move || {
    let c = Arc::clone(&c2);
    async move {
      c.store(true, Ordering::Release);
      Ok("late".to_owned())
    }
  });
  assert_cancelled(render_to_string_async(&compile("<slot name=\"s\" />"), &HashMap::new(), &ctx2).await);
  let err_ctx = RenderContext::new()
    .with_options(cordis_ssr::RenderOptions { error_mode: cordis_ssr::ErrorMode::Strict, ..stream_opts.clone() })
    .with_async_slot("a", || async { Err(TemplateError::vm(VmErrorKind::HostCallFailed("boom-a".into()), SourceSpan::default())) })
    .with_async_slot("b", || async { Ok("ok-b".to_owned()) });
  let items: Vec<_> = render_stream(&compile("<slot name=\"a\">fa</slot><slot name=\"b\">fb</slot>"), &HashMap::new(), &err_ctx).unwrap().collect().await;
  assert!(items.iter().any(|i| matches!(i, Err(TemplateError::Vm { kind: VmErrorKind::HostCallFailed(m), .. }) if m == "boom-a")));
  let mut tiny_alloc = RenderContext::new().with_async_slot("x", || async { Ok("ok".into()) });
  assert!(matches!(render("<slot name=\"x\" />", &HashMap::new(), &tiny_alloc), Err(TemplateError::Render(_))));
  tiny_alloc.limits.max_allocations = 4;
  assert!(matches!(
    render_stream(&compile("<slot name=\"x\">long fallback text</slot>"), &HashMap::new(), &tiny_alloc),
    Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })
  ));
  let (dropped2, count) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
  let (d2, cnt) = (Arc::clone(&dropped2), Arc::clone(&count));
  let pctx = RenderContext::new().with_options(stream_opts.clone()).with_async_slot("p", move || {
    cnt.fetch_add(1, Ordering::Relaxed);
    let _g = DropSignal(Arc::clone(&d2));
    async move {
      let _keep = _g;
      std::future::pending::<Result<String, TemplateError>>().await
    }
  });
  let mut pstream = render_stream(&compile("<slot name=\"p\">fb</slot>"), &HashMap::new(), &pctx).unwrap();
  let _ = std::pin::Pin::new(&mut pstream).poll_next(&mut poll_cx);
  assert!(matches!(std::pin::Pin::new(&mut pstream).poll_next(&mut poll_cx), Poll::Pending));
  drop(pstream);
  let ok_ctx = RenderContext::new().with_options(stream_opts).with_async_slot("a", || async { Ok("<em>A</em>".into()) }).with_async_slot("b", || async { Ok("<em>B</em>".into()) });
  let full = collect_stream(render_stream(&compile("<slot name=\"a\">1</slot><slot name=\"b\">2</slot>"), &HashMap::new(), &ok_ctx).unwrap()).await;
  assert!(count.load(Ordering::Relaxed) == 1 && dropped2.load(Ordering::Acquire) && full.contains("<em>A</em>") && full.contains("<em>B</em>"));
}

#[test]
fn html5_punctuation_tag_names_and_linear_component_scanning() {
  let (ctx, p) = (RenderContext::new(), props([("x", "\" onmouseover=\"alert(1)".into()), ("url", "javascript:alert(1)".into())]));
  for tag in ["a.b", "x:y", "foo_bar", "my!tag", "A!B", "A:B"] {
    let out = render(&format!("<{tag} title={{x}} onclick={{x}} href={{url}} data-cordis-s=\"1\">ok</{tag}>"), &p, &ctx).unwrap();
    assert!(out.contains("title=\"&quot; onmouseover=&quot;alert(1)\"") && !out.contains("onclick") && out.contains("href=\"about:blank\"") && !out.contains("data-cordis-s"), "{tag}: {out}");
  }
  for bad in ["<a.b{x}>ok</a.b>", "<my!{x}>ok</my!>", "<A:B{x}>ok</A:B>"] {
    assert_parse_err(bad, "");
  }
  let (cctx, cprops) = (ctx_with_components([("Card", "<b data-v={v}>c</b>")]), props([("tail", "end".into())]));
  let out = render(&format!("{}{{tail}}", "<Card v=ok />".repeat(1500)), &cprops, &cctx).unwrap();
  assert!(out.starts_with("<b data-v=\"ok\">c</b>") && out.ends_with("end"));
  assert_eq!(render("<Card v=https://a.b/>inner</Card>{tail}", &cprops, &cctx).unwrap(), "<b data-v=\"https://a.b/\">c</b>end");
  assert_parse_errs(&[
    r#"<Card {foo} title="Hi" slot="header"></Card>"#, "shorthand", r#"<slot {x} name="header" />"#, "shorthand", r#"<Card =bad title="Hi" />"#, "unexpected `=`", r#"<Card "quoted" title="Hi" />"#,
    "unexpected quote", r#"<Card 'quoted' title="Hi" />"#, "unexpected quote", r#"<Card } title="Hi" />"#, "unbalanced `}`", r#"<Card a={x}suffix />"#, "trailing characters", r#"<Card a={x}{y} />"#,
    "trailing characters",
  ]);
  let attr_ctx = ctx_with_components([("Card", "<div data-a=\"{a}\" data-b=\"{b}\" data-flag=\"{flag}\"><slot /></div>")]);
  assert_eq!(render_ok(r#"<Card flag a="{x}suffix" b={val} />"#, &props([("val", "ok".into())]), &attr_ctx), r#"<div data-a="{x}suffix" data-b="ok" data-flag="true"></div>"#);
  assert_eq!(render_ok(r#"<Card a={val} />"#, &props([("val", "expr".into())]), &attr_ctx), r#"<div data-a="expr" data-b="" data-flag=""></div>"#);
}

#[tokio::test]
async fn unified_sanitization_strips_static_escaped_brace_and_dynamic_attrs() {
  let (ctx, p) = (RenderContext::new(), str_props(&["ev", "alert(1)", "vbs", "vbscript:msgbox(1)", "data_url", "data:text/html,<script>x</script>"]));
  assert_all_modes_pairs(
    &[
      "<button onclick=\"alert(1)\" ONMOUSEOVER=evil() onload class=\"ok\">x</button>", "<button class=\"ok\">x</button>", "<button onclick=\"x\"class=\"k\">x</button>",
      "<button class=\"k\">x</button>", "<iframe srcdoc=\"<script>alert(1)</script>\" SRCDOC title=\"safe\"></iframe>", "<iframe title=\"safe\"></iframe>", "<a href=\"javascript:alert(1)\">x</a>",
      "<a href=\"about:blank\">x</a>", "<a href=\"vbscript:msgbox(1)\">x</a>", "<a href=\"about:blank\">x</a>", "<a href=\"data:text/html,<script>x</script>\">x</a>", "<a href=\"about:blank\">x</a>",
      "<a href=\"java&#x09;script:alert(1)\">x</a>", "<a href=\"about:blank\">x</a>", "<a href=\"&#106;avascript:alert(1)\">x</a>", "<a href=\"about:blank\">x</a>", "<img src=javascript:alert(1) />",
      "<img src=\"about:blank\" />", "<img src=\"data:text/html,evil\" />", "<img src=\"about:blank\" />",
      "<img srcset=\"javascript:evil 1x, vbscript:bad 2x, data:text/html,x 3x, https://cdn.test/ok.png 4x\" />",
      "<img srcset=\"about:blank 1x, about:blank 2x, about:blank 3x, https://cdn.test/ok.png 4x\" />", "<a href=\"https://example.com/a?x=1&amp;y=2\">ok</a>",
      "<a href=\"https://example.com/a?x=1&amp;y=2\">ok</a>", "<a href=\"/relative/path\">ok</a>", "<a href=\"/relative/path\">ok</a>",
      "<script onload=\"evil()\" src=\"javascript:alert(1)\"></script>", "<script src=\"about:blank\"></script>", "<button onclick=\"{{alert(1)}}\" class=\"ok\">x</button>",
      "<button class=\"ok\">x</button>", "<iframe srcdoc=\"{{<script>alert(1)</script>}}\"></iframe>", "<iframe></iframe>", "<a href=\"javascript:alert({{1}})\">x</a>",
      "<a href=\"about:blank\">x</a>", "<a href=\"{{javascript:alert(1)}}\">x</a>", "<a href=\"about:blank\">x</a>", "<img src=\"data:text/html,{{x}}\" />", "<img src=\"about:blank\" />",
      "<img srcset=\"javascript:x{{1}} 1x, https://cdn.test/ok.png?v={{2}} 2x\" />", "<img srcset=\"about:blank 1x, https://cdn.test/ok.png?v={2} 2x\" />",
      "<a href=\"https://ex.test/?a=1&amp;b={{x}}\">ok</a>", "<a href=\"https://ex.test/?a=1&amp;b={x}\">ok</a>", "<button onclick=\"x{ev}\">x</button>", "<button>x</button>",
      "<iframe srcdoc=\"a{ev}\"></iframe>", "<iframe></iframe>", "<a href={vbs}>x</a>", "<a href=\"about:blank\">x</a>", "<img src={data_url} />", "<img src=\"about:blank\" />",
      "<a href=\"javascript:{ev}\">x</a>", "<a href=\"about:blank\">x</a>",
    ],
    &p,
    &ctx,
  )
  .await;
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
    assert_eq!(tpl.op_count(), 1);
    assert_eq!(render_all_modes(&tpl, &empty, &ctx).await, expected);
  }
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
  svc.register_host_fn("str_len", |a| if let [TemplateValue::String(s)] = a { Ok((s.len() as i64).into()) } else { Err("expected 1 string".into()) });
  svc.register_host_fn("list_len", |a| if let [TemplateValue::List(xs)] = a { Ok((xs.len() as i64).into()) } else { Err("expected 1 list".into()) });
  svc.register_host_fn_ref("pair_len", |a| if let [TemplateValue::String(s), TemplateValue::List(xs)] = a { Ok(((s.len() + xs.len()) as i64).into()) } else { Err("expected (string, list)".into()) });
  svc.register_host_fn_ref("many_sum", |args| sum_ints(args.iter().copied()));
  svc.register_template("hot.cordis", "{#each iters as _}{zero()}:{str_len(big)}:{list_len(items)}:{pair_len(big, items)};{/each}{many_sum(1,2,3,4,5,6,7,8,9,10)}").unwrap();
  let res = svc.render("hot.cordis", &props([("iters", int_list(0..1_000)), ("big", TemplateValue::String("x".repeat(4096))), ("items", int_list(0..256))])).unwrap();
  assert!(res.html.starts_with("0:4096:256:4352;") && res.html.ends_with("55") && res.html.len() == "0:4096:256:4352;".len() * 1_000 + 2);
}

#[tokio::test]
async fn vm_budget_checkpoint_cancellation_and_slot_reuse_shared_segments() {
  assert_cancelled(VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::new(AtomicBool::new(true))).charge_fuel(1, SourceSpan::default()));
  let loop_flag = Arc::new(AtomicBool::new(false));
  let mut loop_budget = VmBudget::new(VmLimits::default()).with_cancel_flag(Arc::clone(&loop_flag));
  for i in 0..16 {
    loop_budget.charge_loop_iteration(SourceSpan::default()).unwrap();
    if i == 5 {
      loop_flag.store(true, Ordering::Release);
    }
  }
  assert_cancelled(loop_budget.charge_loop_iteration(SourceSpan::default()));
  let payload = "A".repeat(4 * 1024);
  let mut ctx = ctx_with_components([("Rep", &format!("<div>{}</div>", "<slot />".repeat(20)))]).with_options(no_nonce_opts());
  ctx.limits.max_allocations = 256 * 1024;
  let (page, p, expected) = (compile("<Rep>{body}</Rep>"), props([("body", TemplateValue::String(payload.clone()))]), format!("<div>{}</div>", payload.repeat(20)));
  assert_eq!((render_to_string(&page, &p, &ctx).unwrap(), render_stream(&page, &p, &ctx).unwrap().map(Result::unwrap).collect::<Vec<_>>().await), (expected.clone(), vec![expected]));
  ctx.limits.max_allocations = 16 * 1024;
  assert_alloc_err(&render_to_string(&page, &p, &ctx), None);
  let fb_ctx = ctx_with_components([("Fb", "<div><slot /><slot name=\"slow\"><slot />-<slot /></slot></div>")])
    .with_options(no_nonce_opts())
    .with_async_slot("slow", || async { Ok("<span>ready</span>".into()) });
  let first_chunk = render_stream(&compile("<Fb>{slug}</Fb>"), &str_props(&["slug", "hi"]), &fb_ctx).unwrap().next().await.unwrap().unwrap();
  assert!(first_chunk.contains("<div>hi") && first_chunk.contains("hi-hi"));
}

#[test]
fn sanitized_and_guarded_attrs_charge_allocations_once_and_lexical_slots_preserve_shadowing() {
  let payload = "a".repeat(200);
  let expected = format!(r#"<div id="sec-{payload}"><a href="https://example.com/{payload}">ok</a></div>"#);
  let ctx = ctx_with_limits(|l| l.max_allocations = expected.len() + 32);
  assert_eq!(render_to_string(&compile(r#"<div id="sec-{p}"><a href="https://example.com/{p}">ok</a></div>"#), &props([("p", TemplateValue::String(payload))]), &ctx).unwrap(), expected);
  let sp = props([("x", 5.into()), ("xs", TemplateValue::List(vec![100.into()])), ("ys", TemplateValue::List(vec!["v".into()]))]);
  assert_eq!(
    render_ok("---\nconst x = x + 1;\nconst x = x + 10;\nconst k = props.x;\n---\n{x}:{k}|{#each xs as x, i}[{x}/{i}:{#each ys as x, x}({x}){/each}]{/each}|{props.x}", &sp, &RenderContext::new()),
    "16:5|[100/0:(v)]|5"
  );
  assert_eq!(render_ok("{props.inner}|{props['inner']}", &props([("props", TemplateValue::Map(map([("inner", "hit".into())])))]), &RenderContext::new()), "hit|hit");
  let encoded = compile(&format!("{{{}}}", "1 + ".repeat(12) + "1")).to_postcard().unwrap();
  assert!(matches!(
    CompiledTemplate::from_postcard_with_limits(&encoded, &VmLimits { max_depth: 4, ..VmLimits::default() }),
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. })
  ));
  assert!(CompiledTemplate::from_postcard_with_limits(&encoded, &VmLimits::default()).is_ok());
  assert_eq!(render_empty(&format!("{{{}}}", "(".repeat(10) + "1" + &")".repeat(10))), "1");
  // Backward jump in expr_instrs and out-of-bounds expr_prog index must be rejected as Codec errors.
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::PushBool(true), WireExprInstr::Jump(0)],
      expr_progs: vec![((0, 2), 2, 1, 1)],
      root_range: (0, 1),
      ..Default::default()
    },
  ));
  assert_wire_codec_err(&wire_tpl(0, WireExecProgram { ops: vec![WireExecOp::WriteExpr { prog_idx: 99, ctx: Some(EscapeContext::Text), span: 0 }], root_range: (0, 1), ..Default::default() }));
}

#[test]
fn vm_budget_fuel_stride_cancellation_and_mid_render_abort() {
  let (sp, unit_flag) = (SourceSpan::default(), Arc::new(AtomicBool::new(false)));
  let mut unit_budget = VmBudget::new(VmLimits { max_fuel: 1_000, ..VmLimits::default() }).with_cancel_flag(Arc::clone(&unit_flag));
  unit_budget.charge_fuel(1, sp).unwrap();
  unit_flag.store(true, Ordering::Release);
  assert_eq!((0..1_000).take_while(|_| unit_budget.charge_fuel(1, sp).is_ok()).count(), 39);
  assert_cancelled(unit_budget.charge_fuel(1, sp));
  for (max_fuel, pre, post) in [(1_000u64, 35u64, 10u64), (1_000, 1, 64), (1_000, 1, 100), (10, 1, 20)] {
    let f = Arc::new(AtomicBool::new(false));
    let mut b = VmBudget::new(VmLimits { max_fuel, ..VmLimits::default() }).with_cancel_flag(Arc::clone(&f));
    b.charge_fuel(pre, sp).unwrap();
    f.store(true, Ordering::Release);
    assert_cancelled(b.charge_fuel(post, sp));
  }
  let mut no_cancel_budget = VmBudget::new(VmLimits { max_fuel: 200, ..VmLimits::default() });
  (0..200).for_each(|_| no_cancel_budget.charge_fuel(1, sp).unwrap());
  assert!(matches!(no_cancel_budget.charge_fuel(1, sp), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 200 }, .. })));
  let (render_flag, tail_calls) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
  let (flag_cl, tail_cl) = (Arc::clone(&render_flag), Arc::clone(&tail_calls));
  let mut ctx = RenderContext::new().with_cancel_flag(Arc::clone(&render_flag));
  ctx.hosts = Arc::new(HostRegistry::from([
    (
      "trip".into(),
      HostEntry::Ref(Arc::new(move |_| {
        flag_cl.store(true, Ordering::Release);
        Ok(TemplateValue::Null)
      })),
    ),
    (
      "tail".into(),
      HostEntry::Ref(Arc::new(move |_| {
        tail_cl.fetch_add(1, Ordering::Relaxed);
        Ok(TemplateValue::Int(1))
      })),
    ),
  ]));
  let (p, expr_items) = (props([("v", 1.into())]), std::iter::once("trip()").chain(std::iter::repeat_n("v", 200)).chain(std::iter::once("tail()")).collect::<Vec<_>>().join(", "));
  for src in [format!("{{trip()}}{}{{tail()}}", "{v}".repeat(200)), format!("{{[{expr_items}].length}}")] {
    render_flag.store(false, Ordering::Release);
    assert!(matches!(render_to_string(&compile(&src), &p, &ctx), Err(TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })) && tail_calls.load(Ordering::Relaxed) == 0);
  }
}

#[test]
fn compound_list_and_map_render_compactly_and_enforce_budgets() {
  let tpl = compile(r#"<div data-v="{v}">{v}</div>"#);
  let nested =
    TemplateValue::Map(map([("a", TemplateValue::List(vec![1.into(), true.into(), TemplateValue::Null, "x<y>".into()])), ("b", TemplateValue::Map(map([("k", TemplateValue::Float(1.5))])))]));
  assert_eq!(
    render_to_string(&tpl, &props([("v", nested.clone())]), &RenderContext::new()).unwrap(),
    r#"<div data-v="{a: [1, true, null, x&lt;y&gt;], b: {k: 1.5}}">{a: [1, true, null, x&lt;y&gt;], b: {k: 1.5}}</div>"#
  );
  assert_alloc_err(&render_to_string(&tpl, &props([("v", nested)]), &ctx_with_limits(|l| l.max_allocations = 32)), Some(32));
  assert_depth_err(&render_to_string(&compile("{v}"), &props([("v", nested_list(10, 1.into()))]), &ctx_with_limits(|l| l.max_depth = 4)), Some(4));
  for (item_slot, index_slot) in [(u32::MAX - 1, None), (u32::MAX, None), (0, Some(u32::MAX - 1)), (0, Some(u32::MAX)), (2, None), (0, Some(2))] {
    assert_wire_codec_err(&wire_tpl(
      0,
      WireExecProgram {
        ops: vec![WireExecOp::Loop(0)],
        expr_instrs: vec![WireExprInstr::PushNull],
        expr_progs: vec![((0, 1), 1, 1, 1)],
        root_range: (0, 1),
        max_slots: 2,
        loops: vec![(0, item_slot, index_slot, 0, (0, 0), (0, 0), 0, WireBlockBatch::default())],
        ..Default::default()
      },
    ));
  }
  let decoded = CompiledTemplate::from_postcard(&compile("{#each rows as row, r}{#each row as cell, c}[{r},{c}:{cell}]{/each}{/each}").to_postcard().unwrap()).unwrap();
  let p = props([("rows", TemplateValue::List(vec![TemplateValue::List(vec![10.into(), 20.into()]), TemplateValue::List(vec![30.into()])]))]);
  assert_eq!(render_to_string(&decoded, &p, &RenderContext::new()).unwrap(), "[0,0:10][0,1:20][1,0:30]");
  let fm: String = (0..20).map(|i| format!("const v{i} = {i};\n")).collect();
  let (heap_tpl, items_p) = (compile(&format!("---\n{fm}---\n{{#each items as it}}{{v19}}:{{it}}{{/each}}")), props([("items", TemplateValue::List(vec![1.into()]))]));
  assert_eq!(render_to_string(&heap_tpl, &items_p, &RenderContext::new()).unwrap(), "19:1");
  assert_alloc_err(&render_to_string(&heap_tpl, &items_p, &ctx_with_limits(|l| l.max_allocations = 128)), Some(128));
  let mk_fm = |n: usize| {
    let body: String = (1..n).map(|i| format!("const v{i} = v{} + 1;\n", i - 1)).collect();
    format!("---\nconst v0 = 1;\n{body}---\n<p>{{v{}}}</p>", n - 1)
  };
  assert_alloc_err(&render_to_string(&compile(&mk_fm(80)), &HashMap::new(), &ctx_with_limits(|l| l.max_allocations = 2048)), Some(2048));
  assert_eq!(render_to_string(&compile(&mk_fm(80)), &HashMap::new(), &ctx_with_limits(|l| l.max_allocations = 8192)).unwrap(), "<p>80</p>");
  let decoded_fm = CompiledTemplate::from_postcard(&compile(&mk_fm(500)).to_postcard().unwrap()).unwrap();
  assert_eq!(render_to_string(&decoded_fm, &HashMap::new(), &RenderContext::new()).unwrap(), "<p>500</p>");
}

#[test]
fn guarded_attr_fast_path_and_multipart_parity_and_budgets() {
  let ctx = RenderContext::new();
  let pairs: Vec<_> = [
    r#"<input id={v} name={v} />"#, r#"<input id="{""}{v}" name="{""}{v}" />"#, r#"<input id="{v}" name="{v}" />"#, r#"<input id="{""}{v}" name="{""}{v}" />"#, r#"<input id='{v}' name='{v}' />"#,
    r#"<input id='{""}{v}' name='{""}{v}' />"#, r#"<input id={props.v} name={props.v} />"#, r#"<input id="{""}{props.v}" name="{""}{props.v}" />"#,
    "---\nconst lv = v;\n---\n<input id={lv} name={lv} />", "---\nconst lv = v;\n---\n<input id=\"{''}{lv}\" name=\"{''}{lv}\" />", r#"{#each items as it}<input id={it.v} name={it.v} />{/each}"#,
    r#"{#each items as it}<input id="{""}{it.v}" name="{""}{it.v}" />{/each}"#, r#"<div id={v || ""}></div>"#, r#"<div id="{""}{v || ""}"></div>"#,
  ]
  .as_chunks::<2>()
  .0
  .iter()
  .map(|p| (compile(p[0]), compile(p[1])))
  .collect();
  let (empty, missing_field) = (HashMap::new(), props([("items", TemplateValue::List(vec![TemplateValue::Map(BTreeMap::new())]))]));
  for (i, (single, multi)) in pairs.iter().enumerate() {
    let p = if i == 5 { &missing_field } else { &empty };
    let (s_out, m_out) = (render_to_string(single, p, &ctx).unwrap(), render_to_string(multi, p, &ctx).unwrap());
    assert!(s_out == m_out && (i >= 6 || s_out == "<input />"), "missing parity failed for pair {i}: {s_out:?} vs {m_out:?}");
  }
  let omitted: [TemplateValue; 7] = ["location".into(), "window".into(), "cordis-s-0".into(), "cordis-root".into(), "".into(), "   ".into(), TemplateValue::Null];
  let kept: [TemplateValue; 9] =
    ["card-1".into(), "a&b\"c<d>".into(), 42.into(), (-7).into(), 0.into(), true.into(), false.into(), TemplateValue::Float(1.5), TemplateValue::List(vec![1.into(), "x".into()])];
  for (val, is_omitted) in omitted.iter().map(|v| (v, true)).chain(kept.iter().map(|v| (v, false))) {
    let (p_direct, p_loop) = (props([("v", val.clone())]), props([("items", TemplateValue::List(vec![TemplateValue::Map(map([("v", val.clone())]))]))]));
    for (i, (single, multi)) in pairs.iter().enumerate() {
      let p = if i == 5 { &p_loop } else { &p_direct };
      let (s_out, m_out) = (render_to_string(single, p, &ctx).unwrap(), render_to_string(multi, p, &ctx).unwrap());
      assert!(s_out == m_out && (!is_omitted || i >= 6 || s_out == "<input />"), "parity failed for pair {i} with {val:?}: {s_out:?} vs {m_out:?}");
    }
  }
  let ip = props([("items", TemplateValue::List(vec!["a".into(), "b".into()]))]);
  assert_eq!(
    render_to_string(&compile(r#"{#each items as it, idx}<li id={idx}>{it}</li>{/each}"#), &ip, &ctx).unwrap(),
    render_to_string(&compile(r#"{#each items as it, idx}<li id="{""}{idx}">{it}</li>{/each}"#), &ip, &ctx).unwrap(),
  );
  let (id_tpl, tight) = (compile(r#"<div id={v}></div>"#), ctx_with_limits(|l| l.max_allocations = 16));
  assert_eq!(render_to_string(&id_tpl, &props([("v", "location".into())]), &tight).unwrap(), "<div></div>");
  assert_alloc_err(&render_to_string(&id_tpl, &props([("v", "very-long-safe-dom-id-value".into())]), &tight), Some(16));
}

#[tokio::test]
async fn unicode_whitespace_guarded_fragment_id_parity_across_sync_async_and_stream() {
  let ctx = RenderContext::new();
  let tpls = [
    compile(r#"<div id={v} name={v}>ok</div>"#),
    compile(r#"<div id="{v}" name="{v}">ok</div>"#),
    compile(r#"<div id="{""}{v}" name="{""}{v}">ok</div>"#),
    compile(r#"{#each items as it}<div id={it.v} name={it.v}>ok</div>{/each}"#),
  ];
  for val in ["\u{00A0}location\u{00A0}", "\u{2003}window", "document\u{3000}", "\u{3000}", "\u{00A0}cordis-x\u{2003}", "\u{2003}$cordis_rt"] {
    let p_direct = props([("v", TemplateValue::String(val.into()))]);
    let p_loop = props([("items", TemplateValue::List(vec![TemplateValue::Map(map([("v", TemplateValue::String(val.into()))]))]))]);
    for (idx, tpl) in tpls.iter().enumerate() {
      let p = if idx == 3 { &p_loop } else { &p_direct };
      assert_eq!(render_all_modes(tpl, p, &ctx).await, "<div>ok</div>", "leaked Unicode-padded blocked id {val:?} in tpl {idx}");
    }
  }
  assert_eq!(render_all_modes(&tpls[0], &props([("v", TemplateValue::String("card-1".into()))]), &ctx).await, r#"<div id="card-1" name="card-1">ok</div>"#);
  assert_eq!(
    render_all_modes(&compile(r#"<a title="{v}" data-u={v} data-p="{""}{v}">{v}</a>"#), &str_props(&["v", "it's <ok> & \"fine\""]), &ctx).await,
    r#"<a title="it&#39;s &lt;ok&gt; &amp; &quot;fine&quot;" data-u="it&#39;s &lt;ok&gt; &amp; &quot;fine&quot;" data-p="it&#39;s &lt;ok&gt; &amp; &quot;fine&quot;">it's &lt;ok&gt; &amp; "fine"</a>"#,
  );
  let expr_tpl = compile(
    "---\nconst pmap = props;\nconst big = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34];\n---\n<p>{pmap[\"k\"]}|{props[\"k\"]}|{props[dynKey]}|{arr[1]}|{arr[99]}|{arr[-1]}|{big.length}|{big[34]}|{#each [10, 20, 30] as n}{n},{/each}</p>",
  );
  let expr_props = props([("k", "val".into()), ("dynKey", "k".into()), ("arr", TemplateValue::List(vec!["a".into(), "b".into()]))]);
  assert_eq!(render_to_string(&expr_tpl, &expr_props, &ctx).unwrap(), "<p>val|val|val|b|||35|34|10,20,30,</p>");
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts =
    Arc::new(HostRegistry::from([("sum_slice".into(), HostEntry::Slice(Arc::new(|args| sum_ints(args.iter())))), ("sum_ref".into(), HostEntry::Ref(Arc::new(|args| sum_ints(args.iter().copied()))))]));
  assert_eq!(render_to_string(&compile("<p>{sum_slice(1,2,3,4,5,6,7,8,9,10)}|{sum_ref(1,2,3,4,5,6,7,8,9,10)}</p>"), &HashMap::new(), &host_ctx).unwrap(), "<p>55|55</p>");
  assert!(matches!(render_to_string(&compile("<p>{no_such_host(1)}</p>"), &HashMap::new(), &host_ctx), Err(TemplateError::Vm { kind: VmErrorKind::UnknownHostFunction { .. }, .. })));
  let (guarded_tpl, long_id, tight_alloc) = (compile(r#"<div id={v}>x</div>"#), props([("v", TemplateValue::String("a".repeat(256)))]), ctx_with_limits(|l| l.max_allocations = 32));
  assert!(matches!(render_to_string(&guarded_tpl, &long_id, &ctx_with_limits(|l| l.max_fuel = 3)), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })));
  assert_alloc_err(&render_to_string(&guarded_tpl, &long_id, &tight_alloc), None);
  assert_alloc_err(&render_to_string(&expr_tpl, &expr_props, &tight_alloc), None);
}

#[test]
fn batched_single_prop_loops_and_consistent_apos_attr_escaping() {
  let ctx = ctx_with_components([
    ("SingleList", r#"<ul>{#each props.items as it}<li>{it}:{items.length}:{missing}</li>{/each}</ul>"#),
    ("SingleRepeat", r#"<p>{#each [1, 2, 3] as n}[{n}:{label}:{missing}]{/each}</p>"#),
    ("SinglePropsObj", r#"<p>{#each [1, 2] as n}[{n}:{props.tag}:{missing}]{/each}</p>"#),
  ]);
  let html = render_ok(
    r#"<SingleList items={items} /><SingleRepeat label="ok" /><SinglePropsObj props={obj} />"#,
    &props([("items", TemplateValue::List(vec!["a".into(), "b".into()])), ("obj", TemplateValue::Map(map([("tag", "v1".into())])))]),
    &ctx,
  );
  assert_eq!(html, "<ul><li>a:2:</li><li>b:2:</li></ul><p>[1:ok:][2:ok:][3:ok:]</p><p>[1:v1:][2:v1:]</p>");
  let long_url = format!("https://example.com/{}/it's?a=1&b=2", "p".repeat(32));
  let p = str_props(&["q", "a'b\"c&<d>", "empty", "", "short_url", "/it's?x=1&y=2", "long_url", &long_url, "srcset", "/img/it's.png 1x, /img/a'b.png 2x"]);
  let rendered =
    render_ok(r#"<a data-q="pre-{q}" data-u={q} data-empty={empty} href={short_url} data-href="{long_url}" ping="/pre/{short_url}" srcset={srcset} title="x'{q}">{q}</a>"#, &p, &RenderContext::new());
  assert!(!rendered.contains("&#x27;"));
  assert_eq!(
    rendered,
    format!(
      r#"<a data-q="pre-a&#39;b&quot;c&amp;&lt;d&gt;" data-u="a&#39;b&quot;c&amp;&lt;d&gt;" data-empty="" href="/it&#39;s?x=1&amp;y=2" data-href="https://example.com/{}/it&#39;s?a=1&amp;b=2" ping="/pre//it&#39;s?x=1&amp;y=2" srcset="/img/it&#39;s.png 1x, /img/a&#39;b.png 2x" title="x'a&#39;b&quot;c&amp;&lt;d&gt;">a'b"c&amp;&lt;d&gt;</a>"#,
      "p".repeat(32)
    )
  );
}

#[test]
fn bound_vm_stack_depth_and_expression_arity_regressions() {
  let huge_list = format!("{{[{}]}}", csv_zeros(65_536));
  assert!(huge_list.len() < DEFAULT_MAX_SOURCE_BYTES);
  for bad in [&huge_list, &format!("{{[{}]}}", csv_zeros(MAX_EXPR_ARITY + 1)), &format!("{{f({})}}", csv_zeros(MAX_EXPR_ARITY + 1))] {
    assert_parse_err(bad, "arity");
  }
  assert_eq!(render_empty(&format!("{{[{}].length}}", csv_zeros(MAX_EXPR_ARITY))), MAX_EXPR_ARITY.to_string());
  assert!(TemplateCompiler::new().compile(&format!("{{f({})}}", csv_zeros(MAX_EXPR_ARITY))).is_ok());
  // Deserialized bytecode exceeding MAX_EXPR_ARITY or MAX_EXPR_STACK must be rejected with Codec error.
  for bad in [
    wire_tpl(
      0,
      WireExecProgram {
        ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
        expr_instrs: vec![WireExprInstr::MakeList((MAX_EXPR_ARITY + 1) as u32)],
        expr_progs: vec![((0, 1), 1, 1, 1)],
        root_range: (0, 1),
        ..Default::default()
      },
    ),
    wire_tpl(
      0,
      WireExecProgram {
        pool: "f".into(),
        ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
        expr_instrs: vec![WireExprInstr::Call((0, 1), (MAX_EXPR_ARITY + 1) as u32)],
        expr_progs: vec![((0, 1), 1, 1, 1)],
        root_range: (0, 1),
        ..Default::default()
      },
    ),
    wire_tpl(
      0,
      WireExecProgram {
        ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
        expr_instrs: vec![WireExprInstr::PushInt(0)],
        expr_progs: vec![((0, 1), 1, 1, (MAX_EXPR_STACK + 1) as u16)],
        root_range: (0, 1),
        ..Default::default()
      },
    ),
    wire_tpl(
      0,
      WireExecProgram {
        ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
        expr_instrs: vec![WireExprInstr::StackOverflowErr],
        expr_progs: vec![((0, 1), 1, 1, 1)],
        root_range: (0, 1),
        ..Default::default()
      },
    ),
  ] {
    assert_wire_codec_err(&bad);
  }
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts = Arc::new(HostRegistry::from([
    ("zero_slice".into(), HostEntry::Slice(Arc::new(|args| Ok(TemplateValue::Int(if args.is_empty() { 7 } else { -1 }))))),
    ("zero_ref".into(), HostEntry::Ref(Arc::new(|args| Ok(TemplateValue::Int(if args.is_empty() { 9 } else { -1 }))))),
    ("sum_slice".into(), HostEntry::Slice(Arc::new(|args| sum_ints(args.iter())))),
  ]));
  let mut tight_ctx = host_ctx.clone();
  tight_ctx.limits.max_allocations = 39;
  [format!("{{[{}].length}}", csv_zeros(40)), format!("{{sum_slice({})}}", csv_zeros(40))]
    .into_iter()
    .for_each(|s| assert_alloc_err(&render_to_string(&compile(&s), &HashMap::new(), &tight_ctx), Some(39)));
  assert_eq!(
    (
      render_to_string(&compile("{1 + 2 * 3}"), &HashMap::new(), &ctx_with_limits(|l| l.max_allocations = 1)).unwrap(),
      render_to_string(&compile("{[1, 2, 3].length}"), &HashMap::new(), &ctx_with_limits(|l| l.max_allocations = 10)).unwrap(),
      render_ok(
        "{[].length}|{zero_slice()}|{zero_ref()}|{[1, [2, 3, 4], []].length}|{[1, [2, 3, 4], []][1][2]}|{1 + [10, 20, 30][2]}|{sum_slice([1, 2].length, [3, 4, 5].length, zero_slice())}",
        &HashMap::new(),
        &host_ctx
      ),
    ),
    ("7".into(), "3".into(), "0|7|9|3|4|31|12".into())
  );
}

#[test]
fn bound_expanded_expr_dag_and_bytecode_count() {
  // Malformed ExecProgram wire payloads: cycle in ops, out-of-bounds pool/UTF-8 span, out-of-bounds OpRange,
  // out-of-bounds prop_order, under-reported batch cost, and excessive nesting depth.
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::Cond(0)],
      expr_instrs: vec![WireExprInstr::PushBool(true)],
      expr_progs: vec![((0, 1), 1, 1, 1)],
      root_range: (0, 1),
      conds: vec![(vec![(0, 0, (0, 1))], (0, 0), 0)],
      ..Default::default()
    },
  ));
  // Out-of-bounds pool span and mid-UTF8 char-boundary span
  for bad_span in [(0, 10), (1, 1)] {
    assert_wire_codec_err(&wire_tpl(0, WireExecProgram { pool: "é".into(), ops: vec![WireExecOp::StaticHtml(bad_span)], root_range: (0, 1), ..Default::default() }));
  }
  // Out-of-bounds OpRange and out-of-bounds component prop key span
  assert_wire_codec_err(&wire_tpl(0, WireExecProgram { root_range: (0, 5), ..Default::default() }));
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      pool: "Carda".into(),
      ops: vec![WireExecOp::ComponentCall(0)],
      root_range: (0, 1),
      components: vec![WireComponentExec { name: (0, 4), props: vec![((9, 1), WireFastPropArg::Static(TemplateValue::Int(1)))], ..Default::default() }],
      ..Default::default()
    },
  ));
  // Excessive expression depth and excessive Cond nesting depth fail with DepthExceeded
  let deep_expr = wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::PushBool(true)],
      expr_progs: vec![((0, 1), 1, (MAX_EXEC_BUILD_DEPTH + 1) as u16, 1)],
      root_range: (0, 1),
      ..Default::default()
    },
  );
  assert!(matches!(
    CompiledTemplate::from_postcard_with_limits(&deep_expr, &VmLimits { max_depth: MAX_EXEC_BUILD_DEPTH, ..VmLimits::default() }),
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: MAX_EXEC_BUILD_DEPTH }, .. })
  ));
  let mut cond_ops = Vec::new();
  let mut conds = Vec::new();
  for i in 0..=MAX_EXEC_BUILD_DEPTH {
    cond_ops.push(WireExecOp::Cond(i as u32));
    let next_range = if i == MAX_EXEC_BUILD_DEPTH { (0, 0) } else { ((i + 1) as u32, (i + 2) as u32) };
    conds.push((vec![(0, 0, next_range)], (0, 0), 0));
  }
  let deep_cond =
    wire_tpl(0, WireExecProgram { ops: cond_ops, expr_instrs: vec![WireExprInstr::PushBool(true)], expr_progs: vec![((0, 1), 1, 1, 1)], root_range: (0, 1), conds, ..Default::default() });
  assert!(matches!(
    CompiledTemplate::from_postcard_with_limits(&deep_cond, &VmLimits { max_depth: MAX_EXEC_BUILD_DEPTH, ..VmLimits::default() }),
    Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: MAX_EXEC_BUILD_DEPTH }, .. })
  ));
  let compiled = compile(
    "---\nconst doubled = count * 2;\nconst label = active ? \"on\" : \"off\";\n---\n<section data-state={label}><h1>{title}</h1><p>{doubled + 1}</p>{#each items as item, idx}<span>{idx}:{item}</span>{/each}</section>",
  );
  // Cloning CompiledTemplate shares the same Arc<ExecProgram> pointer in O(1) with zero re-lowering.
  let cloned = compiled.clone();
  assert_eq!(compiled, cloned);
  let decoded = CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).unwrap();
  assert_eq!(decoded, compiled);
  let p = props([("title", "Cordis".into()), ("count", 21.into()), ("active", true.into()), ("items", TemplateValue::List(vec!["a".into(), "b".into()]))]);
  let expected = "<section data-state=\"on\"><h1>Cordis</h1><p>43</p><span>0:a</span><span>1:b</span></section>";
  assert_eq!((render_to_string(&compiled, &p, &RenderContext::new()).unwrap(), render_to_string(&decoded, &p, &RenderContext::new()).unwrap()), (expected.into(), expected.into()));

  // Crafted expression fuel bypasses must be rejected with TemplateError::Codec.
  // 1. Zero static_fuel on non-empty expression.
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::PushInt(1)],
      expr_progs: vec![((0, 1), 0, 1, 1)],
      root_range: (0, 1),
      ..Default::default()
    },
  ));
  // 2. Under-reported straight-line fuel (2 PushInt instructions require 6 credits = 2 fuel, given 1).
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::PushInt(1), WireExprInstr::PushInt(2)],
      expr_progs: vec![((0, 2), 1, 1, 2)],
      root_range: (0, 1),
      ..Default::default()
    },
  ));
  // 3. Zero-fuel BranchGuard chain exceeding 1 fuel unit (3 credits): 4 BranchGuard(0, 1) instructions underflow.
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::BranchGuard(0, 1), WireExprInstr::BranchGuard(0, 1), WireExprInstr::BranchGuard(0, 1), WireExprInstr::BranchGuard(0, 1)],
      expr_progs: vec![((0, 4), 1, 1, 1)],
      root_range: (0, 1),
      ..Default::default()
    },
  ));
  // 4. Crafted Jump chain exceeding static_fuel credits.
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::Jump(1), WireExprInstr::Jump(2), WireExprInstr::Jump(3), WireExprInstr::Jump(4)],
      expr_progs: vec![((0, 4), 1, 1, 1)],
      root_range: (0, 1),
      ..Default::default()
    },
  ));
  // 5. Crafted CheckHost chain exceeding static_fuel credits.
  assert_wire_codec_err(&wire_tpl(
    0,
    WireExecProgram {
      pool: "fn".into(),
      ops: vec![WireExecOp::WriteExpr { prog_idx: 0, ctx: Some(EscapeContext::Text), span: 0 }],
      expr_instrs: vec![WireExprInstr::CheckHost((0, 2)), WireExprInstr::CheckHost((0, 2)), WireExprInstr::CheckHost((0, 2)), WireExprInstr::CheckHost((0, 2))],
      expr_progs: vec![((0, 4), 1, 1, 1)],
      root_range: (0, 1),
      ..Default::default()
    },
  ));
  // 6. Empty expr_progs slice with static_fuel = 0 remains valid.
  let empty_expr = wire_tpl(0, WireExecProgram { expr_progs: vec![((0, 0), 0, 0, 0)], ..Default::default() });
  assert!(CompiledTemplate::from_postcard(&empty_expr).is_ok());
  // 7. Complex valid compiled template with nested calls, ternaries, short-circuits, and straight-line batches round-trips cleanly.
  let complex = compile("---\nconst v = (a && b) || (c ? f(g(1, 2), h()) : k(3));\n---\n<div><p>{v}</p><span>{a ? (b ? \"x\" : \"y\") : (c || \"z\")}</span></div>");
  let complex_rt = CompiledTemplate::from_postcard(&complex.to_postcard().unwrap()).unwrap();
  assert_eq!(complex_rt, complex);
}

#[tokio::test]
async fn inline_style_attr_strict_css_sanitization_blocks_xss_exfil_and_bypasses() {
  let ctx = RenderContext::new();
  assert_all_modes_pairs(
    &[
      r#"<div style="color: red; font-size: 14px; background-color: #fff"></div>"#, r#"<div style="color: red; font-size: 14px; background-color: #fff"></div>"#,
      r#"<div style="font-family: 'Inter', sans-serif; margin: 0 auto"></div>"#, r#"<div style="font-family: &#39;Inter&#39;, sans-serif; margin: 0 auto"></div>"#,
      r#"<div style="background: linear-gradient(90deg, red, blue); --gap: 8px"></div>"#, r#"<div style="background: linear-gradient(90deg, red, blue); --gap: 8px"></div>"#,
      r#"<div style="color: /* safe comment */ red; margin: 0"></div>"#, r#"<div style="color: /* safe comment */ red; margin: 0"></div>"#, r#"<div style=""></div>"#, r#"<div style=""></div>"#,
    ],
    &HashMap::new(),
    &ctx,
  )
  .await;
  assert_eq!(
    (
      render_all_modes(&compile("<div style={s}></div>"), &props([("s", "display: flex; gap: 8px; color: rgb(10, 20, 30)".into())]), &ctx).await,
      render_all_modes(&compile("<div style={s}></div>"), &props([("s", TemplateValue::Null)]), &ctx).await,
      render_all_modes(&compile(r#"<div style="color: {c}; margin: 0"></div>"#), &props([("c", "rebeccapurple".into())]), &ctx).await,
    ),
    (r#"<div style="display: flex; gap: 8px; color: rgb(10, 20, 30)"></div>"#.into(), r#"<div style=""></div>"#.into(), r#"<div style="color: rebeccapurple; margin: 0"></div>"#.into())
  );
  let (dyn_tpl, upper_dyn_tpl) = (compile("<div style={s}></div>"), compile("<div STYLE={s}></div>"));
  for payload in [
    "width: expression(alert(1))", "behavior: url(evil.htc)", "-moz-binding: url(evil.xml#xss)", "color: javascript:alert(1)", "color: vbscript:msgbox(1)",
    "background: url(https://evil.com/leak?c=1)", "BACKGROUND: URL(https://evil.com/leak)", "background-image: image-set(url(x.png) 1x)", "background-image: -webkit-image-set('x.png' 1x)",
    "@import 'https://evil.com/a.css'", "@charset 'utf-7';", "background: data:image/svg+xml,<svg/>", r"background: \75 rl(https://evil.com)", r"width: \65 xpression(1)",
    "background: u/**/rl(https://evil.com)", "width: ex/*x*/pression(1)", "color: red; /* unclosed comment", "color: red\0", "color: red\\\0", r"color: red\000000", "color: red; content: '<'",
    "color: red</style><script>alert(1)</script>",
  ] {
    let p = props([("s", payload.into())]);
    assert_eq!(
      (
        render_all_modes(&dyn_tpl, &p, &ctx).await,
        render_all_modes(&upper_dyn_tpl, &p, &ctx).await,
        render_all_modes(&compile(&format!(r#"<div style="{payload}"></div>"#)), &HashMap::new(), &ctx).await
      ),
      (r#"<div style=""></div>"#.into(), r#"<div STYLE=""></div>"#.into(), r#"<div style=""></div>"#.into())
    );
  }
  let ep = str_props(&["x", "r", "c", "red; background: url(https://evil.com)"]);
  for src in [
    r#"<div style="background: &#117;rl(https://evil.com)"></div>"#, "<div style=background:url(https://evil.com)></div>", r#"<div style="background: u{x}l(https://evil.com)"></div>"#,
    r#"<div style="color: {c}"></div>"#,
  ] {
    assert_eq!(render_all_modes(&compile(src), &ep, &ctx).await, r#"<div style=""></div>"#);
  }
}

#[tokio::test]
async fn iso29119_inline_map_and_slot_spill_boundary_values() {
  for n in [7usize, 8, 9] {
    let (comp, attrs, exp) =
      ((0..n).map(|i| format!("{{p{i}}}-")).collect::<String>(), (0..n).map(|i| format!(" p{i}=\"v{i}\"")).collect::<String>(), (0..n).map(|i| format!("v{i}-")).collect::<String>());
    assert_eq!(render_all_modes(&compile(&format!("<P{attrs} />")), &HashMap::new(), &ctx_with_components([("P", comp.as_str())])).await, exp);
  }
  for n in [3usize, 4, 5] {
    let (comp, ch, exp) = (
      (0..n).map(|i| format!("<slot name=\"s{i}\" />|")).collect::<String>(),
      (0..n).map(|i| format!("<span slot=\"s{i}\">c{i}</span>")).collect::<String>(),
      (0..n).map(|i| format!("<span>c{i}</span>|")).collect::<String>(),
    );
    assert_eq!(render_all_modes(&compile(&format!("<S>{ch}</S>")), &HashMap::new(), &ctx_with_components([("S", comp.as_str())])).await, exp);
  }
  let (base_ctx, xs_p) = (RenderContext::new(), props([("xs", TemplateValue::List(vec!["a".into(), "b".into()]))]));
  for n in [3usize, 4, 5, 15, 16, 17] {
    let (fm, body, exp) =
      ((0..n).map(|i| format!("const v{i} = {i};\n")).collect::<String>(), (0..n).map(|i| format!("{{v{i}}},")).collect::<String>(), (0..n).map(|i| format!("{i},")).collect::<String>());
    assert_eq!(render_all_modes(&compile(&format!("---\n{fm}---\n{body}{{#each xs as item}}[{{item}}]{{/each}}")), &xs_p, &base_ctx).await, format!("{exp}[a][b]"));
  }
  let mut host_ctx = RenderContext::new();
  host_ctx.hosts = Arc::new(HostRegistry::from([("sum_all".into(), HostEntry::Ref(Arc::new(|args| sum_ints(args.iter().copied()))))]));
  for n in [7usize, 8, 9] {
    let args = (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    assert_eq!(render_all_modes(&compile(&format!("{{sum_all({args})}}")), &HashMap::new(), &host_ctx).await, (n * (n + 1) / 2).to_string());
  }
  for n in [31usize, 32, 33] {
    let items = (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    assert_eq!(render_all_modes(&compile(&format!("{{[{items}].length}}")), &HashMap::new(), &base_ctx).await, n.to_string());
  }
}

#[test]
fn compile_time_enforces_expr_nodes_stack_and_exec_depth_limits() {
  assert_parse_err(&"{1}".repeat(MAX_EXPR_NODES + 1), "maximum");
  assert_parse_err(&"{0}".repeat(65_540), "");
  let leaf = format!("[{}]", csv_zeros(32));
  let mid = format!("[{}]", std::iter::repeat_n(leaf.as_str(), 32).collect::<Vec<_>>().join(","));
  let big_expr = format!("[{}]", std::iter::repeat_n(mid.as_str(), 65).collect::<Vec<_>>().join(","));
  assert!(matches!(cordis_template::compile_expression(&big_expr, SourceSpan::default(), &VmLimits::default()), Err(TemplateError::Parse { .. })));
  assert_parse_err(&format!("{{[{}]}}", csv_zeros(2050)), "");
  let prefix = format!("[{},", csv_zeros(127));
  let deep_stack = (0..17).fold(String::from("1"), |acc, _| format!("{prefix}{acc}]"));
  assert_parse_err(&format!("{{{deep_stack}}}"), &MAX_EXPR_STACK.to_string());
  assert!(matches!(cordis_template::compile_expression(&deep_stack, SourceSpan::default(), &VmLimits::default()), Err(TemplateError::Parse { .. })));
  let mut high_depth = TemplateCompiler::new();
  high_depth.limits.max_depth = 500;
  let deep_parens = format!("{{{}}}", "(".repeat(MAX_EXEC_BUILD_DEPTH + 10) + "1" + &")".repeat(MAX_EXEC_BUILD_DEPTH + 10));
  assert!(matches!(high_depth.compile(&deep_parens), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit }, .. }) if limit == MAX_EXEC_BUILD_DEPTH));
  let ok_tpl = compile(&format!("{{[{}].length}}", csv_zeros(120)));
  let decoded = CompiledTemplate::from_postcard(&ok_tpl.to_postcard().unwrap()).unwrap();
  assert_eq!(render_to_string(&decoded, &HashMap::new(), &RenderContext::new()).unwrap(), "120");
}

#[test]
fn loop_components_multi_slot_nested_recursive_dup_props_and_service_parity() {
  let items: Vec<TemplateValue> =
    (0..12).map(|i| TemplateValue::Map(map([("title", format!("T{i}").into()), ("tier", (if i % 2 == 0 { "pro" } else { "std" }).into()), ("body", format!("B{i}").into())]))).collect();
  let p = props([("items", TemplateValue::List(items))]);
  let (badge_src, dup_src, shadow_src) = ("<em>{props.label}:{props.extra}</em>", "<span>{props.k}:{props.x}</span>", "<b>{props.title}</b>");
  let card_src = concat!(
    "<article data-t={props.tier}><h3>{props.title}</h3><Badge label={props.tier} />",
    "<i data-s1><slot name=\"s1\" /></i><i data-s2><slot name=\"s2\" /></i><i data-s3><slot name=\"s3\" /></i><i data-s4><slot name=\"s4\" /></i><i data-s5><slot name=\"s5\" /></i><main><slot /></main></article>",
  );
  let page_body = concat!(
    "{#each items as it, idx}<Card title={it.title} tier={it.tier}>",
    "<u slot=\"s1\">1:{idx}</u><u slot=\"s2\">2</u><u slot=\"s3\">3</u><u slot=\"s4\">4</u><u slot=\"s5\">5</u><p>{it.body}</p></Card>",
    "<Dup k=\"first\" x=\"1\" k=\"last\" /><Shadow props={it} />{/each}",
  );
  let mut ctx = ctx_with_components([("Card", card_src), ("Dup", dup_src), ("Shadow", shadow_src)]);
  let badge_schema = PropSchema::from([("label".into(), Some("def".into())), ("extra".into(), Some("ok".into()))]);
  Arc::make_mut(&mut ctx.components).insert("Badge".into(), Arc::new(TemplateCompiler::new().compile_with_props(badge_src, badge_schema).unwrap()));
  ctx.limits = VmLimits { max_fuel: 500_000, max_depth: 64, max_loop_iterations: 1_000, max_allocations: 2 * 1024 * 1024 };
  let direct_html = render_to_string(&compile(page_body), &p, &ctx).unwrap();
  assert!(["<em>pro:ok</em>", "<span>last:1</span>", "<b>T0</b>", "<i data-s5><u>5</u></i>"].iter().all(|s| direct_html.contains(s)));
  let svc = TemplateService::with_config(cordis_template::TemplateConfig { limits: ctx.limits, ..Default::default() });
  let (card_tpl, index_tpl) = (
    format!("---\nimport Badge from \"./badge.cordis\"\n---\n{card_src}"),
    format!("---\nimport Card from \"../components/card.cordis\"\nimport Dup from \"../components/dup.cordis\"\nimport Shadow from \"../components/shadow.cordis\"\n---\n{page_body}"),
  );
  crate::register_templates(
    &svc,
    &[
      "components/badge.cordis", "---\nconst extra = props.extra || \"ok\";\n---\n<em>{props.label}:{extra}</em>", "components/card.cordis", &card_tpl, "components/dup.cordis", dup_src,
      "components/shadow.cordis", shadow_src, "pages/index.cordis", &index_tpl,
    ],
  );
  assert_eq!(direct_html, svc.render("pages/index.cordis", &p).unwrap().html);
  let (rec_src, rec_page) = ("{#if props.n > 0}({props.n}<Rec n={props.n - 1} />){:else}0{/if}", "{#each xs as x}<Rec n={x} />{/each}");
  let rec_props = props([("xs", TemplateValue::List(vec![2.into(), 1.into()]))]);
  let rec_direct = render_to_string(&compile(rec_page), &rec_props, &ctx_with_components([("Rec", rec_src)])).unwrap();
  assert_eq!(rec_direct, "(2(10))(10)");
  let rec_svc = TemplateService::new();
  let (rec_comp_tpl, rec_page_tpl) = (format!("---\nimport Rec from \"./rec.cordis\"\n---\n{rec_src}"), format!("---\nimport Rec from \"../components/rec.cordis\"\n---\n{rec_page}"));
  crate::register_templates(&rec_svc, &["components/rec.cordis", &rec_comp_tpl, "pages/rec.cordis", &rec_page_tpl]);
  assert_eq!(rec_svc.render("pages/rec.cordis", &rec_props).unwrap().html, rec_direct);
  let big_lit = "x".repeat(256);
  assert_alloc_err(&render_to_string(&compile(&format!("---\nconst s = \"{big_lit}\";\n---\n{{s}}")), &HashMap::new(), &ctx_with_limits(|l| l.max_allocations = 100)), Some(100));
  let mut comp_ctx = ctx_with_components([("Echo", "{props.msg}")]);
  comp_ctx.limits.max_allocations = 100;
  assert_alloc_err(&render_to_string(&compile(&format!(r#"<Echo msg={{true ? "{big_lit}" : ""}} />"#)), &HashMap::new(), &comp_ctx), Some(100));
  assert_alloc_err(&render_to_string(&compile(&format!("{{[{}].length}}", csv_zeros(64))), &HashMap::new(), &ctx_with_limits(|l| l.max_allocations = 32)), Some(32));
  let mut host_ctx = ctx_with_limits(|l| l.max_allocations = 16);
  host_ctx.hosts = Arc::new(HostRegistry::from([
    ("cnt_slice".into(), HostEntry::Slice(Arc::new(|args| Ok(TemplateValue::Int(args.len() as i64))))),
    ("cnt_ref".into(), HostEntry::Ref(Arc::new(|args| Ok(TemplateValue::Int(args.len() as i64))))),
  ]));
  for fn_name in ["cnt_slice", "cnt_ref"] {
    assert_alloc_err(&render_to_string(&compile(&format!("{{{fn_name}({})}}", csv_zeros(20))), &HashMap::new(), &host_ctx), Some(16));
  }
  let mut slot_ctx = ctx_with_components([("Box", r#"<slot name="a"/><slot name="b"/>"#)]);
  slot_ctx.limits.max_allocations = 16;
  assert_alloc_err(&render_to_string(&compile(r#"<Box><span slot="a">1</span><span slot="b">2</span></Box>"#), &HashMap::new(), &slot_ctx), Some(16));
}

#[test]
fn render_to_string_async_single_slot_timeout_outside_tokio_runtime_does_not_panic() {
  assert!(tokio::runtime::Handle::try_current().is_err(), "test must execute outside a Tokio runtime");
  let yielded = Arc::new(AtomicBool::new(false));
  let y = Arc::clone(&yielded);
  let opts =
    cordis_ssr::RenderOptions { boundary_timeout: Some(std::time::Duration::from_millis(50)), render_timeout: Some(std::time::Duration::from_millis(100)), ..cordis_ssr::RenderOptions::default() };
  let ctx = RenderContext::new().with_options(opts).with_async_slot("s", move || {
    let y = Arc::clone(&y);
    std::future::poll_fn(move |cx| {
      if !y.swap(true, Ordering::SeqCst) {
        cx.waker().wake_by_ref();
        Poll::Pending
      } else {
        Poll::Ready(Ok("<span>resolved</span>".to_owned()))
      }
    })
  });
  let (tpl, empty, mut cx) = (compile("<div><slot name=\"s\" /></div>"), HashMap::new(), Context::from_waker(Waker::noop()));
  let mut fut = std::pin::pin!(render_to_string_async(&tpl, &empty, &ctx));
  let result = (0..16).find_map(|_| if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) { Some(out) } else { None });
  assert_eq!(result.expect("future should complete without a Tokio runtime").unwrap(), "<div><span>resolved</span></div>");
}

#[tokio::test(start_paused = true)]
async fn render_to_string_async_single_slot_failure_and_timeout_emit_default_fallback() {
  let (no_fb, empty_fb, inline_fb) = (compile("<main><slot name=\"s\" /></main>"), compile("<main><slot name=\"s\"></slot></main>"), compile("<main><slot name=\"s\"><em>local</em></slot></main>"));
  let fail_ctx = RenderContext::new().with_async_slot("s", || async { Err(TemplateError::Render("slot failed".into())) });
  let timeout_ctx = RenderContext::new()
    .with_options(cordis_ssr::RenderOptions { boundary_timeout: Some(std::time::Duration::from_millis(50)), ..cordis_ssr::RenderOptions::default() })
    .with_async_slot("s", std::future::pending::<Result<String, TemplateError>>);
  for ctx in [&fail_ctx, &timeout_ctx] {
    let (r_no, r_empty, r_inline) = (
      render_to_string_async(&no_fb, &HashMap::new(), ctx).await.unwrap(),
      render_to_string_async(&empty_fb, &HashMap::new(), ctx).await.unwrap(),
      render_to_string_async(&inline_fb, &HashMap::new(), ctx).await.unwrap(),
    );
    assert_eq!(r_no, r_empty);
    assert!(r_no.starts_with("<main><section role=\"alert\" data-cordis-error-digest=\"") && r_no.ends_with("\"><p>This section is temporarily unavailable.</p></section></main>"), "{r_no}");
    assert_eq!(r_inline, "<main><em>local</em></main>");
  }
  let expected_exposed = format!("<main>{}</main>", cordis_ssr::FALLBACK);
  let exposed_ctx = RenderContext::new()
    .with_options(cordis_ssr::RenderOptions::default().with_error_redaction(cordis_ssr::ErrorRedaction::Expose))
    .with_async_slot("s", || async { Err(TemplateError::Render("slot failed".into())) });
  assert_eq!(render_to_string_async(&no_fb, &HashMap::new(), &exposed_ctx).await.unwrap(), expected_exposed);
}

#[tokio::test]
async fn sanitized_attr_fast_path_parity_and_srcset_bypass_regression() {
  let ctx = RenderContext::new();
  let ref_san = |val: &str, is_srcset: bool| {
    let mut out = String::new();
    let emit = |seg: &str| {
      cordis_ssr::write_escaped_attr(seg, &mut out);
      Ok::<(), std::convert::Infallible>(())
    };
    let _ = if is_srcset { cordis_ssr::visit_sanitized_srcset_attr(val, emit) } else { cordis_ssr::visit_sanitized_url_attr(val, emit) };
    out
  };
  let (srcset_tpl, imagesrcset_tpl, href_tpl, src_tpl) =
    (compile("<img srcset={v} />"), compile("<link rel=\"preload\" as=\"image\" imagesrcset={v} />"), compile("<a href={v}>x</a>"), compile("<img src={v} />"));
  for val in [
    "https://a.com/1.png, javascript:alert(1)", "https://a.com/1.png, javascript:evil", "http://a.com/1.png, javascript:evil", "https://a.com/1.png, //evil.com/x.png",
    "https://a.com/1.png, data:text/html,x", "https://a.com/1.png,,, javascript:evil", "https://a.com/1.png 1x,javascript:alert(1)", "https://a.com/1.png 1x,javascript:evil",
    "https://a.com/1.png\x00, javascript:evil", "https://a.com/1.png\x1f, javascript:evil", "https://a.com/1.png\x7f, javascript:evil", "https://a.com/1.png\x00 1x, javascript:evil 2x",
    "https://a.com/1.png\x7f 1x, javascript:evil 2x", "https://a.com/1.png 1x\x00, javascript:evil", "https://a.com/1.png 1x\x1f, javascript:evil", "https://a.com/1.png 1x\x7f, javascript:evil",
    "https://a.com/1.png 1x, \x00javascript:alert(1)", "https://a.com/1.png 1x, \x1fjavascript:evil", "https://res.cloudinary.com/demo/w_300,c_scale/a.jpg 300w, data:text/html,<svg/> 600w",
  ] {
    let (expected, p) = (ref_san(val, true), props([("v", val.into())]));
    let (img, link) = (render_all_modes(&srcset_tpl, &p, &ctx).await, render_all_modes(&imagesrcset_tpl, &p, &ctx).await);
    assert_eq!((&img, &link), (&format!("<img srcset=\"{expected}\" />"), &format!("<link rel=\"preload\" as=\"image\" imagesrcset=\"{expected}\" />")), "srcset mismatch for {val:?}");
    assert!(!img.contains("javascript:") && !img.contains("data:text/html") && !img.contains("//evil.com"), "srcset leaked unsafe candidate for {val:?}: {img}");
  }
  for val in [
    "https://a.com/1.png,javascript:alert(1)", "https://a.com/1.png,2.png 1x, https://b.com/3.png 2x", "https://a.com/1.png\x00 1x", "https://a.com/1.png\x1f 1x", "https://a.com/1.png\x7f 1x",
    "https://a.com/1.png 1x\x00", "https://a.com/1.png 1x\x1f", "https://a.com/1.png 1x\x7f", "https://a.com/1.png 1x, \x00 2x", "https://a.com/1.png?a=1&b=2 1x, http://b.com/2.png?c=3&d=4 2x",
    "http://a.com/1.png?a=1&b=2 1x, https://a.com/2.png'x 2x", "https://a.com/1.png 1x, https://b.com/2.png 2x",
  ] {
    assert_eq!(render_all_modes(&srcset_tpl, &props([("v", val.into())]), &ctx).await, format!("<img srcset=\"{}\" />", ref_san(val, true)), "srcset parity mismatch for {val:?}");
  }
  for val in [
    "https://example.com/a\x00b", "http://example.com/a\x1fb", "https://example.com/a\x7fb", "https://example.com/a\tb\nc\rd", "http://example.com/path with spaces", "https://example.com/trailing ",
    "https://example.com/trailing\t", "http://example.com/?a=1&b=\"<'>\"", "https://example.com/ok?x=1&y=2", " \x00https://example.com/leading", " \x1fjavascript:alert(1)", "javascript:alert(1)",
  ] {
    let (expected, p) = (ref_san(val, false), props([("v", val.into())]));
    assert_eq!(
      (render_all_modes(&href_tpl, &p, &ctx).await, render_all_modes(&src_tpl, &p, &ctx).await),
      (format!("<a href=\"{expected}\">x</a>"), format!("<img src=\"{expected}\" />")),
      "url parity mismatch for {val:?}"
    );
  }
}

#[test]
fn string_concat_compound_values_enforce_vm_budget_and_match_interpolation() {
  let list_val = TemplateValue::List(vec![1.into(), TemplateValue::Null, TemplateValue::List(vec!["a".into(), true.into()])]);
  let map_val = TemplateValue::Map(map([("k", 7.into()), ("n", TemplateValue::Null)]));
  let tpl_interp = compile("{v}");
  let tpl_concat_r = compile("{\"\" + v}");
  let tpl_concat_l = compile("{v + \"\"}");
  let ctx = RenderContext::new();
  for v in [list_val, map_val] {
    let p = props([("v", v)]);
    let expected = render_to_string(&tpl_interp, &p, &ctx).unwrap();
    assert_eq!(render_to_string(&tpl_concat_r, &p, &ctx).unwrap(), expected);
    assert_eq!(render_to_string(&tpl_concat_l, &p, &ctx).unwrap(), expected);
  }
  let deep = nested_list(128, 1.into());
  assert_depth_err(&render_to_string(&tpl_concat_r, &props([("v", deep)]), &ctx_with_limits(|l| l.max_depth = 16)), Some(16));
  let wide = int_list(0..2000);
  let err_fuel = render_to_string(&tpl_concat_r, &props([("v", wide.clone())]), &ctx_with_limits(|l| l.max_fuel = 50)).unwrap_err();
  assert!(matches!(err_fuel, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 50 }, .. }), "unexpected: {err_fuel:?}");
  assert_alloc_err(&render_to_string(&tpl_concat_r, &props([("v", wide)]), &ctx_with_limits(|l| l.max_allocations = 64)), Some(64));
}

#[test]
fn component_and_slot_inside_loop_do_not_exhaust_batch_budget_prematurely() {
  let mut ctx = ctx_with_components([("Item", "<li>{props.v}</li>"), ("Wrap", "<ul>{#each props.xs as x}<slot />{/each}</ul>")]);
  let tpl_comp = compile("<ul>{#each xs as x}<Item v={x} />{/each}</ul>");
  let tpl_slot = compile("<Wrap xs={xs}><span>ok</span></Wrap>");
  let full = render_to_string(&tpl_comp, &props([("xs", int_list(0..20))]), &ctx).unwrap();
  ctx.limits = VmLimits { max_fuel: 60, max_depth: 32, max_loop_iterations: 32, max_allocations: 256 };
  let p1 = props([("xs", TemplateValue::List(vec![1.into()]))]);
  assert_eq!(render_to_string(&tpl_comp, &p1, &ctx).unwrap(), "<ul><li>1</li></ul>");
  assert_eq!(render_to_string(&tpl_slot, &p1, &ctx).unwrap(), "<ul><span>ok</span></ul>");
  assert!(full.starts_with("<ul><li>0</li>") && full.ends_with("<li>19</li></ul>"));
}

#[test]
fn large_distinct_and_duplicate_props_compile_and_render_linearly() {
  let n = 160usize;
  let callee_src = format!("<div>{}</div>", (0..n).map(|i| format!("{{props.p{i}}}")).collect::<String>());
  let call_unique = format!("<Big{} />", (0..n).map(|i| format!(" p{i}=\"{i}\"")).collect::<String>());
  let call_dups = format!("<Big{}{} />", (0..n).map(|i| format!(" p{i}=\"old{i}\"")).collect::<String>(), (0..n).map(|i| format!(" p{i}=\"new{i}\"")).collect::<String>());
  let mut ctx = ctx_with_components([("Big", callee_src.as_str())]);
  ctx.limits = VmLimits { max_fuel: 200_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 1024 * 1024 };
  let unique_html = render_to_string(&compile(&call_unique), &HashMap::new(), &ctx).unwrap();
  let dups_html = render_to_string(&compile(&call_dups), &HashMap::new(), &ctx).unwrap();
  assert!(unique_html.starts_with("<div>0123") && unique_html.ends_with("158159</div>"));
  assert!(dups_html.starts_with("<div>new0new1") && dups_html.ends_with("new158new159</div>") && !dups_html.contains("old"));
}

#[test]
fn static_dom_id_and_name_reject_html5_entity_clobbering_bypasses() {
  for (src, expected) in [
    ("<a id=\"&dollar;cordis\">x</a>", "<a>x</a>"),
    ("<a name=\"&dollar;cordis_data\">x</a>", "<a>x</a>"),
    ("<a id=\"&lowbar;&lowbar;proto&lowbar;&lowbar;\">x</a>", "<a>x</a>"),
    ("<form name=\"&lowbar;&lowbar;proto&lowbar;&lowbar;\"></form>", "<form></form>"),
    ("<div id=\"cordis&hyphen;slot\"></div>", "<div></div>"),
    ("<div name=\"cordis&dash;root\"></div>", "<div></div>"),
    ("<div id=\"&#36;cordis\"></div>", "<div></div>"),
    ("<div id=\"&#x24;cordis\"></div>", "<div></div>"),
    ("<div id=\"&#x5f;&#x5f;proto&#x5f;&#x5f;\"></div>", "<div></div>"),
    ("<div id=\"&UnderBar;&UnderBar;proto&UnderBar;&UnderBar;\"></div>", "<div></div>"),
    ("<div name=\"&UnknownEntity;x\"></div>", "<div></div>"),
    ("<div id=&dollar;cordis></div>", "<div></div>"),
    ("<div id=\"safe-id\"></div>", "<div id=\"safe-id\"></div>"),
    ("<div id=\"a&amp;b\"></div>", "<div id=\"a&amp;b\"></div>"),
    ("<div id=\"&amp;dollar;cordis\"></div>", "<div id=\"&amp;dollar;cordis\"></div>"),
    ("<div id=\"a&b\"></div>", "<div id=\"a&amp;b\"></div>"),
  ] {
    assert_eq!(render_empty(src), expected, "unexpected output for `{src}`");
  }
}

fn ssr_error_observer<T: Send + 'static>(opts: cordis_ssr::RenderOptions, f: impl Fn(&cordis_ssr::SsrError) -> T + Send + Sync + 'static) -> (cordis_ssr::RenderOptions, Arc<Mutex<Vec<T>>>) {
  let seen = Arc::new(Mutex::new(Vec::new()));
  let cb = Arc::clone(&seen);
  (opts.with_on_error(move |e| cb.lock().unwrap().push(f(e))), seen)
}

#[tokio::test]
async fn zero_and_single_slot_fast_paths_honor_abort_signal_and_on_error() {
  use cordis_ssr::{AbortController, ErrorMode, RenderOptions, SsrError};
  let empty = HashMap::new();
  let slot_tpl = compile("<div><slot name=\"main\">fb</slot></div>");
  let static_tpl = compile("<p>static</p>");

  // 1. 0-slot render_to_string_async: pre-aborted signal errors and notifies on_error.
  let ac = AbortController::new();
  ac.abort();
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_abort_signal(ac.signal()), ToString::to_string);
  let err = render_to_string_async(&static_tpl, &empty, &RenderContext::new().with_options(opts)).await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err:?}");
  assert_eq!(seen.lock().unwrap().len(), 1);

  // 2. 0-slot render_stream: pre-aborted and abort-before-poll both yield Err and notify on_error.
  for pre_abort in [true, false] {
    let ac = AbortController::new();
    if pre_abort {
      ac.abort();
    }
    let (opts, seen) = ssr_error_observer(RenderOptions::new().with_abort_signal(ac.signal()), ToString::to_string);
    let mut stream = render_stream(&static_tpl, &empty, &RenderContext::new().with_options(opts)).unwrap();
    if !pre_abort {
      ac.abort();
    }
    let item = stream.next().await.expect("expected stream item");
    assert!(matches!(item, Err(TemplateError::Render(ref m)) if m.contains("abort")), "expected abort error (pre_abort={pre_abort}), got {item:?}");
    assert_eq!(seen.lock().unwrap().len(), 1);
  }

  // 3. 1-slot render_to_string_async: pre-aborted signal skips producer, errors even in Fallback mode, and notifies on_error.
  let ac = AbortController::new();
  ac.abort();
  let ran = Arc::new(AtomicBool::new(false));
  let ran_cb = Arc::clone(&ran);
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_error_mode(ErrorMode::Fallback).with_abort_signal(ac.signal()), ToString::to_string);
  let ctx = RenderContext::new().with_options(opts).with_async_slot("main", move || {
    ran_cb.store(true, Ordering::Release);
    async { Ok("<p>ok</p>".to_owned()) }
  });
  let err = render_to_string_async(&slot_tpl, &empty, &ctx).await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err:?}");
  assert!(!ran.load(Ordering::Acquire), "producer must not run when pre-aborted");
  assert_eq!(seen.lock().unwrap().len(), 1);

  // 4. 1-slot render_to_string_async: mid-flight abort wakes pending slot, errors even in Fallback mode, and notifies on_error.
  let ac = AbortController::new();
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_error_mode(ErrorMode::Fallback).with_abort_signal(ac.signal()), ToString::to_string);
  let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { std::future::pending::<Result<String, TemplateError>>().await });
  let mut fut = Box::pin(render_to_string_async(&slot_tpl, &empty, &ctx));
  tokio::select! {
    biased;
    _ = &mut fut => panic!("expected pending single slot"),
    _ = tokio::task::yield_now() => {}
  }
  ac.abort();
  let err = fut.await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err:?}");
  assert_eq!(seen.lock().unwrap().len(), 1);

  // 5. 1-slot render_to_string_async: slot failure invokes on_error in both Fallback and Strict modes.
  for mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let (opts, seen) = ssr_error_observer(RenderOptions::new().with_error_mode(mode), |e| matches!(e, SsrError::Deferred(m) if m.contains("boom")));
    let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { Err(TemplateError::Render("boom".into())) });
    let res = render_to_string_async(&slot_tpl, &empty, &ctx).await;
    if mode == ErrorMode::Fallback {
      assert_eq!(res.unwrap(), "<div>fb</div>");
    } else {
      assert!(matches!(res, Err(TemplateError::Render(ref m)) if m == "boom"));
    }
    assert_eq!(*seen.lock().unwrap(), vec![true]);
  }

  // 6. 1-slot render_to_string_async: timeout invokes on_error in both Fallback and Strict modes.
  for mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let (opts, seen) = ssr_error_observer(RenderOptions::new().with_error_mode(mode).with_render_timeout(Some(std::time::Duration::ZERO)), |e| matches!(e, SsrError::Timeout(_)));
    let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { Ok("never".to_owned()) });
    let res = render_to_string_async(&slot_tpl, &empty, &ctx).await;
    if mode == ErrorMode::Fallback {
      assert_eq!(res.unwrap(), "<div>fb</div>");
    } else {
      assert!(matches!(res, Err(TemplateError::Render(ref m)) if m.contains("timed out")));
    }
    assert_eq!(*seen.lock().unwrap(), vec![true]);
  }

  // 7. 1-slot render_to_string_async: max_output_bytes limit invokes on_error.
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_max_output_bytes(Some(10)), |e| matches!(e, SsrError::Limit(_)));
  let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { Ok("0123456789abcdef".to_owned()) });
  let err = render_to_string_async(&compile("<div><slot name=\"main\" /></div>"), &empty, &ctx).await.unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected limit error, got {err:?}");
  assert_eq!(*seen.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn differential_sanitization_matches_cordis_ssr_on_blocked_invalid_and_style_lt() {
  use cordis_ssr::{AttrKind, classify_attr, h, render_to_string as ssr_render_to_string, sanitize_style_attr};
  let ctx = RenderContext::new();
  let empty = HashMap::new();

  // 1. Blocked prefixes (on*, srcdoc, data-cordis*) are stripped identically in both crates.
  for attr in ["onclick", "ONERROR", "srcdoc", "SRCDOC", "data-cordis", "data-cordis-id", "DATA-CORDIS-ISLAND"] {
    assert_eq!(classify_attr(attr), AttrKind::Blocked);
    let ssr_html = ssr_render_to_string(h("div").attr(attr, "x")).await;
    let tpl_static = render_ok(&format!("<div {attr}=\"x\"></div>"), &empty, &ctx);
    let tpl_dynamic = render_ok(&format!("<div {attr}={{v}}></div>"), &str_props(&["v", "x"]), &ctx);
    assert_eq!(ssr_html, "<div></div>");
    assert_eq!(tpl_static, ssr_html, "static blocked attr {attr:?} diverged from cordis-ssr");
    assert_eq!(tpl_dynamic, ssr_html, "dynamic blocked attr {attr:?} diverged from cordis-ssr");
  }

  // 2. Style values containing `<` are rejected identically in cordis-ssr and cordis-template (static & dynamic).
  for bad_style in ["color:red;<", "color:red; content:'<'", "color:blue;</style><script>alert(1)</script>", "<"] {
    assert_eq!(sanitize_style_attr(bad_style), None);
    assert_eq!(ssr_render_to_string(h("div").attr("style", bad_style)).await, "<div></div>");
    assert_eq!(render_ok("<div style={s}></div>", &str_props(&["s", bad_style]), &ctx), "<div style=\"\"></div>", "dynamic style with `<` must sanitize to empty: {bad_style:?}");
    assert_eq!(render_ok(&format!("<div style=\"{bad_style}\"></div>"), &empty, &ctx), "<div style=\"\"></div>", "static style with `<` must sanitize to empty: {bad_style:?}");
  }

  // 3. Invalid attribute names are classified as Blocked by cordis-ssr and never emitted as valid attributes.
  for bad_name in ["", "bad name", "bad=name", "bad>name", "bad\"name", "bad'name", "bad/name"] {
    assert_eq!(classify_attr(bad_name), AttrKind::Blocked);
    assert_eq!(ssr_render_to_string(h("div").attr(bad_name, "x")).await, "<div></div>");
  }
}

#[tokio::test]
async fn single_slot_boundary_timeout_and_stream_options_regression() {
  use cordis_ssr::{AbortController, ErrorMode, RenderOptions, SsrError};
  let empty = HashMap::new();
  let slot_tpl = compile("<div><slot name=\"main\">fb</slot></div>");

  // 1. 1-slot render_to_string_async: boundary_timeout(0) on a pending slot invokes on_error in both Fallback and Strict modes.
  for mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let (opts, seen) =
      ssr_error_observer(RenderOptions::new().with_error_mode(mode).with_boundary_timeout(Some(std::time::Duration::ZERO)).with_render_timeout(None), |e| matches!(e, SsrError::Timeout(_)));
    let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { std::future::pending::<Result<String, TemplateError>>().await });
    let res = render_to_string_async(&slot_tpl, &empty, &ctx).await;
    if mode == ErrorMode::Fallback {
      assert_eq!(res.unwrap(), "<div>fb</div>");
    } else {
      assert!(matches!(res, Err(TemplateError::Render(ref m)) if m.contains("timed out")), "got {res:?}");
    }
    assert_eq!(*seen.lock().unwrap(), vec![true]);
  }

  // 2. 1-slot render_stream: AbortSignal and boundary_timeout(0) honor on_error identically to cordis-ssr.
  let ac = AbortController::new();
  ac.abort();
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_abort_signal(ac.signal()), |e| matches!(e, SsrError::Aborted));
  let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { Ok("<p>ok</p>".to_owned()) });
  let items: Vec<_> = render_stream(&slot_tpl, &empty, &ctx).unwrap().collect().await;
  assert!(items.iter().any(|i| matches!(i, Err(TemplateError::Render(m)) if m.contains("abort"))));
  assert_eq!(*seen.lock().unwrap(), vec![true]);

  let (opts, seen) =
    ssr_error_observer(no_nonce_opts().with_error_mode(ErrorMode::Strict).with_boundary_timeout(Some(std::time::Duration::ZERO)).with_render_timeout(None), |e| matches!(e, SsrError::Timeout(_)));
  let ctx = RenderContext::new().with_options(opts).with_async_slot("main", || async { std::future::pending::<Result<String, TemplateError>>().await });
  let items: Vec<_> = render_stream(&slot_tpl, &empty, &ctx).unwrap().collect().await;
  assert!(items.iter().any(|i| matches!(i, Err(TemplateError::Render(m)) if m.contains("timed out") || m.contains("timeout"))), "expected timeout error, got {items:?}");
  assert_eq!(*seen.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn sync_fast_paths_honor_abort_error_callbacks_and_stream_lifecycle_hooks() {
  use cordis_ssr::{AbortController, RenderOptions, SsrError};

  let empty = HashMap::new();
  let static_tpl = compile("<p>hello world</p>");
  let host_tpl = compile("<p>{ping()}</p>");
  fn mk_ping_hosts(f: impl Fn() + Send + Sync + 'static) -> Arc<HostRegistry> {
    Arc::new(HostRegistry::from([(
      "ping".into(),
      HostEntry::Slice(Arc::new(move |_| {
        f();
        Ok(TemplateValue::String("pong".into()))
      })),
    )]))
  }

  // 1. render_to_string: pre-aborted signal skips host evaluation, errors, and invokes on_error.
  let ac = AbortController::new();
  ac.abort();
  let called = Arc::new(AtomicBool::new(false));
  let called_cb = Arc::clone(&called);
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_abort_signal(ac.signal()), |e| matches!(e, SsrError::Aborted));
  let mut ctx = RenderContext::new().with_options(opts);
  ctx.hosts = mk_ping_hosts(move || called_cb.store(true, Ordering::Release));
  let err = render_to_string(&host_tpl, &empty, &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err:?}");
  assert!(!called.load(Ordering::Acquire), "host fn must not run when pre-aborted");
  assert_eq!(*seen.lock().unwrap(), vec![true]);

  // 2. render_to_string: abort triggered during evaluation errors and invokes on_error.
  let ac = AbortController::new();
  let ac_cb = ac.clone();
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_abort_signal(ac.signal()), |e| matches!(e, SsrError::Aborted));
  let mut ctx = RenderContext::new().with_options(opts);
  ctx.hosts = mk_ping_hosts(move || ac_cb.abort());
  let err = render_to_string(&host_tpl, &empty, &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err:?}");
  assert_eq!(*seen.lock().unwrap(), vec![true]);

  // 3. render_to_string: max_output_bytes exceeded errors and invokes on_error.
  let (opts, seen) = ssr_error_observer(RenderOptions::new().with_max_output_bytes(Some(5)), |e| matches!(e, SsrError::Limit(_)));
  let err = render_to_string(&static_tpl, &empty, &RenderContext::new().with_options(opts)).unwrap_err();
  assert!(matches!(err, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected limit error, got {err:?}");
  assert_eq!(*seen.lock().unwrap(), vec![true]);

  // 4. render_stream: synchronous templates (non-empty and empty) honor on_shell_ready and on_all_ready.
  for (src, expected_chunks) in [("<p>hello world</p>", vec!["<p>hello world</p>"]), ("", vec![])] {
    let tpl = compile(src);
    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let (e1, e2) = (Arc::clone(&events), Arc::clone(&events));
    let opts = RenderOptions::new().with_on_shell_ready(move || e1.lock().unwrap().push("shell_ready")).with_on_all_ready(move || e2.lock().unwrap().push("all_ready"));
    let mut stream = render_stream(&tpl, &empty, &RenderContext::new().with_options(opts)).unwrap();
    assert_eq!(*events.lock().unwrap(), vec!["shell_ready"], "on_shell_ready must fire synchronously for `{src}`");
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
      chunks.push(item.unwrap());
    }
    assert_eq!(chunks, expected_chunks);
    assert_eq!(*events.lock().unwrap(), vec!["shell_ready", "all_ready"], "on_all_ready must fire after stream completion for `{src}`");
  }

  // 5. render_stream: pre-aborted synchronous template skips host eval, fires on_shell_error and on_error, suppresses on_all_ready.
  let ac = AbortController::new();
  ac.abort();
  let called = Arc::new(AtomicBool::new(false));
  let called_cb = Arc::clone(&called);
  let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let (e_shell_ready, e_shell_err, e_all_ready, e_err) = (Arc::clone(&events), Arc::clone(&events), Arc::clone(&events), Arc::clone(&events));
  let opts = RenderOptions::new()
    .with_abort_signal(ac.signal())
    .with_on_shell_ready(move || e_shell_ready.lock().unwrap().push("shell_ready"))
    .with_on_shell_error(move |_| e_shell_err.lock().unwrap().push("shell_error"))
    .with_on_all_ready(move || e_all_ready.lock().unwrap().push("all_ready"))
    .with_on_error(move |_| e_err.lock().unwrap().push("on_error"));
  let mut ctx = RenderContext::new().with_options(opts);
  ctx.hosts = mk_ping_hosts(move || called_cb.store(true, Ordering::Release));
  let mut stream = render_stream(&host_tpl, &empty, &ctx).unwrap();
  assert!(!called.load(Ordering::Acquire), "host fn must not run when render_stream is pre-aborted");
  assert_eq!(*events.lock().unwrap(), vec!["shell_error"]);
  let item = stream.next().await.expect("expected abort item");
  assert!(matches!(item, Err(TemplateError::Render(ref m)) if m.contains("abort")), "expected abort error, got {item:?}");
  assert_eq!(*events.lock().unwrap(), vec!["shell_error", "on_error"]);

  // 6. render_stream: max_output_bytes exceeded fires on_shell_error and on_error, suppresses on_all_ready.
  let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let (e_shell_ready, e_shell_err, e_all_ready, e_err) = (Arc::clone(&events), Arc::clone(&events), Arc::clone(&events), Arc::clone(&events));
  let opts = RenderOptions::new()
    .with_max_output_bytes(Some(5))
    .with_on_shell_ready(move || e_shell_ready.lock().unwrap().push("shell_ready"))
    .with_on_shell_error(move |_| e_shell_err.lock().unwrap().push("shell_error"))
    .with_on_all_ready(move || e_all_ready.lock().unwrap().push("all_ready"))
    .with_on_error(move |_| e_err.lock().unwrap().push("on_error"));
  let mut stream = render_stream(&static_tpl, &empty, &RenderContext::new().with_options(opts)).unwrap();
  assert_eq!(*events.lock().unwrap(), vec!["shell_error"]);
  let item = stream.next().await.expect("expected limit item");
  assert!(matches!(item, Err(TemplateError::Render(ref m)) if m.contains("max output bytes") || m.contains("max_output_bytes")), "expected limit error, got {item:?}");
  assert_eq!(*events.lock().unwrap(), vec!["shell_error", "on_error"]);
}

#[test]
fn compiler_rejects_named_slot_inside_control_blocks_in_component_body() {
  let compiler = TemplateCompiler::new();
  for bad in [
    r#"<Card>{#if show}<div slot="header">hi</div>{/if}</Card>"#, r#"<Card>{#each xs as x}<span slot="item">{x}</span>{/each}</Card>"#,
    r#"<Card>{#if show}<script slot="head">1</script>{/if}</Card>"#, r#"<Card>{#if show}<Child slot="header" />{/if}</Card>"#,
    r#"<Card>{#each xs as x}{#if x}<p slot="header">{x}</p>{/if}{/each}</Card>"#,
  ] {
    let err = compiler.compile(bad).expect_err(&format!("expected parse error for `{bad}`"));
    assert!(matches!(err, TemplateError::Parse { ref message, .. } if message.contains("slot")), "unexpected error for `{bad}`: {err:?}");
  }

  let mut ctx = RenderContext::new();
  {
    let comps = Arc::make_mut(&mut ctx.components);
    comps.insert("Card".into(), Arc::new(compile(r#"<section><header><slot name="header" /></header><main><slot /></main></section>"#)));
    comps.insert("Inner".into(), Arc::new(compile(r#"<article><slot name="header" /></article>"#)));
  }
  let valid_inside_slotted = compile(r#"<Card><div slot="header">{#if show}hi{/if}</div>body</Card>"#);
  assert_eq!(render_to_string(&valid_inside_slotted, &props([("show", true.into())]), &ctx).unwrap(), "<section><header><div>hi</div></header><main>body</main></section>");
  let valid_nested_comp = compile(r#"<Card>{#if show}<Inner><span slot="header">ok</span></Inner>{/if}</Card>"#);
  assert_eq!(render_to_string(&valid_nested_comp, &props([("show", true.into())]), &ctx).unwrap(), "<section><header></header><main><article><span>ok</span></article></main></section>");
}

#[test]
fn compiler_rejects_double_open_brace_in_html_attr_position() {
  let compiler = TemplateCompiler::new();
  for bad in [r#"<div {{class="a"}}>x</div>"#, r#"<div id="x" {{>x</div>"#, r#"<div {{#if ok}}class="a"{{/if}}>x</div>"#] {
    let err = compiler.compile(bad).expect_err(&format!("expected parse error for `{bad}`"));
    assert!(matches!(err, TemplateError::Parse { ref message, .. } if message.contains("{{")), "unexpected error for `{bad}`: {err:?}");
  }
  let valid_attr_val = compile(r#"<div title="{{literal}}">{{text}}</div>"#);
  assert_eq!(render_to_string(&valid_attr_val, &HashMap::new(), &RenderContext::new()).unwrap(), r#"<div title="{literal}">{text}</div>"#);
}

#[test]
fn frontmatter_rejects_reserved_literal_binding_names() {
  let compiler = TemplateCompiler::new();
  for bad in ["---\nconst true = 1\n---\n<p>{true}</p>", "---\nlet false = 2\n---\n<p>{false}</p>", "---\nconst null = 3\n---\n<p>{null}</p>"] {
    let err = compiler.compile(bad).expect_err(&format!("expected parse error for `{bad}`"));
    assert!(matches!(err, TemplateError::Parse { ref message, .. } if message.contains("reserved literal")), "unexpected error for `{bad}`: {err:?}");
  }
  let ok = compile("---\nconst true_val = true\nlet false_val = false\nconst null_val = null\n---\n<p>{true_val}:{false_val}:{null_val}</p>");
  assert_eq!(render_to_string(&ok, &HashMap::new(), &RenderContext::new()).unwrap(), "<p>true:false:</p>");
}

#[tokio::test]
async fn async_render_entrypoints_short_circuit_when_pre_aborted() {
  use cordis_ssr::{AbortController, PageInfo, RenderHead, RenderOptions, SsrError};
  use cordis_template::{render_to_string_async, render_via_ssr_document_stream_async};
  use std::sync::atomic::{AtomicBool, Ordering};

  let host_tpl = compile("<p>{ping()}</p>");
  let empty = HashMap::new();

  let make_aborted_ctx = || {
    let ac = AbortController::new();
    ac.abort();
    let called = Arc::new(AtomicBool::new(false));
    let called_cb = Arc::clone(&called);
    let seen = Arc::new(Mutex::new(Vec::<bool>::new()));
    let seen_cb = Arc::clone(&seen);
    let opts = RenderOptions::new().with_abort_signal(ac.signal()).with_on_error(move |e| seen_cb.lock().unwrap().push(matches!(e, SsrError::Aborted)));
    let mut ctx = RenderContext::new().with_options(opts);
    Arc::make_mut(&mut ctx.hosts).insert(
      "ping".into(),
      HostEntry::Slice(Arc::new(move |_| {
        called_cb.store(true, Ordering::Release);
        Ok(TemplateValue::String("pong".into()))
      })),
    );
    (ctx, called, seen)
  };

  let (ctx1, called1, seen1) = make_aborted_ctx();
  let err1 = render_to_string_async(&host_tpl, &empty, &ctx1).await.unwrap_err();
  assert!(matches!(err1, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err1:?}");
  assert!(!called1.load(Ordering::Acquire), "host fn must not run when render_to_string_async is pre-aborted");
  assert_eq!(*seen1.lock().unwrap(), vec![true]);

  let (ctx2, called2, seen2) = make_aborted_ctx();
  let head = RenderHead::new();
  let page = PageInfo::new("/aborted", "Aborted");
  let Err(err2) = render_via_ssr_document_stream_async(&host_tpl, &empty, &ctx2, "en", &page, &head).await else {
    panic!("expected abort error from render_via_ssr_document_stream_async");
  };
  assert!(matches!(err2, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error, got {err2:?}");
  assert!(!called2.load(Ordering::Acquire), "host fn must not run when render_via_ssr_document_stream_async is pre-aborted");
  assert_eq!(*seen2.lock().unwrap(), vec![true]);
}

#[test]
fn string_concat_enforces_alloc_budget_before_preallocation_across_operand_kinds() {
  let big = TemplateValue::String("x".repeat(4 * 1024 * 1024));
  let tight = ctx_with_limits(|l| l.max_allocations = 64);

  // Borrowed string + borrowed string, scalar + borrowed string, borrowed string + scalar, and owned string + borrowed string.
  assert_alloc_err(&render_to_string(&compile("{a + b}"), &props([("a", big.clone()), ("b", big.clone())]), &tight), Some(64));
  assert_alloc_err(&render_to_string(&compile("{n + b}"), &props([("n", 42.into()), ("b", big.clone())]), &tight), Some(64));
  assert_alloc_err(&render_to_string(&compile("{a + n}"), &props([("a", big.clone()), ("n", 42.into())]), &tight), Some(64));
  assert_alloc_err(&render_to_string(&compile("{(a + \"!\") + b}"), &props([("a", "hi".into()), ("b", big)]), &tight), Some(64));

  // Valid concatenations under tight budgets (including scalar + string where default 16-byte hint exceeds remaining budget).
  let exact = ctx_with_limits(|l| l.max_allocations = 12);
  assert_eq!(render_to_string(&compile("{n + s}"), &props([("n", 7.into()), ("s", "ok".into())]), &exact).unwrap(), "7ok");
  assert_eq!(render_to_string(&compile("{s + n}"), &props([("s", "ok".into()), ("n", 7.into())]), &exact).unwrap(), "ok7");
  assert_eq!(render_to_string(&compile("{a + b}"), &props([("a", "ab".into()), ("b", "cd".into())]), &exact).unwrap(), "abcd");
}

#[tokio::test]
async fn repeated_buffered_slots_preserve_leading_pending_segments() {
  let ctx = ctx_with_components([
    ("Dup", "<slot />|<slot />"),
    ("WrapDup", "<div><slot />|<slot /></div>"),
    ("AfterAsyncDup", "<slot name=\"pre\" /><slot />|<slot />"),
    ("FallbackDup", "<slot>fb</slot>|<slot>fb</slot>"),
  ])
  .with_options(no_nonce_opts())
  .with_async_slot("pre", || async { Ok("[PRE]".into()) })
  .with_async_slot("a", || async { Ok("<span>A</span>".into()) })
  .with_async_slot("b", || async { Ok("<span>B</span>".into()) });

  // Slot starts immediately with a pending async segment (start_pos == 0, no leading static text).
  let only_pending = compile("<Dup><slot name=\"a\" /></Dup>");
  assert_eq!(render_to_string_async(&only_pending, &HashMap::new(), &ctx).await.unwrap(), "<span>A</span>|<span>A</span>");
  let streamed_only = collect_stream(render_stream(&only_pending, &HashMap::new(), &ctx).unwrap()).await;
  assert_eq!(streamed_only.matches("<span>A</span>").count(), 2, "expected two resolved async segments in stream: {streamed_only}");

  // Mixed leading pending + static text + trailing pending + trailing text (both start_pos == 0 and start_pos > 0).
  let mixed_zero = compile("<Dup><slot name=\"a\" />-mid-<slot name=\"b\" />-end</Dup>");
  assert_eq!(render_to_string_async(&mixed_zero, &HashMap::new(), &ctx).await.unwrap(), "<span>A</span>-mid-<span>B</span>-end|<span>A</span>-mid-<span>B</span>-end");
  let mixed_nonzero = compile("<WrapDup><slot name=\"a\" />-mid-<slot name=\"b\" />-end</WrapDup>");
  assert_eq!(render_to_string_async(&mixed_nonzero, &HashMap::new(), &ctx).await.unwrap(), "<div><span>A</span>-mid-<span>B</span>-end|<span>A</span>-mid-<span>B</span>-end</div>");

  // Leading static text + pending segment inside repeated slot with start_pos == 0 and start_pos > 0.
  let static_then_pending = compile("<Dup>head-<slot name=\"a\" />-tail</Dup>");
  assert_eq!(render_to_string_async(&static_then_pending, &HashMap::new(), &ctx).await.unwrap(), "head-<span>A</span>-tail|head-<span>A</span>-tail");

  // Repeated slot immediately following another async segment (out.buf flushed, so start_pos == 0).
  let after_async = compile("<AfterAsyncDup><slot name=\"a\" /></AfterAsyncDup>");
  assert_eq!(render_to_string_async(&after_async, &HashMap::new(), &ctx).await.unwrap(), "[PRE]<span>A</span>|<span>A</span>");

  // Empty slot still invokes fallback on every render.
  let empty_slot = compile("<FallbackDup></FallbackDup>");
  assert_eq!(render_to_string_async(&empty_slot, &HashMap::new(), &ctx).await.unwrap(), "fb|fb");
}

#[tokio::test]
async fn multi_slot_render_to_string_async_aborts_immediately_on_mid_render_signal() {
  use cordis_ssr::{AbortController, ErrorMode, RenderOptions};

  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let tpl = compile("<div><slot name=\"a\">fb-a</slot><slot name=\"b\">fb-b</slot></div>");
  let empty = HashMap::new();
  for mode in [ErrorMode::Fallback, ErrorMode::Strict] {
    let ac = AbortController::new();
    let drops = Arc::new(AtomicUsize::new(0));
    let (opts, seen) = ssr_error_observer(RenderOptions::new().with_error_mode(mode).with_abort_signal(ac.signal()), ToString::to_string);
    let (d1, d2) = (Arc::clone(&drops), Arc::clone(&drops));
    let ctx = RenderContext::new()
      .with_options(opts)
      .with_async_slot("a", move || {
        let _g = DropCounter(Arc::clone(&d1));
        async move {
          let _guard = _g;
          std::future::pending::<Result<String, TemplateError>>().await
        }
      })
      .with_async_slot("b", move || {
        let _g = DropCounter(Arc::clone(&d2));
        async move {
          let _guard = _g;
          std::future::pending::<Result<String, TemplateError>>().await
        }
      });

    let mut fut = Box::pin(render_to_string_async(&tpl, &empty, &ctx));
    tokio::select! {
      biased;
      _ = &mut fut => panic!("expected pending multi-slot render ({mode:?})"),
      _ = tokio::task::yield_now() => {}
    }
    ac.abort();
    let err = fut.await.unwrap_err();
    assert!(matches!(err, TemplateError::Render(ref m) if m.contains("abort")), "expected abort error ({mode:?}), got {err:?}");
    assert_eq!(drops.load(Ordering::SeqCst), 2, "all in-flight slot futures must drop on abort ({mode:?})");
    assert_eq!(seen.lock().unwrap().len(), 1, "on_error must be notified once ({mode:?})");
  }
}

#[test]
fn multi_use_slot_buffering_enforces_allocation_budget() {
  // 1. Single multi-use slot buffering clone must fail closed before cloning when budget is exceeded.
  let mut ctx = ctx_with_components([("Dup", "<section><slot /><slot /></section>")]);
  ctx.limits = VmLimits { max_allocations: 700, ..VmLimits::default() };
  let payload = "x".repeat(512);
  let tpl = compile("<Dup>{payload}</Dup>");
  let err = render_to_string(&tpl, &props([("payload", TemplateValue::String(payload.clone()))]), &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 700 }, .. }), "expected AllocationLimitExceeded on buffered slot clone, got {err:?}");

  // 2. Nested repeated multi-use slots amplifying memory must fail closed with AllocationLimitExceeded.
  let mut nested_ctx = ctx_with_components([("Outer", "<div><slot /><slot /><slot /><slot /></div>"), ("Inner", "<span><slot /><slot /><slot /><slot /></span>")]);
  nested_ctx.limits = VmLimits { max_allocations: 1024, ..VmLimits::default() };
  let nested_tpl = compile("<Outer><Inner>{payload}</Inner></Outer>");
  let err = render_to_string(&nested_tpl, &props([("payload", TemplateValue::String("a".repeat(200)))]), &nested_ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 1024 }, .. }), "expected AllocationLimitExceeded on nested multi-use slots, got {err:?}");
}

#[tokio::test]
async fn multi_use_slot_buffering_async_segments_enforce_allocation_budget() {
  let mut ctx = ctx_with_components([("Dup", "<div><slot /><slot /></div>")]).with_async_slot("feed", || async { Ok("<p>ok</p>".to_owned()) });
  ctx.limits = VmLimits { max_allocations: 600, ..VmLimits::default() };
  let tpl = compile(r#"<Dup>{prefix}<slot name="feed">loading</slot>{suffix}</Dup>"#);
  let p = props([("prefix", TemplateValue::String("p".repeat(220))), ("suffix", TemplateValue::String("s".repeat(220)))]);
  let err = render_to_string_async(&tpl, &p, &ctx).await.unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 600 }, .. }), "expected AllocationLimitExceeded on async buffered slot clone, got {err:?}");
}

#[test]
fn large_duplicate_and_unique_props_indexed_lookup_and_dedup() {
  // 1. > 8 unique props exercises sorted prop_order binary search in Props::Mapped::get.
  let ctx = ctx_with_components([("Many", "{props.p00}|{props.p09}|{props.p19}|{props.missing}")]);
  let mut attrs = String::new();
  for i in 0..20 {
    attrs.push_str(&format!(" p{i:02}=\"v{i}\""));
  }
  let tpl = compile(&format!("<Many{attrs} />"));
  assert_eq!(render_to_string(&tpl, &HashMap::new(), &ctx).unwrap(), "v0|v9|v19|");

  // 2. > 8 props with duplicates exercises linear HashMap dedup and O(1) Props::Slice::get.
  let mut dup_attrs = String::new();
  for i in 0..16 {
    dup_attrs.push_str(&format!(" p{i:02}=\"old{i}\""));
  }
  dup_attrs.push_str(" p00=\"new0\" p09=\"new9\" p15=\"new15\"");
  let dup_ctx = ctx_with_components([("Many", "{props.p00}|{props.p05}|{props.p09}|{props.p15}|{props.missing}")]);
  let dup_tpl = compile(&format!("<Many{dup_attrs} />"));
  assert_eq!(render_to_string(&dup_tpl, &HashMap::new(), &dup_ctx).unwrap(), "new0|old5|new9|new15|");
}

#[tokio::test]
async fn guarded_attr_and_decoded_validation_hardening() {
  use cordis_ssr::{NoncePolicy, RenderOptions};
  use futures_util::StreamExt as _;
  fn replace_exact_bytes(buf: &[u8], needle: &[u8], repl: &[u8]) -> Vec<u8> {
    assert_eq!(needle.len(), repl.len(), "replacement must preserve postcard varint length");
    let pos = buf.windows(needle.len()).position(|w| w == needle).expect("needle present in postcard");
    let mut out = buf.to_vec();
    out[pos..pos + needle.len()].copy_from_slice(repl);
    out
  }
  async fn render_in_ooo_slot(slot_html: String) -> String {
    let outer = compile(r#"<main><slot name="s">loading</slot></main>"#);
    let rc = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).with_async_slot("s", move || {
      let h = slot_html.clone();
      async move { Ok(h) }
    });
    let mut stream = render_stream(&outer, &HashMap::new(), &rc).unwrap();
    let mut out = String::new();
    while let Some(c) = stream.next().await {
      out.push_str(&c.unwrap());
    }
    out
  }

  // 1. Valid compiled GuardedAttr round-trips through postcard cleanly.
  let tpl = compile(r#"<div            id="{props.u}">ok</div>"#);
  let encoded = tpl.to_postcard().unwrap();
  let decoded = CompiledTemplate::from_postcard(&encoded).unwrap();
  let p = props([("u", TemplateValue::String("panel-1".into()))]);
  let no_nonce = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
  assert_eq!(render_to_string(&decoded, &p, &no_nonce).unwrap(), r#"<div            id="panel-1">ok</div>"#);

  // 2. Crafted GuardedAttr whose prefix does not end with its quote is rejected at decode time.
  let orig_pq = b"            id=\"";
  let bad_no_quote = b"            id=x";
  let tampered_no_quote = replace_exact_bytes(&encoded, orig_pq, bad_no_quote);
  let tampered_err = CompiledTemplate::from_postcard(&tampered_no_quote).expect_err("GuardedAttr pq not ending with quote must fail decode validation");
  assert!(matches!(tampered_err, TemplateError::Codec(_)), "expected Codec error for tampered GuardedAttr pq, got {tampered_err:?}");

  // 3. Crafted GuardedAttr placing </template> in pq clears CLEAN and is escaped in OOO Suspense.
  let evil_pq = b"   ></template>\"";
  let tampered_evil_pq = replace_exact_bytes(&encoded, orig_pq, evil_pq);
  let evil_decoded = CompiledTemplate::from_postcard(&tampered_evil_pq).unwrap();
  let evil_html = render_to_string(&evil_decoded, &p, &no_nonce).unwrap();
  let ooo = render_in_ooo_slot(evil_html).await;
  let (_, after_c0) = ooo.split_once(r#"<template id="cordis-c-0" data-cordis-c="0">"#).expect("c0 open");
  let (c0_body, _) = after_c0.split_once("</template>").expect("c0 close");
  assert!(!c0_body.contains("</template>"), "GuardedAttr pq breakout must be escaped in OOO template: {c0_body}");

  // 4. Crafted WriteLocalFieldTernary with </template><script> in then_str clears CLEAN and is escaped in OOO Suspense.
  let tern_tpl = compile(r#"{#each props.xs as x}{x.ok ? "AAAAAAAAAAAAAAAAAAAAAAAAA" : "B"}{/each}"#);
  let tern_enc = tern_tpl.to_postcard().unwrap();
  let tern_tampered = replace_exact_bytes(&tern_enc, b"AAAAAAAAAAAAAAAAAAAAAAAAA", b"</template><script>a()</s");
  let tern_dec = CompiledTemplate::from_postcard(&tern_tampered).unwrap();
  let mut item = BTreeMap::new();
  item.insert("ok".into(), TemplateValue::Bool(true));
  let tp = props([("xs", TemplateValue::List(vec![TemplateValue::Map(item)]))]);
  let tern_html = render_to_string(&tern_dec, &tp, &no_nonce).unwrap();
  let tern_ooo = render_in_ooo_slot(tern_html).await;
  let (_, after_t0) = tern_ooo.split_once(r#"<template id="cordis-c-0" data-cordis-c="0">"#).expect("t0 open");
  let (t0_body, _) = after_t0.split_once("</template>").expect("t0 close");
  assert!(!t0_body.contains("</template>"), "WriteLocalFieldTernary breakout must be escaped in OOO template: {t0_body}");
}

#[test]
fn foreign_svg_and_math_raw_text_nonce_injection_and_suppression() {
  use cordis_ssr::RenderOptions;
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("n123"));
  let empty = HashMap::new();

  // 1. Self-closing <script/> and <style/> inside <svg> do not enter HTML rawtext mode.
  let svg_sc_script = render_to_string(&compile("<svg><script/></svg><script>after()</script>"), &empty, &ctx).unwrap();
  assert!(svg_sc_script.contains(r#"<script nonce="n123">after()</script>"#), "self-closing svg script broke following script nonce: {svg_sc_script}");

  let svg_sc_style = render_to_string(&compile("<svg><style/></svg><script>after()</script>"), &empty, &ctx).unwrap();
  assert!(svg_sc_style.contains(r#"<script nonce="n123">after()</script>"#), "self-closing svg style broke following script nonce: {svg_sc_style}");

  // 2. Foreign <svg><title> is an HTML integration point, not HTML RCDATA, so inner <script> gets a nonce.
  let svg_title = render_to_string(&compile("<svg><title><script>inTitle()</script></title></svg>"), &empty, &ctx).unwrap();
  assert!(svg_title.contains(r#"<script nonce="n123">inTitle()</script>"#), "svg title script missing nonce: {svg_title}");

  // 3. Open foreign <script> and <style> suppress nonce injection on nested markup until closed.
  let svg_open_script = render_to_string(&compile("<svg><script><script>inner()</script></script></svg>"), &empty, &ctx).unwrap();
  assert_eq!(svg_open_script.matches(r#"nonce="n123""#).count(), 1, "nested script inside open svg script must not get nonce: {svg_open_script}");

  let svg_open_style = render_to_string(&compile("<svg><style><script>inner()</script></style></svg>"), &empty, &ctx).unwrap();
  assert_eq!(svg_open_style.matches(r#"nonce="n123""#).count(), 1, "script inside open svg style must not get nonce: {svg_open_style}");

  // 4. HTML5 <script/> outside foreign namespace is forbidden at compile time.
  assert_parse_err("<script/>", "self-closing");
}

#[test]
fn frontmatter_direct_slots_scaling_shadowing_and_budgets() {
  // 1. >16 frontmatter bindings reading earlier bindings, props, and map fields.
  let mut src = String::from("---\nconst base = props.cfg;\nconst v0 = base.start;\n");
  for i in 1..40 {
    src.push_str(&format!("const v{i} = v{} + 1;\n", i - 1));
  }
  src.push_str("const v0 = v39 + base.bonus;\n---\n<p>{v0}:{v39}</p>");
  let tpl = compile(&src);
  let p = props([("cfg", TemplateValue::Map(map([("start", TemplateValue::Int(10)), ("bonus", TemplateValue::Int(5))])))]);
  assert_eq!(render_to_string(&tpl, &p, &RenderContext::new()).unwrap(), "<p>54:49</p>");

  // 2. Fail-fast render slot table budgeting before run_frontmatter executes host functions.
  let calls = Arc::new(AtomicUsize::new(0));
  let calls_cb = Arc::clone(&calls);
  let mut ctx = RenderContext::new();
  ctx.hosts = Arc::new(HostRegistry::from([(
    "touch".into(),
    HostEntry::Slice(Arc::new(move |_| {
      calls_cb.fetch_add(1, Ordering::SeqCst);
      Ok(TemplateValue::Int(1))
    })),
  )]));
  let mut big_src = String::from("---\nconst first = touch();\n");
  for i in 1..30 {
    big_src.push_str(&format!("const x{i} = {i};\n"));
  }
  big_src.push_str("---\n<span>{first}:{x29}</span>");
  let big_tpl = compile(&big_src);
  ctx.limits = VmLimits { max_allocations: 128, ..VmLimits::default() };
  let err = render_to_string(&big_tpl, &HashMap::new(), &ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 128 }, .. }), "expected fail-fast AllocationLimitExceeded, got {err:?}");
  assert_eq!(calls.load(Ordering::SeqCst), 0, "run_frontmatter must not execute when render slot table exceeds max_allocations");

  // 3. Per-binding fuel charging rejects tight fuel budgets.
  let mut fuel_ctx = RenderContext::new();
  fuel_ctx.limits = VmLimits { max_fuel: 20, ..VmLimits::default() };
  let fuel_err = render_to_string(&tpl, &p, &fuel_ctx).unwrap_err();
  assert!(matches!(fuel_err, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 20 }, .. }), "expected FuelExhausted, got {fuel_err:?}");
}

#[test]
fn foreign_svg_math_hooks_and_scope_isolation_across_components_and_slots() {
  use cordis_ssr::RenderOptions;
  let ctx = ctx_with_components([
    ("Card", r#"<article><header><slot name="icon" /><slot name="a" /></header><main><slot /></main></article>"#),
    ("SlotFallback", r#"<div><slot><svg></slot><script>let fb = 1</script></div>"#),
  ])
  .with_options(RenderOptions::new().with_nonce("n456"));
  let p = props([("ok", TemplateValue::Bool(true)), ("x", TemplateValue::Int(42))]);

  // 1. Self-closing <script /> inside <svg> in component body.
  let r1 = render_to_string(&compile("<Card><svg><script /></svg></Card>"), &p, &ctx).unwrap();
  assert!(r1.contains("<svg><script"), "expected self-closing foreign script inside component body: {r1}");

  // 2. <math><script>{x}</script></math> inside control block in component body stays literal raw text (no XSS interpolation) while self-closing <script /> proves foreign mode.
  let r2 = render_to_string(&compile("<Card>{#if ok}<math><script>{x}</script><script /></math>{/if}</Card>"), &p, &ctx).unwrap();
  assert!(r2.contains(r#"<math><script nonce="n456">{x}</script><script nonce="n456" /></math>"#), "expected literal foreign math script in block: {r2}");

  // 3. Slotted <svg slot="icon"> enters foreign mode (<svg><title> is HTML integration point evaluating {x}, while foreign <script> stays literal).
  let r3 = render_to_string(&compile(r#"<Card><svg slot="icon"><title>{x}</title><script>{x}</script></svg></Card>"#), &p, &ctx).unwrap();
  assert!(r3.contains(r#"<svg><title>42</title><script nonce="n456">{x}</script></svg>"#), "expected foreign mode in slotted svg: {r3}");

  // 4. Nested same-tag <svg> inside slotted <svg> decrements foreign_depth accurately.
  let r4 = render_to_string(&compile(r#"<Card><svg slot="icon"><svg></svg><title>{x}</title><script>{x}</script></svg></Card>"#), &p, &ctx).unwrap();
  assert!(r4.contains(r#"<svg><svg></svg><title>42</title><script nonce="n456">{x}</script></svg>"#), "nested svg inside slotted svg failed: {r4}");

  // 5. Unclosed <svg> inside named slot does not leak foreign_depth to sibling <script>.
  let r5 = render_to_string(&compile(r#"<Card><div slot="a"><svg></div><script>let a = 1</script></Card>"#), &p, &ctx).unwrap();
  assert!(r5.contains(r#"<script nonce="n456">let a = 1</script>"#), "unclosed svg in named slot leaked to sibling script: {r5}");

  // 6. Unclosed <svg> inside component body does not leak foreign_depth past </Card>.
  let r6 = render_to_string(&compile("<Card><svg></Card><script>let a = {x}</script>"), &p, &ctx).unwrap();
  assert!(r6.contains(r#"<script nonce="n456">let a = {x}</script>"#), "unclosed svg in component leaked past </Card> (expected raw text + nonce): {r6}");

  // 7. Unclosed <svg> inside <slot> fallback does not leak past </slot>.
  let r7 = render_to_string(&compile("<SlotFallback />"), &p, &ctx).unwrap();
  assert!(r7.contains(r#"<script nonce="n456">let fb = 1</script>"#), "unclosed svg in slot fallback leaked past </slot>: {r7}");

  // 8. Inherited foreign_depth on entry for component default body inside outer <svg>.
  let r8 = render_to_string(&compile("<svg><Card><title>{x}</title><script>{x}</script></Card></svg>"), &p, &ctx).unwrap();
  assert!(r8.contains(r#"<title>42</title><script nonce="n456">{x}</script>"#), "component body inside outer svg should inherit foreign_depth: {r8}");
}

#[tokio::test]
async fn insights_control_flow_foreign_ns_nonce_fallback_and_async_lifecycle() {
  use cordis_ssr::{NoncePolicy, RenderOptions};
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };
  let ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce("n789"));

  // 1. {#if}/{:else if}/{:else} snapshots & restores foreign_ns across branches and after {/if}.
  let tpl_if = compile("{#if a}<svg>{:else if b}<script>let x = {v}</script>{:else}<script>let y = {v}</script>{/if}<script>let z = {v}</script>");
  let p_b = props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(true)), ("v", TemplateValue::Int(7))]);
  let out_b = render_to_string(&tpl_if, &p_b, &ctx).unwrap();
  assert_eq!(out_b, r#"<script nonce="n789">let x = {v}</script><script nonce="n789">let z = {v}</script>"#);

  let p_e = props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false)), ("v", TemplateValue::Int(7))]);
  let out_e = render_to_string(&tpl_if, &p_e, &ctx).unwrap();
  assert_eq!(out_e, r#"<script nonce="n789">let y = {v}</script><script nonce="n789">let z = {v}</script>"#);

  // 2. {#each}/{:else} snapshots & restores foreign_ns across loop body, {:else}, and after {/each}.
  let tpl_each = compile("{#each xs as _}<svg>{:else}<script>let e = {v}</script>{/each}<script>let after = {v}</script>");
  let p_empty = props([("xs", TemplateValue::List(vec![])), ("v", TemplateValue::Int(9))]);
  let out_empty = render_to_string(&tpl_each, &p_empty, &ctx).unwrap();
  assert_eq!(out_empty, r#"<script nonce="n789">let e = {v}</script><script nonce="n789">let after = {v}</script>"#);

  // 3. NoncePlan::Fallback never emits duplicate nonce attributes when conditional/loop attrs emit a custom nonce.
  let tpl_fb = compile(r#"<script {#if a}nonce="custom"{/if} {#if b}defer{/if}>1</script>"#);
  let out_custom = render_to_string(&tpl_fb, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(true))]), &ctx).unwrap();
  assert_eq!(out_custom.matches("nonce=").count(), 1, "must not emit duplicate nonce: {out_custom}");
  assert!(out_custom.contains(r#"nonce="custom""#), "expected custom nonce: {out_custom}");

  let out_auto = render_to_string(&tpl_fb, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(true))]), &ctx).unwrap();
  assert_eq!(out_auto.matches("nonce=").count(), 1, "expected fallback CSP nonce: {out_auto}");
  assert!(out_auto.contains(r#"nonce="n789""#), "expected n789: {out_auto}");

  // Attribute value containing "nonce=1" must NOT falsely suppress the fallback CSP nonce.
  let tpl_decoy = compile(r#"<script {#if a}data-x="nonce=1"{/if} {#if b}nonce="custom"{/if}>1</script>"#);
  let out_decoy = render_to_string(&tpl_decoy, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false))]), &ctx).unwrap();
  assert!(out_decoy.contains(r#"nonce="n789""#), "data-x=\"nonce=1\" must not suppress fallback CSP nonce: {out_decoy}");

  // Loop with conditional custom nonce.
  let tpl_loop_fb = compile(r#"<script {#each xs as x}{#if x}nonce="loopn"{/if}{/each}>1</script>"#);
  let out_loop_yes = render_to_string(&tpl_loop_fb, &props([("xs", TemplateValue::List(vec![TemplateValue::Bool(true)]))]), &ctx).unwrap();
  assert_eq!(out_loop_yes.matches("nonce=").count(), 1, "loop fallback must not duplicate nonce: {out_loop_yes}");
  assert!(out_loop_yes.contains(r#"nonce="loopn""#));
  let out_loop_no = render_to_string(&tpl_loop_fb, &props([("xs", TemplateValue::List(vec![TemplateValue::Bool(false)]))]), &ctx).unwrap();
  assert_eq!(out_loop_no.matches("nonce=").count(), 1, "loop fallback must emit CSP nonce when omitted: {out_loop_no}");
  assert!(out_loop_no.contains(r#"nonce="n789""#));

  // 4. render_to_string_async invokes on_shell_ready and on_all_ready exactly once.
  let (sh, al) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (sh_c, al_c) = (Arc::clone(&sh), Arc::clone(&al));
  let async_ctx = RenderContext::new()
    .with_options(
      RenderOptions::new()
        .with_nonce_policy(NoncePolicy::Disabled)
        .with_on_shell_ready(move || _ = sh_c.fetch_add(1, Ordering::SeqCst))
        .with_on_all_ready(move || _ = al_c.fetch_add(1, Ordering::SeqCst)),
    )
    .with_async_slot("s", || async { Ok("<span>slot</span>".to_owned()) });
  let async_tpl = compile("<div><slot name=\"s\" /></div>");
  let rendered = render_to_string_async(&async_tpl, &HashMap::new(), &async_ctx).await.unwrap();
  assert_eq!(rendered, "<div><span>slot</span></div>");
  assert_eq!((sh.load(Ordering::SeqCst), al.load(Ordering::SeqCst)), (1, 1), "render_to_string_async must invoke on_shell_ready and on_all_ready once");
}

#[test]
fn svg_and_math_script_style_forbid_interpolation_and_allow_literal_braces() {
  use cordis_ssr::RenderOptions;
  let ctx = ctx_with_components([("Card", "<p>CARD</p>")]).with_options(RenderOptions::new().with_nonce("n-xss"));
  let attacker = props([("user", TemplateValue::String("\"; alert(1); //".into()))]);

  // 1. SVG <script> never interpolates attacker-controlled props and preserves CSP nonce.
  let svg_xss = render_to_string(&compile(r#"<svg><script>const x = "{user}";</script></svg>"#), &attacker, &ctx).unwrap();
  assert_eq!(svg_xss, r#"<svg><script nonce="n-xss">const x = "{user}";</script></svg>"#);
  assert!(!svg_xss.contains("alert(1)"), "attacker prop must not interpolate inside SVG script: {svg_xss}");

  // 2. Valid inline JS/CSS braces inside SVG <script> and <style> compile and render cleanly.
  let svg_js = render_to_string(&compile("<svg><script>function f() { return { a: 1 }; }</script></svg>"), &attacker, &ctx).unwrap();
  assert_eq!(svg_js, r#"<svg><script nonce="n-xss">function f() { return { a: 1 }; }</script></svg>"#);

  let svg_css = render_to_string(&compile(r#"<svg><style>.a { fill: red; } .b { content: "{user}"; }</style></svg>"#), &attacker, &ctx).unwrap();
  assert_eq!(svg_css, r#"<svg><style nonce="n-xss">.a { fill: red; } .b { content: "{user}"; }</style></svg>"#);

  // 3. CDATA inside SVG <script> stays literal and nonced.
  let svg_cdata = render_to_string(&compile(r#"<svg><script><![CDATA[ if (a < b) { const x = "{user}"; } ]]></script></svg>"#), &attacker, &ctx).unwrap();
  assert_eq!(svg_cdata, r#"<svg><script nonce="n-xss"><![CDATA[ if (a < b) { const x = "{user}"; } ]]></script></svg>"#);

  // 4. MathML <script> and <style> behave identically.
  let math_js = render_to_string(&compile(r#"<math><script>const y = "{user}"; function g() { return 1; }</script></math>"#), &attacker, &ctx).unwrap();
  assert_eq!(math_js, r#"<math><script nonce="n-xss">const y = "{user}"; function g() { return 1; }</script></math>"#);
  let math_css = render_to_string(&compile("<math><style>.m { color: blue; }</style></math>"), &attacker, &ctx).unwrap();
  assert_eq!(math_css, r#"<math><style nonce="n-xss">.m { color: blue; }</style></math>"#);

  // 5. Components and slots inside SVG <script> are not expanded.
  let svg_comp = render_to_string(&compile("<svg><script><Card /><slot /></script></svg>"), &attacker, &ctx).unwrap();
  assert!(!svg_comp.contains("<p>CARD</p>"), "component must not expand inside SVG script: {svg_comp}");
}

#[test]
fn foreign_script_and_style_start_tag_sequences_do_not_bypass_interpolation_hardening() {
  use cordis_ssr::RenderOptions;
  let ctx = ctx_with_components([("Card", r#"<section><slot name="icon" /><slot /></section>"#)]).with_options(RenderOptions::new().with_nonce("n-xss"));
  let attacker = props([("user", TemplateValue::String("'; alert(1); //".into())), ("ok", TemplateValue::Bool(true))]);

  // 1. Start-tag-like sequences with quoted/unquoted/control-block/raw interpolations inside <svg><script>, <math><script>, <svg><style>, and <math><style>.
  let cases = [
    (r#"<svg><script>const s = '<a title="{user}">';</script></svg>"#, r#"<svg><script nonce="n-xss">const s = '<a title="{user}">';</script></svg>"#),
    (r#"<svg><script>const s = '<x a={user}>';</script></svg>"#, r#"<svg><script nonce="n-xss">const s = '<x a={user}>';</script></svg>"#),
    (r#"<svg><script>const s = '<x {#if ok}data={user}{/if}>';</script></svg>"#, r#"<svg><script nonce="n-xss">const s = '<x {#if ok}data={user}{/if}>';</script></svg>"#),
    (r#"<svg><script>const s = '<a href="{user}" onclick="f()">';</script></svg>"#, r#"<svg><script nonce="n-xss">const s = '<a href="{user}" onclick="f()">';</script></svg>"#),
    (r#"<math><script>const s = '<a title="{user}">';</script></math>"#, r#"<math><script nonce="n-xss">const s = '<a title="{user}">';</script></math>"#),
    (r#"<math><script>const s = '<x a={user}>';</script></math>"#, r#"<math><script nonce="n-xss">const s = '<x a={user}>';</script></math>"#),
    (r#"<svg><style>/* <a title="{user}"> */</style></svg>"#, r#"<svg><style nonce="n-xss">/* <a title="{user}"> */</style></svg>"#),
    (r#"<math><style>/* <x a={user}> */</style></math>"#, r#"<math><style nonce="n-xss">/* <x a={user}> */</style></math>"#),
    // Unclosed quote / `<` comparison followed by interpolation inside foreign script must not error or interpolate.
    (r#"<svg><script>const s = "<a title='unclosed"; const x = "{user}";</script></svg>"#, r#"<svg><script nonce="n-xss">const s = "<a title='unclosed"; const x = "{user}";</script></svg>"#),
    (r#"<svg><script>if (a<x && c==1) { const y = "{user}"; }</script></svg>"#, r#"<svg><script nonce="n-xss">if (a<x && c==1) { const y = "{user}"; }</script></svg>"#),
    // Nested <script> inside foreign <script> must neither interpolate attributes, inject a second nonce, nor exit suppression early.
    (r#"<svg><script><script title="{user}">inner()</script>{user}</script></svg>"#, r#"<svg><script nonce="n-xss"><script title="{user}">inner()</script>{user}</script></svg>"#),
    (r#"<math><script><script a={user}>inner()</script>{user}</script></math>"#, r#"<math><script nonce="n-xss"><script a={user}>inner()</script>{user}</script></math>"#),
  ];
  for (src, expected) in cases {
    let out = render_to_string(&compile(src), &attacker, &ctx).unwrap();
    assert_eq!(out, expected, "unexpected output for {src}");
    assert!(!out.contains("alert(1)"), "attacker prop interpolated inside foreign script/style for {src}: {out}");
  }

  // 2. Slot-like start tags inside foreign <script> in a component body must not route slots or reset foreign scope.
  let slotted = render_to_string(&compile(r#"<Card><svg><script>const s = '<a slot="icon">{user}</a>';</script></svg></Card>"#), &attacker, &ctx).unwrap();
  assert_eq!(slotted, r#"<section><svg><script nonce="n-xss">const s = '<a slot="icon">{user}</a>';</script></svg></section>"#);
  assert!(!slotted.contains("alert(1)"), "slot-like tag inside foreign script bypassed hardening: {slotted}");
}

#[test]
fn sanitized_url_and_srcset_enforce_vm_allocation_limits() {
  let check_limit = |tpl_src: &str, p: &HashMap<String, TemplateValue>, expected: &str| {
    let tpl = compile(tpl_src);
    let mut ctx = RenderContext::new();
    let full = render_to_string(&tpl, p, &ctx).unwrap();
    assert_eq!(full, expected);
    // Find the exact minimum max_allocations that succeeds and verify every smaller limit errors.
    let mut min_ok = None;
    for limit in 1..=expected.len() + 32 {
      ctx.limits = VmLimits { max_allocations: limit, ..VmLimits::default() };
      match render_to_string(&tpl, p, &ctx) {
        Ok(out) => {
          assert_eq!(out, expected);
          assert!(limit >= expected.len(), "output ({} bytes) bypassed max_allocations={limit} for {tpl_src}", expected.len());
          min_ok = Some(limit);
          break;
        }
        Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: got }, .. }) => assert_eq!(got, limit),
        Err(other) => panic!("unexpected error for {tpl_src} at limit={limit}: {other:?}"),
      }
    }
    assert!(min_ok.is_some(), "expected {tpl_src} to succeed within budget");
  };

  // 1-byte blocked URL `:` expands to 11-byte `about:blank` (previously bypassed 6*1=6 fast-path check).
  check_limit(r#"<a href="{u}"></a>"#, &props([("u", TemplateValue::String(":".into()))]), r#"<a href="about:blank"></a>"#);
  check_limit(r#"<a href="{a}{b}"></a>"#, &props([("a", TemplateValue::String(":".into())), ("b", TemplateValue::String(String::new()))]), r#"<a href="about:blank"></a>"#);

  // 1-byte blocked srcset `:` -> 11 bytes (previously bypassed 6*1=6), and multi-candidate `:, :` -> 24 bytes (`about:blank, about:blank`).
  check_limit(r#"<img srcset="{s}">"#, &props([("s", TemplateValue::String(":".into()))]), r#"<img srcset="about:blank">"#);
  check_limit(r#"<img srcset="{s}">"#, &props([("s", TemplateValue::String(":, :".into()))]), r#"<img srcset="about:blank, about:blank">"#);
  check_limit(r#"<img srcset="{a}, {b}">"#, &props([("a", TemplateValue::String(":".into())), ("b", TemplateValue::String(":".into()))]), r#"<img srcset="about:blank, about:blank">"#);
}

#[test]
fn compiled_and_decoded_metadata_parity() {
  let cases = [
    r#"<div class="plain">hello</div>"#,
    r#"---
import Card from "./card.cordis"
const msg = greet("cordis")
const n = props.x + 1
---
<main id={rootId} data-k="{k}"><script>ok()</script>{#if ok}<Card a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8" i={n}><span slot="head">{msg}</span><p>{n}</p></Card>{:else if alt}<a href={url}>x</a>{:else}<img srcset={ss} style={st} />{/if}{#each items as it, idx}<tr class={it.ok ? "on" : "off"} id="row-{idx}"><td>{idx + 1}</td><td>{it.name}</td></tr>{:else}<p>none</p>{/each}<slot name="s">fb</slot><slot /></main>"#,
    r#"<div>{@html raw}</div>"#,
    r#"<div><slot name="dup" /><slot name="dup" /></div>"#,
    r#"<div {#if ok}class="a"{/if}>x</div>"#,
    r#"<template><p>{x}</p></template>"#,
    r#"<div id='{a}-{b}'>guarded parts</div>"#,
    r#"<div>{#if a}<!-- comment -->{/if}</div>"#,
  ];
  for src in cases {
    let compiled = compile(src);
    let decoded = CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).unwrap();
    assert_eq!(compiled, decoded, "compiled vs decoded metadata mismatch for: {src}");
  }
}

#[test]
fn fallback_csp_nonce_flag_tracks_start_tag_across_unquoted_quotes_and_control_flow() {
  use cordis_ssr::{NoncePolicy, RenderOptions};

  let per_req_ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_nonce("real-nonce"));
  let missing_nonce_ctx = RenderContext::new().with_options(RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest));

  // 1. Reproducer: unquoted double quote in static attribute with earlier `<div nonce="x">` must not drop CSP nonce.
  let dbl_src = r#"<div nonce="x"></div><script {#if a}nonce="a"{/if} {#if b}nonce="b"{/if} data-x=foo"bar>alert(1)</script>"#;
  let dbl_tpl = compile(dbl_src);
  let out_none = render_to_string(&dbl_tpl, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false))]), &per_req_ctx).unwrap();
  assert_eq!(out_none, r#"<div nonce="x"></div><script   data-x=foo"bar nonce="real-nonce">alert(1)</script>"#);

  let out_branch = render_to_string(&dbl_tpl, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false))]), &per_req_ctx).unwrap();
  assert_eq!(out_branch, r#"<div nonce="x"></div><script nonce="a"  data-x=foo"bar>alert(1)</script>"#);
  assert!(!out_branch.contains("real-nonce"), "branch-emitted nonce must suppress fallback CSP nonce: {out_branch}");

  // 2. Unquoted single quote in static attribute with earlier `<div nonce='x'>` must not drop CSP nonce.
  let sgl_src = r#"<div nonce='x'></div><script {#if a}nonce="a"{/if} {#if b}nonce="b"{/if} data-x=foo'bar>alert(1)</script>"#;
  let sgl_tpl = compile(sgl_src);
  let out_sgl = render_to_string(&sgl_tpl, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false))]), &per_req_ctx).unwrap();
  assert_eq!(out_sgl, r#"<div nonce='x'></div><script   data-x=foo'bar nonce="real-nonce">alert(1)</script>"#);

  // 3. `<style>` tags with unquoted quotes and NoncePlan::Fallback.
  let style_src = r#"<div nonce="x"></div><style {#if a}nonce="sa"{/if} {#if b}nonce="sb"{/if} data-x=foo"bar>.a{color:red}</style>"#;
  let style_tpl = compile(style_src);
  let out_style_auto = render_to_string(&style_tpl, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false))]), &per_req_ctx).unwrap();
  assert_eq!(out_style_auto, r#"<div nonce="x"></div><style   data-x=foo"bar nonce="real-nonce">.a{color:red}</style>"#);
  let out_style_custom = render_to_string(&style_tpl, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(true))]), &per_req_ctx).unwrap();
  assert_eq!(out_style_custom, r#"<div nonce="x"></div><style  nonce="sb" data-x=foo"bar>.a{color:red}</style>"#);

  // 4. Nested conditional NoncePlan::Fallback inside a NoncePlan::Single branch.
  let nested_if_src = r#"<div nonce="x"></div><script {#if a}{#if b}nonce="b"{/if} {#if c}nonce="c"{/if} data-x=foo"bar{:else}defer{/if}>1</script>"#;
  let nested_if_tpl = compile(nested_if_src);
  let out_nested_none = render_to_string(&nested_if_tpl, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false)), ("c", TemplateValue::Bool(false))]), &per_req_ctx).unwrap();
  assert!(out_nested_none.contains(r#"nonce="real-nonce""#), "nested fallback must inject CSP nonce: {out_nested_none}");
  let out_nested_custom = render_to_string(&nested_if_tpl, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false)), ("c", TemplateValue::Bool(true))]), &per_req_ctx).unwrap();
  assert!(out_nested_custom.contains(r#"nonce="c""#) && !out_nested_custom.contains("real-nonce"), "nested custom nonce must suppress fallback: {out_nested_custom}");
  let out_nested_else = render_to_string(&nested_if_tpl, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(true)), ("c", TemplateValue::Bool(true))]), &per_req_ctx).unwrap();
  assert!(out_nested_else.contains(r#"defer nonce="real-nonce""#), "else branch must inject CSP nonce: {out_nested_else}");

  // 5. Loop NoncePlan::Fallback with unquoted quote and earlier `<div nonce="x">`.
  let loop_src = r#"<div nonce="x"></div><script {#each xs as x}{#if x}nonce="loopn"{/if}{/each} data-x=foo"bar>1</script>"#;
  let loop_tpl = compile(loop_src);
  let out_loop_empty = render_to_string(&loop_tpl, &props([("xs", TemplateValue::List(vec![]))]), &per_req_ctx).unwrap();
  assert!(out_loop_empty.contains(r#"data-x=foo"bar nonce="real-nonce""#), "empty loop fallback must inject CSP nonce: {out_loop_empty}");
  let out_loop_false = render_to_string(&loop_tpl, &props([("xs", TemplateValue::List(vec![TemplateValue::Bool(false)]))]), &per_req_ctx).unwrap();
  assert!(out_loop_false.contains(r#"data-x=foo"bar nonce="real-nonce""#), "false loop fallback must inject CSP nonce: {out_loop_false}");
  let out_loop_true = render_to_string(&loop_tpl, &props([("xs", TemplateValue::List(vec![TemplateValue::Bool(false), TemplateValue::Bool(true)]))]), &per_req_ctx).unwrap();
  assert!(out_loop_true.contains(r#"nonce="loopn""#) && !out_loop_true.contains("real-nonce"), "true loop branch must suppress fallback: {out_loop_true}");

  // 6. Consecutive fallback tags (and Single tag emitting custom nonce followed by Fallback tag) must not leak flag state.
  let consec_src = concat!(
    r#"<script {#if s}nonce="single"{/if}>0</script>"#, r#"<script {#if a}nonce="a"{/if} {#if b}nonce="b"{/if} data-x=foo"bar>1</script>"#,
    r#"<style {#if c}nonce="c"{/if} {#if d}nonce="d"{/if} data-y=bar'baz>.x{}</style>"#,
  );
  let consec_tpl = compile(consec_src);
  let out_consec = render_to_string(
    &consec_tpl,
    &props([("s", TemplateValue::Bool(true)), ("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false)), ("c", TemplateValue::Bool(true)), ("d", TemplateValue::Bool(false))]),
    &per_req_ctx,
  )
  .unwrap();
  assert_eq!(out_consec, r#"<script nonce="single">0</script><script   data-x=foo"bar nonce="real-nonce">1</script><style nonce="c"  data-y=bar'baz>.x{}</style>"#);
  let out_consec2 = render_to_string(
    &consec_tpl,
    &props([("s", TemplateValue::Bool(true)), ("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false)), ("c", TemplateValue::Bool(false)), ("d", TemplateValue::Bool(false))]),
    &per_req_ctx,
  )
  .unwrap();
  assert_eq!(out_consec2, r#"<script nonce="single">0</script><script nonce="a"  data-x=foo"bar>1</script><style   data-y=bar'baz nonce="real-nonce">.x{}</style>"#);

  // 7. NoncePolicy::PerRequest missing-nonce error when fallback needs a nonce, and succeeds when branch emits custom nonce.
  let err = render_to_string(&dbl_tpl, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false))]), &missing_nonce_ctx)
    .expect_err("PerRequest without nonce must fail when fallback branches emit no nonce");
  assert!(err.to_string().contains("missing CSP nonce for NoncePolicy::PerRequest"), "unexpected error: {err}");

  let ok_custom_no_req_nonce = render_to_string(&dbl_tpl, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false))]), &missing_nonce_ctx).unwrap();
  assert_eq!(ok_custom_no_req_nonce, r#"<div nonce="x"></div><script nonce="a"  data-x=foo"bar>alert(1)</script>"#);

  // 8. Postcard round-trip serialization preserves CspNonceMark / CspNonceAttrIfMissing metadata and behavior.
  for src in [dbl_src, sgl_src, style_src, nested_if_src, loop_src, consec_src] {
    let compiled = compile(src);
    let encoded = compiled.to_postcard().unwrap();
    let decoded = CompiledTemplate::from_postcard(&encoded).unwrap();
    assert_eq!(compiled, decoded, "postcard round-trip mismatch for: {src}");
  }
  let dbl_decoded = CompiledTemplate::from_postcard(&dbl_tpl.to_postcard().unwrap()).unwrap();
  assert_eq!(render_to_string(&dbl_decoded, &props([("a", TemplateValue::Bool(false)), ("b", TemplateValue::Bool(false))]), &per_req_ctx).unwrap(), out_none);
  assert_eq!(render_to_string(&dbl_decoded, &props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(false))]), &per_req_ctx).unwrap(), out_branch);
}

#[tokio::test]
async fn quoted_close_tag_payloads_cannot_bypass_sanitization_or_csp_nonce() {
  let nonce_opts = cordis_ssr::RenderOptions::default().with_nonce("csp-test-nonce");
  let ctx = RenderContext::new().with_options(nonce_opts.clone());
  let empty = HashMap::new();

  // 1. Raw-text </script> with quoted `><!--` must not hide trailing HTML from event-handler stripping,
  //    URL sanitization, or CSP nonce injection.
  let raw_payload = concat!(r#"<script>1</script a="><!--">"#, r#"<img onerror=alert(1) src="javascript:alert(1)">"#, r#"<a href="javascript:alert(1)">x</a>"#, r#"<script>x()</script>"#,);
  let raw_out = render_all_modes(&compile(raw_payload), &empty, &ctx).await;
  assert!(!raw_out.contains("onerror"), "event handler bypassed sanitization: {raw_out}");
  assert!(!raw_out.contains("javascript:"), "javascript: URL bypassed sanitization: {raw_out}");
  assert!(raw_out.contains(r#"src="about:blank""#), "img src must be sanitized: {raw_out}");
  assert!(raw_out.contains(r#"href="about:blank""#), "anchor href must be sanitized: {raw_out}");
  assert_eq!(raw_out.matches(r#"nonce="csp-test-nonce""#).count(), 2, "both script tags must receive CSP nonce: {raw_out}");

  // 2. Slotted HTML and slotted raw-text close tags with quoted `><!--` must not bypass sanitization or CSP nonce.
  let slot_ctx = ctx_with_components([("Box", "<header><slot name=\"head\" /></header><main><slot /></main>")]).with_options(nonce_opts);
  let slotted_html_payload = concat!(r#"<Box><div slot="head">hi</div a="><!--">"#, r#"<img onerror=alert(1)><a href="javascript:alert(1)">x</a><script>x()</script></Box>"#,);
  let slotted_html_out = render_all_modes(&compile(slotted_html_payload), &empty, &slot_ctx).await;
  assert!(!slotted_html_out.contains("onerror"), "slotted html payload bypassed event stripping: {slotted_html_out}");
  assert!(!slotted_html_out.contains("javascript:"), "slotted html payload bypassed URL sanitization: {slotted_html_out}");
  assert!(slotted_html_out.contains(r#"href="about:blank""#), "slotted html anchor href must be sanitized: {slotted_html_out}");
  assert!(slotted_html_out.contains(r#"<script nonce="csp-test-nonce">x()</script>"#), "slotted html trailing script must receive CSP nonce: {slotted_html_out}");

  let slotted_raw_payload = concat!(r#"<Box><script slot="head">1</script a="><!--">"#, r#"<img onerror=alert(1)><a href="javascript:alert(1)">x</a><script>x()</script></Box>"#,);
  let slotted_raw_out = render_all_modes(&compile(slotted_raw_payload), &empty, &slot_ctx).await;
  assert!(!slotted_raw_out.contains("onerror"), "slotted raw payload bypassed event stripping: {slotted_raw_out}");
  assert!(!slotted_raw_out.contains("javascript:"), "slotted raw payload bypassed URL sanitization: {slotted_raw_out}");
  assert!(slotted_raw_out.contains(r#"href="about:blank""#), "slotted raw anchor href must be sanitized: {slotted_raw_out}");
  assert_eq!(slotted_raw_out.matches(r#"nonce="csp-test-nonce""#).count(), 2, "both slotted and trailing scripts must receive CSP nonce: {slotted_raw_out}");

  // 3. Unclosed quoted close tags must fail to compile.
  assert_parse_errs(&[
    r#"<script>1</script a=">unclosed"#, "unclosed", r#"<style>a{}</style a='>unclosed"#, "unclosed", r#"<Card>hi</Card a=">unclosed"#, "missing `</Card>`",
    r#"<Box><div slot="head">hi</div a=">unclosed</Box>"#, "missing `</div>`",
  ]);
}

#[test]
fn derived_component_prop_meta_and_clean_html_scope_parity() {
  // 1. WireComponentExec with duplicate prop keys derives has_dup_props=true on decode (last-wins).
  let dup_wire = wire_tpl(
    0,
    WireExecProgram {
      pool: "Cardab".into(),
      ops: vec![WireExecOp::ComponentCall(0)],
      root_range: (0, 1),
      components: vec![WireComponentExec {
        name: (0, 4),
        props: vec![
          ((4, 1), WireFastPropArg::Static(TemplateValue::String("first".into()))),
          ((5, 1), WireFastPropArg::Static(TemplateValue::String("mid".into()))),
          ((4, 1), WireFastPropArg::Static(TemplateValue::String("second".into()))),
        ],
        slots: Vec::new(),
      }],
      ..Default::default()
    },
  );
  let dup_decoded = CompiledTemplate::from_postcard(&dup_wire).unwrap();
  let dup_ctx = ctx_with_components([("Card", "{a}-{b}")]);
  assert_eq!(render_to_string(&dup_decoded, &HashMap::new(), &dup_ctx).unwrap(), "second-mid");

  // 2. WireComponentExec with a "props" key derives has_props_key=true on decode.
  let props_key_wire = wire_tpl(
    0,
    WireExecProgram {
      pool: "Cardpropstitle".into(),
      ops: vec![WireExecOp::ComponentCall(0)],
      root_range: (0, 1),
      components: vec![WireComponentExec {
        name: (0, 4),
        props: vec![((4, 5), WireFastPropArg::Static(TemplateValue::String("custom-props".into()))), ((9, 5), WireFastPropArg::Static(TemplateValue::String("hello".into())))],
        slots: Vec::new(),
      }],
      ..Default::default()
    },
  );
  let props_key_decoded = CompiledTemplate::from_postcard(&props_key_wire).unwrap();
  let props_key_ctx = ctx_with_components([("Card", "{props}|{title}")]);
  assert_eq!(render_to_string(&props_key_decoded, &HashMap::new(), &props_key_ctx).unwrap(), "custom-props|hello");
  let props_shadow_ctx = ctx_with_components([("Card", "{props.title}")]);
  assert!(matches!(render_to_string(&props_key_decoded, &HashMap::new(), &props_shadow_ctx), Err(TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. })));

  // 3. WireComponentExec with >8 unsorted unique props derives sorted prop_order for binary search.
  let keys = ["k09", "k01", "k10", "k02", "k08", "k03", "k07", "k04", "k06", "k05"];
  let mut pool = String::from("Wide");
  let mut wire_props = Vec::new();
  for k in keys {
    let off = pool.len() as u32;
    pool.push_str(k);
    wire_props.push(((off, k.len() as u32), WireFastPropArg::Static(TemplateValue::String(format!("v-{k}")))));
  }
  let wide_wire = wire_tpl(
    0,
    WireExecProgram {
      pool,
      ops: vec![WireExecOp::ComponentCall(0)],
      root_range: (0, 1),
      components: vec![WireComponentExec { name: (0, 4), props: wire_props, slots: Vec::new() }],
      ..Default::default()
    },
  );
  let wide_decoded = CompiledTemplate::from_postcard(&wide_wire).unwrap();
  // Access via props[key] forces Props::Mapped::get -> binary_search on derived prop_order.
  let wide_ctx = ctx_with_components([("Wide", "{props['k01']},{props['k05']},{props['k10']},{props['k09']},{props['missing']}")]);
  assert_eq!(render_to_string(&wide_decoded, &HashMap::new(), &wide_ctx).unwrap(), "v-k01,v-k05,v-k10,v-k09,");

  // 4. Compiled template with >8 props round-trips identically through postcard (PartialEq checks derived fields too).
  let compiled_wide = compile(r#"<Wide k09="v-k09" k01="v-k01" k10="v-k10" k02="v-k02" k08="v-k08" k03="v-k03" k07="v-k07" k04="v-k04" k06="v-k06" k05="v-k05" />"#);
  let decoded_wide = CompiledTemplate::from_postcard(&compiled_wide.to_postcard().unwrap()).unwrap();
  assert_eq!(compiled_wide, decoded_wide);
  assert_eq!(render_to_string(&decoded_wide, &HashMap::new(), &wide_ctx).unwrap(), "v-k01,v-k05,v-k10,v-k09,");

  // 5. Clean-HTML scope parity across Cond, Loop, SlotOutlet, and ComponentCall (compiled == deserialized).
  let scope_cases = [
    "<div>{#if ok}<span>yes</span>{:else}<span>no</span>{/if}</div>", "<div>{#each items as item}<li>{item}</li>{:else}<p>empty</p>{/each}</div>",
    "<section><slot><span>fallback</span></slot></section>", "<Box><span slot=\"head\">title</span><p>body</p></Box>", "<div data-x=\"{#if ok}a{:else}b{/if}\">ok</div>",
    "<div {#if ok}data-a=\"1\"{/if}>ok</div>",
  ];
  for src in scope_cases {
    let compiled = compile(src);
    let decoded = CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap()).unwrap();
    assert_eq!(compiled, decoded, "round-trip mismatch for scope case: {src}");
  }
}

#[test]
fn vm_sandbox_unified_depth_duplicate_slot_outlet_eq_alloc_loop_reserve_and_sanitized_fuel() {
  use cordis_template::VmLimits;

  // 1. Unified VmBudget.depth: nested loops/conds/components share depth with eval_value_eq.
  let nested_list = (0..4).fold(TemplateValue::Int(1), |acc, _| TemplateValue::List(vec![acc]));
  let eq_tpl = compile(r#"{#if a}{#if b}{#if c}{#if x == y}eq{/if}{/if}{/if}{/if}"#);
  let eq_props = props([("a", TemplateValue::Bool(true)), ("b", TemplateValue::Bool(true)), ("c", TemplateValue::Bool(true)), ("x", nested_list.clone()), ("y", nested_list.clone())]);
  let mut tight_depth_ctx = RenderContext::new();
  tight_depth_ctx.limits = VmLimits { max_depth: 5, ..VmLimits::default() };
  assert!(
    matches!(render_to_string(&eq_tpl, &eq_props, &tight_depth_ctx), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 5 }, .. })),
    "nested conds + eval_value_eq must share unified VmBudget.depth"
  );
  let mut ok_depth_ctx = RenderContext::new();
  ok_depth_ctx.limits = VmLimits { max_depth: 16, ..VmLimits::default() };
  assert_eq!(render_to_string(&eq_tpl, &eq_props, &ok_depth_ctx).unwrap(), "eq");

  // 1b. Unified VmBudget.depth into call_postcard_host (host return decode respects live VmBudget.depth).
  let host_ret = cordis_integrity::codec::encode_postcard(&nested_list).unwrap();
  let host_svc = TemplateService::with_config(cordis_template::TemplateConfig { limits: VmLimits { max_depth: 5, ..VmLimits::default() }, ..Default::default() });
  host_svc.try_register_postcard_host_fn("echo", 4096, move |_| Ok(host_ret.clone())).unwrap();
  host_svc.register_template("host.cordis", r#"{#if a}{#if b}{#if c}{echo(1)}{/if}{/if}{/if}"#).unwrap();
  assert!(
    matches!(host_svc.render("host.cordis", &eq_props), Err(TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 5 }, .. })),
    "nested conds + call_postcard_host must share unified VmBudget.depth"
  );

  // 2. CompiledTemplate::from_postcard_with_limits rejects crafted bytecode with single_use_slots: true and duplicate SlotOutlet(0).
  let dup_slot_wire =
    wire_tpl(0, WireExecProgram { ops: vec![WireExecOp::SlotOutlet(0), WireExecOp::SlotOutlet(0)], root_range: (0, 2), slots: vec![(None, (0, 0))], single_use_slots: true, ..Default::default() });
  let dup_err = CompiledTemplate::from_postcard_with_limits(&dup_slot_wire, &VmLimits::default()).expect_err("duplicate SlotOutlet with single_use_slots=true must fail decode");
  assert!(matches!(dup_err, TemplateError::Codec(ref m) if m.contains("duplicate SlotOutlet")), "expected Codec duplicate SlotOutlet error, got {dup_err:?}");

  // With single_use_slots: false, duplicate SlotOutlet(0) is valid.
  let multi_slot_wire =
    wire_tpl(0, WireExecProgram { ops: vec![WireExecOp::SlotOutlet(0), WireExecOp::SlotOutlet(0)], root_range: (0, 2), slots: vec![(None, (0, 0))], single_use_slots: false, ..Default::default() });
  assert!(CompiledTemplate::from_postcard_with_limits(&multi_slot_wire, &VmLimits::default()).is_ok());

  // 3. eval_value_eq charges budget.charge_alloc for traversal stack entries on wide/nested lists.
  let wide_list = TemplateValue::List((0..200).map(TemplateValue::Int).collect());
  let wide_eq_tpl = compile(r#"{#if x == y}same{/if}"#);
  let wide_props = props([("x", wide_list.clone()), ("y", wide_list)]);
  let mut tight_alloc_ctx = RenderContext::new();
  tight_alloc_ctx.limits = VmLimits { max_allocations: 64, ..VmLimits::default() };
  assert!(
    matches!(render_to_string(&wide_eq_tpl, &wide_props, &tight_alloc_ctx), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })),
    "eval_value_eq must enforce max_allocations on traversal stack"
  );

  // 4. run_loop_slice reserve is capped by max_loop_iterations and max_output_bytes (does not OOM on huge slices).
  let huge_items = TemplateValue::List(vec![TemplateValue::String("row".into()); 100_000]);
  let loop_tpl = compile(r#"{#each items as it}<p>{it}</p>{/each}"#);
  let mut cap_ctx = RenderContext::new().with_options(cordis_ssr::RenderOptions::new().with_max_output_bytes(Some(128)));
  cap_ctx.limits = VmLimits { max_loop_iterations: 4, max_allocations: 256, ..VmLimits::default() };
  assert!(
    matches!(render_to_string(&loop_tpl, &props([("items", huge_items)]), &cap_ctx), Err(TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { limit: 4 }, .. })),
    "huge slice with tight max_loop_iterations must fail cleanly with LoopLimitExceeded"
  );

  // 5. Short (<= 64B) and long (> 64B) sanitized URLs in straight-line batched loops enforce exact VM fuel.
  let url_tpl = compile(r#"{#each items as it}<a href={it.url}>x</a>{/each}"#);
  let short_items = TemplateValue::List((0..5).map(|i| TemplateValue::Map(map([("url", TemplateValue::String(format!("https://example.com/{i}")))]))).collect());
  let long_url = format!("https://example.com/{}", "a".repeat(256));
  let long_items = TemplateValue::List((0..5).map(|_| TemplateValue::Map(map([("url", TemplateValue::String(long_url.clone()))]))).collect());
  let mut fuel_ctx = RenderContext::new();
  fuel_ctx.limits = VmLimits { max_fuel: 40, ..VmLimits::default() };
  assert!(render_to_string(&url_tpl, &props([("items", short_items)]), &fuel_ctx).is_ok(), "short URLs should fit within 40 fuel");
  assert!(
    matches!(render_to_string(&url_tpl, &props([("items", long_items)]), &fuel_ctx), Err(TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. })),
    "long URLs (>64B) must charge extra fuel and exhaust 40 fuel"
  );
}

#[test]
fn compound_value_formatting_enforces_vm_allocation_limits() {
  // 1. Wide Map and List under 32 KiB inline allocation limit must fail with AllocationLimitExceeded
  //    across string concatenation, text interpolation, quoted/unquoted/guarded/sanitized attributes.
  let wide_map = TemplateValue::Map((0..10_000).map(|i| (format!("k{i:05}"), TemplateValue::Int(i))).collect());
  let wide_list = TemplateValue::List((0..10_000).map(TemplateValue::Int).collect());
  let templates = [
    ("concat", r#"{"" + v}"#),
    ("text", r#"{v}"#),
    ("attr_quoted", r#"<div title="{v}"></div>"#),
    ("attr_unquoted", r#"<div title={v}></div>"#),
    ("attr_guarded", r#"<div id={v}></div>"#),
    ("attr_sanitized", r#"<a href={v}>x</a>"#),
  ];
  let inline_limit_ctx = ctx_with_limits(|l| {
    l.max_allocations = 32 * 1024;
    l.max_fuel = 1_000_000;
  });
  for (kind, val) in [("wide_map", &wide_map), ("wide_list", &wide_list)] {
    let p = props([("v", val.clone())]);
    for (label, src) in templates {
      let err = render_to_string(&compile(src), &p, &inline_limit_ctx).unwrap_err();
      assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 32768 }, .. }), "{kind}/{label}: expected AllocationLimitExceeded(32768), got {err:?}");
    }
  }

  // 2. Exact byte-level accounting for brackets, braces, separators, and HTML-escaped strings/keys.
  let nested = TemplateValue::Map(map([("a<b", TemplateValue::List(vec![TemplateValue::String("x&y".into()), TemplateValue::Bool(true), TemplateValue::Null])), ("c", TemplateValue::List(vec![]))]));
  let p = props([("v", nested)]);
  let text_out = render_to_string(&compile("{v}"), &p, &RenderContext::new()).unwrap();
  assert_eq!(text_out, "{a&lt;b: [x&amp;y, true, null], c: []}");
  assert_eq!(
    render_to_string(&compile("{v}"), &p, &ctx_with_limits(|l| l.max_allocations = text_out.len())).unwrap(),
    text_out,
    "exact output byte budget must succeed for direct streaming text render"
  );
  assert!(
    matches!(render_to_string(&compile("{v}"), &p, &ctx_with_limits(|l| l.max_allocations = text_out.len() - 1)), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })),
    "1 byte under exact output length must fail with AllocationLimitExceeded"
  );

  // Guarded attribute (`id={v}`) streams directly without intermediate String allocation.
  let guarded_out = render_to_string(&compile("<div id={v}></div>"), &p, &RenderContext::new()).unwrap();
  assert_eq!(guarded_out, r#"<div id="{a&lt;b: [x&amp;y, true, null], c: []}"></div>"#);
  assert_eq!(
    render_to_string(&compile("<div id={v}></div>"), &p, &ctx_with_limits(|l| l.max_allocations = guarded_out.len())).unwrap(),
    guarded_out,
    "exact output byte budget must succeed for direct streaming guarded attr"
  );
  assert!(
    matches!(
      render_to_string(&compile("<div id={v}></div>"), &p, &ctx_with_limits(|l| l.max_allocations = guarded_out.len() - 1)),
      Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { .. }, .. })
    ),
    "1 byte under guarded attr output length must fail with AllocationLimitExceeded"
  );
}

#[test]
fn prop_field_text_fast_paths_respect_nested_props_key_and_budget_parity() {
  // Nested `"props"` map inside top-level props, alongside a different top-level `"title"`.
  let nested_props = props([("props", TemplateValue::Map(map([("title", TemplateValue::String("nested".into()))]))), ("title", TemplateValue::String("top".into()))]);
  let flat_props = props([("title", TemplateValue::String("top".into()))]);

  // 1. Straight-line text fast path (`exec_straight_line` / `WriteRef(PropField)`)
  let straight_line = compile("<p>{props.title}|{title}</p>");
  assert_eq!(render_to_string(&straight_line, &nested_props, &RenderContext::new()).unwrap(), "<p>nested|top</p>");
  assert_eq!(render_to_string(&straight_line, &flat_props, &RenderContext::new()).unwrap(), "<p>top|top</p>");

  // 2. General (non-straight-line) path via `{#if true}` must match straight-line output identically
  let non_straight = compile("{#if true}<p>{props.title}|{title}</p>{/if}");
  assert_eq!(render_to_string(&non_straight, &nested_props, &RenderContext::new()).unwrap(), "<p>nested|top</p>");
  assert_eq!(render_to_string(&non_straight, &flat_props, &RenderContext::new()).unwrap(), "<p>top|top</p>");

  // 3. Loop fast path (`exec_straight_line_loop`) with nested `"props"` key
  let looped = compile("{#each items as row}<li>{props.title}:{row}</li>{/each}");
  let loop_nested = props([
    ("props", TemplateValue::Map(map([("title", TemplateValue::String("nested".into()))]))),
    ("title", TemplateValue::String("top".into())),
    ("items", TemplateValue::List(vec![TemplateValue::String("a".into()), TemplateValue::String("b".into())])),
  ]);
  assert_eq!(render_to_string(&looped, &loop_nested, &RenderContext::new()).unwrap(), "<li>nested:a</li><li>nested:b</li>");

  // 4. Child component receiving a `"props"` prop (`Props::Single("props", Map(...))`)
  let ctx = ctx_with_components([("Card", "<span>{props.title}</span>")]);
  let parent = compile(r#"<Card props={inner} />"#);
  let parent_props = props([("inner", TemplateValue::Map(map([("title", TemplateValue::String("from-child-props".into()))])))]);
  assert_eq!(render_to_string(&parent, &parent_props, &ctx).unwrap(), "<span>from-child-props</span>");

  // 5. TemplateService cached `FlatPlan` path must also respect nested `"props"` key
  let svc = TemplateService::new();
  svc.register_template("pages/nested.cordis", "<p>{props.title}|{title}</p>").unwrap();
  // Warm up FlatPlan with flat props first, then render with nested `"props"` key
  assert_eq!(svc.render("pages/nested.cordis", &flat_props).unwrap().html, "<p>top|top</p>");
  assert_eq!(svc.render("pages/nested.cordis", &nested_props).unwrap().html, "<p>nested|top</p>");

  // 6. Fuel budget parity: `{props.title}` charges expression fuel consistently across straight-line and non-straight-line paths
  let tight_fuel = ctx_with_limits(|l| l.max_fuel = 1);
  let err_straight = render_to_string(&compile("{props.title}"), &nested_props, &tight_fuel).unwrap_err();
  let err_non_straight = render_to_string(&compile("{#if true}{props.title}{/if}"), &nested_props, &tight_fuel).unwrap_err();
  assert!(matches!(err_straight, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. }), "expected FuelExhausted on straight-line path, got {err_straight:?}");
  assert!(matches!(err_non_straight, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { .. }, .. }), "expected FuelExhausted on non-straight-line path, got {err_non_straight:?}");
}

#[test]
fn flat_plan_matches_vm_on_component_depth_and_unused_props() {
  // 1. Static nested component chains must enforce limits.max_depth identically to the VM even after FlatPlan warmup.
  let svc = TemplateService::with_config(cordis_template::TemplateConfig { limits: VmLimits { max_depth: 1, ..VmLimits::default() }, ..Default::default() });
  svc.register_template("components/Leaf.cordis", "<span>leaf</span>").unwrap();
  svc.register_template("components/Mid.cordis", "---\nimport Leaf from \"./Leaf.cordis\";\n---\n<Leaf />").unwrap();
  svc.register_template("pages/depth.cordis", "---\nimport Mid from \"../components/Mid.cordis\";\n---\n<Mid />").unwrap();
  let empty = HashMap::new();
  // First render warms resolved_plan; subsequent renders exercise FlatPlan if built.
  for attempt in 0..3 {
    let err = svc.render("pages/depth.cordis", &empty).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 1 }, .. }), "attempt {attempt}: expected DepthExceeded(1), got {err:?}");
  }

  // 2. Unused `{props.foo}` passed to a child component must still check `"props"` key after FlatPlan warmup.
  let svc2 = TemplateService::new();
  svc2.register_template("components/StaticLeaf.cordis", "<b>ok</b>").unwrap();
  svc2.register_template("pages/unused_prop.cordis", "---\nimport StaticLeaf from \"../components/StaticLeaf.cordis\";\n---\n<StaticLeaf unused={props.foo} />").unwrap();
  let ok_props = props([("foo", TemplateValue::String("bar".into()))]);
  // Warm up FlatPlan with two valid renders
  assert_eq!(svc2.render("pages/unused_prop.cordis", &ok_props).unwrap().html, "<b>ok</b>");
  assert_eq!(svc2.render("pages/unused_prop.cordis", &ok_props).unwrap().html, "<b>ok</b>");
  // Now pass a non-object `"props"` key: VM returns TypeMismatch on `props.foo`, so FlatPlan must not silently succeed.
  let bad_props = props([("props", TemplateValue::Int(42))]);
  let err = svc2.render("pages/unused_prop.cordis", &bad_props).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. }), "expected TypeMismatch for unused props.foo with scalar props, got {err:?}");
}

#[test]
fn straight_line_loop_intercepts_item_and_idx_slots_cb2f6fc7() {
  let ctx = RenderContext::new();

  // 1. Integer list with `{x + 1}` must evaluate each item rather than reading stale iteration-0 slot_buf.
  let add_tpl = compile("{#each nums as x}{x + 1},{/each}");
  let int_nums = props([("nums", TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20), TemplateValue::Int(30)]))]);
  assert_eq!(render_to_string(&add_tpl, &int_nums, &ctx).unwrap(), "11,21,31,");

  // Longer integer list (>= 16 elements) exercising batched reserve path.
  let many_nums = props([("nums", TemplateValue::List((1..=20).map(TemplateValue::Int).collect()))]);
  let expected_many: String = (2..=21).map(|n| format!("{n},")).collect();
  assert_eq!(render_to_string(&add_tpl, &many_nums, &ctx).unwrap(), expected_many);

  // 2. Mixed-type list (`[10, "hi", 30]`) must fall back for string concatenation without poisoning later ints.
  let mixed = props([("nums", TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::String("hi".into()), TemplateValue::Int(30)]))]);
  assert_eq!(render_to_string(&add_tpl, &mixed, &ctx).unwrap(), "11,hi1,31,");

  // 3. Negative offsets (`{x - 1}`) on integer and mixed lists.
  let sub_tpl = compile("{#each nums as x}{x - 1},{/each}");
  assert_eq!(render_to_string(&sub_tpl, &int_nums, &ctx).unwrap(), "9,19,29,");

  // 4. Overflow (`i64::MAX + 1`) falls through to fallback and reports overflow cleanly.
  let overflow_nums = props([("nums", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(i64::MAX)]))]);
  let overflow_err = render_to_string(&add_tpl, &overflow_nums, &ctx).unwrap_err();
  assert!(matches!(overflow_err, TemplateError::Vm { .. }), "expected VM overflow error, got {overflow_err:?}");

  // 5. Outer-slot arithmetic inside straight-line loop keeps fast-path behavior alongside item_slot and idx_slot.
  let outer_tpl = compile("---\nconst base = 100\n---\n{#each nums as x, i}{base + 1}:{x + 1}:{i + 1},{/each}");
  assert_eq!(render_to_string(&outer_tpl, &int_nums, &ctx).unwrap(), "101:11:1,101:21:2,101:31:3,");

  // 6. Shadowed idx_slot in WriteLocalField and WriteLocalFieldTernary must never read a stale map from slot_buf.
  // Sequential loops reuse slots 0 and 1: first loop populates slot 1 with a map, second loop binds idx at slot 1.
  let stale_map = TemplateValue::Map(map([("name", TemplateValue::String("STALE".into())), ("ok", TemplateValue::Bool(true))]));
  let seq_field_tpl = compile("{#each first as _k}{#each inner as item}{item.name}{/each}{/each}{#each second as _v, idx}{idx.name}{/each}");
  let p_seq = props([
    ("first", TemplateValue::List(vec![TemplateValue::Int(0)])),
    ("inner", TemplateValue::List(vec![stale_map.clone()])),
    ("second", TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)])),
  ]);
  let err_seq_field = render_to_string(&seq_field_tpl, &p_seq, &ctx).unwrap_err();
  assert!(matches!(err_seq_field, TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. }), "sequential loop idx_slot in WriteLocalField must not read stale map: {err_seq_field:?}");

  let seq_ternary_tpl = compile(r#"{#each first as _k}{#each inner as item}{item.ok ? "Y" : "N"}{/each}{/each}{#each second as _v, idx}{idx.ok ? "Y" : "N"}{/each}"#);
  let err_seq_ternary = render_to_string(&seq_ternary_tpl, &p_seq, &ctx).unwrap_err();
  assert!(matches!(err_seq_ternary, TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. }), "sequential loop idx_slot in WriteLocalFieldTernary must not read stale map: {err_seq_ternary:?}");
}

#[test]
fn prop_text_fallback_does_not_double_charge_fuel_under_tight_budgets() {
  // Non-straight-line template forces `exec_leaf_op::<false>` on `WriteRef(PropField, Text)`.
  // Exact fuel budget: 1 (eval_tpl) + 1 (Cond) + 1 (cond expr `ok`) + 2 (WriteRef PropField) = 5.
  let tpl = compile("{#if ok}{msg}{/if}");
  let plain = "abcdefghij"; // len = 10, conservative 6 * len = 60
  let p_plain = props([("ok", TemplateValue::Bool(true)), ("msg", TemplateValue::String(plain.into()))]);

  // 1. Tight max_allocations (10 <= remaining < 60): fast path budget check fails and falls through
  //    to `eval_simple_ref`, consuming 2 fuel total (5 total), never 4 (7 total).
  let mut alloc_ctx = RenderContext::new();
  alloc_ctx.limits = VmLimits { max_fuel: 5, max_allocations: plain.len(), ..VmLimits::default() };
  assert_eq!(render_to_string(&tpl, &p_plain, &alloc_ctx).unwrap(), plain);

  let mut alloc_under_fuel = alloc_ctx.clone();
  alloc_under_fuel.limits.max_fuel = 4;
  let err_fuel = render_to_string(&tpl, &p_plain, &alloc_under_fuel).unwrap_err();
  assert!(matches!(err_fuel, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 4 }, .. }), "expected FuelExhausted(4), got {err_fuel:?}");

  let mut alloc_too_small = alloc_ctx.clone();
  alloc_too_small.limits.max_allocations = plain.len() - 1;
  assert_alloc_err(&render_to_string(&tpl, &p_plain, &alloc_too_small), Some(plain.len() - 1));

  // 2. Tight max_output_bytes (10 <= remaining < 60) with generous max_allocations.
  let mut out_ctx = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(plain.len())));
  out_ctx.limits = VmLimits { max_fuel: 5, ..VmLimits::default() };
  assert_eq!(render_to_string(&tpl, &p_plain, &out_ctx).unwrap(), plain);

  let mut out_under_fuel = out_ctx.clone();
  out_under_fuel.limits.max_fuel = 4;
  let err_out_fuel = render_to_string(&tpl, &p_plain, &out_under_fuel).unwrap_err();
  assert!(matches!(err_out_fuel, TemplateError::Vm { kind: VmErrorKind::FuelExhausted { limit: 4 }, .. }), "expected FuelExhausted(4), got {err_out_fuel:?}");

  let out_too_small = out_ctx.clone().with_options(no_nonce_opts().with_max_output_bytes(Some(plain.len() - 1)));
  let err_out_small = render_to_string(&tpl, &p_plain, &out_too_small).unwrap_err();
  assert!(matches!(err_out_small, TemplateError::Render(ref m) if m.contains("max_output_bytes (9)")), "expected max_output_bytes (9), got {err_out_small:?}");

  // 3. Escaped prop fallback ("a&b" -> "a&amp;b", len 7 < 6 * 3 = 18) under exact fuel + tight alloc/output.
  let p_esc = props([("ok", TemplateValue::Bool(true)), ("msg", TemplateValue::String("a&b".into()))]);
  let mut esc_alloc = RenderContext::new();
  esc_alloc.limits = VmLimits { max_fuel: 5, max_allocations: 7, ..VmLimits::default() };
  assert_eq!(render_to_string(&tpl, &p_esc, &esc_alloc).unwrap(), "a&amp;b");
  esc_alloc.limits.max_allocations = 6;
  assert_alloc_err(&render_to_string(&tpl, &p_esc, &esc_alloc), Some(6));

  let mut esc_out = RenderContext::new().with_options(no_nonce_opts().with_max_output_bytes(Some(7)));
  esc_out.limits = VmLimits { max_fuel: 5, ..VmLimits::default() };
  assert_eq!(render_to_string(&tpl, &p_esc, &esc_out).unwrap(), "a&amp;b");
  let esc_out_small = esc_out.with_options(no_nonce_opts().with_max_output_bytes(Some(6)));
  let err_esc_out = render_to_string(&tpl, &p_esc, &esc_out_small).unwrap_err();
  assert!(matches!(err_esc_out, TemplateError::Render(ref m) if m.contains("max_output_bytes (6)")), "expected max_output_bytes (6), got {err_esc_out:?}");

  // 4. Integer formatting boundary values (0, negatives, powers of 10, i64::MIN/MAX) in loop & direct output.
  let nums = [i64::MIN, -1_000_000, -10_000, -999, -100, -10, -1, 0, 1, 9, 10, 99, 100, 999, 1_000, 9_999, 10_000, 999_999, 1_000_000, i64::MAX];
  let loop_tpl = compile("{#each xs as x}{x.v}|{/each}");
  let loop_props = props([("xs", TemplateValue::List(nums.iter().map(|&n| TemplateValue::Map(map([("v", TemplateValue::Int(n))]))).collect()))]);
  let expected: String = nums.iter().map(|n| format!("{n}|")).collect();
  assert_eq!(render_to_string(&loop_tpl, &loop_props, &RenderContext::new()).unwrap(), expected);
}

#[test]
fn straight_line_loop_wide_body_gt32_parity_and_budgets() {
  // Straight-line loop body with >32 ops covering static HTML, item fields (text/attr/url/unquoted/int/missing/bool),
  // outer map fields, index & outer AddInt, item & outer ternaries, prop fields (including nested "props" key),
  // and URL sanitization fallback.
  let body = concat!(
    r#"<tr class={item.active ? "on" : "off"} data-outer={outer.flag ? "y" : "n"} data-u={item.u} data-q="{item.q}">"#,
    r#"<td>{i + 1}</td><td>{base + 5}</td><td>{outer.tag}</td><td>{props.site}</td>"#, r#"<td>{item.f0}</td><td>{item.f1}</td><td>{item.f2}</td><td>{item.f3}</td>"#,
    r#"<td>{item.f4}</td><td>{item.f5}</td><td>{item.f6}</td><td>{item.f7}</td>"#, r#"<td>{item.f8}</td><td>{item.f9}</td><td>{item.missing}</td><td>{item.num}</td>"#,
    r#"<td>{item.flag}</td><td><a href={item.url}>{item.f0}</a></td>"#, r#"</tr>"#,
  );
  let header = "---\nconst base = 10\nconst outer = props.outer\n---\n";
  let straight_src = format!("{header}<table>{{#each items as item, i}}{body}{{/each}}</table>");
  let non_straight_src = format!("{header}<table>{{#each items as item, i}}{{#if true}}{body}{{/if}}{{/each}}</table>");
  let straight_tpl = compile(&straight_src);
  let non_straight_tpl = compile(&non_straight_src);
  assert!(straight_tpl.op_count() > 40, "expected >32 ops in wide loop body, got {}", straight_tpl.op_count());

  let items: Vec<TemplateValue> = (0..20)
    .map(|i| {
      let url = if i % 4 == 0 { "javascript:alert(1)".to_owned() } else { format!("https://example.com/p/{i}") };
      TemplateValue::Map(map([
        ("active", TemplateValue::Bool(i % 2 == 0)),
        ("u", TemplateValue::Int(i)),
        ("q", TemplateValue::String(format!(r#"q"{i}"&"#))),
        ("f0", TemplateValue::String(format!("<a{i}>"))),
        ("f1", TemplateValue::String(format!("b{i}"))),
        ("f2", TemplateValue::String(format!("c{i}"))),
        ("f3", TemplateValue::String(format!("d{i}"))),
        ("f4", TemplateValue::String(format!("e{i}"))),
        ("f5", TemplateValue::String(format!("f{i}"))),
        ("f6", TemplateValue::String(format!("g{i}"))),
        ("f7", TemplateValue::String(format!("h{i}"))),
        ("f8", TemplateValue::String(format!("j{i}"))),
        ("f9", TemplateValue::String(format!("k{i}"))),
        ("num", TemplateValue::Int(i * 11 - 3)),
        ("flag", TemplateValue::Bool(i % 3 == 0)),
        ("url", TemplateValue::String(url)),
      ]))
    })
    .collect();
  let outer = TemplateValue::Map(map([("flag", TemplateValue::Bool(true)), ("tag", TemplateValue::String("O&K".into()))]));
  let p_flat = props([("items", TemplateValue::List(items.clone())), ("outer", outer.clone()), ("site", TemplateValue::String("Cordis".into()))]);
  let p_nested = props([
    ("items", TemplateValue::List(items)),
    ("outer", outer),
    ("site", TemplateValue::String("Top".into())),
    ("props", TemplateValue::Map(map([("site", TemplateValue::String("Nested".into()))]))),
  ]);

  let mut ctx = RenderContext::new();
  ctx.limits = VmLimits { max_fuel: 200_000, max_depth: 64, max_loop_iterations: 1_000, max_allocations: 1024 * 1024 };

  for p in [&p_flat, &p_nested] {
    let out_straight = render_to_string(&straight_tpl, p, &ctx).unwrap();
    let out_non_straight = render_to_string(&non_straight_tpl, p, &ctx).unwrap();
    assert_eq!(out_straight, out_non_straight);
    assert!(!out_straight.contains("javascript:"));
  }

  // Cancellation flag active (forces chunk <= 16 in charge_loop_batch) must still match output identically.
  let cancel = Arc::new(AtomicBool::new(false));
  let cancel_ctx = ctx.clone().with_cancel_flag(Arc::clone(&cancel));
  assert_eq!(render_to_string(&straight_tpl, &p_flat, &cancel_ctx).unwrap(), render_to_string(&non_straight_tpl, &p_flat, &ctx).unwrap());

  // Tight max_output_bytes enforcement on >32-op straight-line loop.
  let full_len = render_to_string(&straight_tpl, &p_flat, &ctx).unwrap().len();
  let tight_out = ctx.clone().with_options(no_nonce_opts().with_max_output_bytes(Some(full_len - 1)));
  let err_out = render_to_string(&straight_tpl, &p_flat, &tight_out).unwrap_err();
  assert!(matches!(err_out, TemplateError::Render(ref m) if m.contains("max_output_bytes")), "expected max_output_bytes error, got {err_out:?}");
}

#[test]
fn straight_line_loop_unquoted_attrs_and_repeated_item_fields_parity() {
  // Straight-line loop reading repeated item fields across unquoted attr, quoted attr, text, URL, and ternary.
  let straight_src = concat!(
    r#"<ul>{#each items as item}"#,
    r#"<li class={item.active ? "on" : "off"} data-a={item.label} data-b={item.label} data-empty={item.empty} data-miss={item.missing} data-null={item.nil} title="t:{item.label}">"#,
    r#"<a href={item.url} data-u={item.url}>{item.label}:{item.active ? "Y" : "N"}</a>"#, r#"</li>{/each}</ul>"#,
  );
  // Non-straight-line equivalent (same body with `{#if true}` wrapper to bypass straight-line loop fast path).
  let non_straight_src = concat!(
    r#"<ul>{#each items as item}{#if true}"#,
    r#"<li class={item.active ? "on" : "off"} data-a={item.label} data-b={item.label} data-empty={item.empty} data-miss={item.missing} data-null={item.nil} title="t:{item.label}">"#,
    r#"<a href={item.url} data-u={item.url}>{item.label}:{item.active ? "Y" : "N"}</a>"#, r#"</li>{/if}{/each}</ul>"#,
  );
  let straight_tpl = compile(straight_src);
  let non_straight_tpl = compile(non_straight_src);

  let items = vec![
    TemplateValue::Map(map([
      ("active", TemplateValue::Bool(true)),
      ("label", TemplateValue::String("a\"b'c<d>&e".into())),
      ("empty", TemplateValue::String(String::new())),
      ("nil", TemplateValue::Null),
      ("url", TemplateValue::String("https://example.com/a?x=1&y=2".into())),
    ])),
    TemplateValue::Map(map([
      ("active", TemplateValue::Bool(false)),
      ("label", TemplateValue::String("plain".into())),
      ("empty", TemplateValue::String("non-empty".into())),
      ("nil", TemplateValue::Int(7)),
      ("url", TemplateValue::String("javascript:alert(1)".into())),
    ])),
    // Non-map element exercises fallback without reading stale cached fields from previous iteration.
    TemplateValue::Null,
    TemplateValue::Map(map([("active", TemplateValue::Bool(true)), ("label", TemplateValue::String("after-null".into())), ("url", TemplateValue::String("https://example.com/ok".into()))])),
  ];
  let p = props([("items", TemplateValue::List(items))]);
  let ctx = RenderContext::new();
  let got = render_to_string(&straight_tpl, &p, &ctx).unwrap();
  let expected = render_to_string(&non_straight_tpl, &p, &ctx).unwrap();
  assert_eq!(got, expected);
  assert!(got.contains(r#"data-a="a&quot;b&#39;c&lt;d&gt;&amp;e""#));
  assert!(got.contains(r#"data-empty="""#));
  assert!(got.contains(r#"data-miss="""#));
  assert!(got.contains(r#"data-null="""#));
  assert!(got.contains(r#"href="about:blank""#));

  // Tight max_output_bytes boundary check.
  let tight_ok = ctx.clone().with_options(no_nonce_opts().with_max_output_bytes(Some(got.len())));
  assert_eq!(render_to_string(&straight_tpl, &p, &tight_ok).unwrap(), got);
  let tight_err = ctx.clone().with_options(no_nonce_opts().with_max_output_bytes(Some(got.len() - 1)));
  assert!(matches!(render_to_string(&straight_tpl, &p, &tight_err), Err(TemplateError::Render(ref m)) if m.contains("max_output_bytes")));
}
