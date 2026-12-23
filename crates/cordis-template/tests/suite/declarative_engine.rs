use std::collections::HashMap;
use std::sync::Arc;

use cordis_template::{
  ComponentLibrary, HostRegistry, PropSchema, RenderContext, TemplateCompiler, TemplateError, TemplateValue, VmBudget, VmErrorKind, VmLimits, eval_expression, render_to_string, split_frontmatter,
};

fn render(src: &str, props: HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let tpl = TemplateCompiler::new().compile(src)?;
  render_to_string(&tpl, &props, ctx)
}

#[test]
fn escapes_interpolations_and_preserves_raw_html_and_literal_braces() {
  let props = HashMap::from([("title".into(), TemplateValue::from(r#"<script>alert("x" & 'y')</script>"#)), ("trusted".into(), TemplateValue::from("<strong>ok</strong>"))]);
  let html = render("<h1 data-t=\"{title}\">{title}</h1><div>{@html trusted}</div><style>body {{ color: red; }}</style>", props, &RenderContext::new()).unwrap();
  assert_eq!(
    html,
    "<h1 data-t=\"&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;\">&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;</h1><div><strong>ok</strong></div><style>body { color: red; }</style>"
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

  let page = TemplateCompiler::new().compile("<Card title=\"{heading}\"><p>Hello {user}</p></Card><Card title=\"Empty\" />").unwrap();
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
